#!/usr/bin/env python3
"""æ:/// OSW Package v0.2 (proposed) reference validator + release builder. Stdlib only.
Inspection is read-only: nothing inside a package is ever executed.
  python osw_pkg.py inspect FILE [--trusted-key PEM] -> JSON report, exit 0 structurally valid / 1 invalid
  python osw_pkg.py build DIR OUT        -> release-profile ZIP (+ prints archive sha256)
"""
import hashlib, json, re, stat, sys, unicodedata, zipfile, os, posixpath

MAX_ARCHIVE = 2 * 1024**3          # 2 GiB on disk
MAX_TOTAL   = 8 * 1024**3          # 8 GiB uncompressed
MAX_RATIO   = 200                  # per-entry compression ratio (zip bomb guard)
MAX_ENTRIES = 100_000
ROOT = {"llm": "manifest.json", "ae": "root.json"}
SCHEMA = {"llm": "osw.llm/0.2", "ae": "osw.ae/0.2"}
KINDS = {"llm": {"context","model","prompt","film","recipe","eval","bundle"},
         "ae":  {"root","project","governance","evidence"}}
SECRET = re.compile(rb"(-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}"
                    rb"|sk-[A-Za-z0-9_-]{32,}|hf_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})")
HEX64 = re.compile(r"^[0-9a-f]{64}$")

def bad_name(n):
    if not n or n.startswith("/") or n.startswith("\\") or re.match(r"^[A-Za-z]:", n): return "absolute path"
    if "\\" in n: return "backslash in path"
    if any(p in ("..", ".") for p in n.split("/")): return "path traversal"
    if unicodedata.normalize("NFC", n) != n: return "filename not NFC"
    if any(ord(c) < 32 or c in '<>:"|?*' for c in n): return "control or reserved character"
    return None

def kind_of(path, head):
    """Detect by bytes, not suffix."""
    if head.startswith(b"PK\x03\x04"): return "zip"
    try:
        j = json.loads(head.decode("utf-8"))
        if isinstance(j, dict) and j.get("schema", j.get("format")) == "osw.tune/1": return "legacy"   # exact: osw.tune/10 is not osw.tune/1
    except Exception: pass
    return "unknown"

def check_manifest(m, fam, errs):
    for k in ("schema","version","id","kind","files"):
        if k not in m: errs.append(f"root file missing '{k}'")
    if m.get("schema") != SCHEMA[fam]: errs.append(f"schema must be {SCHEMA[fam]}")
    # native v0.2 schema enforcement (stdlib mirror of schemas/*.schema.json)
    for k in ("version", "id"):
        if k in m and not (isinstance(m[k], str) and m[k]): errs.append(f"'{k}' must be a non-empty string")
    if "files" in m and not isinstance(m["files"], list): errs.append("'files' must be an array")
    for f in m.get("files", []) if isinstance(m.get("files"), list) else []:
        if not isinstance(f, dict): errs.append("files[] entries must be objects"); continue
        extra = set(f) - {"path", "bytes", "media_type", "sha256"}
        if extra: errs.append(f"files[] entry has unknown fields {sorted(extra)}")
        if not isinstance(f.get("path"), str): errs.append("files[].path must be a string")
        if not (isinstance(f.get("bytes"), int) and not isinstance(f.get("bytes"), bool) and f["bytes"] >= 0): errs.append(f"files[].bytes must be a non-negative integer: {f.get('path')}")
        if not isinstance(f.get("media_type"), str): errs.append(f"files[].media_type must be a string: {f.get('path')}")
    if fam == "ae":
        if "purpose" in m and not isinstance(m["purpose"], str): errs.append("'purpose' must be a string")
        p = m.get("principal")
        if "principal" in m and not (isinstance(p, dict) and isinstance(p.get("ref"), str) and p["ref"]): errs.append("principal.ref must be a non-empty string")
        if "scope" in m and not (isinstance(m["scope"], list) and all(isinstance(x, str) for x in m["scope"])): errs.append("'scope' must be an array of strings")
        if "publication" in m and m["publication"] not in ("private", "review", "public"): errs.append("'publication' must be private | review | public")
        for l in m.get("llm", []) if isinstance(m.get("llm"), list) else []:
            if not (isinstance(l, dict) and isinstance(l.get("id"), str) and HEX64.match(str(l.get("sha256", "")))): errs.append("llm[] entries need id and sha256")
    if fam == "llm":
        if "models" in m and not isinstance(m["models"], list): errs.append("'models' must be an array")
        if "recipes" in m and not isinstance(m["recipes"], list): errs.append("'recipes' must be an array")
    if "kind" in m and m["kind"] not in KINDS[fam]: errs.append(f"unknown kind '{m['kind']}'")
    if fam == "ae":
        for k in ("purpose","principal","scope","publication"):
            if k not in m: errs.append(f"root.json missing '{k}'")
        p = m.get("principal", {})
        if isinstance(p, dict) and any(k in p for k in ("private_key","secret","password","token")):
            errs.append("principal must be a reference, not a credential")
        if m.get("grants_authority") not in (None, False): errs.append("a package cannot grant authority")
    if fam == "llm":
        for mod in m.get("models", []):
            if not (mod.get("revision") and HEX64.match(str(mod.get("sha256","")))):
                errs.append(f"model '{mod.get('ref','?')}' must pin revision and sha256")
        for r in m.get("recipes", []):
            for k in ("runtime","inputs","outputs","capabilities"):
                if k not in r: errs.append(f"recipe '{r.get('path','?')}' missing '{k}'")
    seen = set()
    for f in m.get("files", []) if isinstance(m.get("files"), list) else []:
        for k in ("path","bytes","media_type","sha256"):
            if k not in f: errs.append(f"files[] entry missing '{k}': {f.get('path')}")
        if f.get("path") in seen: errs.append(f"duplicate files[] entry {f.get('path')}")
        seen.add(f.get("path"))
        if not HEX64.match(str(f.get("sha256",""))): errs.append(f"bad sha256 for {f.get('path')}")
    return {f.get("path"): f for f in m.get("files", []) if isinstance(f, dict)}

def inspect(path):
    # Three separate answers, never merged: structure (valid), signature, human approval.
    rep = {"file": os.path.basename(path), "valid": False, "signature": "not checked",
           "human_approval": "not given (inspection never approves)", "errors": [], "warnings": [], "executed": False}
    errs = rep["errors"]
    if os.path.getsize(path) > MAX_ARCHIVE: errs.append("archive too large"); return rep
    with open(path, "rb") as fh: head = fh.read(1 << 20)
    rep["archive_sha256"] = hashlib.sha256(open(path,"rb").read()).hexdigest()
    det = kind_of(path, head); rep["detected"] = det
    if det == "legacy":
        rep["profile"] = "legacy osw.tune/1 (read-only; migrate to create a new artifact)"
        rep["valid"] = True; return rep
    if det != "zip": errs.append("not a ZIP package or known legacy descriptor"); return rep
    try: z = zipfile.ZipFile(path)
    except zipfile.BadZipFile: errs.append("corrupt ZIP"); return rep
    with z:
        infos = z.infolist()
        if len(infos) > MAX_ENTRIES: errs.append("too many entries"); return rep
        names, total = [], 0
        for i in infos:
            n = i.filename
            if (i.flag_bits & 0x800) == 0 and any(ord(c) > 127 for c in n):
                errs.append(f"non-ASCII name without UTF-8 flag: {n!r}")
            r = bad_name(n.rstrip("/")) if not n.endswith("/") else bad_name(n[:-1])
            if r: errs.append(f"{r}: {n!r}")
            if stat.S_ISLNK(i.external_attr >> 16): errs.append(f"symlink: {n}")
            if i.flag_bits & 0x1: errs.append(f"encrypted entry: {n}")
            if n.endswith("/"): continue
            if n in names: errs.append(f"duplicate entry: {n}")
            names.append(n); total += i.file_size
            if i.compress_size and i.file_size / i.compress_size > MAX_RATIO: errs.append(f"compression ratio too high: {n}")
        if total > MAX_TOTAL: errs.append("uncompressed total too large")
        lower = {}
        for n in names:
            k = n.casefold()
            if k in lower: errs.append(f"ambiguous names differ only by case: {lower[k]} / {n}")
            lower[k] = n
        if "llm.json" in names and not any(r in names for r in ROOT.values()):
            try: lj = json.loads(z.read("llm.json").decode("utf-8"))
            except Exception as e: errs.append(f"llm.json is not UTF-8 JSON: {e}"); return rep
            if not (isinstance(lj, dict) and lj.get("llm") == "llm/1"): errs.append("llm.json present but not llm/1"); return rep
            rep.update(format=".llm", profile="llm/1 v0.3.x compatibility profile (first-class; signed bytes preserved, never repackaged)",
                       id=lj.get("identity"), version=lj.get("version"), kind="agent")
            m = lj.get("model", {})
            if not (m.get("repo") and m.get("revision")): errs.append("llm/1 model pin missing repo or revision")
            rep["signature"] = "absent" if "model.sig" not in names else "present, unverified"
            if "model.sig" in names:
                rep["warnings"].append("OMS signature (model.sig) present but NOT verified: run stock OMS verification against an independently trusted release key")
            rep["valid"] = not errs; return rep
        fams = [f for f, r in ROOT.items() if r in names]
        if len(fams) != 1: errs.append("need exactly one root file: manifest.json (.llm) or root.json (.æ)"); return rep
        fam = fams[0]; rep["format"] = ".llm" if fam == "llm" else ".æ"
        sfx = os.path.splitext(path)[1].lower()
        if sfx and sfx not in (".llm", ".æ", ".ae", ".zip"): rep["warnings"].append(f"unexpected suffix {sfx}")
        elif sfx in (".llm",) and fam != "llm" or sfx in (".æ", ".ae") and fam != "ae":
            rep["warnings"].append("suffix disagrees with content; content wins")
        try: m = json.loads(z.read(ROOT[fam]).decode("utf-8"))
        except Exception as e: errs.append(f"root file is not UTF-8 JSON: {e}"); return rep
        if not isinstance(m, dict): errs.append("root file must be a JSON object"); return rep
        decl = check_manifest(m, fam, errs)
        rep.update(id=m.get("id"), kind=m.get("kind"), version=m.get("version"))
        for n in names:
            if n == ROOT[fam] or n.startswith("signatures/"): continue
            if n not in decl: errs.append(f"undeclared payload: {n}"); continue
            data = z.read(n)
            if len(data) != decl[n].get("bytes"): errs.append(f"byte length mismatch: {n}")
            if hashlib.sha256(data).hexdigest() != decl[n].get("sha256"): errs.append(f"sha256 mismatch: {n}")
            if SECRET.search(data): errs.append(f"possible secret in {n}")
        for p in decl:
            if p not in names: errs.append(f"declared but missing: {p}")
        if SECRET.search(z.read(ROOT[fam])): errs.append("possible secret in root file")
        if any(n.startswith("signatures/") for n in names):
            rep["warnings"].append("signatures present but NOT trusted: verify against an independently trusted public key")
    rep["valid"] = not errs
    rep.setdefault("signature", "present, unverified" if any(n.startswith("signatures/") for n in names) else "absent")
    return rep

ANCHORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trust", "anchors.json")

def spki_sha256(pem_path):
    from cryptography.hazmat.primitives import serialization as S
    k = S.load_pem_public_key(open(pem_path, "rb").read())
    return hashlib.sha256(k.public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

def verify_oms(path, trusted_key, anchors=ANCHORS):
    """Stock OMS v1.0 verification (model-signing==1.1.1, optional). Returns 'VERIFIED' or 'FAILED: ...' or
    'UNVERIFIED: ...'. Never VERIFIED without the dependency AND a key whose SPKI is independently pinned.
    VERIFIED proves integrity and authorship within scope. It grants zero human authority."""
    try:
        import model_signing  # noqa
    except ImportError: return "UNVERIFIED: model-signing not installed (pip install model-signing==1.1.1)"
    if not trusted_key or not os.path.exists(trusted_key): return "UNVERIFIED: no trusted key given"
    try: pins = {k["spki_sha256"] for k in json.load(open(anchors))["keys"]}
    except Exception: return "UNVERIFIED: trust anchors unreadable"
    try: fp = spki_sha256(trusted_key)
    except Exception as e: return f"UNVERIFIED: key unreadable ({e.__class__.__name__})"
    if fp not in pins: return "FAILED: key is not an independently pinned trust anchor"
    import tempfile, shutil
    d = tempfile.mkdtemp(prefix="osw-oms-")
    try:
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():                       # names already passed structural checks
                if i.filename.endswith("/"): continue
                dst = os.path.join(d, *i.filename.split("/")); os.makedirs(os.path.dirname(dst), exist_ok=True)
                with open(dst, "wb") as fh: fh.write(z.read(i))
        if not os.path.exists(os.path.join(d, "model.sig")): return "UNVERIFIED: no model.sig"
        hc = model_signing.hashing.Config().set_ignored_paths(paths=["model.sig"], ignore_git_paths=True)
        model_signing.verifying.Config().use_elliptic_key_verifier(public_key=trusted_key).set_hashing_config(hc).verify(d, os.path.join(d, "model.sig"))
        return "VERIFIED"
    except Exception as e:
        return f"FAILED: {e.__class__.__name__}: {str(e)[:160]}"
    finally: shutil.rmtree(d, ignore_errors=True)

def build(src, out, fam=None):
    """Release profile: sorted entries, fixed timestamp, pinned deflate level 9, UTF-8 names."""
    src = os.path.abspath(src)
    fam = fam or ("ae" if os.path.exists(os.path.join(src, "root.json")) else "llm")
    root = os.path.join(src, ROOT[fam]); m = json.load(open(root, encoding="utf-8"))
    files = []
    for d, _, fs in os.walk(src):
        for f in fs:
            full = os.path.join(d, f); rel = os.path.relpath(full, src).replace(os.sep, "/")
            if rel == ROOT[fam] or os.path.islink(full): continue
            rel = unicodedata.normalize("NFC", rel); data = open(full, "rb").read()
            prev = next((x for x in m.get("files", []) if x.get("path") == rel), {})
            files.append({"path": rel, "bytes": len(data), "media_type": prev.get("media_type", "application/octet-stream"),
                          "sha256": hashlib.sha256(data).hexdigest()})
    m["files"] = sorted(files, key=lambda x: x["path"])
    mbytes = (json.dumps(m, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()
    with zipfile.ZipFile(out, "w") as z:
        for rel, data in sorted([(ROOT[fam], mbytes)] + [(f["path"], open(os.path.join(src, f["path"]), "rb").read()) for f in files]):
            zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0)); zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16; zi.create_system = 3
            if any(ord(c) > 127 for c in rel): zi.flag_bits |= 0x800
            z.writestr(zi, data, compresslevel=9)
    return hashlib.sha256(open(out, "rb").read()).hexdigest()

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "inspect":
        r = inspect(sys.argv[2])
        if "--trusted-key" in sys.argv and r["valid"] and r.get("signature", "").startswith("present"):
            r["signature"] = verify_oms(sys.argv[2], sys.argv[sys.argv.index("--trusted-key") + 1])
            r["warnings"] = [w for w in r["warnings"] if "NOT verified" not in w]
        if r.get("signature", "").startswith("present"): r["signature"] = "UNVERIFIED (present)"
        r["authority_granted"] = "none"; print(json.dumps(r, ensure_ascii=False, indent=2)); sys.exit(0 if r["valid"] else 1)
    if len(sys.argv) == 4 and sys.argv[1] == "build":
        print(build(sys.argv[2], sys.argv[3])); sys.exit(0)
    print(__doc__); sys.exit(2)
