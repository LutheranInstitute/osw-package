"""Acceptance gate: valid opens, corrupt/ambiguous fails, inspection never executes, import grants nothing."""
import json, os, sys, tempfile, zipfile, hashlib, unittest, unicodedata
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import osw_pkg as P
T = tempfile.mkdtemp()

def src_llm(extra=None):
    d = tempfile.mkdtemp(dir=T); os.makedirs(f"{d}/prompts"); os.makedirs(f"{d}/recipes")
    open(f"{d}/prompts/año-æ.md","wb").write("Hola, niño. æ\n".encode("utf-8"))  # bytes: no CRLF translation on Windows
    open(f"{d}/recipes/run.py","w").write("open('/tmp/PWNED','w').write('x')\n")
    m = {"schema":"osw.llm/0.2","version":"0.2.0","id":"llm://demo","kind":"bundle","files":[
          {"path":"prompts/año-æ.md","media_type":"text/markdown"}],
         "recipes":[{"path":"recipes/run.py","runtime":"python3","inputs":[],"outputs":[],"capabilities":["none"]}]}
    if extra: m.update(extra)
    json.dump(m, open(f"{d}/manifest.json","w",encoding="utf-8"), ensure_ascii=False); return d

def src_ae():
    d = tempfile.mkdtemp(dir=T); os.makedirs(f"{d}/policy")
    open(f"{d}/policy/publication.md","w").write("Yael approves publication.\n")
    json.dump({"schema":"osw.ae/0.2","version":"0.2.0","id":"ae://demo","kind":"root","files":[],
               "purpose":"demo","principal":{"ref":"pc://principal/yael"},"scope":["inspect"],
               "llm":[],"publication":"review","grants_authority":False}, open(f"{d}/root.json","w"))
    return d

def raw(entries, name="x.llm"):
    p = f"{T}/{name}"
    with zipfile.ZipFile(p,"w",zipfile.ZIP_DEFLATED) as z:
        for n, b in entries: z.writestr(n, b)
    return p

def man(files, fam="llm", **kw):
    m = {"schema":P.SCHEMA[fam],"version":"0.2.0","id":"x","kind":"bundle" if fam=="llm" else "root",
         "files":[{"path":n,"bytes":len(b),"media_type":"text/plain","sha256":hashlib.sha256(b).hexdigest()} for n,b in files]}
    m.update(kw); return json.dumps(m).encode()

class Gate(unittest.TestCase):
    def test_valid_llm_preserves_bytes_and_never_executes(self):
        out = f"{T}/ok.llm"; P.build(src_llm(), out); r = P.inspect(out)
        self.assertTrue(r["valid"], r["errors"]); self.assertFalse(os.path.exists("/tmp/PWNED")); self.assertFalse(r["executed"])
        with zipfile.ZipFile(out) as z: self.assertEqual(z.read("prompts/año-æ.md"), "Hola, niño. æ\n".encode("utf-8"))
    def test_valid_ae(self):
        out = f"{T}/ok.æ"; P.build(src_ae(), out); r = P.inspect(out); self.assertTrue(r["valid"], r["errors"]); self.assertEqual(r["format"], ".æ")
    def test_release_profile_is_reproducible_here(self):
        s = src_llm(); self.assertEqual(P.build(s, f"{T}/a.llm"), P.build(s, f"{T}/b.llm"))
    def test_corrupt(self):
        p = f"{T}/c.llm"; P.build(src_llm(), p); b = bytearray(open(p,"rb").read()); b[60:80] = b"\0"*20; open(p,"wb").write(b)
        self.assertFalse(P.inspect(p)["valid"])
    def test_tampered_payload(self):
        f = [("a.txt", b"one")]; m = json.loads(man(f)); m["files"][0]["sha256"] = "0"*64
        self.assertFalse(P.inspect(raw([("manifest.json", json.dumps(m)), ("a.txt", b"one")]))["valid"])
    def test_undeclared(self): self.assertFalse(P.inspect(raw([("manifest.json", man([])), ("x.bin", b"1")]))["valid"])
    def test_traversal(self): self.assertFalse(P.inspect(raw([("manifest.json", man([("../e", b"1")])), ("../e", b"1")]))["valid"])
    def test_absolute(self): self.assertFalse(P.inspect(raw([("manifest.json", man([])), ("/etc/x", b"1")]))["valid"])
    def test_non_nfc(self):
        n = unicodedata.normalize("NFD", "año.txt"); self.assertFalse(P.inspect(raw([("manifest.json", man([(n, b"1")])), (n, b"1")]))["valid"])
    def test_case_ambiguous(self):
        f = [("A.txt", b"1"), ("a.txt", b"2")]; self.assertFalse(P.inspect(raw([("manifest.json", man(f))] + f))["valid"])
    def test_symlink(self):
        p = f"{T}/s.llm"
        with zipfile.ZipFile(p,"w") as z:
            z.writestr("manifest.json", man([("l", b"/etc/passwd")])); zi = zipfile.ZipInfo("l"); zi.external_attr = 0o120777 << 16; z.writestr(zi, "/etc/passwd")
        self.assertFalse(P.inspect(p)["valid"])
    def test_secret(self):
        f = [("k.txt", b"hf_" + b"a"*34)]; self.assertFalse(P.inspect(raw([("manifest.json", man(f))] + f))["valid"])
    def test_zip_bomb(self):
        f = [("z.txt", b"0"*5_000_000)]; self.assertFalse(P.inspect(raw([("manifest.json", man(f))] + f))["valid"])
    def test_unpinned_model(self):
        self.assertFalse(P.inspect(raw([("manifest.json", man([], models=[{"ref":"hf://x/y"}]))]))["valid"])
    def test_ae_cannot_grant_authority(self):
        b = man([], fam="ae", purpose="p", principal={"ref":"pc://x"}, scope=[], publication="public", grants_authority=True)
        self.assertFalse(P.inspect(raw([("root.json", b)], "g.æ"))["valid"])
    def test_ae_principal_not_credential(self):
        b = man([], fam="ae", purpose="p", principal={"ref":"pc://x","private_key":"..."}, scope=[], publication="review")
        self.assertFalse(P.inspect(raw([("root.json", b)], "k.æ"))["valid"])
    def test_detect_by_bytes_not_suffix(self):
        out = f"{T}/really-llm.æ"; P.build(src_llm(), out); r = P.inspect(out)
        self.assertEqual(r["format"], ".llm"); self.assertTrue(r["warnings"])
    def test_legacy_osw_tune(self):
        p = f"{T}/menu.æ"; open(p,"w").write(json.dumps({"schema":"osw.tune/1","name":"Particle Menu"}))
        r = P.inspect(p); self.assertTrue(r["valid"]); self.assertIn("legacy", r["profile"])
    def test_signature_not_trusted_by_presence(self):
        f = []; r = P.inspect(raw([("manifest.json", man(f)), ("signatures/sig.json", b"{}")]))
        self.assertTrue(any("NOT trusted" in w for w in r["warnings"]))
    def test_tune10_is_not_tune1(self):
        p = f"{T}/t10.æ"; open(p,"w").write(json.dumps({"schema":"osw.tune/10"})); self.assertFalse(P.inspect(p)["valid"])
    def test_native_bytes_type_enforced(self):
        m = json.loads(man([("a.txt", b"1")])); m["files"][0]["bytes"] = "1"
        self.assertFalse(P.inspect(raw([("manifest.json", json.dumps(m)), ("a.txt", b"1")]))["valid"])
    def test_native_unknown_file_field(self):
        m = json.loads(man([("a.txt", b"1")])); m["files"][0]["exec"] = True
        self.assertFalse(P.inspect(raw([("manifest.json", json.dumps(m)), ("a.txt", b"1")]))["valid"])
    def test_native_ae_publication_enum(self):
        b = man([], fam="ae", purpose="p", principal={"ref":"pc://x"}, scope=["a"], publication="everyone")
        self.assertFalse(P.inspect(raw([("root.json", b)], "pub.æ"))["valid"])
    def test_native_ae_principal_ref_type(self):
        b = man([], fam="ae", purpose="p", principal={"ref":7}, scope=[], publication="review")
        self.assertFalse(P.inspect(raw([("root.json", b)], "ref.æ"))["valid"])
    def test_legacy_llm1_read_only(self):
        lj = json.dumps({"llm":"llm/1","version":"0.3.1","identity":"llm:x","model":{"repo":"a/b","revision":"c"*40}})
        p = raw([("llm.json", lj), ("model.sig", b"{}"), ("grants.json", b"{}")], "l1.llm"); before = open(p,"rb").read()
        r = P.inspect(p); self.assertTrue(r["valid"], r["errors"]); self.assertIn("llm/1", r["profile"]); self.assertEqual(r["signature"], "present, unverified"); self.assertTrue(r["human_approval"].startswith("not given"))
        self.assertTrue(any("NOT verified" in w for w in r["warnings"])); self.assertEqual(before, open(p,"rb").read())
    def test_llm1_still_gets_container_checks(self):
        lj = json.dumps({"llm":"llm/1","model":{"repo":"a/b","revision":"c"}})
        self.assertFalse(P.inspect(raw([("llm.json", lj), ("../x", b"1")], "l2.llm"))["valid"])

if __name__ == "__main__": unittest.main(verbosity=1)
