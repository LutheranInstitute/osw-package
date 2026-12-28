# æ:/// · OSW Package Specification v0.2 (proposed)

Portable intelligence, non-transferable authority. Proposed normalization, not a deployed standard.
Human://sourceware — the human origin of intention.
æ:/// — the protocol that resolves intention into computation.

.æ preserves the root. .llm transports intelligence. #opensourceware distributes both.

| Format | Purpose | Root file | schema |
|---|---|---|---|
| `.llm` | Portable context, models, prompts, films, executable recipes, evaluations | `manifest.json` | `osw.llm/0.2` |
| `.æ` (ASCII alias `.ae`) | Human intent, project identity, governance, artifact references, evidence | `root.json` | `osw.ae/0.2` |

Both: standard ZIP, UTF-8 JSON root, versioned JSON Schema (`schemas/`). No proprietary decompressor.

## 1. Common contract
- Root keys: `schema`, `version`, `id`, `kind`, `files[]`.
- `files[]`: `path` (relative), `bytes`, `media_type`, `sha256`. Every payload is declared; the root file and `signatures/` are the only exceptions.
- Rejected: secrets, absolute paths, traversal (`..`), backslashes, symlinks, encrypted entries, duplicate entries, undeclared or missing payloads, non-NFC names, names that differ only by case, non-ASCII names without the ZIP UTF-8 flag.
- Content bytes are preserved exactly (ñ, æ included). Ambiguous names fail; nothing is silently renamed.
- Release profile: sorted entries, timestamp 1980-01-01 00:00, Deflate level 9, mode 0644, UTF-8 flag. Record the archive SHA-256 separately; never assume two builds are byte-identical across tools.
- Bounds: archive ≤ 2 GiB, uncompressed ≤ 8 GiB, ≤ 100,000 entries, per-entry ratio ≤ 200.

## 2. `.llm`
`manifest.json · prompts/ · models/ · recipes/ · evals/ · assets/ · receipts/`
- `kind`: context | model | prompt | film | recipe | eval | bundle.
- `models[]`: `ref`, exact `revision`, `sha256`; weights only when the licence permits.
- `recipes[]`: `path`, `runtime`, `inputs`, `outputs`, `capabilities`.
- Opening never runs a model or recipe.

## 3. `.æ`
`root.json · policy/ · license/ · receipts/`
- `kind`: root | project | governance | evidence. Required: `purpose`, `principal.ref` (identity reference, never a credential), `scope[]`, `publication` (private | review | public), optional `llm[]` (`id`, `sha256`), `grants_authority` must be absent or `false`.
- Signatures (`signatures/`) bind the exact root bytes and the payload inventory. Trust comes only from an independently trusted public key, never one carried in the package. A signature proves integrity and authorship within its scope, not permission to execute.

## 4. Lifecycle
OPEN → INSPECT → VERIFY → PROPOSE → HUMAN APPROVAL → EXECUTE → RECEIPT.
Inspection is local, read-only and bounded. Execution and publication are separate decisions. A receipt is evidence, not a reusable mandate.

## 5. Compatibility
`osw.tune/1` JSON `.æ` descriptors (e.g. Particle Menu) stay readable as a legacy profile. Format is detected by bytes and validated schema, not suffix; when suffix and content disagree, content wins with a warning. **llm/1 v0.3.1 is a first-class `.llm` compatibility profile, not a deprecated format** (Yael, 2026-12-28). Root `llm.json` (JSON-LD), OMS-signed `model.sig`, restrict-only `grants.json`, `receipts.jsonl`, `memory/`, `viewport/`. Container safety checks apply; `model.sig`, JSON-LD, grants and receipts are preserved byte for byte; no existing Hub package is rewritten. Signatures are checked with stock OMS verification (ossf/model-signing-spec v1.0) against an independently trusted release key: `python osw_pkg.py inspect FILE --trusted-key trust/llm1-release-2026-12-p256.pub`. The key must match an SPKI pin in `trust/anchors.json`. Optional dependency `model-signing==1.1.1` (`requirements-oms.txt`); without it, or without a trusted key, the answer is SIGNATURE UNVERIFIED, never VERIFIED. CI verifies the pinned Guionista archive (rev 9745cc4) and rejects a changed byte, an extra file and the wrong key. A valid OMS signature grants zero human authority.

Every inspection reports three separate answers: **structure** (valid / invalid), **signature** (absent / present, unverified / verified / failed), **human approval** (never given by inspection). Migration creates a new artifact and receipt; the original is never altered.

## 6. Distribution
Source code 🐙📜://LutheranInstitute/ (GitHub): spec, schemas, reference validator, tests · Distribution 🤗>_://commandprompt/ (Hugging Face namespace CommandPrompt, CLI.LLC): versioned packages · æ Studio / PLÆYR: Open · Inspect · Verify · PrivateClient.ai: human approval boundary · llm.store, æ.store: resolution to pinned, verifiable artifacts.

## Acceptance gate (same on Windows, Linux, browser)
Valid packages open · corrupt or ambiguous packages fail · inspection never executes · importing grants no authority.
Reference: `python osw_pkg.py inspect FILE` · `python osw_pkg.py build DIR OUT` · `python tests/test_acceptance.py` (21 tests, stdlib only).

Licences: code MIT, text CC BY 4.0 (proposed, per OSW default).
