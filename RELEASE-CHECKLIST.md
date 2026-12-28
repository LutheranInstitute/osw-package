# Release checklist · OSW Package v0.2 (proposed)

Demonstrated at 70c013b (CI run 52346517726): 21/21 offline on Windows, 21/21 on Ubuntu, 6/6 OMS checks.
Signature, structure and human approval stay three separate answers.

**Tagging: HOLD until both families pass** (Yael, 2026-12-28).

## Family A · native v0.2 schemas (separate from OMS)
- [x] `osw.tune/10` does not pass as `osw.tune/1` (exact match).
- [x] Stdlib mirror of `root.json` / `manifest.json` schemas: required keys, string/integer types, `files[]` closed to path/bytes/media_type/sha256, `publication` enum, `principal.ref` string, `scope` strings, `llm[]` id + sha256.
- [ ] Full JSON Schema 2020-12 validation of `schemas/*.schema.json` in CI, and proof the stdlib mirror agrees with it on every fixture.

## Family B · llm/1 OMS profile (carry over from llm.store `ae_oms.py check`; open at 70c013b)
- [ ] OMS-strict predicate: validate the signed predicate against the official OMS v1.0 predicate JSON Schema (`oms-v1.0-predicate.schema.json`, sha256 8f77bdcf…49cb); predicateType `https://model_signing/signature/v1.0`.
- [ ] `llm.json` and `grants.json` are signed OMS resources.
- [ ] Exact legacy version: `llm.json` `llm == "llm/1"` and `version == "0.3.1"` (accept others only by an explicit profile entry).
- [ ] llm/1 rules: `restrict_only` true and `authority == "HUMAN://ROOT"` in both `llm.json` and `grants.json`; `grants_summary` matches `grants.json`.

## Before tagging a release
- [ ] Both families green in CI on Windows and Ubuntu.
- [ ] Browser validator passes the same acceptance gate.
- [ ] Yael approves the tag. A tag, like a signature, grants no authority.
