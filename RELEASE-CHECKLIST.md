# Release checklist · OSW Package v0.2 (proposed)

Demonstrated at 70c013b (CI run 52346517726): 21/21 offline on Windows, 21/21 on Ubuntu, 6/6 OMS checks.
Signature, structure and human approval stay three separate answers.

## Open at 70c013b (carry over from llm.store `ae_oms.py check`)
- [ ] OMS-strict predicate: validate the signed predicate against the official OMS v1.0 predicate JSON Schema (`oms-v1.0-predicate.schema.json`, sha256 8f77bdcf…49cb); predicateType `https://model_signing/signature/v1.0`.
- [ ] `llm.json` and `grants.json` are signed OMS resources.
- [ ] Exact legacy version: `llm.json` `llm == "llm/1"` and `version == "0.3.1"` (accept others only by an explicit profile entry).
- [ ] llm/1 rules: `restrict_only` true and `authority == "HUMAN://ROOT"` in both `llm.json` and `grants.json`; `grants_summary` matches `grants.json`.

## Before tagging a release
- [ ] All items above green in CI on Windows and Ubuntu.
- [ ] Browser validator passes the same acceptance gate.
- [ ] Yael approves the tag. A tag, like a signature, grants no authority.
