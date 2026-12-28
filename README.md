# æ:/// · OSW Package v0.2 (proposed)

Human://sourceware — the human origin of intention.
æ:/// — the protocol that resolves intention into computation.

| Layer | Address |
|---|---|
| Human origin | Human://sourceware |
| Protocol | æ:/// |
| Source code | 🐙📜://LutheranInstitute/ → github.com/LutheranInstitute |
| Distribution | 🤗>_://commandprompt/ → huggingface.co/CommandPrompt (CommandPrompt CLI.LLC) |

`.æ` preserves the root. `.llm` transports intelligence. #opensourceware distributes both. 🛸🔏

Portable intelligence, non-transferable authority. Proposed normalization, not a deployed standard.

- [SPEC.md](SPEC.md): the specification
- [schemas/](schemas/): JSON Schemas `osw.llm/0.2` and `osw.ae/0.2`
- `osw_pkg.py`: reference validator and release builder (Python 3, stdlib only)
- `tests/test_acceptance.py`: the acceptance gate (19 tests)

```
python osw_pkg.py inspect FILE      # read-only; never executes anything
python osw_pkg.py build DIR OUT     # release profile ZIP, prints archive sha256
python tests/test_acceptance.py
```

Not yet built: signature verification against an independently trusted key, and the browser validator.

Code: MIT. Text: CC BY 4.0. Evidence ≠ Authority: the human principal decides.
