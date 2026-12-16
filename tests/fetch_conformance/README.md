# Fetch tool conformance suite

A black-box test for a web fetch tool written in any language. What it checks, the adapter protocol, the test hook the tool
needs, the options and what the suite cannot see are in [docs/safe-web-fetch.md](../../docs/safe-web-fetch.md).

```
python run_suite.py -- python adapters/reference_fetch.py          # run the suite against a tool
python check_vectors.py -- python adapters/policy_adapter.py       # the pure policy vectors against a tool
python selftest.py                                                 # does the suite itself bite? (about two minutes)
```

| File | Role |
|---|---|
| `run_suite.py`, `cases.py` | the runner and the cases. Each case names the requirement it checks |
| `lab.py` | the page servers and the canary that must never be contacted |
| `vectors/policy_vectors.json` | 155 addresses, URLs, scopes and redirects with the expected answer |
| `adapters/reference_fetch.py`, `safe_policy.py` | a tool that passes everything, and its policy as pure functions |
| `adapters/naive_fetch.py` | a tool that is unsafe on purpose, to show the suite catches it |
| `selftest.py` | checks that the suite fails the unsafe tool and notices each rule being switched off |
