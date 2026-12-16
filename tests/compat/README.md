# Consumer compatibility tests

A host that embeds curblane usually keeps tests of its own that pin the behaviour it relies on. `curblane-consumer-tests`
builds such tests against the **current source tree** rather than the version the host pins, so before the host bumps its
pin you can see exactly what would change.

```bash
cmake -S . -B build \
  -DCURBLANE_CONSUMER_TESTS=/path/to/host/tests/unit/api_server/test_guardrail_engine.cpp \
  -DCURBLANE_CONSUMER_TESTS_WORKDIR=/path/to/host
cmake --build build --config Release --target curblane-consumer-tests
ctest --test-dir build -C Release -R '^consumer\.'
```

`CURBLANE_CONSUMER_TESTS` is a `;`-list of sources that include `<curblane/...>` directly. The working directory matters for a
test that reads the host's own files (its shipped `guardrail-policy.json`): it runs in `CURBLANE_CONSUMER_TESTS_WORKDIR`.

A failing test here is not necessarily a bug: it is a **difference**. Each one is either (a) an intended improvement the
host should accept on its bump, written up with how to keep the old behaviour (see
[`docs/integrations/upgrading.md`](../../docs/integrations/upgrading.md)), or (b) a regression, to fix here first.
