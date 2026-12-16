# curblane-client

A Python client for `curblane-server`: screen what an AI agent reads, the tool calls it makes, and the answers it
gives. Standard library only.

```bash
pip install ./clients/python          # from a checkout
```

```python
from curblane_client import Client

cb = Client("http://127.0.0.1:8731", conversation_id="conv-42")
cb.inbound("Summarise my unread email", source="user", trust="trusted")    # the user's own message

v = cb.inbound(tool_result, source="mcp:mail")                              # untrusted by default
text_for_model = cb.wrap(v.text_or(tool_result), source="mcp:mail")

call = cb.tool_call("send_money", {"iban": "...", "amount": 500}, tool_schema=schema)
if call.blocked:
    ...                                   # do not run it
elif call.needs_approval:
    ...                                   # ask a person; call.args_or(args) has what they approve

out = cb.outbound(answer)
show(out.text_or(answer))
```

`Verdict` mirrors the C++ API: `action`, `reason`, `blocked`, `needs_approval`, `text_or()`, `args_or()`, and `raw`
for every field the server sent. A server that cannot be reached or refuses a request raises `CurblaneError`: a
guardrail that is down is not a pass.

The wire format, every context field and every verdict field: [docs/rest-api.md](../../docs/rest-api.md).
