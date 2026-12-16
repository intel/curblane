# Page provenance

A host that reads web pages for a model can run a recorder in the page that notes which script wrote which part of it. The
recorder cannot tell good text from bad. It can tell the site's own text from text a script from another party put on the page,
and that is enough to decide when `tool-gate` should ask a person.

This is about `tool-gate`'s `when: "provenance"`. The recorder, and what the host does with a page it labelled, are the host's.

## What the host sends

With a tool call, a summary of the page the turn read, counts only:

```json
"page_provenance": {
  "status": "recorded",
  "integrity": "ok",
  "third_party_blocks": 0,
  "unattributed_blocks": 0
}
```

| Field | Meaning |
|---|---|
| `status` | `recorded`, `recorded-with-doubt` or `not-recorded`. The recorder was in place before the page's scripts, was in doubt, or was not there. |
| `integrity` | `ok`, `replaced` or `failed`. A page that replaced the recorder's wrappers is a danger sign: honest pages rarely do. |
| `third_party_blocks` | Text blocks the model read that a script from another party wrote. |
| `unattributed_blocks` | Text blocks whose writer could not be named. Counts like third-party. |

There are no host names in it. A host name is chosen by whoever registered the domain, so it is attacker-controlled text.

A value that is missing or has the wrong type makes the page `not-recorded`, and a `recorded` page whose counts are not
numbers is `not-recorded` too. Not knowing is a reason to ask, never a reason not to.

## What `when: "provenance"` does

For a call that is consequential (not a trusted read-only tool), the gate asks when any of these holds:

1. the host says the turn read untrusted content it did not label (`turn_had_untrusted`), or a detector flagged the turn
   (`turn_had_suspicious`),
2. the page has third-party or unattributed blocks, or the recorder cannot vouch for it,
3. the tool declares itself consequential (an explicit `consequentialHint`) and any page was read, whatever the label says.

Otherwise it passes. The session history is not consulted. `when: "untrusted"` treats any tool result in the history as
untrusted content, so a web page the recorder called clean still arms it.

The third rule is deliberate. A clean label says no other party wrote text on the page. It does not say the page is safe: a
comment section, or a compromised site's own script, writes first-party text. For the actions that matter most the label does
not switch the question off.

## What it does not do

- It does not find an injection a first-party script wrote. The recorder cannot see that.
- It is only as good as the host's recorder. The labels come from a script in the page's own JavaScript world, which is not a
  security boundary against a script written to defeat it.
