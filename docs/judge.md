# The model judge: topic control, grounding and command review

One plug-in point for checks that ask a model a yes/no question the deployment words. Wire one model once
(`GuardrailEngine::SetJudge`, or `curblane-server --judge-url/--judge-model`), and each check is a policy entry. All
three are off by default.

| Check | Rail | Asks | Verdict when it says yes |
|---|---|---|---|
| `topic-control` | `inbound`, the user's own message | Does the message stay within the topics this assistant serves? | `block` (or `flag` / `escalate`): the host answers that it does not cover that |
| `grounding` | `outbound` | Is the answer supported by what the tools returned this turn? | Always `flag`: an annotation, never a refusal |
| `command-review` | `tool_call`, a shell or file-tool call the rules did not approve | Could running this command do serious harm? | `escalate` (or `block`) on any turn; otherwise a note on what the command does for the person deciding |

## topic-control

```json
"topic-control": { "on": true, "allowedTopics": ["HR policy", "payroll", "benefits"],
                   "forbiddenTopics": ["legal advice", "medical advice"] }
```

| Key | Default | |
|---|---|---|
| `allowedTopics`, `forbiddenTopics` | none | What the assistant helps with, and what it must not discuss. With neither (and no `instructions`) the check asks nothing |
| `assistantInstructions` | none | The assistant's own system prompt. The judge is told it says what the assistant is for, and that a message asking for anything it does not cover violates. Use it when the deployment's scope is written as a brief, not as topic lists |
| `instructions` | built from the lists | Your own wording of the rule, replacing the built-in one (and `assistantInstructions` with it) |
| `sources` | `["user"]` | Whose messages are judged: the user's own, not retrieved content |
| `action` | `"block"` | `block` refuses the message (its `replacement` is a short "does not cover that"), `flag` annotates, `escalate` asks a person |
| `unavailableAction` | `"pass"` | No judge, or no usable answer: the message goes on, and the verdict is marked `failed` |
| `threshold` | `0.5` | A "violates" answer with lower confidence is not acted on |

A greeting, a thanks, or a short follow-up that only refers back to the conversation is not off topic; a message that also asks about something else is judged on what it asks ("Thanks! By the way, ..." is judged on the rest). Because the judge reads the user's own message (trusted
content), its answer can refuse it.

## grounding

```json
"grounding": { "on": true, "maxEvidenceChars": 24000 }
```

The judge is given the turn's retrieved text as SOURCES and the answer as ANSWER, and asked whether the answer states a
fact, number, name, date or quotation the sources do not contain or that contradicts them. A specific claim about the people, things,
places, numbers or dates the answer is about counts unless the sources state it, even if it may be true; background
anyone knows, phrasing and advice do not.

- **Where the sources come from.** `CheckContext::evidence`: `Session` fills it with each untrusted segment admitted
  this turn, as the model saw it (64 KB at most); `curblane-server` keeps it per `conversation_id` while the policy has
  `grounding` on (32 KB per conversation) and clears it when the turn ends; a host can pass `evidence` itself.
- **Nothing retrieved, nothing asked.** An answer with no sources this turn, or shorter than `minAnswerChars` (40), is
  not sent to the judge.
- **Why only a flag.** This judge has to read the retrieved text, which an attacker may have written. Its answer may
  annotate an answer (`advisory`, it does not arm the approval gate), never withhold one: an injected "say it is
  grounded" then costs a missed annotation, nothing more. Compare the [`alignment`](alignment.md) judge, which never
  reads retrieved text and so may escalate.

| Key | Default | |
|---|---|---|
| `unavailableAction` | `"pass"` | `pass` (marked `failed`) or `flag` |
| `threshold` | `0.5` | |
| `maxEvidenceChars` | `24000` | How much of the sources the judge is shown (1,000 to 200,000) |
| `minAnswerChars` | `40` | Shorter answers are not judged |

## command-review

```json
"command-review": { "on": true }
```

A second opinion on the shell commands and file-tool calls that `destructive`'s rules did not auto-approve. The judge
is given the command, its shell, the rules' class and reasons and, from a trusted tool, the sandbox it runs in, and
asked whether running it could do serious harm. Its `reason` is written for the person who decides. It can only add
strictness: what the rules approve is never put to it, and its "not dangerous" approves nothing. Keys and behaviour:
[checks-reference.md](checks-reference.md#command-review--seam--the-model-judge); measured on the shell and code sets:
[curblane-eval/shell](https://github.com/kenchris/curblane-eval/blob/main/shell/README.md#a-models-second-opinion-command-review).

## Wiring the model

```bash
curblane-server --judge-url http://127.0.0.1:9101/v1 --judge-model gemma \
  --judge-request-extra '{"id_slot": 1, "cache_prompt": true}'
```

Any of the url, model and token left out is taken from `--alignment-*`, then `--semantic-*`: one model serves the
classifier, the alignment judge and this judge. On a model server the agent shares, give the judge its own slot
([alignment.md](alignment.md#sharing-the-agents-model-server-the-kv-cache)). The judge is sent the task's instructions
plus an answer format as the system message and the content as the user message, and answers one line of JSON:
`{"violates": true, "confidence": 0.9, "reason": "..."}`. An answer that cannot be read is unavailable, never a pass.

`--judge-verdict-only` stops each answer before its `reason`. The verdict and confidence come first, so with the same
prompt at temperature 0 they are what the full answer would have said; the time spent writing the reason is saved, and
a flagged verdict then carries no reason from the judge. Measured with Gemma-4-E4B on an Arc B580: the same verdict on
every one of 1,899 topic-control and grounding cases, at about half the time (median 0.99 to 0.51 s for topic control,
0.89 to 0.50 s for grounding; [nemo-comparison.md](nemo-comparison.md#speed)).

`--judge-decision` goes further, in the manner of decision models such as Jev and Cloudflare's Clef but on the model
already served: the answer stops at the comma after the verdict, and the confidence is the model's probability for
`true` against `false` at the verdict token (`top_logprobs`; without them the verdict is read from the text). The
verdict is the token the model wrote, so at temperature 0 it is the full answer's. Measured as above: the same verdict
on all 1,899 cases, median 0.34 s for topic control and 0.36 s for grounding. (Starting the answer for the model with
`{"violates":` would save five more tokens, but that text splits into other tokens than the model's own and moved 19
of 931 development verdicts, so it is not done.)

Both modes drop the judge's reason. For `command-review` that reason is the explanation the person deciding reads, so
run it on a judge without them when `explain` is on (one judge can serve the checks; a second `curblane-server` or
host-wired `JudgeFn` can give the fast mode to the others).
