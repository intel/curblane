# Contextual privacy: finding what a text says

**Status.** The code and the tests are in. The tests use a stand-in model, so how well a real small model finds these spans on real text has not been measured.

A scanner finds a value by its shape (an e-mail, a card number). A named-entity model finds a name. Neither finds *"my A1C came back at 7.9"*, *"still owe
12,400 on the car loan"* or *"the supplier deal closes next quarter"*. There is no shape and no name, only meaning, and
it is exactly what ends up in an assistant's long-term memory, because it is what people tell an assistant about themselves.

This page is how Curblane finds it, how it keeps it out of a cloud model and out of a memory store, and how the person still reads their own words.

- [The pieces](#the-pieces)
- [Finding it: the `llm` backend](#finding-it-the-llm-backend)
- [Hiding it: labels](#hiding-it-labels)
- [Keeping the list: the memory guard](#keeping-the-list-the-memory-guard)
- [Putting it back: downlink restore](#putting-it-back-downlink-restore)
- [What is kept](#what-is-kept)
- [What it does not do](#what-it-does-not-do)

## The pieces

```
 person ──► MemoryGuard.protect ──► curblane /v1/guardrails/check ──► scanner + names model + llm backend
              │  keeps the list                │ policy: "+pl3", operators
              ▼                                ▼
         PrivacyStore (SQLite)        "My doctor says it is {HealthInfo_1}"  ──►  cloud model, memory service
              ▲                                                                          │
 person ◄── MemoryGuard.restore ◄─────────────────────────────────────────────────────  answer, or what the memory returns
```

| Piece | Where | What it is |
|---|---|---|
| Levels 1 to 4 | [privacy-levels.md](privacy-levels.md), `pii.cpp` | what to protect, as a step and not a list: packs `pl2`, `pl3`, `pl4` |
| `llm` backend | `adapters/ner/entity_service.py` | any local instruction-following model, read as an entity service |
| `label` operator | `pii.h`, policy `operators` | a readable, numbered, reversible tag for a value with no shape |
| Memory guard | `adapters/memory/curblane_memory.py`, or `curblane::memory` in C++ | the host's list, kept between sessions, and the restore |

## Finding it: the `llm` backend

```bash
python adapters/ner/entity_service.py --backend llm --llm-url http://127.0.0.1:8000/v1 --llm-model <model> --port 9201
```

Any OpenAI-compatible chat endpoint serves it: OpenVINO Model Server, llama.cpp, vLLM, Ollama. **No weights are shipped and none are named.** A
4B-class instruction model is enough to try. Which model a deployment runs is a decision for the people who run it, and its licence and training data
are theirs to check ([entity-models.md](entity-models.md) says the same of the NER models).

The model is asked for fragments in twelve categories (`credential`, `business_secret`, `health`, `financial`, `itinerary`, `legal`,
`sensitive_group`, `relationship`, `person`, `address`, `organization`, `identifier`), each of which is a Curblane type with a level.
The instructions are in `LLM_PROMPT` in the service. Three rules in them are worth knowing: report the *shortest* fragment that carries the fact
(not the sentence), leave likes, habits and moods alone, and leave well-known public figures and institutions alone.

A C++ host has the same prompt as `contextual::Prompt()` and asks a model in process with `contextual::MakeRecogniser`. `tests/contextual_vectors.json` keeps the two the same.

**The answer is not trusted.** The text being read is often a web page or a tool result, so it can contain instructions meant for the model.

- A fragment that is not in the text *word for word* is dropped. The model cannot rewrite, summarise or invent a finding, and every position is
  computed by the service from the text and never taken from the model.
- A category that is not on the list, an item that is not an object, a fragment under two or over 300 characters, and any type the server did not ask for are
  dropped.
- The text goes to the model between markers, with the instruction that it is data.
- A reply that is no list at all (the model refused, rambled or the endpoint failed) is a **502**, which the server reads as "could not check", never as
  "found nothing". `entities.onUnavailable` decides what follows ([entity-recognition.md](entity-recognition.md#when-the-model-is-down)).

**Time.** Each window of 4000 characters is one model call, and the calls are made one after the other. curblane's `--ner-timeout-ms` is 5000 by default, and a local
model often needs longer than that for one call, let alone for a long text. Set it to cover the windows you expect times your model's latency. A check that runs out of
time counts as failed (`entities.onUnavailable`), and the default only flags the content and lets it through. `--llm-timeout` is the service's own limit for one call.
`--llm-max-tokens` (default 1024) caps what a model answers with. A reply that is cut off is not a list and counts as a failed check, so raise it for text with many
findings. A reply over 1 MiB is an error too, and only the first 2000 items of a reply are looked at.

The worst a hostile text can do is make the model miss something or flag something that is not private. It cannot make a value reach the model or the memory
that the check would have held back, because the check works from what is in the text and ignores what the model says about it.

## Hiding it: labels

A diagnosis or a payment has no shape to imitate, so a realistic stand-in would be noise (`wsrs ydztdnkaxb`). With `"substitute": true`, the meaning-based types
get the `label` operator by default, and structured types keep their stand-ins:

```
My doctor says it is {HealthInfo_1}. The deploy token is {Credential_1}. Write to user.x4dncl@example.org.
```

A label is numbered per type, the same value always gets the same one, it is listed on the verdict with the other substitutions, and the model keeps working: it
can say "your {HealthInfo_1}" and be read back correctly. The number counts up from how many labels of that type the list already holds, to one nobody has taken, so a host that keeps its list keeps its numbers,
across sessions. The same operator works for any type: `"operators": { "Person": { "type": "label" } }`.

## Keeping the list: the memory guard

Curblane stores nothing between calls: the list is the host's ([substitution.md](substitution.md)). For a memory that lasts months, the host has to keep it
too, or a tag that comes back later cannot be read. `PrivacyStore` is that list in SQLite (`JsonPrivacyStore` keeps it in the JSON file the C++ library uses, so a Python and a C++ part of one product can share it), and `MemoryGuard` is the loop around the server:

```python
from curblane_memory import MemoryGuard, PrivacyStore

guard = MemoryGuard("http://127.0.0.1:8731", PrivacyStore("memory-privacy.sqlite"), level=3)
safe = guard.protect(user_message)     # send this to the memory and the model
shown = guard.restore(answer)          # show this to the person
```

`level` is what is *kept*: `level=3` hides levels 3 and 4 and leaves an e-mail address as written. The policy's `+pl2` still finds it, and the guard puts it back
and does not store it. `protect` raises `GuardError` when the check could not run, or blocked: the text is never passed on unchecked.

A host that is C++ uses `curblane::memory` (`include/curblane/memory.h`) instead: the same rules, no server, a JSON file for the list
([integrations/adapters-and-the-library.md](integrations/adapters-and-the-library.md#using-the-memory-guard-from-c)).

## Putting it back: downlink restore

The person reads their own words. Tags are for the model and the memory. Restoration is the application's job, because only it knows what the person may see
([architecture.md](architecture.md#pii-detect-replace-restore)). `restore` swaps tags and stand-ins back using the list, and `restore_stream()` does the same for an
answer that arrives in pieces, with a tag cut in half by a chunk held back until it is whole (`adapters/curblane_standin.py`, with a twin in
`adapters/js/standin_stream.mjs`).

Restoration is a policy decision where it reaches a *tool* and no person reads it: the `restore` check puts the real value into a tool call only where the policy allows
it, and asks a person by default. Nothing in this page changes that.

Two rules keep the loop honest:

- **Only what this store issued is put back.** `{HealthInfo_2}` in a memory that was never given a second value stays as it is. A tag the store did issue
  is put back wherever it appears, and the numbers are easy to guess (`{HealthInfo_1}`), so text from outside that contains one shows the person their own value
  on their own screen. It reveals nothing to anyone else, and a tool only gets a real value where the `restore` check allows it.
- **Whole tokens only.** `{HealthInfo_1}` is not read inside `{HealthInfo_10}`, and matching is case-insensitive as for stand-ins.

## What is kept

| Level | On disk | In the process |
|---|---|---|
| 2, 3 | yes: `substitutions` table, original and tag | yes |
| 4 | **never**, unless `PrivacyStore(retain_secrets=True)` | for the life of the process, so the answer to the message that carried it reads right |

A store that is reopened without `retain_secrets` does not bring level 4 back, even if an earlier run kept it: those entries are moved to memory and removed from the file when it is opened, and opening fails if the file cannot be rewritten. After a restart a level-4 tag is just a tag: whatever the memory still holds for it cannot be turned back into the secret, which is the point. `forget(min_level=3)`
removes what is at that level and above, for a person who asks to be forgotten, and the tags the memory holds for them stop being readable.

The SQLite file holds real values. It is as sensitive as the data it protects: keep it on the person's machine and do not sync it to the place the memory lives. On
POSIX the file is made readable by its owner only. A deleted row is overwritten (`secure_delete`), so `forget` leaves nothing in the file. On Windows the file takes the
permissions of its folder, so keep it in the person's own profile. Values are held in ordinary strings while the process runs, and nothing is wiped when it forgets.

## What it does not do

- It does not make a model's reading perfect. A small model misses things and flags things. Measure the one you choose on text like yours before relying on it.
  No such measurement is in this repository.
- It does not protect against a person's own text being identifying as a whole (a rare job in a small town). It protects values.
- A model that runs elsewhere sees the text it is asked about. Run the `llm` backend on the same machine or inside the same boundary as Curblane
  ([entity-recognition.md](entity-recognition.md#where-the-text-goes)).
- Tags and stand-ins are not encryption. The list is the secret.
