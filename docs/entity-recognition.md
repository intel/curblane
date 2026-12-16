# Entity recognition: names, addresses and places

The `pii` check finds personal data that has a **shape or a checksum** (an e-mail, an IBAN, a Danish CPR number) with a built-in
scanner of its own ([pii-detection.md](pii-detection.md)). A person's name or a street address has neither, and finding it takes
language understanding: a named-entity model. This page describes how curblane takes one: a small plug-in point, a protocol for
a model that runs elsewhere, and the rules that keep a model's guess from breaking what the scanner got right.

- [What is built and what is not](#what-is-built-and-what-is-not)
- [Turning it on](#turning-it-on)
- [Where the text goes](#where-the-text-goes)
- [The protocol](#the-protocol)
- [How a finding is treated](#how-a-finding-is-treated)
- [When the model is down](#when-the-model-is-down)
- [From C++](#from-c)
- [Cost](#cost)
- [Measured, and against Presidio](#measured-and-against-presidio)

## What is built and what is not

| | |
|---|---|
| **Built** | seven types, `Person`, `Address`, `Location`, `Organization`, `Nrp`, `Date` and `Identifier`, and seven more of the deployment's own that a model finds by meaning (`HealthInfo`, `Credential` and the rest: [contextual-privacy.md](contextual-privacy.md)) (`Nrp` is a nationality, religious or political group, which the GDPR treats as special-category data); `pii::Recogniser`, the plug-in a model sits behind; `GuardrailEngine::SetEntityRecogniser`; the policy block `pii.entities`; `curblane-server --ner-url` and its protocol; stand-ins for the three types; a reference service ([`adapters/ner/`](../adapters/ner/)) |
| **Not built** | a recogniser of our own. Today the model is whatever service you point `--ner-url` at; the reference service wraps spaCy so the path can be tested, and is not meant to ship. There are no built-in rules for `Person`, so with no service a name is found only in a field named for it. `Address` has rules for the languages of South America, the Nordic countries and most of the European Union ([pii-detection.md](pii-detection.md#street-addresses)); an address with no street word, and the languages without a table, are left to the model |

The honest summary of where this leaves the project: the plumbing is in and verified, and the quality of names and places is the
quality of the model behind it. Choosing, vetting and (if needed) training that model is the next piece of work, and it is a
project decision, not a code one: see [the model](#the-model-is-the-open-decision).

Meaning-based types (a diagnosis, a payment and its purpose, a trip, a secret) are found by an `llm` backend of the reference service and are grouped in four
levels: [contextual-privacy.md](contextual-privacy.md), [privacy-levels.md](privacy-levels.md).

## Turning it on

Names are opt-in: they cost a model call, and a model has false positives (see the numbers below).

```json
{
  "checks": {
    "pii": {
      "types": ["+names", "+Location"],
      "entities": { "onUnavailable": "flag", "chunkChars": 8000 }
    }
  }
}
```

```bash
curblane-server --policy config --ner-url http://127.0.0.1:9201
```

`+names` adds `Person` and `Address`; `+Location` adds cities, regions and landmarks (left out of `names` because they are often not
personal on their own). The types can be named singly too: `["+Person"]`. `entities.onUnavailable` is [below](#when-the-model-is-down).

| Option | Meaning |
|---|---|
| `entities.onUnavailable` | `flag` (default), `pass` or `block`: what to do when the model could not answer |
| `entities.chunkChars` | a text longer than this is given to the model in overlapping pieces (default 8000; at least 1024; `0` never splits) |

The server asks the service for `Person`, `Address`, `Location`, `Date` and `Identifier`. A type it is not asked for is never found,
so to find companies or groups name them: `--ner-entities Person,Address,Organization` (config file: `models.entity.entities`; the names
are the protocol's, case does not matter, and a name that is none of them stops the server from starting), and turn
the type on in the policy (`"types": ["+Organization"]`). The service must support the type (the reference service's spaCy backend
does: `ORG` is `Organization`).

A service that finds more than names can be asked for it. `--ner-entities` takes the name of any type curblane has (`IBAN`, `CreditCard`,
`SSN`, ...), and a type of your own, one curblane has no name for, is declared with `--ner-custom-entities EmployeeId` (config:
`models.entity.customEntities`). It takes one of the 64 identifier names a process can have, and the policy turns it on like any type
(`"+EmployeeId"`). Anything else in `--ner-entities` is refused at start, so that a typo does not become a type nothing finds. The server reads
a reply for the types it asked for and no others. [presidio.md](presidio.md) uses this to put Presidio behind curblane.

Server flags: `--ner-url`, `--ner-token-file`, `--ner-language` (default `en`), `--ner-entities`, `--ner-custom-entities`, `--ner-timeout-ms` (5000), `--ner-cache-entries`
(1024, `0` disables), `--ner-score-threshold` (sent to the service).

## Where the text goes

**The entity service sees the text it is asked about, personal data included.** That is the point of asking it, and it is why the
service must be as trusted as curblane itself: run it on the same machine or inside the same boundary, not a third-party API. A
deployment whose rule is "personal data never leaves this machine" must run the model locally. The server does not enforce this
for you; it sends what it is given to the URL it is given. The bearer token (`--ner-token-file`) authenticates the server to the
service, it does not protect the text.

## The protocol

Small and curblane's own. It borrows from Presidio's analyzer API the pieces that earn their keep: a language, a filter on the
entities wanted, a score threshold, a score on every finding, and a way to ask what the service supports.

```
POST {base}/v1/entities/analyze
  {"text": "...", "language": "en", "entities": ["Person", "Address", "Location"], "score_threshold": 0.0}
200
  {"entities": [{"type": "Person", "start": 6, "end": 17, "score": 0.93, "recogniser": "spacy:en_core_web_lg"}],
   "model": "en_core_web_lg"}

GET {base}/v1/entities/supported
200
  {"entities": ["Person", "Location"], "languages": ["en"]}
```

- `start` and `end` are positions in **Unicode code points**, not bytes and not UTF-16 units; `end` is exclusive. A Python string's
  own indices are code points, which is why a Python service is the easy case. curblane converts them to byte positions and
  ignores a finding that is out of range, empty or of a type it does not have.
- `type` is `Person`, `Address`, `Location`, `Organization`, `Nrp`, `Date` or `Identifier` (a value that follows a word naming it: a username, an account number). A `Date` counts when the policy has the `dates` pack on. The usual NER spellings are accepted (`PERSON`, `PER`, `GPE`, `LOC`,
  `STREET_ADDRESS`, `DATE_TIME`), and `entity_type` is read where `type` is absent, so a service that already speaks that way needs no change.
- `type` can also be the name of any other type curblane has (`IBAN`, `CreditCard`, `SSN`, ...) or a name declared with `--ner-custom-entities`,
  if the server asked for it. A finding of a type that was not asked for is ignored.
- `score` is 0 to 1. At 0.85 or above a finding is *strong*, at 0.6 or above *medium*, else *weak*; a finding with no score is weak.
  The policy's `minConfidence` is the floor.
- A non-2xx status, a timeout, an unreachable service and a reply that is not understood all **fail**: they are never read as "found
  nothing". See below.
- The server asks `/v1/entities/supported` at startup and logs the answer; if the service is not up yet it warns and carries on.

[`adapters/ner/entity_service.py`](../adapters/ner/entity_service.py) is a complete reference implementation with a spaCy backend, a
word-list backend for tests and conformance tests. Put your own model behind the same two endpoints.

## How a finding is treated

A model's findings join the scanner's and go through the same rules ([pii-detection.md](pii-detection.md#confidence-and-overlaps)):
the policy's `types` decide which are kept, `minConfidence` drops the weak ones, overlaps are settled by confidence and length, and
the operator for the type (placeholder, mask, hash, stand-in) writes the replacement. Two rules are specific to a model:

1. **A model never displaces a validated identifier.** A model's finding that overlaps a scanner match of medium or better
   confidence is dropped. This was found by running a real model through the seam: spaCy read five IBANs as a person or a place with
   a high score, which tied with the IBAN's own and won on type order, and structured recall fell from 487 to 482 of 487 cases.
2. **A model's text is not trusted to be well formed.** Findings with a position outside the text, an empty span or an unknown type
   are ignored.

Stand-ins for `Person`, `Address`, `Location` and `Organization` are built from syllables, not from lists of real names and streets (`Anna Selmont`,
`42 Example Street, Exampleton 00000`, `Ashdale`), so they are unlikely to be someone's actual name or address; that cannot be
guaranteed, since any name could be somebody's. Each carries the usual caveats (`exact-value`, `derived-details`): a tool that
needs the real name fails unless the app restores it, and what can be read from a name (a likely origin, a gender) is lost.

`exfil` does **not** use the model. It scans every string argument of an egress call, which would be a model call per argument; it
keeps to the scanner. Names in tool arguments are handled by `restore` (the stand-ins are put back, or not, per tool) and by policy.

## When the model is down

The scanner still answers, and the verdict says the check was incomplete (`failed: true`, and the reason names it).
`entities.onUnavailable` chooses the rest:

| | When names could not be checked |
|---|---|
| `flag` (default) | the scanner's findings are applied; if there were none, an *advisory* flag is returned (it does not hold up the request) saying names and places may be missing |
| `pass` | nothing is said; the scanner's findings are applied |
| `block` | the content is withheld (`[withheld: personal data could not be checked]`), for a deployment where an unchecked name is worse than a refused request |

Whichever you pick, an outage is never cached.

## From C++

```cpp
pii::Config config;
config.enabled |= /* the "names" pack */;
config.recognisers.push_back([](std::string_view text) -> std::vector<pii::Match> { /* ask your model */ });
pii::Detector detector(config);
bool recogniser_failed = false;
auto found = detector.Find(text, std::nullopt, nullptr, &recogniser_failed);

// or through the engine, which also knows the policy:
engine.SetEntityRecogniser(my_recogniser);   // before or after RegisterDefaults()
```

A recogniser may be slow, may be called from several threads, and may throw (that is reported, not swallowed). A text longer than
`recogniser_chunk_chars` is given in pieces that overlap by 256 bytes, cut at whitespace, so a name that straddles a cut is whole in
the next piece and a finding made by two pieces is kept once.

## Cost

A scanner call is microseconds; a model call is milliseconds (Presidio's spaCy path measured 14 ms per KB on the development
machine). So the model is consulted only on the rails the `pii` check runs on, the server caches answers by exact text (the same tool
result is screened more than once), and names are opt-in. A host that cannot afford a call on every inbound segment can run the
`pii` check with names on the outbound rail only (`"at": ["outbound"]`), or only on content from selected sources.

## Measured, and against Presidio

[`curblane-eval/pii/compare_presidio.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md#c-against-presidio-2026-10-13) runs Presidio and curblane on the same
synthetic cases: 487 structured PII and 177 lookalikes, and 46 people and places with 19 name-like lookalikes.

| | curblane scanner | Presidio, out of the box | curblane + spaCy behind the seam |
|---|---|---|---|
| structured PII, recall | 487 / 487 | 366 / 487 | 487 / 487 |
| structured lookalikes, false positives | 0 / 177 | 94 / 177 | 4 / 177 (the model calls a lookalike a place) |
| people, recall | 0 / 36 | 36 / 36 | 36 / 36 |
| places and addresses, recall | 0 / 10 | 7 / 10 | 7 / 10 |
| name-like lookalikes, false positives | 0 / 19 | 7 / 19 | 7 / 19 |

With the same model behind it, curblane's names and places are exactly as good as Presidio's, because it is the same model; the
structured result is unchanged, because a validated identifier is never displaced. The cases are the author's own, written once by
one person, so this is a statement about where each tool is strong, not a benchmark.

## The model is the open decision

Whatever recognises names is what decides how good this is, and for a project that cannot depend on another vendor's maintenance, it
should be one the project can vet and own. Nine popular Hub models were measured ([curblane-eval/pii/README.md](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md#d-which-model-2026-10-13)):
the multilingual GLiNER PII model is the best at names in every locale tried (60 ms on a CPU), a small 29 M-parameter PII model is by far
the fastest (4 ms) and the best at addresses, and the classic NER models are good at English names and cover only about half an address.
Three of the popular candidates are non-commercial and out. The measurements rank candidates on synthetic cases; they do not settle which
model's training data is acceptable, which is a compliance question.

The full comparison of the three finalists, with licences, provenance and what is not established, is [entity-models.md](entity-models.md).

The shape of the options:

- **A token-classification model run in-process** (an OpenVINO export of a BERT-family NER model): no service, the text never leaves
  the process, fits the project's own stack. Needs a model whose licence and training data have been checked for this use, and a
  small runtime module so the core stays dependency-free.
- **A zero-shot span model** (GLiNER-style) exported to ONNX: one model for many entity types, including addresses, without
  retraining. Same licence question.
- **Rules**, for the entities that carry their own context (a street and number and postcode; a title or a label before a name):
  precise, fast, no model, and low recall on names with no cue.

Any of these sits behind the same `pii::Recogniser`, so the choice does not change the engine, the policy or the protocol.
