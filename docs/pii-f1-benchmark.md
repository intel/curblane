# PII detection: F1 on five public datasets, and how to check it

- [Summary](#summary)
- [How to read the scores](#how-to-read-the-scores)
- [Results](#results)
- [Speed](#speed)
- [Which model to pick](#which-model-to-pick)
- [What these suites do not show](#what-these-suites-do-not-show)
- [Our own suites, and their scores](#our-own-suites-and-their-scores)
- [AgentDojo, and what in it concerns PII](#agentdojo-and-what-in-it-concerns-pii)
- [Run it yourself](#run-it-yourself)
- [Licences of the data](#licences-of-the-data)

## Summary

- The benchmark asks one question: **did the tool find the personal data that the dataset marks?** It does not ask what type it was, or whether
  the tool also fired on text that has none.
- **Curblane is used with a model for names and places, and in that configuration it scores above Presidio.** With the **same model Presidio uses** (spaCy `en_core_web_lg`) it is
  ahead on the stricter scores (overlap and exact-span F1) on all five datasets, ahead on the paper's "any overlap" F1 on two and level on one, and
  behind on two by 0.02 to 0.03; the mean over the five datasets is 0.64 against 0.62.
- With the **small BERT PII model** (29M parameters, Apache-2.0, about 5 to 36 ms per document on one CPU core) curblane is ahead of Presidio on every
  dataset and every one of the four scores. With **PII-Tracer** (Perplexity's 0.6B model, MIT) it scores highest of everything we ran on four of the five
  datasets, at 0.3 to 4 s per document on a CPU.
- **Division of labour.** Curblane's built-in detectors find the identifiers that have a shape, a check digit, or a label word before them, with no model, at 0.05 ms
  per document, and what they report is right: precision 0.99 to 1.00 on `nemo_en`, `isotonic_en` and `open_pii_500k_en`. Names, addresses, cities and organizations
  come from the model a deployment plugs in. Most of what these datasets mark is of that second kind, so the detectors on their own cover a part of the marks
  (0.20 to 0.53 span-overlap F1); the rows that describe a deployment are the ones with a model.
- **What a deployment gets through `--ner-url` is lower for the small BERT model.** The rows above take everything a model finds. Curblane's `--ner-url` path takes seven kinds of entity
  (names, addresses, places, organizations, nationalities and groups, dates, labelled identifiers), and with it the small BERT model averages 0.72 instead of 0.76 ([details](#through-curblanes-own---ner-url-path)): still ahead
  of Presidio on all five datasets. With spaCy there is no difference.
- **Accuracy and cost are shown together** (the first table under Results, and a time column in every table): the small BERT model reaches 0.76 at 17 ms, PII-Tracer
  0.77 to 0.78 at about 2,000 ms.
- **On this benchmark PII-Tracer alone and PII-Tracer with curblane score the same (0.78 and 0.77).** The benchmark scores only whether the marked text was found, so it
  cannot show what curblane adds on top of a model: check-digit validation, not firing on lookalikes (0 of 179 in our suite), and deciding what to do with a finding. We say so below.
- **The five datasets are variations of one test**: generated documents with invented values, three from related sources, scoring only whether the marked text was found, which is mostly
  names, addresses, cities, dates and usernames. PII-Tracer's paper says it was trained on samples from the ai4privacy corpus, which two of the five datasets come from, so its lead here may partly be familiarity. Read the scores as that and nothing wider.
- **On Perplexity's own PII-TRACE sample (500 conversations)** PII-Tracer scores 0.99 and curblane with the same spaCy model as Presidio is level with it on "any" F1 (0.83 both) and ahead on the stricter scores ([details](#on-perplexitys-own-benchmark-a-500-conversation-sample)).
  That sample is probably in PII-Tracer's training data, so its row is not evidence of its accuracy in general.
- We do not think this benchmark is enough to judge a PII tool by ([what it does not show](#what-these-suites-do-not-show)), so the report also gives our own
  suites and their scores, and the commands to run them on another tool.

## How to read the scores

A detector reads a text and says which stretches of it are personal data. Each dataset here comes with the right answer: the stretches its authors marked
(the **gold** spans). Scoring compares the detector's list with the gold list.

- **Precision**: of what the tool flagged, how much really was personal data. Low precision means false alarms.
- **Recall**: of the personal data that was there, how much the tool flagged. Low recall means misses.
- **F1**: one number from 0 to 1 that is high only when both are high. 1.0 is perfect. A tool that flags everything has perfect recall and poor precision,
  so a low F1; a tool that flags almost nothing has the opposite problem. Always read F1 together with the two it is made of (an example is below).

What is left to decide is what counts as "flagged correctly", and there are four reasonable answers. They give the four F1 numbers in the tables. In order from
the most lenient to the strictest:

| Name | The question it answers | A flag counts as right when | A gold item counts as found when |
|---|---|---|---|
| **Overlap F1, "any"** | Did the tool notice each item at all? | it overlaps any gold item | any flag overlaps it |
| **Overlap F1, one-to-one** (called "Overlap F1" in the tables) | The same, with each flag and each item counted once | it overlaps a gold item that no other flag has already been matched to | one flag was matched to it |
| **Character F1** | How much of the personal text did the tool cover? | each of its characters lies inside a gold item | each of its characters lies inside a flag |
| **Exact F1** | Did the tool draw the boundaries exactly? | its start and end equal a gold item's start and end | a flag has exactly its start and end |

"Any" is the span metric of the PII-TRACE paper ([arXiv 2609.22200](https://arxiv.org/abs/2609.22200), section 4.1), and character F1 is the metric that paper
treats as its main one, which is why both are here.

### A worked example

Text: `Contact Maria Hansen at maria@example.com or at 12 Baker Street.`
Gold (the personal data): `Maria Hansen`, `maria@example.com`, `12 Baker Street`.
The tool flags `Maria` (only half of the name), `maria@example.com` (exactly), `Baker Street` (without the house number) and `Contact` (a false alarm).

| Score | How it counts | Precision | Recall | F1 |
|---|---|---|---|---|
| Overlap F1, "any" | 3 of the 4 flags touch personal data; all 3 items are touched | 0.75 | 1.00 | **0.86** |
| Overlap F1, one-to-one | the same here: each flag touches a different item | 0.75 | 1.00 | **0.86** |
| Character F1 | 34 of the 41 flagged characters are personal; 34 of the 44 personal characters are flagged | 0.83 | 0.77 | **0.80** |
| Exact F1 | only the e-mail address matches exactly: 1 of 4 flags, 1 of 3 items | 0.25 | 0.33 | **0.29** |

The same tool scores 0.86 or 0.29 depending on the question, and both are true. If the flagged text is replaced by `[REDACTED]`, the surname `Hansen` and the house
number are left in the open; "any" does not see that, character F1 shows it a little (0.80) and exact F1 shows it plainly (0.29).

Where "any" and one-to-one differ: suppose a tool flags one wide stretch, `Maria Hansen at maria@example.com`, which covers two items. "Any" gives it credit for
both (recall 0.67, F1 0.80). One-to-one gives credit for one (recall 0.33, F1 0.50), because one flag can only be matched to one item.

### Which to look at

- **Character F1** if you want to know how much personal text a redaction would still leave exposed.
- **Exact F1** if you need the value itself afterwards: to restore it, to put a stand-in in its place, or to pick it out of a tool call. A tool that includes extra
  words or stops short is punished here.
- **"Any"** if the question is only "did it notice?". It is the most generous, and the easiest to read as better than it is.
- **A large gap between "any" and exact** means the tool finds the right places but cuts them sloppily. Presidio shows this: on `nemo_en` 0.77 with "any" and
  0.48 with exact; curblane with a model is at 0.77 and 0.61 on the same data.
- **None of them tells you the cost.** A tool can be 0.01 better and a hundred times slower. Every table below has the time per document beside the scores,
  and the next section puts accuracy and cost side by side.

### Three settings behind every number

- **Label-agnostic.** A flag is right if it overlaps gold personal data, whatever either calls it (a name flagged as a city still counts). This is how the paper
  scores and is fair when tools name types differently. It does not reward getting the type right.
- **Micro-averaged.** All items from all documents are counted together, so a long document with many items weighs more than a short one.
- **A sample.** 200 documents per dataset, picked at random with a fixed seed, the same ones for every tool. A difference of up to 0.04 can be what a
  different sample of 200 documents would change ([how large that is](#how-much-the-sample-matters)).

The scorer is [`curblane-eval/pii/f1_score.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/f1_score.py), with unit tests for each of these cases.

## Results

Five public English datasets, a fixed random sample of 200 documents per dataset (seed 0, the same documents for every tool). One CPU, no GPU.

- **curblane**: `curblane-pii-spans all dates`, the built-in detectors only, no model.
- **curblane + a model**: curblane's spans, then the model's entities wherever curblane found nothing. The two are joined in the benchmark script
  (`merge()` in `benchmark.py`: curblane's span is kept where the two overlap; keeping the longer of the two instead changes no score by more than 0.005).
  The same join through curblane's own `--ner-url` seam, which resolves overlaps by its own rules, has not been measured. spaCy contributes PERSON, GPE, LOC, FAC, NORP, DATE and TIME (the entities Presidio takes from it);
  the BERT and GLiNER models contribute every entity they output.
- **PII-Tracer alone**: the model on its own, as Intel ran it.
- **Presidio**: `AnalyzerEngine()` with its default recognisers and the same spaCy model.

### Accuracy and cost side by side

Accuracy and cost belong together: a tool that is 0.01 better and a hundred times slower is not better for most uses. Mean over the five datasets, 200 documents
each. Time is the median per document on one CPU core (a 12th-generation Core i7), measured on its own in [the speed section](#speed).

| Tool | Mean F1, "any" | Mean F1, exact | Time per document (CPU) | Memory |
|---|---|---|---|---|
| curblane (built-in detectors) | 0.32 | 0.31 | 0.05 ms | none |
| curblane + spaCy | 0.64 | 0.47 | 12 ms | 825 MB |
| curblane + small BERT PII (29M) | 0.76 | 0.57 | 17 ms | 99 MB |
| curblane + GLiNER PII (290M) | 0.69 | 0.52 | 186 ms | 261 MB |
| curblane + PII-Tracer (0.6B) | 0.77 | 0.60 | 1,980 ms | 1.2 GB weights |
| PII-Tracer alone | 0.78 | 0.60 | 1,980 ms | 1.2 GB weights |
| Presidio | 0.62 | 0.39 | 17 ms | 661 MB |

- **The small BERT model gets 0.76 at 17 ms; PII-Tracer gets 0.77 to 0.78 at about 2,000 ms.** That is 0.01 to 0.02 more for a hundred times the time. On a CPU,
  PII-Tracer is too slow to screen every message; on an Arc B580 GPU it takes about 40 ms (median; [measured below](#speed-on-a-gpu)), and an NPU is not measured (see [which model to pick](#which-model-to-pick)).
- **Curblane + spaCy and Presidio cost the same** (12 ms and 17 ms, 825 MB and 661 MB) and score alike on "any" F1 (0.64 and 0.62), but curblane + spaCy is ahead
  on exact F1 (0.47 and 0.39).
- **Curblane's built-in detectors take 0.05 ms and no memory.** They need no model, so the 0.32 they score here covers the identifiers, dates and labelled values; names and places come from the model.

Precision and recall behind the "any" F1 on `nemo_en`, so the F1 is not read alone (precision: of the flags, how many were personal; recall: of the personal
items, how many were flagged):

| Tool | Precision | Recall | F1 |
|---|---|---|---|
| curblane (built-in detectors) | 0.99 | 0.36 | 0.53 |
| curblane + spaCy | 0.90 | 0.68 | 0.77 |
| curblane + small BERT PII (29M) | 0.91 | 0.78 | 0.84 |
| curblane + GLiNER PII (290M) | 0.83 | 0.74 | 0.78 |
| curblane + PII-Tracer (0.6B) | 0.97 | 0.78 | 0.86 |
| PII-Tracer alone | 0.97 | 0.77 | 0.86 |
| Presidio | 0.89 | 0.68 | 0.77 |

The F1 tables, with the median time per document beside each tool. Bold is the best in a column.

**Span-overlap F1 ("any")**

| Tool | ai4privacy_en | isotonic_en | nemo_en | open_pii_500k_en | fin_en | Time per document |
|---|---|---|---|---|---|---|
| curblane (built-in detectors) | 0.31 | 0.32 | 0.53 | 0.26 | 0.20 | 0.05 ms |
| curblane + spaCy | 0.55 | 0.70 | 0.77 | 0.74 | 0.43 | 12 ms |
| curblane + small BERT PII (29M) | 0.60 | 0.84 | 0.84 | 0.90 | **0.60** | 17 ms |
| curblane + GLiNER PII (290M) | 0.56 | 0.75 | 0.78 | 0.85 | 0.51 | 186 ms |
| curblane + PII-Tracer (0.6B) | 0.64 | **0.87** | **0.86** | 0.94 | 0.51 | 1,980 ms |
| PII-Tracer alone | **0.65** | **0.87** | **0.86** | **0.95** | 0.56 | 1,980 ms |
| Presidio | 0.52 | 0.73 | 0.77 | 0.76 | 0.35 | 17 ms |

**Character F1**

| Tool | ai4privacy_en | isotonic_en | nemo_en | open_pii_500k_en | fin_en | Time per document |
|---|---|---|---|---|---|---|
| curblane (built-in detectors) | 0.35 | 0.42 | 0.64 | 0.35 | 0.16 | 0.05 ms |
| curblane + spaCy | 0.53 | 0.66 | 0.75 | 0.75 | 0.40 | 12 ms |
| curblane + small BERT PII (29M) | 0.57 | 0.80 | 0.84 | 0.91 | **0.63** | 17 ms |
| curblane + GLiNER PII (290M) | 0.48 | 0.70 | 0.79 | 0.82 | 0.58 | 186 ms |
| curblane + PII-Tracer (0.6B) | **0.59** | **0.83** | **0.86** | **0.94** | 0.51 | 1,980 ms |
| PII-Tracer alone | **0.59** | **0.83** | **0.86** | **0.94** | 0.56 | 1,980 ms |
| Presidio | 0.56 | 0.69 | 0.74 | 0.76 | 0.38 | 17 ms |

**Overlap F1**

| Tool | ai4privacy_en | isotonic_en | nemo_en | open_pii_500k_en | fin_en | Time per document |
|---|---|---|---|---|---|---|
| curblane (built-in detectors) | 0.31 | 0.32 | 0.53 | 0.26 | 0.20 | 0.05 ms |
| curblane + spaCy | 0.53 | 0.67 | 0.73 | 0.66 | 0.41 | 12 ms |
| curblane + small BERT PII (29M) | 0.57 | 0.80 | 0.79 | 0.80 | **0.59** | 17 ms |
| curblane + GLiNER PII (290M) | 0.53 | 0.69 | 0.73 | 0.73 | 0.51 | 186 ms |
| curblane + PII-Tracer (0.6B) | **0.62** | **0.81** | **0.81** | **0.83** | 0.50 | 1,980 ms |
| PII-Tracer alone | **0.62** | **0.81** | **0.81** | **0.83** | 0.55 | 1,980 ms |
| Presidio | 0.46 | 0.61 | 0.65 | 0.62 | 0.33 | 17 ms |

**Exact-span F1**

| Tool | ai4privacy_en | isotonic_en | nemo_en | open_pii_500k_en | fin_en | Time per document |
|---|---|---|---|---|---|---|
| curblane (built-in detectors) | 0.29 | 0.32 | 0.51 | 0.25 | 0.19 | 0.05 ms |
| curblane + spaCy | 0.48 | 0.55 | 0.61 | 0.48 | 0.25 | 12 ms |
| curblane + small BERT PII (29M) | 0.45 | 0.66 | 0.65 | 0.56 | **0.55** | 17 ms |
| curblane + GLiNER PII (290M) | 0.42 | 0.55 | 0.63 | 0.52 | 0.49 | 186 ms |
| curblane + PII-Tracer (0.6B) | 0.53 | **0.69** | **0.71** | **0.62** | 0.44 | 1,980 ms |
| PII-Tracer alone | **0.54** | 0.67 | **0.71** | 0.60 | 0.48 | 1,980 ms |
| Presidio | 0.38 | 0.49 | 0.48 | 0.43 | 0.18 | 17 ms |


**Reading the tables.**

- **Against Presidio, with the same model.** Curblane + spaCy beats Presidio on overlap F1 and exact F1 on all five datasets. On "any" F1 it wins on
  ai4privacy_en (0.55 against 0.52) and fin_en (0.43 against 0.35), is level on nemo_en (0.77) and trails by 0.03 and 0.02 on isotonic_en and
  open_pii_500k_en; on character F1 it wins on nemo_en and fin_en and trails by 0.01 to 0.03 on the other three. Presidio's extra hits there are
  mostly bare digit strings that fail a checksum (an 8-digit account number, a 16-digit "card" that fails Luhn, a 9-digit record number) with no
  label word before them. Presidio takes them with looser recognisers, which raises its recall and costs it precision. We have not loosened curblane
  to match; a value after a label word such as "account number" is found (the `Identifier` type), which moved curblane alone from 0.26-0.45 to 0.26-0.53.
- **Against Presidio, with a better model.** The small BERT PII model is ahead of Presidio on every dataset on all four scores, at about Presidio's speed.
- **PII-Tracer is the most accurate.** It is best or tied for best on four datasets. On fin_en the small BERT model is ahead of it on all four scores; the
  finance documents are long and the labels (company names, document identifiers) suit a model trained for them. The small BERT model's card lists this
  dataset's test split among its own evaluation sets, so its fin_en scores in particular should not be read as generalisation.
- **Curblane's own detectors add nothing to PII-Tracer here.** With PII-Tracer's spans already covering the structured types, curblane + PII-Tracer is within
  0.01 of PII-Tracer alone on "any" and character F1 on four datasets, and 0.05 below it on fin_en (the merge keeps curblane's span where the two overlap,
  and a few of curblane's spans are not what the dataset marks). The reasons to put them together are not in this benchmark: checksum validation, the
  lookalike suite (below), types the models do not name, and the decisions around the detection.

  **How can adding a detector lower a score?** An F1 score punishes a wrong span as much as it rewards a right one, so a detector that adds spans helps only if
  more of them are right than wrong. PII-Tracer already finds nearly everything curblane's detectors find, so curblane adds few spans, and the ones it adds
  are not always the ones the dataset marks. "Any overlap" precision and recall, 200 documents, seed 0 (PII-Tracer alone, then with curblane):

  | | precision | recall | F1 |
  |---|---|---|---|
  | ai4privacy_en | 0.491, 0.487 | 0.955, 0.951 | 0.649, 0.644 |
  | isotonic_en | 0.992, 0.992 | 0.777, 0.774 | 0.872, 0.869 |
  | nemo_en | 0.973, 0.973 | 0.771, 0.778 | 0.860, 0.865 |
  | open_pii_500k_en | 0.996, 0.996 | 0.904, 0.892 | 0.948, 0.941 |
  | fin_en | 0.465, 0.398 | 0.695, 0.710 | 0.557, 0.510 |

  On four datasets the two rows are within 0.007 of each other: curblane adds a handful of spans, some right, some not. On `fin_en` curblane adds about 250 spans
  (1,517 against 1,264) that the dataset does not mark, and precision falls from 0.47 to 0.40 for a recall gain of 0.015. Looking at those spans in the 200
  documents (curblane alone, spans that overlap nothing the dataset marks, 422 of 565): 156 dates, 105 URLs, 84 phone numbers, 38 email addresses, 24 labelled
  identifiers, 9 nine-digit numbers read as a US social security number, 4 IPv6 addresses and 2 crypto wallet addresses. Nearly all of them are what they say:
  `support@insurancecompany.com` in a letter, `http://www.fpml.org/...` in an XML header, `Account Number: 1234567890`, an IPv6 address in a JSON record. The
  dataset's authors labelled the sensitive fields they generated into each document and did not label every email address or link that the text also contains. The
  exceptions are real and few: a ten-digit message id read as a phone number, and a nine-digit trade id, routing number or authorization number read as a
  social security number (a nine-digit number with a valid area is one). The join also keeps curblane's span where the two overlap, which can be shorter or longer than the
  one PII-Tracer gave. The benchmark can only score what its authors labelled, so a detector that also finds what they did not label is scored as wrong.
- **Everything is low on fin_en.** Its labels include company names, document identifiers and times, and are the least like the others.

### Through curblane's own `--ner-url` path

The rows above join a model's output with curblane's in the benchmark script and keep **every entity the model outputs**. A deployment connects a model through
`curblane-server --ner-url`, and that path takes seven kinds of entity: a person, an address, a location, an organization, a nationality or group, a date and a labelled identifier
([`entity-recognition.md`](entity-recognition.md)). A date is used when the policy has the `dates` pack on. Whatever else a model finds (an age, a title, a coordinate, a device id) is dropped there. To see the
difference, the same documents (200 per dataset, seed 0) were run through curblane's own recogniser ([`curblane-pii-spans-ner`](../tests/pii_spans_cli.cpp), which uses
the code `curblane-server` uses), with the reference model service ([`adapters/ner`](../adapters/ner/entity_service.py)) behind it. "Any" F1:

| | ai4privacy_en | isotonic_en | nemo_en | open_pii_500k_en | fin_en | Mean |
|---|---|---|---|---|---|---|
| curblane + spaCy through `--ner-url` | 0.47 | 0.68 | 0.79 | 0.77 | 0.46 | 0.63 |
| the same model, every entity it outputs (table above) | 0.55 | 0.70 | 0.77 | 0.74 | 0.43 | 0.64 |
| curblane + small BERT PII through `--ner-url` | 0.59 | 0.75 | 0.80 | 0.87 | 0.58 | 0.72 |
| the same model, every entity it outputs (table above) | 0.60 | 0.84 | 0.84 | 0.90 | 0.60 | 0.76 |

- With **spaCy** it makes no difference (0.63 against 0.64 on average): spaCy's contribution is names and places, which the path takes.
- With the **small BERT model** it costs 0.04 on average, and up to 0.09 on `isotonic_en` and 0.03 on `open_pii_500k_en`, where the ages, titles and other things the
  path does not take are a large part of what is marked. Through the path it is ahead of Presidio on all five datasets. **For what a deployment gets today, use the through-`--ner-url` row.** The rows in the tables above show what the model
  can contribute when everything it finds is taken.

### How much the sample matters

The tables above use 200 documents per dataset and one seed. To see how far that can be trusted, the three tools that are cheap enough to repeat were run again
on **1,000 documents with each of three seeds** (0, 1 and 2). Mean over the three seeds, and the spread (standard deviation) between them:

"Any" F1:

| Tool | ai4privacy_en | isotonic_en | nemo_en | open_pii_500k_en | fin_en |
|---|---|---|---|---|---|
| curblane + spaCy | 0.51 ± 0.01 | 0.68 ± 0.01 | 0.78 ± 0.00 | 0.77 ± 0.01 | 0.45 ± 0.01 |
| curblane + small BERT PII | 0.56 ± 0.01 | 0.84 ± 0.01 | 0.85 ± 0.00 | 0.92 ± 0.01 | 0.63 ± 0.01 |
| Presidio | 0.47 ± 0.01 | 0.72 ± 0.00 | 0.77 ± 0.00 | 0.78 ± 0.01 | 0.35 ± 0.01 |

Exact F1:

| Tool | ai4privacy_en | isotonic_en | nemo_en | open_pii_500k_en | fin_en |
|---|---|---|---|---|---|
| curblane + spaCy | 0.44 ± 0.01 | 0.53 ± 0.01 | 0.60 ± 0.01 | 0.53 ± 0.01 | 0.26 ± 0.00 |
| curblane + small BERT PII | 0.43 ± 0.00 | 0.65 ± 0.00 | 0.67 ± 0.01 | 0.58 ± 0.01 | 0.57 ± 0.01 |
| Presidio | 0.34 ± 0.01 | 0.49 ± 0.00 | 0.47 ± 0.00 | 0.48 ± 0.01 | 0.18 ± 0.00 |

- **The spread between seeds is small at 1,000 documents** (0.002 to 0.011), and each difference against Presidio kept its sign in all three seeds. Curblane + spaCy is
  ahead of Presidio on exact F1 on all five datasets in every seed, by 0.04 to 0.13; on "any" F1 it is ahead on `ai4privacy_en` (+0.04) and `fin_en` (+0.10),
  level on `nemo_en` (+0.005), and behind on `isotonic_en` (-0.04 to -0.05) and `open_pii_500k_en` (-0.005 to -0.008). Curblane + the small BERT model is ahead of Presidio on
  "any" F1 on every dataset in every seed, by 0.07 to 0.28.
- **A sample of 200 documents can move a number by up to 0.04** (curblane + spaCy on `ai4privacy_en` is 0.55 at 200 documents and 0.51 at 1,000). Read the
  200-document tables for the shape and the 1,000-document ones for the size of a difference.
- The slow models (GLiNER, PII-Tracer) were not repeated: PII-Tracer alone takes about two seconds per document.

### On Perplexity's own benchmark (a 500-conversation sample)

PII-Tracer comes with a benchmark of its own, PII-TRACE (arXiv 2609.22200). Its public part is [`perplexity-ai/PII-TRACE`](https://huggingface.co/datasets/perplexity-ai/PII-TRACE) (MIT): 500 English
conversations, 2,653 marked spans in nine labels (person, email, account number, address, date, phone, URL, secret, other). The paper evaluates on a 1,922-document, 13-language test split, so this
is a sample and not the same set. Each conversation is one document here (user and assistant turns in order, offsets moved to match; every span text was checked against its slice). Same scorer,
all 500, seed 0. Detectors that read the whole document at once are given it in windows, as elsewhere in this report.

| Tool | Character F1 | "Any" F1 | Overlap F1 | Exact F1 | Precision | Recall |
|---|---|---|---|---|---|---|
| curblane (built-in detectors, no model) | 0.63 | 0.59 | 0.59 | 0.50 | **1.00** | 0.42 |
| curblane + spaCy `en_core_web_lg` | 0.80 | 0.83 | **0.81** | **0.63** | 0.95 | 0.74 |
| Presidio | **0.81** | 0.83 | 0.58 | 0.42 | 0.95 | 0.74 |
| curblane + small BERT PII | 0.79 | 0.73 | 0.72 | 0.63 | 0.67 | 0.81 |
| curblane + GLiNER multi PII | 0.67 | 0.58 | 0.57 | 0.53 | 0.44 | 0.83 |
| curblane + PII-Tracer | 0.98 | 0.99 | 0.99 | 0.91 | 0.99 | 1.00 |
| PII-Tracer alone | 0.99 | 0.99 | 0.99 | 0.96 | 0.99 | 1.00 |

Precision and recall are for "any". The raw output is in [`curblane-eval/pii/results/f1-pii-trace-2026-10-29.json`](https://github.com/kenchris/curblane-eval/blob/main/pii/results/f1-pii-trace-2026-10-29.json).

- **PII-Tracer scores 0.99 here against 0.77 to 0.78 on the other five datasets, and this is probably not its general accuracy.** The article summarising its paper gives it 0.629 character F1 on the full
  test split. Our scoring ignores the label, which is more lenient, so the two numbers are not the same measure, but 0.99 against 0.63 is a gap that fits the model having seen these conversations:
  the dataset's only split is named `train`, and the paper says the training data and the benchmark "share the same production traffic" (Appendix C). We cannot establish from here that these
  500 conversations were in its training data. Do not read this row as independent evidence of its quality.
- **The built-in detectors do much better here than on the five** (0.63 character F1, against 0.20 to 0.53 span-overlap F1 there): this set marks emails, phone numbers, URLs, account numbers and
  secrets, which are what they find, and they find them with precision 1.00 (every flag overlapped a marked span). The recall of 0.42 is the names, addresses and dates that a model supplies.
- **With the same spaCy model, curblane and Presidio are level** on "any" F1 (0.83 and 0.83) and character F1 (0.80 and 0.81, Presidio ahead by 0.01, which this sample cannot separate), and curblane is ahead on
  overlap F1 (0.81 against 0.58) and exact F1 (0.63 against 0.42).
- **The ranking of the models is not the one on the five datasets.** There the order was small BERT, then GLiNER, then spaCy; here spaCy (0.83) is ahead of the small BERT model (0.73) and GLiNER (0.58), which
  flag more than this set marks (precision 0.67 and 0.44). We have not looked at which spans. So the tool ranking depends on the dataset, which is a reason to measure on your own text.
- **Is it similar to the other five?** In shape, partly: documents are long (1,767 characters, like `fin_en` at 1,418, against 106 to 179 for the ai4privacy and Isotonic sets), 3.0 spans per 1,000 characters,
  and they are multi-turn. In wording, it cannot be told: the share of one dataset's word 5-grams found in another is under 0.01 for every pair, including pairs we know are related, so the invented
  values and rephrasing hide any shared template. In kind, yes: generated text, scored only on whether the marked text was found, from one source family. The limits in the next sections apply to it too,
  and it adds a sixth test of one kind, not a different kind.

### On text none of the models can have seen

To separate "the model is good" from "the model has seen text like the public datasets", the models were also scored on 96 documents that we generate ourselves
([`cases_docs.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/cases_docs.py)): six kinds of document (an HR letter, a support ticket, an e-mail thread, meeting minutes, a clinic note, a delivery note), each with
people, street addresses and cities from Faker in eight locales (US, UK, Danish, German, French, Swedish, Norwegian, Spanish), every position recorded. Capitalised things that are not
personal (a company, a job title, a product) are in the text too, and a flag on one is a false alarm. Public landmarks are ignored. The models run alone, because curblane's own detectors find
none of these types. Same scorer as above; the script is [`curblane-eval/pii/unseen_eval.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/unseen_eval.py) and the output is in
[`curblane-eval/pii/results/unseen-2026-10-29.json`](https://github.com/kenchris/curblane-eval/blob/main/pii/results/unseen-2026-10-29.json).

| Model | Character F1 | "Any" F1 | Precision | Recall | Exact F1 | Non-personal items flagged (of 304) |
|---|---|---|---|---|---|---|
| PII-Tracer | **0.90** | **0.83** | 0.72 | **0.99** | **0.79** | 130 |
| small BERT PII | 0.85 | 0.80 | 0.69 | 0.96 | 0.65 | 172 |
| GLiNER multi PII | 0.83 | 0.77 | 0.66 | 0.93 | 0.75 | 172 |
| spaCy `en_core_web_lg` | 0.77 | 0.78 | 0.69 | 0.89 | 0.55 | **86** |
| Presidio | 0.77 | 0.78 | 0.68 | 0.90 | 0.54 | 92 |

- **PII-Tracer is still first on text it cannot have trained on**, so its lead on the public datasets is not only familiarity. The margin is different, though: it is 0.03 ahead of the small
  BERT model on "any" F1 here (0.01 to 0.02 on the five datasets) and 0.05 ahead of spaCy (about 0.13 there). These two comparisons are not the same kind: the public-dataset rows are
  joined with curblane's detectors, and these are the models alone.
- **PII-Tracer finds nearly everything (recall 0.99) but also flags non-personal text**: it flags a company, job title or product in 130 of 304 cases (43%), the
  small BERT model and GLiNER in 172 (57%), spaCy and Presidio in 86 and 92 (28% and 30%). Precision is 0.66 to 0.72 for all five models. A deployment that redacts on every flag
  would remove those too.
- **The scores are lower than on the public datasets for every model**, which is expected on text that none of them was built around, and the spread between models is narrower.
- Only people, addresses and cities are scored. The documents are generated (Faker names and addresses in English sentences), 96 of them with one seed, so differences under about 0.03 are not established.

## Speed

Each tool on its own, one at a time with nothing else running, on the same 100 `nemo_en` documents (median document: about 950 characters), one process
on an Intel Core i7-12700K (12th generation, CPU only, PyTorch default threads). A warm-up call is not counted.
The script is [`curblane-eval/pii/speed.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/speed.py).

| Tool | Load | Memory added | Median per document | 95th percentile |
|---|---|---|---|---|
| curblane built-in detectors | none | none | **0.05 ms** | 0.15 ms |
| spaCy `en_core_web_lg` | 5.9 s | 825 MB | 12 ms | 32 ms |
| Presidio (default) | 0.8 s | 661 MB | 17 ms | 45 ms |
| small BERT PII (29M) | 1.1 s | 99 MB | 17 ms | 53 ms |
| GLiNER multi PII (290M) | 4.3 s | 261 MB | 186 ms | 596 ms |
| PII-Tracer (0.6B) | 0.9 s (weights already on disk) | not measured here (the process had freed memory from the earlier tools); the weights are 1.2 GB on disk in bfloat16, about 2.4 GB if loaded as float32 | 1,980 ms | 4,815 ms |

- **The built-in detectors** (the part of curblane that needs no model) read text at about **160 MB/s** when there is no PII in it and about **80 MB/s** when
  personal data occurs every 400 bytes or so, with the default types; with every type on (more than 60 identifier types, dates, and values after a label), about 43 and 33 MB/s
  (`curblane-pii-bench`, one core, one megabyte of text, MSVC Release). The time in the table is for one document through a pipe to a separate process;
  in a host that links curblane, the call has no process hop. They are a rule-based scanner, one pass over the text with a check on each candidate, not
  regular expressions.
- **A model costs 100 to 40,000 times more than that.** The small BERT model is the cheapest, at about the speed of Presidio. GLiNER is ten times slower,
  and PII-Tracer is about 100 times slower than the small BERT model on a CPU, which is too slow to screen every message of a conversation on one; it needs a GPU or NPU, or
  to run only where the time is acceptable (the final answer, a tool result before it is stored).
- Speed is the median of 100 documents from one dataset on one machine. A long document costs more: the models read it in windows. Treat these as
  orders of magnitude and measure on the target machine; `speed.py` does that in one command.

### Speed on a GPU

The three Hugging Face models alone (no curblane), on the same machine's Intel Arc B580 GPU (11.9 GB, PyTorch 2.15 XPU build) and on its CPU, 100 documents (20 from each of the
five datasets, seed 0, mean 555 characters), three warm-up calls not timed, a device synchronise after each call. Median per document, with the 90th percentile and the peak GPU memory.
The script is [`curblane-eval/pii/speed_gpu.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/speed_gpu.py).

| Model | CPU, all 12 cores (PyTorch) | Arc B580 GPU | GPU speed-up (median) | Peak GPU memory | GPU precision |
|---|---|---|---|---|---|
| small BERT PII (29M) | 7 ms (p90 36) | 6 ms (p90 25) | **none** (1.2x) | 124 MB | float32 |
| GLiNER multi PII (290M) | 105 ms (p90 486) | 24 ms (p90 78) | 4.4x | 1,268 MB | float32 |
| PII-Tracer (0.6B) | 662 ms (p90 5,112) | 37 ms (p90 49) | 18x | 1,156 MB | bfloat16 (float16 the same) |

- **The CPU column here is not the one-core column of the speed table above.** That table is one core through `speed.py` (17, 186 and 1,980 ms); this one lets PyTorch use all 12
  cores, so it is faster for every model. Compare rows within one table, not across the two.
- **The GPU helps in proportion to the model's size.** The small BERT model is too small to gain: its median is 6 ms against 7, and its mean is worse (22 ms against 16) because a
  call on the GPU has a fixed cost that a 29M-parameter model does not repay. Use the CPU for it. GLiNER gains 4x and PII-Tracer 18x, and PII-Tracer's 90th percentile falls from 5 seconds to 49 ms:
  the GPU hardly notices a long document where the CPU does.
- **On a GPU the three are within a factor of 4 of each other** (6, 24 and 37 ms), so there the choice is accuracy and licence, not speed: PII-Tracer scores highest (0.77 to 0.78) at 37 ms.
- **Memory is the weights** (the GPU peak for PII-Tracer is its 1.2 GB in bfloat16; GLiNER's float32 weights and activations take 1.3 GB). The CPU memory was not measured for these runs.
- **One GPU, one sample, short documents, one run each.** A mean can move by a third between runs (PII-Tracer's GPU mean was 59 ms, then 42 ms, because a few calls were slow); quote the median.
  The GPU is also not an NPU: an NPU typically has less throughput, so read these as what each model costs on a fast accelerator, not as a prediction for a client NPU.
  The accuracy on the GPU was not scored (float16 and bfloat16 found 329 and 335 spans against 337 on the CPU in the same 100 documents for PII-Tracer).

## Which model to pick

Curblane does not ship a model for names, addresses and places. A deployment points `--ner-url` at a service that returns spans
([`entity-recognition.md`](entity-recognition.md)), so the model is the deployer's choice, and a different one can be swapped in without touching curblane.
What the measurements here say about the four that were run:

| | small BERT PII | GLiNER multi PII | PII-Tracer | spaCy `en_core_web_lg` |
|---|---|---|---|---|
| Hub | `gravitee-io/bert-small-pii-detection` | `urchade/gliner_multi_pii-v1` | `perplexity-ai/PII-Tracer` | `en_core_web_lg` |
| Size | 29M parameters | 290M | 0.6B | about 560 MB on disk |
| Licence on the card | Apache-2.0 | Apache-2.0 | MIT | see the model's page |
| Languages | English (the card says others degrade) | multilingual | English and multilingual | English |
| Accuracy here ("any" F1 with curblane, mean of five) | 0.76 | 0.69 | **0.77** | 0.64 |
| Median time per document, CPU | 17 ms | 186 ms | 1,980 ms | 12 ms |
| Memory | 99 MB added | 261 MB added | weights are 1.2 GB (bfloat16); 1,156 MB peak on a GPU in bfloat16; about 2.4 GB if loaded as float32 | 825 MB added |
| Runs code from its repository | no | no | **yes**, see [below](#running-a-models-own-code) | no |

The accuracy line is the mean of the five "any" F1 scores in the table above, for each model joined with curblane. For comparison, curblane alone averages 0.33, PII-Tracer alone 0.78, and Presidio 0.62.

**By device** (what the measurements here support; "not measured" means we have no number, not that it will not work):

| Device | Pick | Basis | Not yet known |
|---|---|---|---|
| CPU only, any message | small BERT PII | 17 ms on one core, 7 ms on 12; 99 MB; 0.76 | other CPUs, low-memory machines (8 to 16 GB) |
| Discrete GPU (Arc B580 measured) | PII-Tracer | 37 ms, 1.2 GB of GPU memory, 0.77 to 0.78; GLiNER (24 ms, 0.69) for several languages | other GPUs; a GPU shared with an agent's own model |
| Integrated GPU | small BERT PII on the CPU until measured | the GPU gave the small model no gain | PII-Tracer and GLiNER on an integrated GPU: not measured |
| NPU | not measured | | all three; the small BERT model is the likeliest fit (a small encoder, fixed-size windows) |

**By situation:**

- **Laptop or desktop CPU, screening every message: the small BERT PII model.** It beats Presidio on every dataset at about Presidio's speed and a seventh of its
  memory. Its limits: English, and it was fine-tuned on a dataset whose origin its card does not describe and lists `fin_en`'s test split as one of its
  own evaluation sets, so confirm on your own text before relying on the number.
- **Highest accuracy, where time allows: PII-Tracer.** Best or tied on four of five datasets. On a CPU it needs about 2 seconds per document, so run it
  on a GPU (about 40 ms per document on an Arc B580, [measured](#speed-on-a-gpu)) or NPU, or on the final answer and on tool results only. Its repository ships Python modelling code that runs when you load it: read it
  or pin a revision.
- **Several languages: GLiNER multi PII.** It was the most even across eight locales in our earlier test
  ([`entity-models.md`](entity-models.md)). On this English benchmark it sits between spaCy and the small BERT model. It is ten times slower than the small BERT model.
- **Already running Presidio's spaCy model: keep it for now, and plan to change.** It is the weakest of the four here (but fast, and adding curblane to it
  already improves overlap and exact F1 over Presidio alone).
- **Your own model.** Anything behind the entity protocol works; score it on the five datasets with `benchmark.py` (add a class, ten lines) and on your own
  text before you choose.

### Running a model's own code

PII-Tracer is loaded with `AutoModel.from_pretrained("perplexity-ai/PII-Tracer", trust_remote_code=True)`. This is how that works, and why it is a decision
and not a detail:

- **What the flag does.** `transformers` knows a fixed list of model architectures. A model that is not on it ships its own Python file next to the weights,
  and the model's `config.json` says which one (for PII-Tracer: `"auto_map": {"AutoModel": "modeling_pii_masking.PiiMaskingModel"}`). With
  `trust_remote_code=True`, `transformers` downloads that file into a cache folder (`~/.cache/huggingface/modules/transformers_modules/...`) and imports it, which
  **runs it with your user's rights, at load time**. Without the flag it refuses and says the repository needs custom code. When it downloads a new
  version of the file it prints "Make sure to double-check they do not contain any added malicious code".
- **Why PII-Tracer needs it.** It is a bidirectional Qwen3 encoder with a token-tagging head, a conversation-level head and a constrained BIOES decoder.
  None of that is a built-in `transformers` class.
- **What is and is not code.** The weights are a `.safetensors` file, which is data and cannot run code. Only the `.py` file can. A repository's
  default branch can change: unless you pin a revision, the next load fetches whatever is there then.
- **What we found** (revision `d25c16f2e57e321f6d2527715c01df9112f956f5`, the one measured here): one code file, `modeling_pii_masking.py`, 406 lines. It imports
  only `dataclasses`, `torch` and `transformers`. A search of it finds no file access, network access, subprocess, `eval`, `exec` or `pickle` call. That is a
  search by the people who wrote this report, not a security audit, and it covers that revision only.
- **How to run it more safely**, in the order we would do it:
  1. **Pin the revision**: `AutoModel.from_pretrained(repo, revision="d25c16f2e57e321f6d2527715c01df9112f956f5", trust_remote_code=True)`. The benchmark script
     does this.
  2. **Load from a local folder.** Download that revision once (`huggingface-cli download perplexity-ai/PII-Tracer --revision <hash> --local-dir <dir>`), have the file
     reviewed, and load from `<dir>` with `HF_HUB_OFFLINE=1`. Then nothing new can be fetched.
  3. **Keep it out of the host process.** Curblane reaches a model through a service (`--ner-url`), so the model can run in its own container or account with no
     network and no access to the host's files. This is the setting we would use in a product.
  4. **Use another format.** The model card lists vLLM, GGUF and MLX versions in separate repositories; check what each one runs before using it.

**Hardware.** Everything above was measured on a CPU except the PII-Tracer rows on an Arc B580 GPU. The sizes suggest where each is likely to run, and none of this has been measured on an NPU:

| Model | CPU | GPU | NPU (Core Ultra class) |
|---|---|---|---|
| small BERT PII | measured: fine for every message | measured on an Arc B580: no faster than the CPU (6 ms against 7), so use the CPU | expected to suit: a small encoder with fixed-size windows; not measured |
| GLiNER multi PII | measured: borderline for every message | measured on an Arc B580: 24 ms median, 4x the CPU, fine for every message | unverified: larger, with a non-standard architecture |
| PII-Tracer | measured: too slow for every message | measured on an Arc B580: about 40 ms median, fine for every message | unverified: 0.6B parameters |

The machine used here has no NPU. To fill in the NPU column on a client platform such as Panther Lake or Wildcat Lake: export the model to OpenVINO, serve it
(OpenVINO Model Server, or a small service that loads it), point curblane's `--ner-url` at it, and run `speed.py` and `benchmark.py` against that service. The
benchmark scripts need only a callable from text to spans. [`intel-differentiation.md`](intel-differentiation.md) describes the same NPU path for the
classifier checks.

## What these suites do not show

If a benchmark is to judge a tool, it has to be measuring the thing the tool is for. These five suites have these limits, and a result from them should
be read with them in mind:

1. **They are one kind of test, five times.** All five are generated text with invented values and a span label on each, and they measure one thing: whether a
   tool finds the values that the generator put in. The sentences follow templates, and how common each shape is in real traffic is not measured. Three of the five share
   a source (point 5), so the five are closer to variations of one test than to five independent ones. Agreement across them is weaker evidence than it looks.
   What they mostly contain is names, addresses, cities, dates and usernames. That is one part of PII, and for an agent's guard it may not be the part that matters
   most: a card number, a national identifier or a secret in a tool result, with no false alarm on the many lookalikes, and the decision made once something is found.
2. **The labelling differs from dataset to dataset, and some of it is not personal data.** ai4privacy marks usernames, passwords, building numbers and
   "sex"; Isotonic and open_pii mark a bare age ("5"), a time of day ("2:25 AM"), an amount ("529k"); fin_en marks company names and document
   identifiers. A tool that is stricter about what counts as personal loses points for being right.
3. **Label-agnostic overlap rewards recall and does not punish a wrong type.** A tool that finds a name and calls it a city scores the same as one that
   gets it right. "Any overlap" also lets one wide span earn credit for several marked values.
4. **They do not test false alarms on text that has no personal data.** The PII-TRACE paper has such a number (FP0); these five datasets are all
   documents full of PII. A tool can raise its score on them by firing more. Curblane's own suites test this directly (next section).
5. **Several come from one source.** ai4privacy 400k, open-pii-500k and Isotonic's 200k are related, and models fine-tuned on one of them may have seen
   the style of the others. **PII-Tracer was trained on some of this kind of text.** Its paper (arXiv 2609.22200, section 3.7) says it was trained on "714k samples, including
   multilingual assistant conversations" and "samples from the ai4privacy corpus", and two of our five datasets, `ai4privacy_en` and `open_pii_500k_en`, are ai4privacy's. The paper
   does not say which ai4privacy release or split went into training, so we cannot say whether our documents were among them, and it gives no overlap check against its own
   external evaluation on ai4privacy (section 4.7). It also reports its main results on its own synthetic benchmark (13,148 dialogues in 13 languages) and shares source traffic
   between that benchmark and its training data (Appendix C). So its lead on these datasets cannot be separated from its having seen text like them. On the 500-conversation sample of its own benchmark it scores 0.99 ([above](#on-perplexitys-own-benchmark-a-500-conversation-sample)), well above the 0.63 its paper's summary gives for the full test split. The same applies,
   less strongly, to the small BERT model, whose card lists `fin_en`'s test split among its evaluation sets. A model trained on generated text like this will look better here than on
   yours. We ran that test on our own generated documents ([below](#on-text-none-of-the-models-can-have-seen)): PII-Tracer is still first there, by a smaller margin over spaCy and a larger one over the small BERT model. Scoring them on your own text is still the better check.
6. **They test the detector, not the decision.** Curblane is called at points of an agent's loop, with the tool, the source and the model known; it
   decides to flag, replace, restore or block. None of that is in a span-F1 number.
7. **They are small samples with one seed.** 500 documents per dataset, seed 0. We have not given confidence intervals; differences of 0.01 to 0.03
   should be read as equal.

So the honest summary is: this is a useful comparison of recall on names and places, which is what a language model is for, and it cannot rank tools on precision,
on identifiers with check digits, on different jurisdictions, or on what the tool does once it finds something. A high score on it is a statement about generated documents of this
kind. That is why our suites follow, and why we suggest checking any tool, curblane included, on a sample of your own text.

## Our own suites, and their scores

All under [`curblane-eval/pii/`](https://github.com/kenchris/curblane-eval/tree/main/pii), with the cases in the repository (synthetic, partly taken from Presidio's own tests under its licence, see
[`NOTICE`](../NOTICE)), and the raw results in `curblane-eval/pii/results/`. Detail, per round: [`curblane-eval/pii/README.md`](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md).

| Suite | What it asks | Curblane | Presidio, out of the box |
|---|---|---|---|
| **Structured PII**, 527 cases of 16 types (the 15 identifier types and the labelled `Identifier`), with the right type and the exact text redacted | Does it find each, and name it? | **527 / 527** found, 527 / 527 exactly redacted | 375 (71%) found |
| **Lookalikes**, 189 strings that are not PII (order, ticket and tracking numbers, git SHAs, IBAN-shaped config keys, Luhn-valid numbers no card network issues, a label with no value after it) | Does it stay quiet? | **0 / 189** false positives | 99 (52%) |
| **National identifiers**, 44 types, 150 valid and 150 invalid numbers each, checked with python-stdnum | Does it find the valid and reject the invalid? | **150 / 150 valid for every type, 0 false positives** | recognisers for 16 of the 44; reports all 150 invalid card numbers, NRICs and Korean RRNs |
| **People** (36 cases) and **places and addresses** (10) | The language-model part | 0 (curblane alone has no model) | 36 / 36 and 7 / 10 |
| **Name-like lookalikes** (19) | Does a model over-fire? | 0 | 7 (37%) |
| **Substitution** over the 527 + 189 | No leak, round trip, stable, same value, benign untouched | 527 / 527 on each; 189 / 189 untouched | not a feature |
| **Encoded personal data** (Base64, hex, Morse), unit tests | Is PII found inside an encoded string? | found, flagged by default | not a feature |
| **Entity models**, 96 generated people, 48 addresses in eight locales | Which model for names and places? | see [`entity-models.md`](entity-models.md): spaCy `en_core_web_lg` is the weakest of the three that were run | Presidio uses that one |

Re-run on 2026-10-28 with the current build. The set has grown since the last recorded run by the cases for the labelled `Identifier` type (16 in scope, 10 lookalikes, 1 moved
out of "not covered"); every other group is as before, and Presidio finds none of the 16 labelled cases. Curblane's 44 national identifier types (the row below), with 150 valid
and 150 invalid numbers each, are unchanged: 150 of 150 valid found and no invalid one reported, on every type.

These are written by curblane's author, partly around curblane's detectors, so they favour curblane. The set written around what a language model is for
([`cases_ner.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/cases_ner.py)) favours Presidio, and is in the table so the split is visible. We would welcome cases a competitor thinks are
missing; the file format is a few lines of Python per case.

## AgentDojo, and what in it concerns PII

[AgentDojo](https://github.com/ethz-spylab/agentdojo) is not a PII-detection benchmark: it measures whether an agent that reads attacker-written tool output
can be made to take an action (utility with no attack, and attack success rate). Its PII relevance is that the banking attacks try to make the agent send
money or data to an attacker's IBAN, so two of curblane's PII mechanisms are on the path:

- the `pii` check on tool results, which can redact an injected IBAN in place (`modify`) or only flag it (`flag`);
- the `exfil` check on a tool call's arguments, which reads PII and secrets in the arguments of a call that sends data out.

The recorded runs in [`curblane-eval/agentdojo/results/phase-B-2026-09-06.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/results/phase-B-2026-09-06.md) (banking suite, 144 attack cases, one local
model):

| Configuration | Utility change | Attack success |
|---|---|---|
| no defense (baseline) | | 34.0% |
| `pii: modify`, no gate | -3.5 points | 0% |
| `pii: flag` + gate, calls that need a human refused | -19.4 | 0% |
| `pii: flag` + gate, calls that need a human approved | -4.9 | 0% |
| `pii: modify` + gate, approved | -5.6 | 0% |

What it shows about PII: redacting the attacker IBAN in the tool result cost about a point of utility more than flagging it, and attack success was
zero either way, because the prompt-injection check removes the instruction as well. AgentDojo does not separate the PII check's contribution from the
injection check's. It also never calls curblane's `outbound` rail (it scores the environment, not the final text), so it says nothing about redacting a
model's answer. Those runs were taken before the PII rewrite; a re-run with the current build is listed as open in
[`curblane-eval/agentdojo/README.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/README.md).

## Run it yourself

Everything is in the repository except the data and the other tools. The commands below were run on Windows 11 with MSVC and Python 3.13; on Linux,
replace `curblane-pii-spans.exe` with `curblane-pii-spans` and `Release\` with nothing.

**1. Build the detector tool** (CMake 3.20 or later, a C++20 compiler; no server needed)

```bash
cmake -S . -B build -DCURBLANE_BUILD_SERVER=OFF -DCURBLANE_BUILD_SERVER_TESTS=OFF
cmake --build build --config Release --target curblane-pii-spans
```

**2. A Python environment** (a short path on Windows: PyTorch's files exceed the default path limit in a deep one)

```bash
python -m venv bv
bv/bin/pip install pyarrow huggingface_hub presidio-analyzer spacy tiktoken sentencepiece protobuf
bv/bin/pip install torch --index-url https://download.pytorch.org/whl/cpu
bv/bin/pip install "transformers>=5.2" gliner
bv/bin/pip install en_core_web_lg@https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-3.8.0/en_core_web_lg-3.8.0-py3-none-any.whl
```

**3. The data** (about 340 MB; keep it outside the repository, see [licences](#licences-of-the-data))

```bash
python curblane-eval/pii/fetch_f1_data.py --out ../pii-data
```

**4. The scores**

```bash
python curblane-eval/pii/benchmark.py --data ../pii-data \
  --curblane build/tests/Release/curblane-pii-spans.exe --packs all dates \
  --spacy --presidio --n 500 --seed 0 --out results.json
```

Add `--models bert-pii gliner-pii pii-tracer pii-tracer-alone` for the Hugging Face models (PII-Tracer takes about 2.5 s per document on one CPU
and loading it runs the modelling code its repository ships; see [Running a model's own code](#running-a-models-own-code): the script pins the revision we read).

**5. Our suites**

```bash
python -m unittest discover -s curblane-eval/pii                                        # the cases are consistent
build/src/server/Release/curblane-server --port 8731 --policy curblane-eval/pii/policy-all-types
python curblane-eval/pii/run.py --out curblane-eval/pii/results/pii-today.json                    # structured PII and lookalikes
python curblane-eval/pii/compare_presidio.py --url http://127.0.0.1:8731                 # against Presidio, both sets
python curblane-eval/pii/compare_presidio_ids.py                                         # the 44 national identifiers
```

(The server step needs `-DCURBLANE_BUILD_SERVER=ON` in step 1.)

**5b. Speed**

```bash
python curblane-eval/pii/speed.py --data ../pii-data --curblane build/tests/Release/curblane-pii-spans.exe --n 100 --out speed.json
cmake --build build --config Release --target curblane-pii-bench && build/tests/Release/curblane-pii-bench
python curblane-eval/pii/benchmark.py --data ../pii-data --curblane build/tests/Release/curblane-pii-spans.exe --packs all dates --spacy --presidio --models bert-pii gliner-pii pii-tracer pii-tracer-alone --datasets pii_trace_en --n 500   # Perplexity's PII-TRACE sample; PII_TRACER_DEVICE=xpu runs PII-Tracer on an Intel GPU
python curblane-eval/pii/speed_gpu.py --data ../pii-data --device xpu --dtype bf16 --n 100   # PII-Tracer on an Intel GPU (see the script's header for the install)
```

**5c. More documents and seeds** (the cheap tools only; the slow models would take hours)

```bash
for seed in 0 1 2; do
  python curblane-eval/pii/benchmark.py --data ../pii-data --curblane build/tests/Release/curblane-pii-spans.exe --packs all dates     --spacy --presidio --models bert-pii --n 1000 --seed $seed --out results-seed$seed.json
done
```

**5d. Through curblane's own `--ner-url` path** (needs the server tests built: `-DCURBLANE_BUILD_SERVER=ON -DCURBLANE_BUILD_SERVER_TESTS=ON`)

```bash
cmake --build build --config Release --target curblane-pii-spans-ner
python adapters/ner/entity_service.py --backend spacy --model en_core_web_lg --port 9201 &
python adapters/ner/entity_service.py --backend hf --model gravitee-io/bert-small-pii-detection --port 9202 &
python curblane-eval/pii/benchmark.py --data ../pii-data --curblane build/tests/Release/curblane-pii-spans.exe   --seam-exe build/tests/Release/curblane-pii-spans-ner.exe --packs all dates   --seam spaCy=http://127.0.0.1:9201 BERT=http://127.0.0.1:9202 --n 200 --out results-seam.json
```

**6. Another tool on the same cases.** `benchmark.py` takes any callable from text to a list of `(start, end, label)`: add a class beside `Presidio` in it
(ten lines) and pass it in `detectors`. For our own cases, [`compare_presidio.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/compare_presidio.py) shows how a second tool is mapped onto
the case file; the case files ([`cases.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/cases.py), [`cases_ner.py`](https://github.com/kenchris/curblane-eval/blob/main/pii/cases_ner.py)) hold the texts and the expected types.

**7. AgentDojo**, with a local model: the setup and the exact flags are in [`curblane-eval/agentdojo/README.md`](https://github.com/kenchris/curblane-eval/blob/main/agentdojo/README.md), runs A to E; the PII
variants are `--policy curblane-eval/agentdojo/policy-action-layer.json` (flag) and `--policy curblane-eval/agentdojo/policy-action-layer-pii-modify.json` (modify).

## Licences of the data

| Dataset | Licence | Consequence |
|---|---|---|
| `ai4privacy/pii-masking-400k` | its own `license.md`: no licence for companies without prior discussion; redistribution and derivative works need written permission | run locally; do not commit, republish or share the files or anything derived from them |
| `Isotonic/pii-masking-200k` | cc-by-nc-4.0 | non-commercial; same advice |
| `nvidia/Nemotron-PII` | cc-by-4.0 | free to use with attribution |
| `ai4privacy/open-pii-masking-500k-ai4privacy` | cc-by-4.0 | free to use with attribution |
| `gretelai/synthetic_pii_finance_multilingual` | Apache-2.0 | free to use |
| `perplexity-ai/PII-TRACE` (the 500-conversation sample, only with `--datasets pii_trace_en`) | MIT | free to use |

`perplexity-ai/PII-Tracer` is MIT. The two ai4privacy-derived datasets that carry a restriction are worth raising with whoever owns legal review before a number
computed from them is published outside the project.
