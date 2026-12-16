# Presidio behind curblane

Some teams already have Microsoft Presidio: its recognizers, its YAML, a model it loads. This page is for them. It shows how to keep all of
that and still send every request to curblane, so there is one API, one policy, one audit trail, and Presidio is the thing that finds. If you
later move to curblane's own detectors, nothing that calls curblane changes.

The page [Against Presidio](presidio-coverage.md) compares the two. This one is how to run them together.

- [Run it](#run-it)
- [What Presidio's findings do](#what-presidios-findings-do)
- [Names](#names)
- [Your own Presidio configuration](#your-own-presidio-configuration)
- [Moving off Presidio](#moving-off-presidio)
- [Limits](#limits)

## Run it

```bash
pip install presidio-analyzer spacy
python -m spacy download en_core_web_lg

python adapters/ner/entity_service.py --backend presidio --port 9201
python adapters/ner/entity_service.py --backend presidio --print-entities     # the flags that ask for everything it finds
```

`--print-entities` prints something like this for Presidio's default English engine:

```
--ner-entities CreditCard,CryptoWallet,Date,Email,IBAN,IPAddress,Location,MACAddress,NHS,Nrp,Passport,Person,PhoneNumber,SSN,Url,UsDea,UsItin
--ner-custom-entities UsBankNumber,UsDriverLicense,Uuid
```

Give them to the server with the service's address, and turn on in the policy the types you want curblane to act on:

```bash
curblane-server --policy config --ner-url http://127.0.0.1:9201 \
  --ner-entities Person,Location,Date,Email,IBAN,CreditCard --ner-custom-entities Uuid
```

```json
{ "checks": { "pii": { "types": ["+Person", "+Location", "+Date", "+Uuid"] } } }
```

A request through `/v1/guardrails/check` then comes back redacted by curblane, whichever of the two found the value:

```
Alex Morgan (alex@example.com) lives in Aarhus and starts on 3 May 2025. Card 4111 1111 1111 1111. Request id 123e4567-e89b-12d3-a456-426614174000.
{PERSON_1} ({EMAIL_1}) lives in {LOCATION_1} and starts on {DATE_1}. Card {CREDITCARD_1}. Request id {UUID_1}.
```

The person, the place, the date and the request id came from Presidio. The e-mail and the card were found by curblane's scanner, which Presidio
also found and which is not counted twice.

## What Presidio's findings do

They join the scanner's findings and go through the same rules as any model's ([entity-recognition.md](entity-recognition.md#how-a-finding-is-treated)):

- **The policy decides.** A type is acted on only if the policy has it on (`types`), and `minConfidence` drops weak findings. Presidio's score
  is passed on as it is: 0.85 or more is strong, 0.6 or more medium, below that weak.
- **The scanner wins an overlap.** A finding of Presidio's that overlaps one the scanner is sure of is dropped. Presidio reads the `example.com` in
  an e-mail address as a URL and a nine-digit number as a phone number; the scanner's reading holds.
- **A type that was not asked for is not taken.** The server reads a reply for the types in `--ner-entities` and `--ner-custom-entities` only.
- **When Presidio is down** the scanner still answers and the verdict says the check was incomplete. `entities.onUnavailable` chooses the rest.
- **`exfil` does not ask a model**, so it does not ask Presidio. It keeps to the scanner for the arguments of a call.

The text goes to the service. Run it on the same machine or inside the same boundary, as for any entity service.

## Names

Presidio's names become curblane's by a table in `adapters/ner/entity_service.py` (`PRESIDIO_TO_CURBLANE`): `EMAIL_ADDRESS` is `Email`, `IBAN_CODE` is
`IBAN`, `US_SSN` is `SSN`, `DATE_TIME` is `Date`, and so on for the types curblane has. A test checks every name on the right against
`src/curblane/entity_types.cpp`, so the table cannot name a type curblane does not have.

A Presidio entity with no type of curblane's is a type of your own. It is named in CamelCase from its own name (`US_DRIVER_LICENSE` is
`UsDriverLicense`), and the server is told with `--ner-custom-entities`. Each one takes one of the 64 identifier names a process can have, so the
count is limited, and a name is never given back. To choose the name yourself:

```bash
python adapters/ner/entity_service.py --backend presidio --presidio-map EMPLOYEE_ID=StaffNo
```

`--ner-entities` takes the types curblane has, by name, and refuses anything else, so a typo (`Organisation`) is an error at start and not a type
nothing will ever find. A name of your own has to be declared in `--ner-custom-entities`.

## Your own Presidio configuration

The backend takes the same three files Presidio's own `AnalyzerEngineProvider` takes, so an existing configuration, with its custom recognizers, deny
lists and models, is used as it is:

```bash
python adapters/ner/entity_service.py --backend presidio \
  --presidio-analyzer-config analyzer.yaml --presidio-nlp-config nlp.yaml --presidio-recognizers recognizers.yaml
```

Run `--print-entities` again afterwards: a custom recognizer's entity shows up in the list, as a name of your own.

## Moving off Presidio

Nothing that calls curblane has to change, because they never called Presidio. What changes is what finds:

- **A regular-expression recognizer** (an employee number, a customer id) becomes an entry in the policy with no service in between:
  `{ "name": "EmployeeId", "pattern": "EMP-\\d{6}" }` under `checks.pii.identifiers` ([pii-detection.md](pii-detection.md#your-own-identifiers)). Curblane
  takes a smaller regular-expression syntax than Presidio's (no `.`, `*`, `+`, `|` or groups), so a recognizer that uses them has to be rewritten or
  stay in Presidio for now.
- **Names, places and organisations** need a model. Presidio's spaCy model can be replaced by any other service that speaks the protocol
  ([entity-models.md](entity-models.md)), for example GLiNER, without a change to the server or the policy.
- **Cards, IBANs, national numbers and the rest** are curblane's own scanner already, and are stricter than Presidio's.

## Limits

- One language per request. Presidio loads a model per language; a request in a language its engine was not given is an error, which curblane reads as
  "could not check", never as "found nothing".
- The 64 identifier names of a process are shared with the policy's own `identifiers`.
- A finding has a span and a score. Presidio's own anonymizer operators are not used: curblane's operators (placeholder, mask, hash, stand-in)
  write the replacement.
