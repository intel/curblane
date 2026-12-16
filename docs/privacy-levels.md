# Privacy levels

A policy that lists types (`Email`, `CreditCard`, `HealthInfo`, ...) is exact, and long. A person deciding how careful to be thinks in steps: *keep the
small talk, hide anything that could identify me, hide anything that could hurt me if it leaked, never keep a secret.* Curblane has four levels for
that, and three policy packs that switch on a level and everything above it.

| Level | Meaning | Types | Default handling |
|---|---|---|---|
| **1** | Tastes, habits, tone, moods that identify nobody ("I usually take the tram", "I prefer short answers") | none | kept. Nothing to find, so nothing is protected |
| **2** | Identifies or locates a person | `Person`, `Address`, `Organization` (the user's employer or school), `Email`, `PhoneNumber`, `DateOfBirth`, `Age`, `IPAddress`, `MACAddress`, `Identifier` (an account name or id), `Relationship` (who a named person is to the user), `Imei`, `Vin` | replaced, and the app may restore it for the person |
| **3** | Harm if it leaks: money, health, movements, legal trouble, special-category data | `CreditCard`, `IBAN`, `SSN`, `Passport`, the national identifiers and tax numbers of the identifier table, `CryptoWallet`, `ABA`, `NHS`, `NINO`, `CPR`, `Personnummer`, `HETU`, `FNR`, `GpsCoordinate`, `Nrp`, `HealthInfo`, `FinancialInfo`, `Itinerary`, `LegalRecord` | replaced, and kept for a person's own use only |
| **4** | Usable the moment it is read: a password, a one-time passcode, a key, a connection string, unreleased business information | `Credential`, `BusinessSecret` | replaced, with **zero retention** (see [contextual-privacy.md](contextual-privacy.md#what-is-kept)) |

The table is `PrivacyLevel` in `src/curblane/pii.cpp`, and `adapters/memory/curblane_memory.py` carries the same numbers (a test keeps them equal). A type
with no level of its own is not offered by the packs. A date alone and a city alone have none: they are not secrets until something ties them to a person.

## The packs

```json
{ "checks": { "pii": { "types": ["+pl3"] } } }
```

| Pack | Switches on |
|---|---|
| `pl2` | levels 2, 3 and 4: the most careful |
| `pl3` | levels 3 and 4 |
| `pl4` | level 4 only |

A pack is the level and everything above it, because that is how the choice is made in practice: nobody wants to hide an e-mail address and show a
card number. Packs add to the default set like any other (`["+pl3", "-Passport"]`) and they combine with the rest (`["+pl3", "+names", "+gdpr"]`).
There is no `pl1`: level 1 is what the assistant is for.

## Finding what the packs name

The scanner finds the structured types. The meaning-based ones (`HealthInfo`, `FinancialInfo`, `Itinerary`, `LegalRecord`, `Relationship`,
`BusinessSecret`, `Credential`) need a model that reads the text: the `llm` backend of the entity service, described in
[contextual-privacy.md](contextual-privacy.md). They are types of the deployment's own, so declare them to the server before the policy is read:

```bash
python adapters/ner/entity_service.py --backend llm --llm-url http://127.0.0.1:8000/v1 --llm-model <model> --print-entities
curblane-server --policy config --ner-url http://127.0.0.1:9201 \
  --ner-entities Address,Identifier,Nrp,Organization,Person --ner-custom-entities BusinessSecret,Credential,FinancialInfo,HealthInfo,Itinerary,LegalRecord,Relationship
```

With no model behind the server, `pl3` still switches on every structured type of level 3 and 4, and the meaning-based ones simply find nothing. A policy
written for the full set works unchanged on a machine that has only the scanner.

`config/privacy-levels.example.json` is a policy for the common case.

## Why levels, and not per-type lists

A type list says what to look for. A level says how much a deployment minds. When a new type is added (a new country's identifier, a new kind of
secret), it comes with a level, and every policy written as `["+pl3"]` picks it up. A policy that lists types does not.
