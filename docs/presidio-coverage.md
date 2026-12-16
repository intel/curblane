# Against Presidio: what it covers and what curblane does

Microsoft Presidio is the reference everyone compares a PII detector with, so this page goes through everything it ships and says where curblane stands.
The version compared with (every country recogniser loaded, forced to English) has 66 recognisers, plus model-backed ones. "Covered" means curblane finds the same thing; "better" says in what way it is stricter or broader. The numbers are from
[curblane-eval/pii](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md) (the cases and the comparison scripts are in the repository and can be re-run).

To run Presidio behind curblane, so that curblane is the one API and Presidio is what finds, see [presidio.md](presidio.md).

## Summary

| | Presidio | curblane |
|---|---|---|
| Generic entities (card, e-mail, IBAN, IP, MAC, phone, crypto, URL) | all | all; the card, IBAN and crypto checks are stricter (country lengths, network prefixes, base58/bech32) |
| National identifiers with a check digit | one recogniser each, mostly patterns | 76, each checked against python-stdnum or a published rule; 0 false positives on the invalid numbers of each |
| Identifiers that are only a shape (plates, postcodes, licence and passport formats) | many, as patterns with a low score | the same, as one ready-made policy ([`config/presidio-shapes.json`](../config/presidio-shapes.json)), each needing the word that names it |
| Names, addresses, places, organisations, nationalities/religions/politics | through spaCy or another model | through the same kind of model, behind a documented seam (`--ner-url`, [entity-recognition.md](entity-recognition.md)); curblane does not ship one |
| Your own identifiers | write a Python recogniser | a JSON definition in the policy, no code ([Your own identifiers](pii-detection.md#your-own-identifiers)) |
| Country by language, locale | a recogniser per language | the host says the country and the locale (`region`, `locale`); the right packs turn on |
| Dependencies and speed | Python, spaCy; about 15 ms per KB | none beyond the C++ library; 3 to 4 microseconds per KB in process |
| Replacing a value | anonymiser operators | placeholders, masking, hashing, and stand-ins that pass the same checks and can be put back |

## Entity by entity

**Covered, same or better**

| Presidio | curblane |
|---|---|
| CREDIT_CARD, CRYPTO, EMAIL_ADDRESS, IBAN_CODE, IP_ADDRESS, MAC_ADDRESS, PHONE_NUMBER | `CreditCard`, `CryptoWallet`, `Email`, `IBAN`, `IPAddress`, `MACAddress`, `PhoneNumber` |
| URL | `Url` (new; opt-in, the `network` pack) |
| US_SSN, US_ITIN, ABA_ROUTING_NUMBER, US_NPI, US_MBI, MEDICAL_LICENSE (DEA) | `SSN`, `UsItin`, `ABA`, `UsNpi`, `UsMbi`, `UsDea` |
| UK_NHS, UK_NINO | `NHS`, `NINO` |
| AU_ABN, AU_ACN, AU_MEDICARE, AU_TFN | `AuAbn`, `AuAcn`, `AuMedicare`, `AuTfn` |
| CA_SIN | `CaSin` |
| DE_TAX_ID, DE_VAT_ID, DE_SOCIAL_SECURITY, DE_HEALTH_INSURANCE | `DeTaxId`, `DeVatId`, `DeRvnr`, `DeKvnr` |
| ES_NIF, ES_NIE | `EsNif`, `EsNie` |
| FI_PERSONAL_IDENTITY_CODE, SE_PERSONNUMMER, SE_ORGANISATIONSNUMMER | `HETU`, `Personnummer`, `SeOrgNr` |
| IT_FISCAL_CODE, IT_VAT_CODE | `ItFiscalCode`, `ItVat` |
| IN_AADHAAR, IN_PAN, IN_GSTIN | `InAadhaar`, `InPan`, `InGstin` |
| KR_RRN, KR_FRN (the same number for foreigners), KR_BRN | `KrRrn`, `KrBrn` |
| PL_PESEL | `PlPesel` |
| SG_NRIC_FIN, SG_UEN | `SgNric`, `SgUen` |
| TH_TNIN, TR_NATIONAL_ID, ZA_ID_NUMBER | `ThTnin`, `TrTckn`, `ZaId` |
| US_PASSPORT, UK_PASSPORT, ES_PASSPORT, IT_PASSPORT, IN_PASSPORT, KR_PASSPORT, DE_PASSPORT | `Passport`, found after the word for it in ten languages |

**Covered by the shapes policy** (`config/presidio-shapes.json`; a definition each, the word that names it required unless the shape is distinctive):
DE_PLZ, DE_KFZ, DE_HANDELSREGISTER, DE_ID_CARD, DE_FUEHRERSCHEIN, DE_LANR, DE_BSNR, DE_TAX_NUMBER, IN_VEHICLE_REGISTRATION, IN_VOTER, IT_DRIVER_LICENSE,
IT_IDENTITY_CARD, KR_DRIVER_LICENSE, NG_NIN, NG_VEHICLE_REGISTRATION, PH_TIN, PH_UMID, TR_LICENSE_PLATE, UK_DRIVING_LICENCE, UK_POSTCODE,
UK_VEHICLE_REGISTRATION, US_BANK_NUMBER, US_DRIVER_LICENSE, CA_POSTAL_CODE, UUID, PH_PASSPORT, the US health-administration numbers (US_CLAIM_NUMBER, US_HEALTH_INSURANCE_MEMBER_ID, US_PRESCRIPTION_NUMBER, US_PRIOR_AUTHORIZATION_NUMBER, US_PROVIDER_TAX_ID, US_REFERRAL_NUMBER) and the South African formats (ZA_COMPANY_REGISTRATION, ZA_DRIVER_LICENSE, ZA_INCOME_TAX_NUMBER, ZA_LICENSE_PLATE, ZA_PASSPORT, ZA_TRAFFIC_REGISTER_NUMBER, ZA_VAT_NUMBER). These have no check digit, so by themselves they are as likely to be a reference number as an
identifier; Presidio scores them low and needs context words too. They are not built in because 42 more always-on types would cost every
deployment scan time and false positives for a few; a deployment that needs them loads the file (it uses 42 of the 64 identifier names a
process can define).

**A model finds them, as in Presidio**: PERSON, LOCATION, ORGANIZATION, NRP (curblane types `Person`, `Location`, `Organization`, `Nrp`, plus `Address`).
A name has no shape; both tools need a language model for it. A street address has one (a street word, a name, a house number), and curblane's scanner
finds it by rule for the languages of Brazil and the rest of South America, the Nordic countries and most of the European Union
([pii-detection.md](pii-detection.md#street-addresses)); Presidio's pattern recognisers have no address. The scanner finds a `Person` or `Location` only in a
field named for it (`"name"`, `"city"`), and runs any model you point it at, with the structured-scanner-wins rule so a model cannot overwrite a
validated number. Which model: [entity-models.md](entity-models.md).

**Your own recognizers, as in Presidio**: Presidio takes a custom recognizer as YAML (patterns with a score, a deny list, context words). curblane takes the same thing as
`checks.pii.regexes` in the policy, with a full regular expression that runs without backtracking, so a pattern cannot make a scan run long. `scripts/presidio_import.py` converts
a Presidio file and names what it could not carry over (lookahead, lookbehind and backreferences, which need a backtracking engine). A recognizer for something curblane already
detects (`EMAIL_ADDRESS`, `PHONE_NUMBER`) is left out, because the built-in detector checks the digits. [pii-detection.md](pii-detection.md#your-own-rules-full-regular-expressions)

**Beyond Presidio**: the IMEI of a phone, a VIN, a GPS coordinate pair (the `devices` and `geo` packs), a one-time code and a card security code after their words
(the `labelled` pack, with Chinese labels), and a `Cookie:` or `Set-Cookie:` header (the credential scanner).

**Covered by the phone detector**: ZA_MOBILE_NUMBER and ZA_TELEPHONE_NUMBER (`+27 82 123 4567`, `082 123 4567`, `021 123 4567` are found as `PhoneNumber`).

**Covered by a built-in type, opt-in**: AGE, as `Age` (the `ages` pack): one to three digits, 0 to 120, after a word for age or before "years old". A number alone is not an age, so the word is required.

**Covered in part**: DATE_TIME. A written calendar date is found as `Date` (the `dates` pack, real dates only), and a date of birth, a real date with a birth word before it in ten languages, as `DateOfBirth` in the default scan. A time of day and a phrase such as "next Tuesday" have no shape to check; they come from a language model through the same seam as names, which maps `DATE_TIME` (see [entity-recognition.md](entity-recognition.md)).

## Where curblane is stricter, and why it matters

- **False positives on the invalid numbers.** On 150 invalid numbers of the same shape per type, curblane reports none; Presidio reports every
  one of the Indian PAN, Singapore NRIC and Korean RRN ones (its patterns do not check), 68 of 150 Italian codes at its default threshold and 19 of
  150 German tax IDs ([curblane-eval/pii/results/ids-vs-presidio-2026-10-13.json](https://github.com/kenchris/curblane-eval/blob/main/pii/results/ids-vs-presidio-2026-10-13.json)).
- **A word where a number proves too little.** A nine-digit number with a one-in-eleven check is a match only after a word that says what it is, or when
  written the way that number is written. Presidio's context-word boost is a score, so the same number can pass a low threshold.
- **No match inside something longer.** A card number in groups of four is not twelve digits at its front; a version number is not an IP address.
- **Stand-ins.** A replacement that passes the same check digits and keeps the way the value was written, so the assistant sees a value of the right
  kind, and the original comes back with a lookup.

## Where Presidio is ahead

- **A model out of the box.** Presidio installs spaCy and finds names. curblane will not find "Alex Morgan" in a sentence until a service is
  attached, and does not ship one (the choice of model and its licence review are open).
- **More recognisers for plates, postcodes and licences** as built-in code. curblane has them as a policy file.
- **A larger community and a long tail of contributed recognisers.** curblane's answer for the tail is the policy's own `identifiers`.
