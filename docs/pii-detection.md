# PII detection

How `curblane` finds personal data in text, what it will and will not find, how to configure it, and how to
add a detector. The code is the `curblane::pii` module: [`include/curblane/pii.h`](../include/curblane/pii.h)
(the API) and `src/curblane/pii*.cpp` (the scanner and the validators). The `pii` and `exfil` checks use it;
so can a host directly.

- [What it is for, and what it is not](#what-it-is-for-and-what-it-is-not)
- [How a detection happens](#how-a-detection-happens)
- [What it detects](#what-it-detects)
- [Street addresses](#street-addresses)
- [Confidence, and what happens when two detectors claim the same text](#confidence-and-overlaps)
- [Configuration](#configuration)
- [Field names as hints](#field-names-as-hints)
- [Using it from C++](#using-it-from-c)
- [Performance](#performance)
- [Adding a detector](#adding-a-detector)
- [Testing and evaluation](#testing-and-evaluation)
- [Known limits](#known-limits)
- [Policy scenarios](#policy-scenarios)
- [Credits](#credits)

## What it is for, and what it is not

The detector finds **structured** personal data: identifiers that have a shape and, usually, a checksum or a
fixed vocabulary around them. An e-mail address, an IBAN, a card number, a Danish CPR number.

On its own it does **not** find names, or anything else that needs to understand language. "Dana
Whitfield" passes through. That takes a named-entity model; this module is deliberately a
fast, deterministic, dependency-free layer that runs on every message, and a model plugs in behind it as a
`Recogniser` ([entity-recognition.md](entity-recognition.md): the `Person`, `Address` and `Location` types, the
protocol, the policy). A **street address** is the exception: a street word, a name and a house number are a shape of their own, and the
`names` pack finds them by rule for the languages of Brazil and the rest of South America, the Nordic countries and most of the European Union
([Street addresses](#street-addresses)); a model still finds the ones written without a street word. The
evaluation in [`curblane-eval/pii`](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md) measures the gap (in one run, 6 of 37 answers still leaked a
name, address or date of birth after the structured types were removed).

Three properties are designed in, in this order:

1. **Few false positives.** A redaction that mangles an order number is a bug a user sees. Every detector
   validates (checksum, real date, known prefix and length) instead of only matching a shape.
2. **Honesty about ambiguity.** Ten digits are a phone number, a CPR number or an order id; nothing in the
   digits says which. Where only the surrounding words can tell, the detector wants the words ("phone", "CPR",
   "born"), and where there are none it says nothing, and the evaluation reports those cases as *ambiguous*
   instead of counting them as found.
3. **Speed that does not depend on the input.** One pass, no regular expressions, no backtracking. The rules you define with a regular expression ([below](#your-own-rules-full-regular-expressions)) run on a matcher that cannot backtrack either, after the one pass.

## How a detection happens

```
text ──► scan ──► candidates ──► drop weak ──► resolve overlaps ──► drop allow-listed ──► matches ──► operator ──► text'
         (1)        (2)           (3)             (4)                  (5)                              (6)
```

1. **Scan** (`pii_scan.cpp`). One left-to-right pass. A structured identifier starts a word (the byte before
   it is not a letter or digit), so the scanner looks only at word starts and at a few anchor bytes: `@`, `+`,
   `(`, the brackets of `[at]`, and a space followed by `at`. At each it runs the matchers that can start there;
   almost all fail on their first bytes. Plain prose costs one table lookup per byte.
2. **Candidates.** A matcher that recognises its shape *and* passes its validator appends a candidate: where it
   starts, how long it is, its type and its [confidence](#confidence-and-overlaps). The validators live in
   `pii_checks.cpp`: Luhn, ISO 13616 mod-97 with the country's own length, calendar dates with the right
   century, mod-11 and mod-31 national checks, SHA-256 and bech32 for Bitcoin.
3. **Confidence floor.** Candidates below `minConfidence` are dropped.
4. **Overlaps.** Candidates may overlap and disagree about the type. The more certain wins, then the longer,
   then the more specific type (see below).
5. **Allow-list.** Matches whose normalised value is on the list are dropped. This is after step 4, so an
   allow-listed address does not let a weaker candidate inside it resurface.
6. **Operator.** Each match is replaced as its type's [operator](#operators) says.

### Words as evidence

Some shapes are only personal data because of the words before them. The scanner checks the **whole words**
immediately before a candidate: `Phone:`, `tlf.`, `mobile number is`, `date of birth:`, `CPR-nr`. A keyword may
be followed by up to two filler words (`number`, `no`, `nr`, `is`, `er`), and a phrase may have several words
(`date of birth`). Whole words only: `hotel` is not `tel`. This is what lets a bare `12 34 56 78` be a Danish
phone number after `tlf` and a nothing otherwise.

## What it detects

"Default" is what a policy gets without a `types` option. The other types are packs you opt into
(`"types": ["default", "nordic", "uk", "us"]`).

| Type | Matches | Validation | Confidence | Default |
|---|---|---|---|---|
| `Email` | `local@domain.tld`, UTF-8 local parts, `xn--` domains | a dot and a top-level domain of 2+ letters | strong | yes |
| | obfuscated: `x [at] y.com`, `x(at)y.com`, `x {at} y {dot} com` | same | strong | yes |
| | `x dot y at z dot com` | needs a spelled-out dot (else "look at example.com" would match) | medium | yes |
| `PhoneNumber` | `+` or `00` prefix, then groups in any grouping | 8-15 digits (E.164) | strong | yes |
| | ten digits (3-3-4) with optional `+cc` or leading `1` | the shape | medium | yes |
| | national 8-12 digits, no prefix | only straight after a phone word, or under a phone field | weak | yes |
| `SSN` | 3-2-4 digits, same separator (none, space, `-`, `.`) both times | not area 000/666/9xx, group 00, serial 0000, not one repeated digit | medium (bare nine digits: weak) | yes |
| `IBAN` | 2 letters, 2 digits, groups of four; spaces or hyphens; lower case if whole | mod-97, the country's own length (76 countries), 15-34 otherwise | strong | yes |
| `CreditCard` | 13-19 digits, a single space or hyphen between digits | Luhn, and a prefix and length some network issues | strong | yes |
| `CPR` | Danish `DDMMYY-SSSS` | a real date, and the century the seventh digit selects (mod 11 is *not* required: issued numbers since 2007 need not satisfy it) | strong | yes |
| | ten digits without the hyphen | the same, and the word `CPR` / `personnummer` just before | strong | yes |
| `DateOfBirth` | `1987-03-14`, `14/03/1987`, `14.03.1987`, `14 March 1987`, `14. marts 1987`, `March 14, 1987` | a real date, year 1900-2099, and a birth word before it (`born`, `DOB`, `date of birth`, `født`, `fødselsdato`, `geburtsdatum`) | medium | yes |
| `Passport` | 6-9 letters and digits with at least one digit | straight after `passport` (+ `number`, `no`, ...) | medium | yes |
| `CryptoWallet` | Bitcoin `1...`/`3...` | base58check (double SHA-256) | strong | yes |
| | Bitcoin `bc1...` | bech32 / bech32m | strong | yes |
| | Ethereum `0x` + 40 hex | the shape (no checksum) | medium | yes |
| `Personnummer` (SE) | 10 or 12 digits, optional `-`/`+` | a real date (day+60 allowed), Luhn | strong | `nordic` |
| `HETU` (FI) | `DDMMYY` + century sign + `ZZZ` + check character | a real date, individual number, mod 31 | strong | `nordic` |
| `FNR` (NO) | 11 digits, optionally a space after the date | a real date (D- and H-numbers), both mod-11 digits | strong | `nordic` |
| `NHS` (UK) | 10 digits | mod 11, and the word `NHS` before it | strong | `uk` |
| `NINO` (UK) | `AB 12 34 56 C` | the issued prefixes and suffixes | medium | `uk` |
| `ABA` (US) | 9 digits | a Federal Reserve prefix, the 3-7-1 checksum, and `routing` / `ABA` before it | medium | `us` |

Packs: `default`, `all`, `nordic` (CPR, Personnummer, HETU, FNR), `uk` (NHS, NINO), `us` (SSN, ABA), `names` (Person, Address: a street address is found by the rules below, a name by a model),
`network` (IP and MAC addresses, web addresses), `devices` (IMEI, VIN), `geo` (a GPS coordinate pair), `dates` (any written date, see below), `ages` (an age, see below), `labelled` (a value after the word that names it, see below; part of `all`), and the country and region packs below. What Presidio has and curblane does not, and why:
[presidio-coverage.md](presidio-coverage.md).

Three more packs are not countries. `pl2`, `pl3` and `pl4` switch on a [privacy level](privacy-levels.md) and every level above it, so `["+pl3"]` is "hide what could harm the person if it leaked". They include the types a model finds by meaning:

| Type | What it is | Level |
|---|---|---|
| `HealthInfo` | a diagnosis, condition, medication, test result or body measurement with a value | 3 |
| `FinancialInfo` | income, debts, assets, a balance, a payment with its purpose | 3 |
| `Itinerary` | where a person is or was at a time: a trip, a booking, a stay, a commute | 3 |
| `LegalRecord` | a court case, a fine, a police report, a criminal record | 3 |
| `Credential` | a password, a one-time passcode, a token, a key, a connection string with a secret | 4 |
| `BusinessSecret` | unreleased business information | 4 |
| `Relationship` | who a named person is to the user | 2 |

The scanner cannot find these because there is no shape to match. A model finds them ([contextual-privacy.md](contextual-privacy.md)), through the `llm` backend of the entity service or `contextual::MakeRecogniser` in C++. They are types of the deployment's own, so declare them before the policy is read (`--ner-custom-entities`, or `contextual::RegisterTypes()`).

**Languages.** A phone number (without a country code), a date of birth and a passport number are only taken after a word that says so, and
those words are in the languages of the country packs: English, Danish, Swedish, German, French, Spanish, Italian, Dutch, Polish, Portuguese
(and Finnish and Turkish for phones): `Téléphone : 0612345678`, `nacido el 14 de marzo de 1987`, `urodzony dnia 14 marca 1987`,
`Pasaporte número AAB123456`. Month names are recognised in the same languages, with their abbreviations (`janv.`, `sept`, `mar`) and the Polish
genitive (`14 marca`); a written date may have the small words of its language between its parts (`14 de marzo de 1987`, `14th of March`). Numeric
dates (`14/03/1987`, `14.03.1987`, `1987-03-14`) are the same in every language. Without the word, a date is only a date.

## Countries

Beyond the types above, curblane finds the national identifiers, tax numbers and health numbers of the countries in the table, 44 of
them in 76 types, plus web addresses. Each is found by its shape and its check digits, never by shape alone, and all of them are **opt-in**: turn on the
pack of the country or region the people are in (`"types": ["+br"]`, `"+gdpr"`, `"+english"`, `"+asia"`), or let the host do it from the
user's country ([below](#choosing-the-packs)).

"Alone" says how much the shape and the check digits establish without a word: **strong** (a date or a letter sits inside it, so a
chance pass is very unlikely), **medium** (it passes a check that about one number in 10-100 passes by chance: strong with a word),
or **needs a word** (a nine-digit number with a one-in-eleven check proves too little: it is a match only after a word that says what
it is, or under a field of that name, or when written the way the number is written, with its separators, which is then medium).

| Type | Country and number | Written as | What is checked | Alone | Packs |
|---|---|---|---|---|---|
| `BrCpf` | Brazil: CPF, personal tax number | `123.456.789-09`, 11 digits | two mod-11 digits; not one repeated digit | needs a word (written: medium) | `br`, `latam` |
| `BrCnpj` | Brazil: CNPJ, company number | `12.345.678/0001-95`, 14 digits; since July 2026 also letters in the first twelve: `B0.CP9.VH3/SEWR-63` | two mod-11 digits (a letter counts as its code minus 48) | medium (with letters: needs a word, written: medium) | `br`, `latam` |
| `CnResidentId` | China: resident identity card | 18 characters: region 6, birth date 8, serial 3, check (a digit or `X`) | the date, mod 11-2 | strong | `cn`, `asia` |
| `HkId` | Hong Kong: identity card | `A123456(3)`, `AB123456(7)` | mod 11 | medium | `hk`, `asia` |
| `TwId` | Taiwan: national ID | `A123456789` | county letter, weighted sum | medium | `tw`, `asia` |
| `JpMyNumber` | Japan: My Number | 12 digits, `1234 5678 9012` | check digit | needs a word (written: medium) | `jp`, `asia` |
| `JpCorporateNumber` | Japan: corporate number | 13 digits | check digit | needs a word | `jp`, `asia` |
| `KrRrn` | South Korea: resident registration | `900101-1234568` | the date and century, weighted mod 11; numbers issued since October 2020 have no check digit and are found with the real date, the century digit and a word | medium (written: strong); without the check digit a word is needed | `kr`, `asia` |
| `ThTnin` | Thailand: national ID | `1-2345-67890-12-1` | mod 11 | needs a word (written: medium) | `th`, `asia` |
| `SgNric` | Singapore: NRIC / FIN | `S1234567D` | weighted check letter | medium | `sg`, `asia`, `english` |
| `InAadhaar` | India: Aadhaar | `1234 5678 9012` | Verhoeff; first digit 2-9; not a palindrome | needs a word (written: medium) | `in`, `asia`, `english` |
| `InPan` | India: PAN | `ABCPE1234F` | the shape (4th letter is the holder type) | medium | `in`, `asia`, `english` |
| `UsItin` | US: individual taxpayer ID | `9XX-7X-XXXX` | the issued group ranges | needs a word (written: medium) | `us`, `english` |
| `CaSin` | Canada: social insurance | `123-456-789` | Luhn; not starting 0 or 8 | needs a word (written: medium) | `ca`, `english` |
| `UkUtr` | UK: unique taxpayer reference | 10 digits, `12345 67890` | mod 11 | needs a word (written: medium) | `uk`, `gdpr`, `english` |
| `IePps` | Ireland: PPS number | `1234567T`, `1234567TW` | mod 23 (the 2013 second letter A, B, H counts) | medium | `ie`, `eu`, `gdpr`, `english` |
| `AuTfn` | Australia: tax file number | `123 456 782` | weighted mod 11 | needs a word (written: medium) | `au`, `english` |
| `AuAbn` | Australia: business number | `51 824 753 556` | mod 89 | needs a word (written: medium) | `au`, `english` |
| `AuMedicare` | Australia: Medicare card | `2123 45670 1` | check digit; first digit 2-6 | needs a word (written: medium) | `au`, `english` |
| `NzIrd` | New Zealand: IRD number | 8 or 9 digits | mod 11, two weight sets | needs a word | `nz`, `english` |
| `ZaId` | South Africa: ID number | 13 digits | the date, citizenship digit, Luhn | medium | `za`, `english` |
| `EsNif` | Spain: DNI / NIF | `12345678Z` | letter from the number mod 23 | medium | `es`, `eu`, `gdpr` |
| `EsNie` | Spain: NIE | `X1234567L` | the same, with X, Y, Z | medium | `es`, `eu`, `gdpr` |
| `FrNir` | France: social security (NIR) | `1 85 05 78 006 084 36` | the key, 97 - n mod 97; a plausible month and department | medium (written: strong) | `fr`, `eu`, `gdpr` |
| `DeTaxId` | Germany: tax ID (Steuer-ID) | 11 digits, `12 345 678 901` | ISO 7064 mod 11,10 and the repeated-digit rule | needs a word (written: medium) | `de`, `eu`, `gdpr` |
| `ItFiscalCode` | Italy: codice fiscale | `RSSMRA85T10A562S` | the month letter, day, check letter | strong | `it`, `eu`, `gdpr` |
| `NlBsn` | Netherlands: BSN | 9 digits | the 11-test | needs a word | `nl`, `eu`, `gdpr` |
| `PlPesel` | Poland: PESEL | 11 digits | the date (with its century code), weighted check | medium | `pl`, `eu`, `gdpr` |
| `BeNationalNumber` | Belgium: national register | `85.07.30-033.61` | mod 97, for births in either century | needs a word (written: medium) | `be`, `eu`, `gdpr` |
| `PtNif` | Portugal: NIF | 9 digits | mod 11 | needs a word | `pt`, `eu`, `gdpr` |
| `MxCurp` | Mexico: CURP | 18 characters, `ABCD900101HDFXYZ05` | the date (the century from the 17th character), sex, state, name prefixes the register never issues, the check digit | strong | `mx`, `latam` |
| `MxRfc` | Mexico: RFC, taxpayer key | 12 or 13 characters, `GODE561231GR8`, `A&B850101K17`; the name part may hold `&` and `Ñ` | the date, the unissued prefixes, the homoclave, the mod-11 check character | strong | `mx`, `latam` |
| `ClRut` | Chile: RUT / RUN | `12.345.678-5`, `12345678-5`, check digit or `K` | mod 11 | needs a word (written: medium) | `cl`, `latam` |
| `ArCuit` | Argentina: CUIT / CUIL | `20-12345678-6` | the type prefix (20, 23, 24, 27, 30, ...), mod 11 | needs a word (written: medium) | `ar`, `latam` |
| `IlId` | Israel: identity number | 9 digits | Luhn | needs a word | `il` |
| `MyNric` | Malaysia: NRIC / MyKad | `900101-14-1234` | the birth date and the place-of-birth code | needs a word (written: medium) | `my`, `asia` |
| `TrTckn` | Turkey: T.C. kimlik number | 11 digits | two check digits; not starting 0 | needs a word | `tr` |
| `ChAhv` | Switzerland: AHV / AVS number | `756.1234.5678.97` | the prefix 756 and the EAN-13 check | needs a word (written: medium; a bare 13 digits is also a Swiss product barcode) | `ch` |
| `IdNik` | Indonesia: NIK | 16 digits | the province and regency code, the birth date (40 added to the day for women) | needs a word | `id`, `asia` |
| `BgEgn` | Bulgaria: EGN | 10 digits | the date (month +20 or +40 for other centuries), weighted mod 11 | needs a word | `bg`, `eu`, `gdpr` |
| `CzRc` | Czech Republic, Slovakia: birth number | `850101/1234`, 9 or 10 digits | the date (month +50 for women), mod 11 | needs a word (written: medium) | `cz`, `sk`, `eu`, `gdpr` |
| `EeIk` | Estonia: isikukood | 11 digits | century digit and date, two-pass mod 11 | needs a word | `ee`, `eu`, `gdpr` |
| `LtAsmens` | Lithuania: asmens kodas | 11 digits | century digit and date, two-pass mod 11 | needs a word | `lt`, `eu`, `gdpr` |
| `GrAmka` | Greece: AMKA | 11 digits | the date (DDMMYY), Luhn | needs a word | `gr`, `eu`, `gdpr` |
| `HrOib` | Croatia: OIB | 11 digits | ISO 7064 mod 11,10 | needs a word | `hr`, `eu`, `gdpr` |
| `RoCnp` | Romania: CNP | 13 digits | the century digit, date, county code, weighted mod 11 | medium | `ro`, `eu`, `gdpr` |
| `SiEmso` | Slovenia: EMSO | 13 digits | the date, weighted mod 11 | needs a word | `si`, `eu`, `gdpr` |
| `AuAcn` | Australia: ACN, company number | `004 085 616` | weighted mod 10 | needs a word (written: medium) | `au`, `english` |
| `ItVat` | Italy: partita IVA | 11 digits, `IT00743110157` | the province code, Luhn | with the `IT` prefix: medium; bare digits: needs a word | `it`, `eu`, `gdpr` |
| `DeVatId` | Germany: USt-IdNr | 9 digits, `DE136695976` | ISO 7064 mod 11,10 | with the `DE` prefix: medium; bare digits: needs a word | `de`, `eu`, `gdpr` |
| `SeOrgNr` | Sweden: organisationsnummer | `556016-0680` | Luhn; the third digit is 2 or more (a personnummer has a month there) | needs a word (written: medium) | `se`, `eu`, `gdpr` |
| `SgUen` | Singapore: UEN | `53123456J` (business), `201330279E` (local company), `R13MH6888D` (other entities) | the check letter of each form | needs a word (the entity form: medium) | `sg`, `asia`, `english` |
| `InGstin` | India: GSTIN | 15 characters, `27AAPFU0939F1ZV` | state code, a PAN inside, `Z`, Luhn mod 36 | strong | `in`, `asia`, `english` |
| `KrBrn` | South Korea: business registration number | `884-14-89119` | the ranges the registry uses | needs a word (written: medium) | `kr`, `asia` |
| `UsNpi` | US: national provider identifier | 10 digits starting 1 or 2 | Luhn over the number with the prefix 80840 | needs a word | `us` |
| `UsDea` | US: DEA registration number | `AB1234563` | the issued first letters, the weighted seventh digit | medium | `us` |
| `UsMbi` | US: Medicare beneficiary identifier | `1EG4-TE5-MK73` | the fixed pattern of digits and letters (S, L, O, I, B, Z never used) | needs a word (written: medium) | `us` |
| `AtSvnr` | Austria: Sozialversicherungsnummer | `3518 190295`, 10 digits, the last six the birth date | weighted mod 11 on the fourth digit; a possible day and month | needs a word (written: medium) | `at`, `eu`, `gdpr` |
| `IsKennitala` | Iceland: kennitala, for persons and organisations | `150699-9759` | a real date (40 added to the day for an organisation), the century digit 9 or 0, weighted mod 11 | needs a word (written: medium) | `is`, `gdpr` |
| `GrAfm` | Greece: AFM, the tax number | 9 digits | the check digit; not one repeated digit | needs a word | `gr`, `eu`, `gdpr` |
| `PlNip` | Poland: NIP, the tax number | `968-433-53-26`, 10 digits | weighted mod 11 | needs a word (written: medium) | `pl`, `eu`, `gdpr` |
| `SiDavcna` | Slovenia: davcna stevilka, the tax number | 8 digits, not starting 0 | weighted mod 11 | needs a word | `si`, `eu`, `gdpr` |
| `DkCvr` | Denmark: CVR, the company number | 8 digits, `90 08 37 40` | weighted mod 11; not starting 0 | needs a word | `dk`, `nordic`, `eu`, `gdpr` |
| `NoOrgNr` | Norway: organisasjonsnummer | `918 746 331` | weighted mod 11; not starting 0 | needs a word | `no`, `nordic`, `gdpr` |
| `FiYtunnus` | Finland: Y-tunnus, the business ID | `0207764-2` | weighted mod 11 | needs a word (written: medium) | `fi`, `nordic`, `eu`, `gdpr` |
| `FrSiren` | France: SIREN, the company number | `691 564 041` or `691.564.041` | Luhn; not one repeated digit | needs a word | `fr`, `eu`, `gdpr` |
| `FrSiret` | France: SIRET, the establishment number | `347 861 221 66683` | Luhn, and a valid SIREN in front; La Poste's 356000000 establishments use a digit sum divisible by five | needs a word (written: medium) | `fr`, `eu`, `gdpr` |
| `PtCc` | Portugal: Cartao de Cidadao, the citizen card number | `73587355 7 B03` | the check of the document number and of the whole (letters count 10 to 35) | needs a word (written: medium) | `pt`, `eu`, `gdpr` |
| `LvPersonasKods` | Latvia: personas kods | `251101-26060`; codes issued since 2017 start with 32 and carry no date | a real date and century (0, 1 or 2) for the older codes, a check digit for both | needs a word (written: medium) | `lv`, `eu`, `gdpr` |
| `HuTaj` | Hungary: TAJ, the social security number | `123 456 788`, 9 digits | weighted mod 10 | needs a word (written: medium) | `hu`, `eu`, `gdpr` |
| `HuTaxId` | Hungary: adoazonosito jel, the personal tax number | 10 digits starting with 8 | the birth date as days since 1867-01-01 in range, weighted mod 11 | needs a word | `hu`, `eu`, `gdpr` |
| `LuMatricule` | Luxembourg: matricule national | `1993 12 24 123 58`, 13 digits | a real birth date, a Luhn digit over the first eleven and a Verhoeff digit over the first twelve | needs a word (written: medium) | `lu`, `eu`, `gdpr` |
| `MtIdCard` | Malta: identity card number | `1234567M`, seven digits and a register letter | the letter is one of M, G, A, P, L, H, B, Z | needs a word | `mt`, `eu`, `gdpr` |
| `EuVat` | European Union VAT numbers (24 member states) | `DK12345678`, `ATU13585627`, `NL004495445B01`, `BE 0017.185.133`; spaces, dots and hyphens may sit between the characters | the country prefix in capitals (`EL` for Greece) and the rule of that country: layout and check digits, including the Latvian personal codes and the Czech and Slovak birth numbers of sole traders. Not covered: the Spanish NIF and CIF, the Bulgarian ten-digit forms for people, `XI` | medium | `eu`, `gdpr`, `vat` |
| `DeRvnr` | Germany: Rentenversicherungsnummer | `15 070649 C 103` | the birth date, the letter, the weighted check digit | strong | `de`, `eu`, `gdpr` |
| `DeKvnr` | Germany: Krankenversichertennummer | `A123456780` | the check digit | medium | `de`, `eu`, `gdpr` |
| `Date` | a written date anywhere in the text | `14 March 1987`, `1987-03-14`, `03/14/1987`, `August 5, 1962` | the same date rules as `DateOfBirth` (a real calendar date, 1900-2099), no word before it needed | weak; after "born" or "DOB" the date is a `DateOfBirth` | `dates` (not in `all`: a date is not an identifier, and most dates in a document are not about a person) |
| `Age` | an age in years, 0 to 120 | `age 42`, `aged 67`, `Alter: 54`, `a 34 years old woman`, `a 5-year-old boy`, `29 y/o` | one to three digits, no leading zero, after a word for age (in English, German, French, Spanish, Portuguese, Italian, Dutch, Polish, Swedish) or before "years old" and its forms; a field named `age` is enough | a match only with its word | `ages` (not part of `all`) |
| `Identifier` | a value straight after a word that says what it is | `customer id C-48213`, `account number 000123456`, `MRN 00123456`, `username mary.sadaka`, `password: hunter2x9!`, `zip code 90210`, `CVV: 123`, `verification code is 482913`, `482913 is your Google verification code` | the label is the evidence, so the value is loose: 4 to 24 characters with at least two or three digits for an id or a zip code, a digit or a `.` `_` `-` for a username, a digit, symbol or mixed case for a password (it ends where Chinese text starts), 3 or 4 digits for a card security code, 4 to 8 digits for a one-time code (before its word too, when the text goes on "is your ... code"). Chinese labels (`验证码`, `密码`, `账号`, `员工编号`, `邮编`, ...) count when only a colon, a space or "is" stands between them and the value. Order, ticket, invoice and tracking numbers are not on the label list. Nothing after the label, a value that is too short, or a label alone (`The password must be changed`) is not found | medium | `labelled` (and `all`) |
| `Url` | a web address | `https://host.example/path?q=1`, `www.example.org` | a scheme or `www.`, a host with a top-level domain of letters; trailing punctuation and an unmatched bracket are left out | strong | `network` |
| `IPAddress` | IPv4 and IPv6 | `142.250.74.14`, `2606:4700::1111` | octets 0-255, no leading zeros; not a version number (`2.0.0.1`, or after `version`), not a clock time | medium; private, loopback, link-local, documentation and multicast ranges need a word (`IP address`) | `network` |
| `MACAddress` | hardware address | `3C:22:FB:12:34:56`, `3c-22-fb-12-34-56`, `3c22.fb12.3456` | the same separator throughout; not all zeros or ones | strong (dotted: medium) | `network` |
| `Imei` | a mobile device's IMEI | `35-209900-176148-1`, `IMEI: 352099001761481` | 15 digits, Luhn. Grouped 2-6-6-1 it is found alone; bare it needs `IMEI` or `device id` before it (15 bare digits are also an Amex number or a reference) | grouped: medium; with the word: strong | `devices` |
| `Vin` | a vehicle identification number | `VIN: 1M8GDM9AXKP042788`, `chassis no WVWZZZ1JZXW000001` | 17 upper-case characters without I, O, Q, with a digit and a letter, after `VIN`, `vehicle identification number` or `chassis no` (and the words for it in German, Spanish, French, Italian, Dutch, Chinese). The ISO 3779 check digit does not have to pass (European VINs often do not carry one); when it does the match is stronger | with the word: medium; check digit passes: strong | `devices` |
| `GpsCoordinate` | a latitude and longitude pair | `coordinates 34.0399, -118.2524`, `44.9567 N, 85.6681 W`, `Latitude: 40.6845, Longitude: 46.3702`, `{"lat": 34.0399, "lon": -118.2524}` | three or more decimals each, latitude within 90, longitude within 180, and one of: a word before it (`coordinates`, `latitude`, `GPS`, `location`, ...), a degree sign or an `N S E W` letter, or the labels `lon`/`lng`/`longitude` on the second number. Two floats alone (a price pair, a point of an embedding) are not found | word only: medium; marked or labelled: strong | `geo` |

Packs: `eu` (the EU members above plus the Nordic identifiers), `gdpr` (the EU pack plus the UK, Norway and Ireland's, and IBAN), `english`
(US, UK, Ireland, Canada, Australia, New Zealand, India, Singapore, South Africa), `asia` (China, Hong Kong, Taiwan, Japan, Korea,
Thailand, Singapore, India, Malaysia, Indonesia), `latam` (Brazil, Mexico, Chile, Argentina), and one pack per country by its code (`br`, `cn`,
`jp`, `kr`, `tw`, `hk`, `th`, `sg`, `in`, `us`, `ca`, `uk`, `ie`, `au`, `nz`, `za`, `es`, `fr`, `de`, `it`, `nl`, `pl`, `be`, `pt`, `mx`, `cl`,
`ar`, `il`, `my`, `tr`, `ch`, `id`, `bg`, `cz`, `sk`, `ee`, `gr`, `hr`, `lt`, `ro`, `si`).

The words that say what a number is are in the language it is written in (Portuguese `CPF`, Dutch `burgerservicenummer`, German `Steuer-ID`,
Japanese `マイナンバー`, Chinese `身份证`, Korean `주민등록번호`, and so on). Words in scripts without spaces are looked for as text just
before the number. The one identifier that does not fit the table is the Mexican RFC, whose name part may contain `&` and an `Ñ`: it has its own
matcher, asked at every word start (and at an `&` or `Ñ`) only when the type is on, so its cost, a prefix test per word, is paid by the
users who opt into `mx` or `latam` and by nobody else. A word with punctuation in it is written as separate words in the table (`steuer id` matches `Steuer-ID`).

How they were checked: every validator was compared with an independent implementation (python-stdnum) on 30,000 random candidates per type
([`tests/ids_oracle.py`](../tests/ids_oracle.py)) and agrees exactly (one deliberate difference: an ABN whose leading check number is 10, which the
ATO rule allows and the reference does not make); the types that library has no module for (Singapore, Korea, Taiwan, Hong Kong, Australian
Medicare) follow the published rule and are tested on published examples. That comparison found bugs in the first version (a Belgian century rule,
an ABN with a leading zero) and, later, a CURP shape that was one character short. With every type on, the lookalike set still has no false positive (0 of 177) and
recall is unchanged (487 of 487), after two fixes it prompted: a version number is not an IP address, and a number in groups that goes on
into more groups (a card number in fours) is not the twelve digits at its front.

A stand-in is built from the same row, so it passes the same check digits and is written the way the original was (`111.444.777-35` becomes
another number with dots and a hyphen). Where there is a range reserved for documentation it is used (192.0.2.x, 2001:db8::, 00-00-5E-00-53-xx);
for the national numbers there is none, so a stand-in is a valid-looking number that could in principle be someone's: unlikely by chance, not
impossible. Those that embed a date of birth carry the `age-and-dates` caveat.

### Choosing the packs

The host knows where the user is (a locale, a country setting, a geolocation resolved to a country); curblane does not guess. Two ways to
use it.

**Tell curblane the country.** Put `region` on the call (`"region": "BR"`, or a locale tag, `"pt-BR"`; in C++ `ctx.WithRegion("BR")` or
`Session::SetRegion`), and the user's language setting as `locale` (`"locale": "de-DE"`; `WithLocale`, `SetLocale`): the identifiers of both countries
are looked for, because where someone is and the language they use often differ. The `pii` check then also looks for that country's identifiers, in the text and in tool arguments, on top of the
policy's types, with nothing else to configure:

| Country or locale | Packs turned on |
|---|---|
| EU members, Norway, Iceland, Liechtenstein, UK (`DE`, `fr-FR`, `GB`, ...) | `gdpr` (every EU identifier above, the UK's, the Nordic ones, IBAN) |
| `US` `CA` `AU` `NZ` `IN` `SG` `ZA` `BR` `CN` `JP` `KR` `TW` `HK` `TH` `MX` `CL` `AR` `IL` `MY` `TR` `CH` `ID` | that country's own pack |
| anything else, nothing, or a bare language (`pt`) | nothing is added |

A policy changes that: `"regions": false` switches it off, and `"regionPacks": {"BR": ["br", "+network"], "CH": ["+gdpr"]}` replaces the
mapping for the countries it names. Detectors are built the first time a country is seen and kept, so the cost is one detector per country in
use, not per call.

**Or set the packs in the policy.** For a fixed deployment, `{"checks": {"pii": {"types": ["+gdpr", "+english", "+asia"]}}}`: every country at
once. With every type on the scanner runs at about half the speed (85 MB/s on prose rather than 175; [performance.md](performance.md)), and
a number that is valid in one country can be a coincidence in another text, which the words and the check digits keep rare but not zero.
Telling curblane the country is more precise and cheaper.

### Adding an identifier

For a number that is yours alone (an employee id), see [Your own identifiers](#your-own-identifiers): it needs no code. For a national
number, a row in the table in `src/curblane/pii_ids.cpp`: the shape (`9` digit, `A` upper-case letter, `a` letter of either case, `X` letter or digit,
`?` for an optional last character), where separators may stand, a validator over the characters, its context words, how selective it is
alone, and its packs. Then the type in `include/curblane/pii.h` and its name in `src/curblane/pii.cpp`, test values in
`tests/test_pii_ids.cpp`, and a line in `tests/ids_oracle.py` if python-stdnum has the number. A validator that embeds a date needs a `make`
function so stand-ins can be generated. Take the rule from the issuing authority, not from another detector's regular expression.

## Street addresses

An address has no check digit, but a street has a **word for what it is** (Rua, Calle, Via, rue, Straße, gatan, katu), a **name** and a **house number**,
and that is a shape the scanner can read: no model, no regular expressions, one pass over the few words after a word start. It is the `Address` type of
the `names` pack (and `all`), off unless a policy turns it on (`"types": ["+names"]`, or `"+Address"` alone).

A match has up to three parts:

| Part | What it is | Examples |
|---|---|---|
| head | the street and its number, in one of four orders | `Rua das Flores, 123`, `Calle 45 # 12-34`, `Carrera 7 No 71-21`, `Hauptstraße 12`, `Karl Johans gate 12`, `12 rue de la Paix`, `12 Main Street`, `ul. Marszałkowska 12/4`, `Postfach 1234` |
| units | what follows the number | `, apto 12`, `, Piso 3`, `, 2. th`, `, 3 tr` |
| tail | the postcode and place that follow, up to five parts after the street | `, 01310-100 São Paulo`, ` - Bela Vista, São Paulo - SP, 01310-200`, `, C1043AAZ Buenos Aires`, `, 75002 Paris`, `\n10115 Berlin` |

A head alone is a **medium** match; with a tail (a postcode reached through the places after it) the match is **strong** and covers all of it. A postcode and
a city with no street are not reported: they name an area, not a home.

The four orders of a head, and where they are written:

| Order | Words | Written in |
|---|---|---|
| the word, the name, the number | Rua, Avenida, Travessa, Estrada (Portuguese); Calle, Carrera, Avenida, Jirón, Pasaje, Paseo, Plaza, C/ (Spanish and South America); Carrer, Passeig (Catalan); Via, Viale, Piazza, Corso (Italian); Rue, Avenue, Chemin (Belgium, Switzerland, Luxembourg); ul., al., pl. (Polish); Strada (Romanian); Platz, Postfach, Casilla, Apartado | Brazil, Portugal, Spain, Argentina, Chile, Colombia, Peru, Uruguay, Mexico, Italy, Poland, Romania |
| the number, the word, the name | rue, avenue, boulevard, chemin, impasse, allée, quai | France, Belgium, Luxembourg, Switzerland |
| the name ending in the word, the number | `-straße`, `-gasse`, `-weg`, `Str.`, `-straat`, `-laan`, `-gade`, `-vej`, `-gatan`, `-vägen`, `-gata`, `-veien`, `-katu`, `-tie`, `-vegur`, `utca`, ... | Germany, Austria, Switzerland, the Netherlands, Belgium, Denmark, Sweden, Norway, Finland, Iceland, Hungary |
| the number, the name, the word | Street, Road, Avenue, Lane, Drive, Close, ... | Ireland (and any English text) |

**What it does not take.** The street word is the evidence, and the house number is what makes it an address, so these are left alone: a name in lower
case (`rua das flores, 123`), a street with no word for it (`Vodickova 36`), a house name, a street with no number (`Rua das Flores`), a postcode and
city, a city or country on its own, a number glued to a longer word. The Czech Republic, Slovakia, Greece and the Baltic countries have no table yet.
A word that ends many ordinary words (`-ring`, `-gate`: engineering, navigate) counts only on its own after a name (`Hansa Ring 5`). An address
with a typo in the street word is left to a model.

Names and cities in the tail may be in capitals that are not ASCII (`Östra Hamngatan 11`, `København Ø`); the scanner knows the capitals of Latin-1
and Latin Extended-A. Stand-ins for an address are the usual made-up one (`42 Example Street, Exampleton 00000`), which carries the `exact-value` and
`derived-details` caveats; the real address comes back with the lookup.

**Measured.** The scanner found no address in 33,866 lines of this repository's documentation and sources apart from the 23 that are addresses, nor in
135,000 lines of the Python standard library. With every type on the text rate falls by about a tenth ([performance.md](performance.md)): a text with no
digit within a hundred bytes of a word is refused without reading it.

### Adding a country or a word

The words are in the tables at the top of `src/curblane/pii_address.cpp`: `kWords` (the word, and which of the shapes above it takes, whether it may be
written in lower case, whether it is a particle such as `de`, `das`, `von`, or a word for a unit such as `apto`) and `kSuffixes` (the endings of a street name).
A new country with a street word of one of the four orders is a few table rows and its postcode shape in `ReadPostcode`. Add the cases to
`tests/test_pii_addresses.cpp`, a positive and a look-alike, and take the words from the post office, not from another detector's list.

## Your own identifiers

Every organisation has numbers no public list knows: an employee number, a customer id, a ticket reference, a project code. They are defined
in the policy, with no code, and then behave like any other type: they are redacted as `{EMPLOYEEID_1}`, can be masked, hashed or replaced
by a stand-in, switched off with `-EmployeeId`, and are found in tool-call arguments too.

```json
{ "checks": { "pii": { "identifiers": [
  { "name": "EmployeeId", "pattern": "EMP-\\d{6}" },
  { "name": "BadgeNo",    "pattern": "\\d{8}", "words": ["badge", "employee badge"] },
  { "name": "AccountNo",  "pattern": "ACC\\d{10}", "check": "luhn" },
  { "name": "PartNo",     "pattern": "[A-Z]{2}-\\d{4}-[0-9A-F]{3}", "standing": "medium" }
] } } }
```

| Key | Meaning |
|---|---|
| `name` | letters and digits, starting with a letter, up to 32. It is the type name and the placeholder. Not the name of a built-in type or a pack |
| `pattern` | the shape, below |
| `ignoreCase` | the letters in the pattern match either case |
| `check` | `"luhn"`, or `{"algorithm": "weighted", "weights": [..], "modulus": 11}`: the last character is a check character, the weighted sum of the others (letters count 10 to 35, an `X` is 10 when the modulus is 11) taken modulo `modulus`. Checked on the value without its fixed prefix |
| `words` | what is written before it ("badge", "employee id"): whole words, any case, a few filler words (`number`, `is`, `id`) allowed in between |
| `standing` | how much the shape says on its own: `strong` (enough), `medium` (a medium match, strong after a word), `word` (a match only after one of the words). Left out, it is decided from the pattern: `strong` with a fixed prefix of three characters or more, `medium` with a check, `word` otherwise |
| `enabled` | `false` defines it without turning it on; `"+EmployeeId"` in `types` does |

**The pattern** is a small subset of regular expressions, chosen so that matching cannot backtrack and takes time proportional to the text:
literal characters (`EMP-`), `\d`, sets (`[A-Z]`, `[0-9a-f]`, `[A-Za-z0-9]`, a punctuation character after a backslash), each optionally followed by
`?`, `{n}` or `{n,m}`. There is no `.`, `*`, `+`, `|`, group, or negated set, and the pattern is at most 48 characters, starts with a letter or digit,
and has at least five characters that are not optional. A match must not be glued to more letters or digits (`XEMP-123456` is not `EMP-123456`),
and the longest match that passes the check wins.

**It cannot be too eager.** A shape of only digits or letters (`\d{8}`, `[A-Z0-9]{8}`) would be every eight-digit number or every
word, so without a fixed prefix or a check it is a match only after one of its `words`; the policy is refused (and `--validate-policy` says why)
if it asks for `strong` or `medium` on such a shape, or for `word` without words.

**The names are process-wide.** A name takes one of 64 slots the first time any policy in the process uses it and keeps it, so
a deployment can define 64 different names in all; the same name in two policies shares a slot, not a pattern. Policies sent with a request
can define identifiers too, which is one more reason the server refuses them unless started with `--allow-request-policy` (only for callers you trust).

From C++: `pii::AddIdentifier(config, {"EmployeeId", "EMP-\\d{6}"})` (the fields of `pii::CustomIdentifier`), and
`pii::ValidateIdentifier` to check one without adding it.

**Stand-ins** (`substitute`) keep the fixed prefix and the separators and give other digits and letters of the same kind, repeated until the check
passes (a value with a weighted check has a one in 11 chance per try, so it may fall back to the placeholder). The UI caveats say the assistant sees
a made-up value.

### The shape-only identifiers: `config/presidio-shapes.json`

Some identifiers have no check digit, so by themselves they are a pattern like any other code: a postcode, a vehicle registration plate, a driving licence
number, a doctor's number. Presidio ships recognisers for them with a low score and context words. curblane has them as one ready-made policy file instead
of built-in types, because over forty more always-on types would cost every deployment scan time and false positives for a few of them. The file defines
42 identifiers with the policy's own `identifiers` ([above](#your-own-identifiers)), each needing the word that names it (`postcode`, `registration`,
`driving licence`, ...) unless its shape is distinctive on its own (a Korean driving licence `11-05-123456-01`, a Philippine TIN with four groups, a
German `HRB 12345`):

> DePlz, DeKfz, DeHandelsregister, DeIdCard, DeFuehrerschein, DeLanr, DeBsnr, DeSteuernummer, InVehicleRegistration, InVoterId, ItDriverLicense, ItIdentityCard, KrDriverLicense, NgNin, NgVehicleRegistration, PhTinLong, PhTin, PhUmid, TrLicensePlate, UkDrivingLicence, UkPostcode, UkVehicleRegistration, UsBankAccount, UsDriverLicense, CaPostalCode, Uuid, UsClaimNumber, UsHealthMemberId, UsPrescriptionNumber, UsPriorAuthorization, UsProviderTaxId, UsReferralNumber, ZaCompanyRegistration, ZaCompanyRegistrationOld, ZaDriverLicense, ZaIncomeTax, ZaLicensePlate, ZaPassport, ZaTrafficRegister, ZaVatNumber, PhPassport, PhPassportOld

**Turn it on.**

1. *The server, with nothing else configured:* `curblane-server --policy config/presidio-shapes.json`. The file is a partial policy, so it is merged onto the
   built-in defaults. `curblane-server --validate-policy --policy config/presidio-shapes.json` lints it.
2. *Together with a policy of your own:* arrays are replaced when policies are merged, not appended, so put the entries of the file's
   `checks.pii.identifiers` into your own `checks.pii.identifiers` array (with your own entries), and keep one file. The same goes for a per-request or
   per-agent `policy` override: it replaces the whole array.
3. *Only some of them:* delete the entries you do not want. Each name that is used takes one of the 64 identifier names a process can have, so the file
   takes 42 and leaves 22 for your own.
4. *In C++:* `Policy::LoadDefault("config/presidio-shapes.json")`, or `Policy::FromJson(json)` on the merged document, or `pii::AddIdentifier` for each.

**Use it.** Nothing else changes: a match is redacted as `{UKPOSTCODE_1}`, can be masked, hashed or replaced by a stand-in, and appears in the verdict's
reason like any type. A sentence such as *"Her postcode is SW1A 1AA and the number plate AB12 CDE"* becomes *"Her postcode is {UKPOSTCODE_1} and the number
plate {UKVEHICLEREGISTRATION_1}"*; the same digits without the word are left alone. Each entry is tested with a sample sentence, with and without its word
(`tests/test_presidio_shapes.cpp`). The patterns are the common current formats; an organisation whose numbers look different edits the pattern, which is the
point of having them in a policy.

## Your own rules: full regular expressions

An identifier ([above](#your-own-identifiers)) is a bounded shape, which is what lets it carry a check digit and make a stand-in that has the same shape. Some
patterns need more than that: an alternation (`EMP|MGR`), a repeat with no upper bound (`@[a-z]+_\w+`), a group. Those go in `checks.pii.regexes`. A rule is a
regular expression, a name and, usually, the words that say what it is. Like an identifier it is a type: it is redacted as `{STAFFNO_1}`, can be masked or hashed,
is switched off with `-StaffNo`, and is looked for in tool-call arguments too.

```json
{ "checks": { "pii": { "regexes": [
  { "name": "StaffNo",  "pattern": "\\b(?:EMP|MGR)-\\d{4,8}\\b" },
  { "name": "Handle",   "pattern": "@[a-z]+_[a-z0-9]+", "ignoreCase": true },
  { "name": "TaxRef",   "pattern": "\\b\\d{8}\\b", "words": ["tax ref", "utr"], "standing": "word" }
] } } }
```

| Key | Meaning |
|---|---|
| `name` | as for an identifier: letters and digits, starting with a letter, up to 32. The type name and the placeholder. Not the name of a built-in type or a pack |
| `pattern` | the regular expression, up to 4096 characters. Syntax below |
| `ignoreCase` | the letters in the pattern match either case |
| `dotAll` | `.` also matches a new line |
| `multiline` | `^` and `$` also match at a new line |
| `words` | what is written before it ("tax ref", "utr"): whole words, any case, a few filler words (`number`, `is`, `id`) allowed in between |
| `standing` | what a match is without a word before it: `strong`, `medium` (the default), `weak`, or `word` (a match only after one of the words). A match after a word is always strong |
| `enabled` | `false` defines it without turning it on; `"+StaffNo"` in `types` does |

**The syntax** is what ECMAScript, Python and Perl have in common: literals, `.`, sets with ranges and negation (`[A-Z]`, `[^\s,]`), `\d \w \s` and their capitals, `\b` and
`\B`, `^` and `$`, groups (`(...)`, `(?:...)`, `(?<name>...)`), alternation, and `* + ? {n} {n,} {n,m}` with a lazy form (`*?`). Lookahead, lookbehind, backreferences, `\p{...}`
and possessive or atomic groups are refused, and the policy lint says which. They are what lets a regular expression run for exponential time, and the rules run
on a matcher that cannot backtrack. Its time is proportional to the text whatever the pattern: `(a+)+b` over 30,000 letters `a` finishes in milliseconds, where Python's
`re` needs 3.9 seconds for 26 of them and twice as long for each one more.

**Where it matches** is the way Python's `finditer` reports it: left to right, the first alternative the pattern prefers, as much as possible unless the repeat is lazy, and
an empty match is not a finding. Three differences from Python are worth knowing. `\w` and `\b` mean ASCII letters, digits and underscore, so a rule can differ next to an
accented letter. `ignoreCase` knows the other case of ASCII, Latin-1, Latin Extended-A, Greek and Cyrillic letters. `$` without `multiline` is the end of the text only,
not also before a final new line.

**What a long text costs.** A text is searched in pieces of 32 KB that overlap by 2 KB, so a match longer than 2 KB is not promised. A pattern that has to read the rest of
the text again for each match (`a.*b|a`) does not run in time proportional to the text. The work for a whole text is limited, and a rule that reaches the limit stops, keeps what
it found, and the check is marked failed, the same as when an entity model does not answer.

**It cannot be too eager.** A rule that finds something in a few sentences of ordinary text (a year, a room number, a capitalised word) is refused unless its standing is
`word`, because it would flag that text everywhere. The probe is small. It does not know that a nine-digit number is more often an order number than a tax reference, so pick
the standing for what the number is: `word` with the words that name it is the safe choice for a bare run of digits. A pattern that can match nothing at all (`x*`) is refused.

**Stand-ins** (`substitute`) keep the separators and give other digits and letters of the same kind. There is no check to pass, so a stand-in can look like a value that exists.
The names are the same 64 process-wide slots the identifiers use.

From C++: `pii::AddRegex(config, rule)` (the fields of `pii::CustomRegex`) and `pii::ValidateRegex` to check one without adding it.

### Importing Presidio recognizers

Presidio's custom recognizers are a name, patterns with a score, a deny list and context words, written as YAML. `scripts/presidio_import.py` turns a file of them into
`checks.pii.regexes` rules, and says what it could not carry over:

```bash
python scripts/presidio_import.py recognizers.yaml --out pii-rules.json
curblane-server --policy pii-rules.json --validate-policy
```

It reads the `recognizers:` list that Presidio's `AnalyzerEngineProvider` and `RecognizerRegistry.add_recognizers_from_yaml` read, needs PyYAML, and writes a partial policy to
merge into yours (arrays are replaced when policies merge, so put its `regexes` into your own `checks.pii.regexes`).

| Presidio | curblane |
|---|---|
| `supported_entity` (`ZIP_CODE`) | the rule's `name` (`ZipCode`). An entity curblane already has (`EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`) is left out, because the built-in detector finds it and checks its digits |
| `patterns[].regex` | `pattern`, as Python writes it. `(?P<n>...)` becomes a plain group and a leading `(?i)`, `(?s)` or `(?m)` becomes a flag. Lookaround, backreferences and `\p{}` leave the pattern out, named in the output |
| `patterns[].score` | `standing`: 0.8 and up `strong`, 0.5 and up `medium`, below that `weak`, or `word` when the recognizer has `context` words (Presidio raises a low score when one is near, so a low score is only worth reporting there) |
| `context` | `words`. curblane reads the words before the value, Presidio reads both sides |
| `deny_list`, `deny_list_score` | one alternation of the escaped terms, whole words where a term starts or ends with a letter |
| `global_regex_flags` | `ignoreCase`, `multiline`, `dotAll`. Left out, Presidio's default applies (all three) |
| patterns of one entity | joined with `|` when their standing is the same. A different standing is another rule, named after the entity and the standing (`ZipCode`, `ZipCodeWeak`), because a type has one standing |

`supported_language` is not used: a rule works on text in any language. A recognizer with no patterns and no deny list (a predefined one such as `CreditCardRecognizer`) has nothing to convert.
The importer's tests run a recognizers file through Presidio itself and through the converted policy and compare the spans (`tests/presidio_import_test.py`).

## Confidence and overlaps

Every candidate has a confidence:

- **strong**: checksum-validated, or a structure nothing else has (IBAN, card, e-mail, CPR, Personnummer).
- **medium**: some structure, no checksum (an SSN, a ten-digit phone number, a date after "born").
- **weak**: a shape that is only personal data because the text says so (a bare number after "phone"), or nine
  bare digits.

When candidates overlap, in this order: **higher confidence wins, then the longer, then the more specific
type**. The "more specific" order is the order of the `Type` enum; a phone number is the loosest claim (any ten
digits) so it comes first, and a national identifier with a checksum comes last. This is why:

- `IBAN` beats `PhoneNumber` on `BE68-5390-0754-7034` (hyphenated groups of digits are phone-shaped too);
- `CPR` beats `PhoneNumber` on `CPR 0101901234`, while `ref 0101901234` stays a phone number;
- `Personnummer` beats `CPR` on `050615-4566`, which is a valid date as either, but only passes Luhn as Swedish;
- `NHS` beats `PhoneNumber` on `NHS number 943 476 5919`.

New types go toward the end of the enum.

## Configuration

The `pii` check in the policy (`checks.pii`). Besides the common keys (`on`, `at`, ...):

| Key | Default | Meaning |
|---|---|---|
| `inboundAction` | `flag` | what to do with PII in content the model reads |
| `outboundAction` | `modify` | what to do with PII in the answer; `modify` redacts |
| `encodedAction` | `flag` | what to do when personal data is found inside encoded content (Base64, hex, Morse, invisible tag characters) that decodes to text; `flag`, `block`, `escalate`, or `pass` to not look. Nothing is rewritten inside an encoded run (`modify` is read as `flag`) |
| `gate` | `false` | whether an inbound `flag` arms the approval gate |
| `types` | the default set | type names and pack names. Plain names mean exactly that list (`["Email", "IBAN"]`). With a `+` or `-` in front they add to or remove from the default set: `["+nordic", "-Passport"]`. Arrays replace when an override is merged, so send the whole list |
| `minConfidence` | `weak` | `weak`, `medium` or `strong`: drop candidates below it |
| `allowList` | none | values that are not PII here (a support address, a published test card). Compared without case, spaces or hyphens |
| `operators` | `replace` for all | what replaces a match, per type (below) |
| `identifiers` | none | identifiers you define: a shape, a check, words ([Your own identifiers](#your-own-identifiers)) |
| `regions`, `regionPacks` | on | the country's identifiers when the call says where the user is ([Choosing the packs](#choosing-the-packs)) |

```json
"pii": {
  "on": true, "at": ["inbound", "outbound"],
  "inboundAction": "flag", "outboundAction": "modify",
  "types": ["default", "nordic"],
  "minConfidence": "medium",
  "allowList": ["support@example.com", "4242 4242 4242 4242"],
  "operators": {
    "CreditCard": { "type": "mask", "keep": 4 },
    "Email":      { "type": "hash", "salt": "per-deployment-secret" }
  }
}
```

The same detector, built from the same options, is used by `exfil` to look inside tool-call arguments, so the
two checks always agree on what counts as PII.

`curblane-server --validate-policy` reports an unknown type, a bad confidence or a bad operator, with a
suggestion ("did you mean \"Email\"").

### Operators

| `type` | Result | Notes |
|---|---|---|
| `replace` (default) | `{EMAIL_1}`, `{CPR_2}` | numbered per type, in order of position. Braces, not brackets: a Markdown renderer turns a lone `[X]` into an empty link |
| `mask` | `**** **** **** 1111` | letters and digits become `char` (default `*`), the last `keep` (default 0) are kept, separators are kept |
| `surrogate` | `user.x4dncl@example.org` | a realistic stand-in of the same type and shape, listed on the verdict so the app can show and restore the real value. See [substitution.md](substitution.md) |
| `label` | `{HealthInfo_1}` | a readable, numbered tag that is listed on the verdict like a stand-in, so it can be put back. For a value with no shape to imitate; the number counts up from how many of that type the host's list holds, to one nobody has taken. See [contextual-privacy.md](contextual-privacy.md#hiding-it-labels) |
| `hash` | `{EMAIL#3f9a1c07}` | first 8 hex digits of SHA-256(`salt` + the value lower-cased, without spaces and hyphens). Stable, so the same value gets the same tag across a conversation. **Use a secret `salt`**: an unsalted hash of a low-entropy value (a phone number, a CPR) can be brute-forced. Eight hex digits are for correlation, not for security |

## Field names as hints

A tool call's arguments are JSON. A key such as `phone`, `tlf`, `cpr`, `iban`, `dob`, `passport` tells the
detector what its value is, so `{"tlf": "12345678"}` is a phone number although `12345678` alone is not. The
table is `TypeForFieldName` in `pii.cpp` (case and punctuation ignored: `Mobile_Phone` is `mobilephone`).

A hint is about one type. It satisfies that type's word requirement, nothing else: `{"cpr": "12345678"}` is
not a phone number. The shape and the validator still have to pass.

## Using it from C++

```cpp
#include "curblane/pii.h"

curblane::pii::Config cfg;                 // default types
cfg.min_confidence = curblane::pii::Confidence::kMedium;
cfg.allow_list = {"support@example.com"};
cfg.operators[size_t(curblane::pii::Type::kCreditCard)] = {curblane::pii::Operator::Kind::kMask, /*keep*/ 4};

const curblane::pii::Detector detector(cfg);   // cheap; immutable; safe to share between threads

for (const auto& m : detector.Find(text))       // sorted, non-overlapping
    use(m.pos, m.len, curblane::pii::TypeName(m.type), m.confidence);

std::string safe = detector.Redact(text);
std::optional<pii::Type> hint = pii::TypeForFieldName("tlf");
auto in_a_field = detector.Find("12345678", hint);
```

A `Detector` holds no state between calls. Building one per request or per policy is cheap, which is the intended
way to vary behaviour: build the detector the situation calls for.

## Performance

`build/tests/Release/curblane-pii-bench [megabytes]` prints throughput. On the machine this was written on
(MSVC, Release, one core):

| | no PII in the text | PII every ~400 bytes |
|---|---|---|
| `Find`, default types | ~175 MB/s | ~85 MB/s |
| `Find`, the 15 older types | ~175 MB/s | ~85 MB/s |
| `Find`, every type (countries, IP and MAC addresses, names) | ~85 MB/s | ~55 MB/s |
| `Redact` | ~175 MB/s | ~80 MB/s |
| whole engine, outbound, all default checks | ~170 MB/s | ~72 MB/s |

For comparison, the previous implementation (one `std::regex` per type) took 0.42 s per 256 KB, about
0.6 MB/s, so this is two orders of magnitude faster. Scan time is linear in the input: the unit tests feed
hundreds of thousands of `(`, `[`, `@`, spaced digit groups and `a at b ` runs and require them to finish in
seconds.

The engine scans at most `Policy::kHardMaxScanChars` (262,144) characters of a text: a longer text is scanned as
its head and tail. The numbers above for the engine are for one such window.

Cost per type is small because most matchers fail on their first byte; turning every type on (the countries, addresses, names) roughly halves the speed (see the row above).

## Adding a detector

1. **The type.** Add it to `enum class Type` in `pii.h`, and its name to `kTypeNames` in `pii.cpp`. Put it where
   its specificity says (later = wins ties). Add it to a pack in `PackTypes` and, if a field name implies it, to
   `TypeForFieldName`. Decide whether it is in `DefaultTypes()`: default only if it needs a checksum or a keyword
   to match at all.
2. **The validator**, in `pii_checks.cpp`, declared in `pii_internal.h`. A checksum, a calendar check, a table of
   lengths. A pure function of the characters; no allocation in the common path.
3. **The matcher**, in `pii_scan.cpp`: `std::size_t MatchX(Scanner& s, std::size_t i)` that returns the end of an
   accepted match (and `Add`s it) or 0. Fail on the first byte that rules it out. Require `s.Isolated(...)` so it
   does not match inside a longer run of letters or digits. If it needs words, use `Gated(s, i, Type::kX,
   keywords)` with a `Keywords` set so a field name can stand in for them. Then call it from `DigitStart` or
   `LetterStart`, behind `s.On(Type::kX)`.
4. **Confidence.** Strong only with a checksum or a structure nothing else has.
5. **Unit tests** in `tests/test_pii.cpp`: the validator against *published* specimens (the specification's own
   example, never a real person's number), the detector on a sentence, and the lookalikes it must not match.
6. **Evaluation cases** in `curblane-eval/pii/cases.py`: generated specimens (so the Python side re-implements the
   checksum independently), and benign lookalikes. Run the eval (below); the false-positive count must stay 0.
7. **Docs**: the table above.

The checklist for a *validator* that is easy to get wrong: the century rule (CPR, FNR, HETU), leading zeros, a
check value of 10 (FNR, NHS: the number does not exist), and lower-case input.

## Testing and evaluation

- `tests/test_pii.cpp`: the validators against published vectors (FIPS SHA-256, the Bitcoin BIPs, the Finnish and
  NHS specifications), overlap resolution, operators, allow-list, hints, configuration, lint, hostile inputs.
- `tests/test_guardrail_engine.cpp`, `GuardrailPii.*`: the detector through the check, on realistic sentences.
- `curblane-eval/pii`: a labelled set of ~700 cases (in-scope PII in eight contexts, not-covered PII, benign lookalikes,
  deliberately ambiguous cases), scored through the HTTP server. It reports recall, exact type, redaction
  exactness and false positives, and each case is typed *in scope*, *not covered*, *benign* or *ambiguous* so a
  number cannot be read as more than it is. See [`curblane-eval/pii/README.md`](https://github.com/kenchris/curblane-eval/blob/main/pii/README.md).

```bash
curblane-server --port 8731 --policy curblane-eval/pii/policy-all-types       # the nordic, uk and us packs are opt-in
python curblane-eval/pii/run.py --out curblane-eval/pii/results/pii-<date>.json
python -m unittest discover -s curblane-eval/pii                              # the case set is self-consistent
# substitution (stand-ins): no leak, exact round trip, stable, same value -> docs/substitution.md
curblane-server --port 8731 --policy curblane-eval/pii/policy-substitute
python curblane-eval/pii/run_substitution.py
```

A change to a detector is accepted when recall on its group goes up (or stays) **and** false positives stay at 0.
Both numbers; either alone is easy.

## Known limits

- **Names.** Not detected without a model (see the top). **Addresses** are found when they have a street word, a name and a house number, in the languages
  listed under [Street addresses](#street-addresses); an address written without a street word (`Vodickova 36`), in lower case, as a house name, or in
  a language the tables do not have (Czech, Slovak, Greek, the Baltic languages) is left to a model.
- **Encoded content.** Looked at one layer deep, up to 8 KiB per decoder, for Base64, hex, Morse and invisible tag characters (the views the injection scan uses). A hex run next to words that end or start in a hex letter (`a` to `f`) can be read as one longer, odd-length run and skipped. Encrypted content, and anything encoded twice, is not read.
- **A national phone number with no phone word and no phone field** (`Contact: 020 7946 0958`) and **an e-mail
  written `x at y.com`** are not detected. They are the same text as ordinary prose; the evaluation lists them as
  ambiguous.
- **Ten-digit lookalikes.** Anything shaped 3-3-4 or 6-4 with a hyphen is a phone number first (an invalid CPR, an
  invalid NHS number, a part number). It is redacted as one. That is deliberate: redacting too much of a part
  number is better than the reverse for a privacy gate, and it is why those cases are *ambiguous*, not *benign*.
- **A typo in a checksummed identifier** (an IBAN with one wrong digit) fails its checksum and is not found.
- **Cards from a network the prefix table does not know** are missed (`CardPlausible`).
- **"Shop at amazon dot com"** is redacted as an address.
- **Texts longer than 262,144 characters** are scanned as head and tail by the engine (the detector itself has no
  limit).

## Policy scenarios

The detector is a pure function of (text, configuration). *When* to run it, with *which* configuration, and on
*which* data is a policy decision, and it lives in the checks and the policy, not in the detector. What is built:

- **A model that is local or in the cloud.** The host says which (`context.model`). A source can be `exempt` from
  PII handling for a local model, and a tool can be given real values only when the model is local (`restore` rule
  with `requireModel`). [substitution.md](substitution.md) has the HR / Workday example end to end.
- **A trusted tool that needs the real values.** With substitution the model works with stand-ins, and the
  `restore` check puts the real value into the calls a rule allows, per tool and per type, or asks a person.
- **A UI that explains and controls it.** Each stand-in comes with caveats (age questions may be wrong, tools
  needing an exact id will fail) and the policy says whether the person may turn substitution off.
- **Embedders.** A host such as a browser extension sends `model: "local"` and its own `restore` rules in the
  per-request `policy`, without editing the shipped policy.

What is not built yet: allow-listing by destination (a URL host) as such (today the app puts the host in `source`
and the rule matches that), carrying "this conversation took in exempt data" across calls inside the engine, and
named profiles (an HR profile versus a support profile) that bundle these options.

## Credits

The test shapes and the validation ideas (SSN shape rules, IBAN separators and per-country lengths, card-network
prefixes, keyword context, the bech32 checksum) were learned from
[Microsoft Presidio](https://github.com/data-privacy-stack/presidio) (MIT; see [`NOTICE`](../NOTICE)). No
Presidio code is used. The bech32 checksum follows BIP 173 / BIP 350. The IBAN lengths are the registry's.
