# Plan: more PII recognisers

*2026-11-12. What the detector found missing when it was read against what agents see in practice (devices, messages, addresses, Chinese text),
what is built, and what is left. The types and rules are described in [pii-detection.md](pii-detection.md); this page is the order of work.*

## Built

| What | Where | Notes |
|---|---|---|
| Street addresses by rule: Brazil and South America, the Nordic countries, most of the EU, and the English order for Ireland | `Address` in the `names` pack and `all`; `src/curblane/pii_address.cpp` | a street word, a name and a house number, with units and the postcode and place after them; [pii-detection.md](pii-detection.md#street-addresses) |
| IMEI, VIN | `Imei`, `Vin`, the `devices` pack | the VIN needs its word; the ISO 3779 check digit raises the confidence and is not required |
| GPS coordinate pair | `GpsCoordinate`, the `geo` pack | three or more decimals, in range, and a word, a degree sign, a hemisphere letter or a `lon` label |
| Card security code, one-time code (also written before "is your ... code"), Chinese labels | the `labelled` pack | Chinese labels count only when a colon, a space or "is" stands between label and value |
| `Cookie:` and `Set-Cookie:` headers | `SessionCookie` in the credential scanner | a value of 16 or more characters |

`employee id`, `patient id`, `medical record number` and `pin` were already labels of the `labelled` pack.

## Open, in order

### 1. Chinese dates and birth words

`1987年3月14日`, `1987年03月`, Chinese numerals (`二〇二六年五月五日`) and mixed forms, with a four-digit year 1900 to 2099, for `Date`; the birth words
`出生`, `出生日期`, `生日` (and Japanese `生年月日`, Korean `생년월일`) for `DateOfBirth`. A day that does not exist (`2026年2月31日`) is the open question:
curblane's date rule is a real date, so decide whether it is a weak date or left alone. A date with no year, a bare year (`2026年度`) and a two-digit
year are not dates.

### 2. Han-adjacent values

Add tests that an IBAN, card number, e-mail, phone number, date and secret written directly against Han text (`我的卡号4111111111111111请`) are found, and
confirm that full-width digits and colons reach the scan after canonicalisation. A failing case is fixed in the scanner's word-start rule, not by loosening a
validator.

### 3. Secret scanner

- A placeholder after a secret key is not a finding: `redacted`, `masked`, `hidden`, `<...>`, `${...}`, `{{...}}`, runs of `*`, `x`, `#`.
- Chinese key words (`密码`, `口令`, `密钥`, `秘钥`, `令牌`, `私钥`) followed by `:`, `：`, `=`, `是` or `为`, where the key word ends right before the
  separator so `密码长度：8位` does not match; a bare value ends at Han text and CJK punctuation.
- A bare value may contain `&` unless it begins a query parameter, an entity (`&amp;`) or a second `&`.

Check first which of these the `labelled` pack already covers, so that one value is not flagged by two paths.

### 4. Rule-based `Person`

Names need a cue. Starting scores to tune on the look-alike set: a title (`Mr.`, `Dr.`, `Frau`, `Sra.`) 0.80 with the title in the span; a `Name <email>`
header 0.85; a field label (`Name:`, `Patient:`, `Smith, John`) 0.75; a strong phrase (`my name is`, `Dear`, `signed by`) 0.65; a greeting or a role phrase
0.45 to 0.55; a bare capitalised pair at most 0.45, below the default floor. A first name adds 0.15, a surname 0.10, both 0.10 more, and a name that is also a
common word counts half. A company or place word (`Associates`, `Street`) takes 0.60 off and a generic noun (`Savings Account`, `Customer Service`) rejects.
A name confirmed at 0.80 or more is also reported where it appears again (`Smith`, `J. Smith`), which fits the rule that one person gets one stand-in.

Chinese has no capitals or word boundaries: a name followed by a title (`李明先生`) 0.75, a transliterated name with a middle dot 0.70, a label
(`姓名：`, `联系人：`) 0.60, a strong phrase (`我叫`, `尊敬的`) 0.60; a following organisation or place word (`公司`, `医院`, `路`, `区`) takes 0.60 off.
A bare name inside running text is not found without a word segmenter.

The quality depends on the first-name and surname lists, not on the rules: they must come from a source with a licence that can ship with curblane. This is
also the item with the highest false-positive rate; measure on the look-alike set before it is in any pack, and keep it `+Person` if the count is above that
of the identifiers.

### 5. Smaller items

- `CnLicensePlate`: a province character, a letter and five characters (six for a new-energy plate), words `车牌`, `车牌号`, `牌照`, `号牌`. Decide whether the
  letter is `[A-Z]` or the real alphabet without `I` and `O` (plates typed in chat are not always exact). It fits `config/presidio-shapes.json` better than a
  built-in type only if the shape language allows the province characters, which it does not today.
- `BIC` after `swift`, `bic` or the Chinese words for bank identification code: eight or eleven characters, a real country code at positions 5 and 6.
- Account numbers: Chinese cues (`账号`, `卡号`, `银行卡号`) with reject words in the gap (`余额`, `金额`, `额度`, `户名`, `日期`, `订单`), and nineteen digits only
  when they start with `62` (UnionPay); confirm the UnionPay rule of `CreditCard` (`62`, 16 to 19 digits) against the network's published one.
- Addresses: the UK, Canada, Australia, New Zealand, South Africa and the Asian countries; the Czech Republic, Slovakia, Greece and the Baltic countries;
  the postcode-only tail for Iceland (three digits); an `Address:` label that takes the rest of the line when there is no street word.
- `IMSI`, `ICCID`, the UK sort code and the Australian BSB after their words.
- User agent: skipped on purpose; a browser string alone is weak.

## Rules for all of it

- No regular expressions and no backtracking: each rule is a bounded matcher anchored on a word start, so the time stays linear
  ([pii-detection.md](pii-detection.md#how-a-detection-happens)). A rule that reads words after a start must bound them, or a long hyphen-joined run is read
  again from each of its starts.
- A shape that is common in logs needs a word, a check or a mark. Say which it is, and add the look-alikes to the tests.
- Take a published check where there is one (IMEI, VIN, UnionPay) and use it to rank, not to require, when real data does not always carry it.
- New types join the existing packs, and `all` takes them; a pack is not widened for existing configurations without a line in
  [integrations/upgrading.md](integrations/upgrading.md).
- Build Debug and Release, run both test binaries, and run `curblane-pii-bench` for the all-types speed.
