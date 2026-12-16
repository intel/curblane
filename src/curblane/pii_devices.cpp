// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Device and location identifiers: a mobile device's IMEI, a vehicle's VIN, and a GPS coordinate pair.
//
// None of the three is a name, but each follows one person around: a phone, a car and a place are what a record about someone
// is joined on. Each is selective, because the shapes are common in logs and data files:
//   IMEI  15 digits with a Luhn check. Written in its own groups (35-209900-176148-1) it is a match by itself; bare, it needs
//         the word IMEI, since a bare 15-digit number is also an Amex card or a bank reference.
//   VIN   17 characters from the VIN alphabet (no I, O, Q) after the word VIN or chassis number, whose ninth character is
//         checked (ISO 3779) to tell a North American VIN from one that only has the right length.
//   GPS   latitude and longitude with three or more decimals, within range, and marked as a position by a word before them
//         (coordinates, latitude, GPS, location), a degree sign or a hemisphere letter. Prices, ratios and the floats of an
//         embedding have the same digits and none of those marks.
#include <algorithm>

#include "pii_internal.h"

namespace curblane::pii::detail {
namespace {

// IMEI1 and IMEI2 are what a dual-SIM phone's settings page calls them; the "1" or "2" may also stand apart.
const Keywords kWordsImei = {{"imei", "imei1", "imei2", "imeisv", "device id", "device serial", "\xE4\xB8\xB2\xE5\x8F\xB7", "\xE8\xAE\xBE\xE5\xA4\x87\xE5\x8F\xB7"},
                             {"number", "no", "nr", "is", "id", "1", "2", "nummer", "numero"}};
const Keywords kWordsVin = {{"vin", "vehicle identification number", "vehicle identification no", "vehicle identifier", "chassis",
                             "chassis number", "chassis no", "fahrgestellnummer", "fahrzeugidentifikationsnummer", "bastidor",
                             "n\xC3\xBAmero de bastidor", "numero de bastidor", "num\xC3\xA9ro de ch\xC3\xA2ssis", "numero di telaio",
                             "telaio", "chassisnummer", "\xE8\xBD\xA6\xE6\x9E\xB6\xE5\x8F\xB7"},
                            {"number", "no", "nr", "is", "id", "nummer", "numero", "n\xC3\xBAmero", "de", "es", "ist"}};
const Keywords kWordsGps = {{"coordinates", "coordinate", "coords", "gps", "latitude", "lat", "location", "located at", "geo", "geolocation",
                             "latlong", "latlng", "lat lng", "lat lon", "lat long", "position", "koordinaten", "koordinater", "coordenadas",
                             "coordonn\xC3\xA9""es", "coordonnees", "coordinate geografiche", "\xE5\x9D\x90\xE6\xA0\x87", "\xE7\xBB\x8F\xE7\xBA\xAC\xE5\xBA\xA6"},
                            {"is", "are", "at", "of", "er", "ist", "est", "es", "son", "sono"}};

bool IsVinChar(char c) { return IsDigit(c) || (IsUpper(c) && c != 'I' && c != 'O' && c != 'Q'); }

bool Gated(const Scanner& s, std::size_t pos, Type k, const Keywords& kw) {
    return (s.hint && *s.hint == k) || KeywordsBefore(s.t, pos, kw);
}

// --- IMEI ---------------------------------------------------------------------------------------------------------------

// 35-209900-176148-1 or 35 209900 176148 1: the groups a handset's settings page and its box write.
std::size_t FormattedImeiEnd(const Scanner& s, std::size_t i, std::string* digits) {
    const char sep = s.At(i + 2);
    if ((sep != '-' && sep != ' ') || !s.Digits(i, 2) || !s.Digits(i + 3, 6) || s.At(i + 9) != sep || !s.Digits(i + 10, 6) ||
        s.At(i + 16) != sep || !s.Digits(i + 17, 1))
        return 0;
    digits->append(s.t.substr(i, 2));
    digits->append(s.t.substr(i + 3, 6));
    digits->append(s.t.substr(i + 10, 6));
    digits->append(s.t.substr(i + 17, 1));
    return i + 18;
}

std::size_t MatchImei(Scanner& s, std::size_t i) {
    std::string digits;
    std::size_t end = FormattedImeiEnd(s, i, &digits);
    const bool formatted = end != 0;
    if (!formatted) {
        if (!s.Digits(i, 15)) return 0;
        digits.assign(s.t.substr(i, 15));
        end = i + 15;
    }
    if (!s.Isolated(i, end - i) || (s.At(end) == '.' && IsDigit(s.At(end + 1))) || !LuhnValid(digits)) return 0;
    // a longer run or group of digits is some other number
    if (formatted && (s.At(end) == '-' || s.At(end) == ' ') && IsDigit(s.At(end + 1))) return 0;
    const bool word = Gated(s, i, Type::kImei, kWordsImei);
    if (!formatted && !word) return 0;   // 15 bare digits are an Amex number or a reference unless the text says IMEI
    s.Add(i, end - i, Type::kImei, word ? Confidence::kStrong : Confidence::kMedium);
    return end;
}

// --- VIN ----------------------------------------------------------------------------------------------------------------

std::size_t MatchVin(Scanner& s, std::size_t i) {
    std::size_t n = 0;
    while (IsAlnum(s.At(i + n))) ++n;
    if (n != 17) return 0;
    bool digit = false, letter = false;
    for (std::size_t k = 0; k < n; ++k) {
        const char c = s.t[i + k];
        if (!IsVinChar(c)) return 0;
        digit = digit || IsDigit(c);
        letter = letter || IsUpper(c);
    }
    if (!digit || !letter) return 0;
    // not a piece of a path, a URL or an identifier with a joiner
    const auto joiner = [](char c) { return c == '-' || c == '_' || c == '.' || c == '/' || c == '@'; };
    if ((i > 0 && joiner(s.t[i - 1])) || joiner(s.At(i + n))) return 0;
    if (!Gated(s, i, Type::kVin, kWordsVin)) return 0;   // 17 characters is also a bank reference, a SWIFT message, a hash prefix
    // European and Asian VINs need not carry a check digit, so a failing one is still a match, only a less certain one
    const std::string_view vin = s.t.substr(i, n);
    s.Add(i, n, Type::kVin, VinCheckChar(vin) == vin[8] ? Confidence::kStrong : Confidence::kMedium);
    return i + n;
}

// --- GPS coordinates ------------------------------------------------------------------------------------------------------

bool IsBlank(char c) { return c == ' ' || c == '\t'; }

// [+-]D.DDD: one to three integer digits, no leading zero, three to twelve decimals, not the start of 1.234.567.
bool ReadDecimal(const Scanner& s, std::size_t p, std::size_t* end, double* value) {
    std::size_t q = p;
    bool negative = false;
    if (s.At(q) == '-' || s.At(q) == '+') negative = s.At(q++) == '-';
    std::size_t ints = 0;
    double v = 0;
    while (ints < 3 && IsDigit(s.At(q + ints))) v = v * 10 + Digit(s.At(q + ints++));
    if (ints == 0 || IsDigit(s.At(q + ints)) || (ints > 1 && s.At(q) == '0')) return false;
    q += ints;
    if (s.At(q++) != '.') return false;
    std::size_t decimals = 0;
    double scale = 0.1;
    while (IsDigit(s.At(q + decimals))) {
        if (decimals == 12) return false;
        v += Digit(s.At(q + decimals++)) * scale;
        scale *= 0.1;
    }
    q += decimals;
    if (decimals < 3 || (s.At(q) == '.' && IsDigit(s.At(q + 1)))) return false;
    *end = q;
    *value = negative ? -v : v;
    return true;
}

// A degree sign and a hemisphere letter straight after a number ("34.05 N", "118.24°W"); returns the end of whatever was there.
std::size_t ReadMarks(const Scanner& s, std::size_t p, bool* degree, char* hemisphere) {
    std::size_t end = p, r = p;
    while (IsBlank(s.At(r))) ++r;
    if (s.At(r) == '\xC2' && s.At(r + 1) == '\xB0') {
        *degree = true;
        end = r += 2;
        while (IsBlank(s.At(r))) ++r;
    }
    const char h = s.At(r);
    if ((h == 'N' || h == 'S' || h == 'E' || h == 'W') && !IsAlpha(s.At(r + 1))) {
        *hemisphere = h;
        end = r + 1;
    }
    return end;
}

// `lon:`, `"longitude":`, `lng =` in front of the second number: part of how a JSON object or a form writes a pair.
std::size_t SkipLongitudeLabel(const Scanner& s, std::size_t p, bool* labelled) {
    std::size_t r = p;
    if (s.At(r) == '"' || s.At(r) == '\'') ++r;
    std::size_t len = 0;
    for (const char* label : {"longitude", "long", "lng", "lon"}) {
        std::size_t k = 0;
        while (label[k] && ToLower(s.At(r + k)) == label[k]) ++k;
        if (!label[k] && !IsAlpha(s.At(r + k))) { len = k; break; }
    }
    if (!len) return p;
    r += len;
    if (s.At(r) == '"' || s.At(r) == '\'') ++r;
    while (IsBlank(s.At(r))) ++r;
    if (s.At(r) != ':' && s.At(r) != '=') return p;
    ++r;
    while (IsBlank(s.At(r))) ++r;
    *labelled = true;
    return r;
}

std::size_t MatchGps(Scanner& s, std::size_t i) {
    if (i > 0 && s.t[i - 1] == '.') return 0;
    // a sign belongs to the number unless it joins it to a word or digit before ("x-34.05", "2024-34.0123")
    std::size_t start = i;
    if (i > 0 && (s.t[i - 1] == '-' || s.t[i - 1] == '+') && (i < 2 || !IsAlnum(s.t[i - 2]))) start = i - 1;
    std::size_t lat_end = 0;
    double lat = 0;
    if (!ReadDecimal(s, start, &lat_end, &lat) || lat > 90 || lat < -90) return 0;
    bool degree = false;
    char lat_hemisphere = 0;
    std::size_t q = ReadMarks(s, lat_end, &degree, &lat_hemisphere);
    if (lat_hemisphere == 'E' || lat_hemisphere == 'W') return 0;
    while (IsBlank(s.At(q))) ++q;
    const bool comma = s.At(q) == ',' || s.At(q) == ';';
    if (comma) ++q;
    if (!comma && !lat_hemisphere) return 0;   // "34.05 N 118.24 W" has no comma; a bare "34.0399 118.2524" is two numbers
    while (IsBlank(s.At(q))) ++q;
    bool labelled = false;
    q = SkipLongitudeLabel(s, q, &labelled);
    std::size_t lon_end = 0;
    double lon = 0;
    if (!ReadDecimal(s, q, &lon_end, &lon) || lon > 180 || lon < -180) return 0;
    char lon_hemisphere = 0;
    const std::size_t end = ReadMarks(s, lon_end, &degree, &lon_hemisphere);
    if (lon_hemisphere == 'N' || lon_hemisphere == 'S') return 0;
    if (IsAlnum(s.At(end)) || (s.At(end) == '.' && IsDigit(s.At(end + 1)))) return 0;
    const bool marked = degree || lat_hemisphere || lon_hemisphere;
    if (!marked && !labelled && !Gated(s, start, Type::kGpsCoordinate, kWordsGps)) return 0;
    s.Add(start, end - start, Type::kGpsCoordinate, marked || labelled ? Confidence::kStrong : Confidence::kMedium);
    return end;
}

}  // namespace

char VinCheckChar(std::string_view vin) {
    static const char kLetters[] = "ABCDEFGHJKLMNPRSTUVWXYZ";
    static const int kLetterValues[] = {1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 7, 9, 2, 3, 4, 5, 6, 7, 8, 9};
    static const int kWeights[] = {8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2};
    if (vin.size() != 17) return 0;
    int sum = 0;
    for (std::size_t k = 0; k < 17; ++k) {
        int value = -1;
        if (IsDigit(vin[k])) value = Digit(vin[k]);
        else for (std::size_t j = 0; j + 1 < sizeof(kLetters); ++j) if (kLetters[j] == vin[k]) value = kLetterValues[j];
        if (value < 0) return 0;
        sum += value * kWeights[k];
    }
    const int check = sum % 11;
    return check == 10 ? 'X' : static_cast<char>('0' + check);
}

std::size_t MatchDevices(Scanner& s, std::size_t i) {
    std::size_t adv = 0;
    const auto take = [&](std::size_t e) { adv = std::max(adv, e); };
    const char c = s.t[i];
    if (IsDigit(c)) {
        if (s.On(Type::kImei)) take(MatchImei(s, i));
        if (s.On(Type::kGpsCoordinate)) take(MatchGps(s, i));
    }
    if (s.On(Type::kVin) && (IsDigit(c) || IsUpper(c))) take(MatchVin(s, i));
    return adv;
}

}  // namespace curblane::pii::detail
