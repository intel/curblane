// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Network identifiers: IPv4 and IPv6 addresses, and hardware (MAC) addresses.
//
// An IP address is personal data under the GDPR, and it is also in every log, so the rule is selective. An address from a range
// that identifies nobody (private, loopback, link-local, documentation, multicast) is found only with a word that says it is an
// address; a public one is a medium match; a MAC address, which has a distinctive shape, is strong. Version numbers
// (1.2.3.4 after "version" or "v"), clock times and the like are not addresses.
#include <algorithm>
#include <cstring>

#include "pii_internal.h"

namespace curblane::pii::detail {
namespace {

bool IsHex(char c) { return IsDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

const Keywords kWordsIp = {{"ip", "ip address", "ipaddress", "ipv4", "ipv6", "address", "addr", "inet", "ip adresse", "ip adress",
                            "direcci\xC3\xB3n ip", "adresse ip", "indirizzo ip", "ip\xE3\x82\xA2\xE3\x83\x89\xE3\x83\xAC\xE3\x82\xB9"},
                           {"is", "address", "number", "ist", "er", "es", "est", "\xC3\xA9"}};
const Keywords kWordsVersion = {{"version", "ver", "v", "release", "build", "rev", "revision"}, {"is", "number", "no"}};
const Keywords kWordsMac = {{"mac", "mac address", "macaddress", "hardware address", "ethernet", "hwaddr", "physical address"},
                            {"is", "address", "adresse", "ist"}};

// --- IPv4 -------------------------------------------------------------------------------------------------------------

// Reads a dotted quad at `i`. Returns the end or 0, and the four octets.
std::size_t ReadIpv4(const Scanner& s, std::size_t i, int octets[4]) {
    std::size_t p = i;
    for (int k = 0; k < 4; ++k) {
        std::size_t d = 0;
        int v = 0;
        while (d < 3 && IsDigit(s.At(p + d))) { v = v * 10 + Digit(s.At(p + d)); ++d; }
        if (d == 0 || (d > 1 && s.At(p) == '0') || v > 255) return 0;
        octets[k] = v;
        p += d;
        if (k < 3) {
            if (s.At(p) != '.') return 0;
            ++p;
        }
    }
    return p;
}

// A range that does not point at a person or a device that is theirs.
bool Ipv4NonIdentifying(const int o[4]) {
    if (o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224) return true;                // this network, private, loopback, multicast and above
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return true;                              // private
    if (o[0] == 192 && o[1] == 168) return true;                                           // private
    if (o[0] == 169 && o[1] == 254) return true;                                           // link-local
    if (o[0] == 100 && o[1] >= 64 && o[1] <= 127) return true;                             // carrier-grade NAT
    if (o[0] == 192 && o[1] == 0 && (o[2] == 2 || o[2] == 0)) return true;                 // documentation and protocol assignments
    if (o[0] == 198 && (o[1] == 18 || o[1] == 19)) return true;                            // benchmarking
    if (o[0] == 198 && o[1] == 51 && o[2] == 100) return true;                             // documentation
    if (o[0] == 203 && o[1] == 0 && o[2] == 113) return true;                              // documentation
    return false;
}

std::size_t MatchIpv4(Scanner& s, std::size_t i) {
    int o[4];
    const std::size_t end = ReadIpv4(s, i, o);
    if (!end) return 0;
    // not part of a longer dotted run (1.2.3.4.5, a version or an OID), and not preceded by one
    if (s.At(end) == '.' && IsDigit(s.At(end + 1))) return 0;
    if (i > 0 && s.t[i - 1] == '.' && i > 1 && IsDigit(s.t[i - 2])) return 0;
    if (s.At(end) == '/' && IsDigit(s.At(end + 1))) { /* a CIDR block: the address is still the address */ }
    if (!s.Isolated(i, end - i)) return 0;
    const bool word = (s.hint && *s.hint == Type::kIpAddress) || KeywordsBefore(s.t, i, kWordsIp);
    if (KeywordsBefore(s.t, i, kWordsVersion) && !word) return 0;
    // four single digits (2.0.0.1, 1.2.3.4) is a version far more often than an address; the well-known ones (8.8.8.8,
    // 1.1.1.1) are public resolvers, which name no one
    if (o[0] <= 9 && o[1] <= 9 && o[2] <= 9 && o[3] <= 9 && !word) return 0;
    if (Ipv4NonIdentifying(o) && !word) return 0;
    s.Add(i, end - i, Type::kIpAddress, word ? Confidence::kStrong : Confidence::kMedium);
    return end;
}

// --- IPv6 -------------------------------------------------------------------------------------------------------------

std::size_t MatchIpv6(Scanner& s, std::size_t i) {
    std::size_t e = i;
    int colons = 0;
    // An address is at most 39 characters; a longer run of hex digits and colons is not one. The bound keeps the work per start constant: a
    // megabyte of "3C:22:FB:" would otherwise be read to its end from every group in it.
    constexpr std::size_t kMaxIpv6 = 39;
    while (e - i <= kMaxIpv6 && (IsHex(s.At(e)) || (s.At(e) == ':' && (IsHex(s.At(e + 1)) || s.At(e + 1) == ':')))) { colons += s.At(e) == ':'; ++e; }
    if (colons < 2 || e - i > kMaxIpv6) return 0;
    // an embedded IPv4 tail (::ffff:1.2.3.4) is not handled: the address is cut before it and is then not isolated
    if (!s.Isolated(i, e - i) || s.At(e) == '.') return 0;
    const std::string_view a = s.t.substr(i, e - i);
    // groups
    int groups = 0, doubles = 0;
    std::size_t p = 0;
    while (p < a.size()) {
        if (a[p] == ':') {
            if (p + 1 < a.size() && a[p + 1] == ':') { ++doubles; p += 2; if (doubles > 1) return 0; continue; }
            ++p;
            continue;
        }
        std::size_t q = p;
        while (q < a.size() && IsHex(a[q])) ++q;
        const std::size_t len = q - p;
        if (len == 0 || len > 4) return 0;
        ++groups;
        p = q;
    }
    if (doubles == 0 ? groups != 8 : groups > 7) return 0;
    // the range: global unicast addresses (2000::/3) identify a host; the rest need a word
    int first = 0;
    for (std::size_t k = 0; k < a.size() && IsHex(a[k]); ++k) first = first * 16 + (IsDigit(a[k]) ? Digit(a[k]) : (ToLower(a[k]) - 'a' + 10));
    const bool global = first >= 0x2000 && first <= 0x3fff && !(first == 0x2001 && a.size() > 5 && ToLower(a[5]) == 'd' && a.compare(0, 8, "2001:db8") == 0);
    const bool word = (s.hint && *s.hint == Type::kIpAddress) || KeywordsBefore(s.t, i, kWordsIp);
    if (!global && !word) return 0;
    s.Add(i, e - i, Type::kIpAddress, word ? Confidence::kStrong : Confidence::kMedium);
    return e;
}

// --- MAC addresses ----------------------------------------------------------------------------------------------------

std::size_t MatchMac(Scanner& s, std::size_t i) {
    // six pairs with the same separator, or three groups of four with dots (the Cisco form)
    if (IsHex(s.At(i)) && IsHex(s.At(i + 1)) && (s.At(i + 2) == ':' || s.At(i + 2) == '-')) {
        const char sep = s.At(i + 2);
        std::size_t p = i;
        for (int k = 0; k < 6; ++k) {
            if (!IsHex(s.At(p)) || !IsHex(s.At(p + 1))) return 0;
            p += 2;
            if (k < 5) {
                if (s.At(p) != sep) return 0;
                ++p;
            }
        }
        if (!s.Isolated(i, p - i) || (s.At(p) == sep && IsHex(s.At(p + 1)))) return 0;
        // all zeros, all ones and the broadcast address name nobody
        bool zero = true, ones = true;
        for (std::size_t k = i; k < p; ++k) {
            if (s.t[k] == sep) continue;
            zero = zero && s.t[k] == '0';
            ones = ones && (s.t[k] == 'f' || s.t[k] == 'F');
        }
        if (zero || ones) return 0;
        s.Add(i, p - i, Type::kMacAddress, Confidence::kStrong);
        return p;
    }
    if (IsHex(s.At(i)) && IsHex(s.At(i + 3)) && s.At(i + 4) == '.') {
        std::size_t p = i;
        for (int k = 0; k < 3; ++k) {
            for (int j = 0; j < 4; ++j) if (!IsHex(s.At(p + static_cast<std::size_t>(j)))) return 0;
            p += 4;
            if (k < 2) {
                if (s.At(p) != '.') return 0;
                ++p;
            }
        }
        if (!s.Isolated(i, p - i)) return 0;
        const bool word = (s.hint && *s.hint == Type::kMacAddress) || KeywordsBefore(s.t, i, kWordsMac);
        // three groups of four hex digits is also how a version or a hash is sometimes cut: a word, or at least one letter
        bool letter = false;
        for (std::size_t k = i; k < p; ++k) letter = letter || IsAlpha(s.t[k]);
        if (!word && !letter) return 0;
        s.Add(i, p - i, Type::kMacAddress, word ? Confidence::kStrong : Confidence::kMedium);
        return p;
    }
    return 0;
}

}  // namespace

// A web address: a scheme (http, https, ftp, ftps) or "www.", a host with a dot and a top-level domain of letters, then whatever follows
// up to a space or a quote. Trailing punctuation and an unmatched closing bracket are not part of it.
std::size_t MatchUrl(Scanner& s, std::size_t i) {
    const std::size_t n = s.t.size();
    const auto starts = [&](const char* lit) {
        const std::size_t len = std::strlen(lit);
        if (i + len > n) return false;
        for (std::size_t k = 0; k < len; ++k) if (ToLower(s.t[i + k]) != lit[k]) return false;
        return true;
    };
    std::size_t p;
    if (starts("https://")) p = i + 8;
    else if (starts("http://")) p = i + 7;
    else if (starts("ftps://")) p = i + 7;
    else if (starts("ftp://")) p = i + 6;
    else if (starts("www.")) p = i;
    else return 0;
    // At most kMaxUrl bytes are looked at from any start, so a long run of characters with many "http://" in it costs a bounded amount per start.
    constexpr std::size_t kMaxUrl = 2048;
    std::size_t e = p;
    int opened[3] = {0, 0, 0}, closed[3] = {0, 0, 0};   // ( [ {
    while (e < n && e - p < kMaxUrl && static_cast<unsigned char>(s.t[e]) > 0x20 && static_cast<unsigned char>(s.t[e]) < 0x7f && s.t[e] != '"' &&
           s.t[e] != '\'' && s.t[e] != '<' && s.t[e] != '>' && s.t[e] != '`') {
        switch (s.t[e]) {
            case '(': ++opened[0]; break;
            case ')': ++closed[0]; break;
            case '[': ++opened[1]; break;
            case ']': ++closed[1]; break;
            case '{': ++opened[2]; break;
            case '}': ++closed[2]; break;
            default: break;
        }
        ++e;
    }
    while (e > p) {   // punctuation that ends a sentence, and a bracket that closes one opened outside (counted once, not again per step)
        const char c = s.t[e - 1];
        if (c == '.' || c == ',' || c == ';' || c == ':' || c == '!' || c == '?' || c == '*') { --e; continue; }
        const int k = c == ')' ? 0 : c == ']' ? 1 : c == '}' ? 2 : -1;
        if (k >= 0 && closed[k] > opened[k]) { --closed[k]; --e; continue; }
        break;
    }
    std::size_t h = p, he = p;
    while (he < e && s.t[he] != '/' && s.t[he] != '?' && s.t[he] != '#') ++he;
    for (std::size_t k = h; k < he; ++k) if (s.t[k] == '@') h = k + 1;   // user:password@host
    std::size_t colon = he;
    while (colon > h && IsDigit(s.t[colon - 1])) --colon;
    if (colon > h && colon < he && s.t[colon - 1] == ':') he = colon - 1;   // :port
    if (he <= h || he - h > 253) return 0;
    std::size_t label = 0, dots = 0, last_start = h;
    for (std::size_t k = h; k <= he; ++k) {
        if (k == he || s.t[k] == '.') {
            if (!label || s.t[last_start] == '-' || s.t[k - 1] == '-') return 0;
            if (k < he) { ++dots; last_start = k + 1; }
            label = 0;
        } else if (IsAlnum(s.t[k]) || s.t[k] == '-') {
            ++label;
        } else {
            return 0;
        }
    }
    if (!dots) return 0;
    for (std::size_t k = last_start; k < he; ++k) if (!IsAlpha(s.t[k])) return 0;   // the top-level domain is letters
    if (he - last_start < 2) return 0;
    // The address is valid, and the work to find out was bounded (kMaxUrl). One that goes on past the bound is redacted
    // to its end: the rest of the run is read once, here, and the scan resumes after it, so what is left in the text is
    // not the tail of a long address. (A start that does not give a valid address never gets here.)
    if (e - p >= kMaxUrl) {
        const auto url_char = [&](std::size_t k) {
            const unsigned char u = static_cast<unsigned char>(s.t[k]);
            return u > 0x20 && u < 0x7f && s.t[k] != '"' && s.t[k] != '\'' && s.t[k] != '<' && s.t[k] != '>' && s.t[k] != '`';
        };
        while (e < n && url_char(e)) ++e;
        while (e > p) {   // sentence punctuation at the end is not part of it
            const char c = s.t[e - 1];
            if (c == '.' || c == ',' || c == ';' || c == ':' || c == '!' || c == '?' || c == '*') { --e; continue; }
            break;
        }
    }
    s.Add(i, e - i, Type::kUrl, Confidence::kStrong);
    return e;
}

std::size_t MatchNetwork(Scanner& s, std::size_t i) {
    std::size_t adv = 0;
    if (s.On(Type::kMacAddress)) adv = std::max(adv, MatchMac(s, i));
    if (s.On(Type::kIpAddress)) {
        if (IsDigit(s.t[i])) adv = std::max(adv, MatchIpv4(s, i));
        adv = std::max(adv, MatchIpv6(s, i));
    }
    return adv;
}

}  // namespace curblane::pii::detail
