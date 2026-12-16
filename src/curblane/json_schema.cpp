// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "json_schema.h"

#include <algorithm>
#include <cmath>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "safe_regex.h"

namespace curblane::detail {
namespace {

using nlohmann::json;

std::string Escape(const std::string& key) {   // RFC 6901
    std::string out;
    for (char c : key) {
        if (c == '~') out += "~0";
        else if (c == '/') out += "~1";
        else out.push_back(c);
    }
    return out;
}

std::string Unescape(const std::string& token) {
    std::string out;
    for (std::size_t i = 0; i < token.size(); ++i) {
        if (token[i] == '~' && i + 1 < token.size() && (token[i + 1] == '0' || token[i + 1] == '1')) {
            out.push_back(token[i + 1] == '0' ? '~' : '/');
            ++i;
        } else {
            out.push_back(token[i]);
        }
    }
    return out;
}

std::size_t CodePoints(const std::string& s) {
    std::size_t n = 0;
    for (unsigned char c : s) n += (c & 0xC0) != 0x80;
    return n;
}

bool IsInteger(const json& v) {
    if (v.is_number_integer()) return true;
    if (!v.is_number_float()) return false;
    const double d = v.get<double>();
    return std::isfinite(d) && std::floor(d) == d;
}

bool HasType(const json& v, const std::string& type) {
    if (type == "string") return v.is_string();
    if (type == "integer") return IsInteger(v);
    if (type == "number") return v.is_number();
    if (type == "boolean") return v.is_boolean();
    if (type == "object") return v.is_object();
    if (type == "array") return v.is_array();
    if (type == "null") return v.is_null();
    return false;   // an unknown type name matches nothing: a schema we cannot read is not a pass
}

class Validator {
public:
    Validator(const json& root, std::size_t max_errors) : root_(root), max_errors_(max_errors) {}

    std::vector<std::string> errors;

    // True once the step or depth budget ran out anywhere, including inside a trial match (anyOf, oneOf, not, if).
    // A trial match reads "false" as "did not match", which satisfies `not` and skips `then`, so the top level treats
    // an exhausted budget as a failed validation whatever Check returned.
    bool Exhausted() const { return exhausted_; }
    // True once a schema keyword was of the wrong type or a $ref did not resolve, anywhere, also inside a trial match.
    // The same reason: a trial match reads "false" as "did not match", which satisfies `not` and skips `then`.
    bool Unreadable() const { return unreadable_; }

    // Whether `v` fits `s`; reasons go to `out` when it is given (a trial match for anyOf/oneOf/not passes none).
    bool Check(const json& s, const json& v, const std::string& path, int depth, std::vector<std::string>* out) {
        if (exhausted_ || ++steps_ > kMaxSteps || depth > kMaxDepth) {
            exhausted_ = true;
            Add(out, path, "the schema or the value is too deep or too large to check");
            return false;
        }
        if (s.is_boolean()) {
            if (s.get<bool>()) return true;
            Add(out, path, "no value is allowed here");
            return false;
        }
        if (!s.is_object()) {
            unreadable_ = true;
            Add(out, path, "the schema here is not an object");
            return false;
        }
        bool ok = true;
        const auto fail = [&](const std::string& msg) {
            ok = false;
            Add(out, path, msg);
        };

        // A keyword of the wrong type used to be skipped, which let the value pass (`"enum": "delete"` allowed anything).
        // A schema we cannot read is a mismatch, as an unknown type name already is.
        const auto wants = [&](const char* key, bool (*fits)(const json&), const char* what) {
            // null is "absent": some producers write a nil map or list as null
            if (s.contains(key) && !s[key].is_null() && !fits(s[key])) {
                unreadable_ = true;
                fail(std::string("the schema's \"") + key + "\" is not " + what);
            }
        };
        const auto is_array = [](const json& x) { return x.is_array(); };
        const auto is_object = [](const json& x) { return x.is_object(); };
        const auto is_schema = [](const json& x) { return x.is_object() || x.is_boolean(); };
        const auto is_schema_or_list = [](const json& x) { return x.is_object() || x.is_boolean() || x.is_array(); };
        const auto is_bool = [](const json& x) { return x.is_boolean(); };
        const auto is_array_or_bool = [](const json& x) { return x.is_array() || x.is_boolean(); };
        wants("enum", is_array, "an array");
        wants("required", is_array_or_bool, "an array");   // draft 3 wrote `"required": true` on a property
        wants("properties", is_object, "an object");
        wants("patternProperties", is_object, "an object");
        wants("additionalProperties", is_schema, "a schema or a boolean");
        wants("items", is_schema_or_list, "a schema or an array");
        wants("allOf", is_array, "an array");
        wants("anyOf", is_array, "an array");
        wants("oneOf", is_array, "an array");
        wants("not", is_schema, "a schema");
        wants("if", is_schema, "a schema");
        wants("then", is_schema, "a schema");
        wants("else", is_schema, "a schema");
        wants("uniqueItems", is_bool, "a boolean");

        if (s.contains("$ref")) {
            const json* target = Resolve(s["$ref"]);
            if (!target) {
                unreadable_ = true;
                fail("$ref " + s["$ref"].dump(-1, ' ', false, json::error_handler_t::replace) + " does not resolve to a definition in this schema");
            }
            else if (!Check(*target, v, path, depth + 1, out)) ok = false;
        }

        if (s.contains("type")) {
            std::vector<std::string> types;
            if (s["type"].is_string()) types.push_back(s["type"].get<std::string>());
            else if (s["type"].is_array())
                for (const auto& t : s["type"]) if (t.is_string()) types.push_back(t.get<std::string>());
            bool any = false;
            for (const auto& t : types) any = any || HasType(v, t);
            if (!any) {
                std::string want;
                for (std::size_t i = 0; i < types.size(); ++i) want += (i ? " or " : "") + types[i];
                fail("expected " + (want.empty() ? std::string("a type the schema names") : want) + ", got " +
                     std::string(v.type_name()));
                return false;   // the keywords below would only repeat the mismatch
            }
        }
        if (s.contains("enum") && s["enum"].is_array()) {
            bool found = false;
            if (!Charge((s["enum"].size() >> 5) + 1) || !ChargeBytes(Weight(v))) return false;
            for (const auto& e : s["enum"]) found = found || e == v;
            if (!found) fail("not one of the allowed values");
        }
        if (s.contains("const") && !ChargeBytes(Weight(v))) return false;
        if (s.contains("const") && s["const"] != v) fail("must be " + s["const"].dump(-1, ' ', false, json::error_handler_t::replace));

        if (v.is_string()) {
            if ((s.contains("minLength") || s.contains("maxLength") || s.contains("pattern")) &&
                !ChargeBytes(v.get_ref<const std::string&>().size()))
                return false;
            const std::size_t n = CodePoints(v.get_ref<const std::string&>());
            if (s.contains("minLength") && s["minLength"].is_number() && static_cast<double>(n) < s["minLength"].get<double>())
                fail("shorter than " + s["minLength"].dump(-1, ' ', false, json::error_handler_t::replace) + " characters");
            if (s.contains("maxLength") && s["maxLength"].is_number() && static_cast<double>(n) > s["maxLength"].get<double>())
                fail("longer than " + s["maxLength"].dump(-1, ' ', false, json::error_handler_t::replace) + " characters");
            if (s.contains("pattern") && s["pattern"].is_string()) {
                const std::string& pat = s["pattern"].get_ref<const std::string&>();
                switch (MatchPattern(pat, v.get_ref<const std::string&>())) {
                    case PatternResult::kMatch: case PatternResult::kNotRun: break;
                    case PatternResult::kNoMatch: fail("does not match the pattern " + Quote(pat)); break;
                    case PatternResult::kCannotCheck: fail("cannot be checked against the pattern " + Quote(pat)); break;
                }
            }
        }

        if (v.is_number()) {
            const double d = v.get<double>();
            const auto num = [&s](const char* k, double* into) {
                if (!s.contains(k) || !s[k].is_number()) return false;
                *into = s[k].get<double>();
                return true;
            };
            double lim = 0;
            // draft 4 wrote exclusiveMinimum / exclusiveMaximum as a boolean beside minimum / maximum
            const bool excl_min_flag = s.contains("exclusiveMinimum") && s["exclusiveMinimum"].is_boolean() &&
                                       s["exclusiveMinimum"].get<bool>();
            const bool excl_max_flag = s.contains("exclusiveMaximum") && s["exclusiveMaximum"].is_boolean() &&
                                       s["exclusiveMaximum"].get<bool>();
            if (num("minimum", &lim) && (excl_min_flag ? d <= lim : d < lim)) fail("below the minimum " + s["minimum"].dump(-1, ' ', false, json::error_handler_t::replace));
            if (num("maximum", &lim) && (excl_max_flag ? d >= lim : d > lim)) fail("above the maximum " + s["maximum"].dump(-1, ' ', false, json::error_handler_t::replace));
            if (num("exclusiveMinimum", &lim) && d <= lim) fail("must be greater than " + s["exclusiveMinimum"].dump(-1, ' ', false, json::error_handler_t::replace));
            if (num("exclusiveMaximum", &lim) && d >= lim) fail("must be less than " + s["exclusiveMaximum"].dump(-1, ' ', false, json::error_handler_t::replace));
            if (num("multipleOf", &lim) && lim > 0) {
                const double q = d / lim;
                if (!std::isfinite(q) || std::fabs(q - std::round(q)) > 1e-9 * std::max(1.0, std::fabs(q)))
                    fail("not a multiple of " + s["multipleOf"].dump(-1, ' ', false, json::error_handler_t::replace));
            }
        }

        if (v.is_object()) {
            if (s.contains("required") && s["required"].is_array())
                for (const auto& r : s["required"])
                    if (r.is_string() && !v.contains(r.get<std::string>()))
                        fail("missing the required property \"" + r.get<std::string>() + "\"");
            const json* props = s.contains("properties") && s["properties"].is_object() ? &s["properties"] : nullptr;
            const json* pprops =
                s.contains("patternProperties") && s["patternProperties"].is_object() ? &s["patternProperties"] : nullptr;
            for (auto it = v.begin(); it != v.end(); ++it) {
                const std::string child = path + "/" + Escape(it.key());
                bool covered = false;
                if (props && props->contains(it.key())) {
                    covered = true;
                    if (!Check((*props)[it.key()], it.value(), child, depth + 1, out)) ok = false;
                }
                if (pprops) {
                    if (!Charge(pprops->size())) return false;
                    for (auto pp = pprops->begin(); pp != pprops->end(); ++pp) {
                        switch (MatchPattern(pp.key(), it.key())) {
                            case PatternResult::kMatch:
                                covered = true;
                                if (!Check(pp.value(), it.value(), child, depth + 1, out)) ok = false;
                                break;
                            case PatternResult::kNotRun:
                                covered = true;   // it may match: additionalProperties must not refuse it
                                break;
                            case PatternResult::kCannotCheck:
                                fail("the property name \"" + it.key() + "\" cannot be checked against the pattern " +
                                     Quote(pp.key()));
                                break;
                            case PatternResult::kNoMatch: break;
                        }
                    }
                }
                if (!covered && s.contains("additionalProperties")) {
                    const json& ap = s["additionalProperties"];
                    if (ap.is_boolean() && !ap.get<bool>()) fail("the property \"" + it.key() + "\" is not allowed");
                    else if (ap.is_object() && !Check(ap, it.value(), child, depth + 1, out)) ok = false;
                }
            }
            // dependentRequired / dependentSchemas (2019-09), and draft 4-7's `dependencies`, which holds either
            const auto depends = [&](const char* key) {
                if (!s.contains(key) || !s[key].is_object()) return;
                for (auto d = s[key].begin(); d != s[key].end(); ++d) {
                    if (!v.contains(d.key())) continue;
                    if (d.value().is_array()) {
                        for (const auto& r : d.value())
                            if (r.is_string() && !v.contains(r.get<std::string>()))
                                fail("\"" + d.key() + "\" requires the property \"" + r.get<std::string>() + "\"");
                    } else if ((d.value().is_object() || d.value().is_boolean()) &&
                               !Check(d.value(), v, path, depth + 1, out)) {
                        ok = false;
                    }
                }
            };
            depends("dependentRequired");
            depends("dependentSchemas");
            depends("dependencies");
            if (s.contains("minProperties") && s["minProperties"].is_number() && static_cast<double>(v.size()) < s["minProperties"].get<double>())
                fail("fewer than " + s["minProperties"].dump(-1, ' ', false, json::error_handler_t::replace) + " properties");
            if (s.contains("maxProperties") && s["maxProperties"].is_number() && static_cast<double>(v.size()) > s["maxProperties"].get<double>())
                fail("more than " + s["maxProperties"].dump(-1, ' ', false, json::error_handler_t::replace) + " properties");
        }

        if (v.is_array()) {
            // positional schemas: `prefixItems` (2020-12), or an array-valued `items` (draft 4 to 2019-09)
            // (every lookup below is guarded by contains(): operator[] on a const json with a missing key is undefined)
            const json* items = s.contains("items") ? &s["items"] : nullptr;
            const json* positional = s.contains("prefixItems") && s["prefixItems"].is_array() ? &s["prefixItems"]
                                     : items && items->is_array()                              ? items
                                                                                               : nullptr;
            const json* rest = items && !items->is_array()     ? items
                               : s.contains("additionalItems") ? &s["additionalItems"]
                                                               : nullptr;
            for (std::size_t i = 0; i < v.size(); ++i) {
                const json* item_schema = positional && i < positional->size() ? &(*positional)[i] : rest;
                if (item_schema && !Check(*item_schema, v[i], path + "/" + std::to_string(i), depth + 1, out)) ok = false;
            }
            if (s.contains("minItems") && s["minItems"].is_number() && static_cast<double>(v.size()) < s["minItems"].get<double>())
                fail("fewer than " + s["minItems"].dump(-1, ' ', false, json::error_handler_t::replace) + " items");
            if (s.contains("maxItems") && s["maxItems"].is_number() && static_cast<double>(v.size()) > s["maxItems"].get<double>())
                fail("more than " + s["maxItems"].dump(-1, ' ', false, json::error_handler_t::replace) + " items");
            if (s.contains("uniqueItems") && s["uniqueItems"].is_boolean() && s["uniqueItems"].get<bool>()) {
                if (!Charge(v.size())) return false;
                std::set<std::string> seen;
                for (const auto& e : v) {
                    std::string d = e.dump(-1, ' ', false, json::error_handler_t::replace);
                    if (!ChargeBytes(d.size())) return false;   // what is serialised is what costs
                    if (!seen.insert(std::move(d)).second) { fail("the items are not unique"); break; }
                }
            }
        }

        if (s.contains("allOf") && s["allOf"].is_array())
            for (const auto& sub : s["allOf"])
                if (!Check(sub, v, path, depth + 1, out)) ok = false;
        if (s.contains("anyOf") && s["anyOf"].is_array()) {
            bool any = false;
            for (const auto& sub : s["anyOf"]) {
                if (Check(sub, v, path, depth + 1, nullptr)) { any = true; break; }
            }
            if (!any) fail("matches none of the alternatives (anyOf)");
        }
        if (s.contains("oneOf") && s["oneOf"].is_array()) {
            std::size_t matches = 0;
            for (const auto& sub : s["oneOf"]) matches += Check(sub, v, path, depth + 1, nullptr) ? 1 : 0;
            if (matches != 1)
                fail(matches == 0 ? "matches none of the alternatives (oneOf)"
                                  : "matches " + std::to_string(matches) + " of the alternatives, exactly one is allowed (oneOf)");
        }
        if (s.contains("not") && Check(s["not"], v, path, depth + 1, nullptr)) fail("matches a schema it must not (not)");
        if (s.contains("if")) {   // a trial match picks the branch; only the branch's mismatches are reported
            const bool cond = Check(s["if"], v, path, depth + 1, nullptr);
            if (cond && s.contains("then") && !Check(s["then"], v, path, depth + 1, out)) ok = false;
            if (!cond && s.contains("else") && !Check(s["else"], v, path, depth + 1, out)) ok = false;
        }
        return ok;
    }

private:
    static constexpr std::size_t kMaxSteps = 200000;
    static constexpr int kMaxDepth = 64;
    const json& root_;
    std::size_t max_errors_;
    std::size_t steps_ = 0;
    bool exhausted_ = false;
    bool unreadable_ = false;
    static constexpr std::size_t kMaxBytes = 64u << 20;   // bytes of the value compared, matched or serialised
    std::size_t bytes_ = 0;

    // The bytes a keyword reads or writes while it checks a value: a string's length, and for anything else a count of
    // its parts (stopped early, so measuring is cheap). False once the budget is spent.
    bool ChargeBytes(std::size_t n) {
        bytes_ = n > kMaxBytes - std::min(bytes_, kMaxBytes) ? kMaxBytes + 1 : bytes_ + n;
        if (bytes_ > kMaxBytes) exhausted_ = true;
        return !exhausted_;
    }
    static std::size_t Weight(const json& v) {
        if (v.is_string()) return v.get_ref<const std::string&>().size();
        if (!v.is_structured()) return 1;
        std::size_t n = 1;
        for (const auto& e : v) {
            n += Weight(e);
            if (n > 4096) break;
        }
        return n;
    }

    // The budget counts work, not only calls: a keyword that loops over the value or the schema charges what it loops
    // over. False once the budget is spent (and exhausted_ is set, see Exhausted()).
    bool Charge(std::size_t n) {
        steps_ = n > kMaxSteps - std::min(steps_, kMaxSteps) ? kMaxSteps + 1 : steps_ + n;
        if (steps_ > kMaxSteps) exhausted_ = true;
        return !exhausted_;
    }

    // `pattern` and `patternProperties`, through a matcher that cannot backtrack (safe_regex.h). A pattern that is not a
    // regular expression, or too large, or a text too long to check, cannot be checked: a mismatch, never a pass. A
    // pattern using syntax the matcher does not run (lookaround, backreferences, \b, \p) is not run.
    enum class PatternResult { kMatch, kNoMatch, kNotRun, kCannotCheck };
    std::map<std::string, std::unique_ptr<SafeRegex>> regex_;

    PatternResult MatchPattern(const std::string& pattern, const std::string& text) {
        auto& re = regex_[pattern];
        if (!re) re = std::make_unique<SafeRegex>(pattern);
        switch (re->status()) {
            case SafeRegex::Status::kUnsupported: return PatternResult::kNotRun;
            case SafeRegex::Status::kInvalid:
            case SafeRegex::Status::kTooLarge: return PatternResult::kCannotCheck;
            case SafeRegex::Status::kOk: break;
        }
        switch (re->Search(text)) {
            case SafeRegex::Result::kMatch: return PatternResult::kMatch;
            case SafeRegex::Result::kNoMatch: return PatternResult::kNoMatch;
            case SafeRegex::Result::kTooLong: return PatternResult::kCannotCheck;
        }
        return PatternResult::kCannotCheck;
    }

    static std::string Quote(const std::string& pattern) {
        std::string p = pattern.size() > 80 ? pattern.substr(0, 80) + "..." : pattern;
        return json(p).dump(-1, ' ', false, json::error_handler_t::replace);
    }

    void Add(std::vector<std::string>* out, const std::string& path, const std::string& msg) {
        if (out && out->size() < max_errors_) out->push_back((path.empty() ? std::string("/") : path) + ": " + msg);
    }

    // A local reference: "#", "#/$defs/x", "#/definitions/x", "#/properties/a/items" ...
    const json* Resolve(const json& ref) const {
        if (!ref.is_string()) return nullptr;
        const std::string r = ref.get<std::string>();
        if (r == "#") return &root_;
        if (r.rfind("#/", 0) != 0) return nullptr;   // remote references are not fetched
        const json* at = &root_;
        std::size_t start = 2;
        while (start <= r.size()) {
            const std::size_t slash = r.find('/', start);
            const std::string token = Unescape(r.substr(start, slash == std::string::npos ? std::string::npos : slash - start));
            if (at->is_object() && at->contains(token)) at = &(*at)[token];
            else if (at->is_array() && !token.empty() && token.size() <= 9 &&
                     token.find_first_not_of("0123456789") == std::string::npos &&
                     static_cast<std::size_t>(std::stoul(token)) < at->size())   // <= 9 digits: stoul cannot throw
                at = &(*at)[static_cast<std::size_t>(std::stoul(token))];
            else return nullptr;
            if (slash == std::string::npos) break;
            start = slash + 1;
        }
        return at;
    }
};

}  // namespace

std::vector<std::string> ValidateJsonSchema(const nlohmann::json& schema, const nlohmann::json& value,
                                            std::size_t max_errors) {
    Validator v(schema, max_errors == 0 ? 1 : max_errors);
    std::vector<std::string> out;
    const bool fits = v.Check(schema, value, "", 0, &out);
    if (v.Exhausted() && (fits || out.empty()))
        out.push_back("/: the schema or the value is too deep or too large to check");
    else if (v.Unreadable() && fits)
        out.push_back("/: the schema has a keyword of the wrong type or a reference that does not resolve");
    else if (!fits && out.empty()) out.push_back("/: does not fit the schema");
    return out;
}

}  // namespace curblane::detail
