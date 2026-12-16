// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "curblane/models/entity_http.h"

#include "common/httplib_include.h"

#include "common/json_limits.h"
#include "http_client.h"

#include <algorithm>
#include <list>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <unordered_map>
#include <utility>

#include <nlohmann/json.hpp>

namespace curblane::models {
namespace {

using json = nlohmann::json;

// The spellings NER services use for the entities curblane has. Past the seven of the protocol: any other type curblane has
// (IBAN, CreditCard, SSN, ...), and a name of the deployment's own that the server claimed at start (--ner-custom-entities).
bool EntityType(const std::string& name, entity::Type* out) {
    std::string up;
    for (char c : name) up.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    if (up == "PERSON" || up == "PER" || up == "PERSON_NAME" || up == "NAME") {
        *out = entity::Type::kPerson;
        return true;
    }
    if (up == "ADDRESS" || up == "STREET_ADDRESS" || up == "STREETADDRESS") {
        *out = entity::Type::kAddress;
        return true;
    }
    if (up == "LOCATION" || up == "LOC" || up == "GPE") {
        *out = entity::Type::kLocation;
        return true;
    }
    if (up == "ORGANIZATION" || up == "ORGANISATION" || up == "ORG") {
        *out = entity::Type::kOrganization;
        return true;
    }
    if (up == "NRP" || up == "NORP") {
        *out = entity::Type::kNrp;
        return true;
    }
    if (up == "DATE" || up == "DATE_TIME" || up == "DATETIME") {
        *out = entity::Type::kDate;
        return true;
    }
    if (up == "IDENTIFIER") {
        *out = entity::Type::kIdentifier;
        return true;
    }
    return entity::ParseType(name, out);
}


httplib::Headers HeadersFor(const EntityHttpConfig& cfg) {
    httplib::Headers h{{"Content-Type", "application/json"}};
    if (!cfg.bearer_token.empty()) h.emplace("Authorization", "Bearer " + cfg.bearer_token);
    return h;
}

// byte offset of every code point boundary: offsets[i] is where code point i starts, offsets[n] == text.size()
std::vector<std::size_t> CodePointOffsets(std::string_view text) {
    std::vector<std::size_t> offsets;
    offsets.reserve(text.size() + 1);
    for (std::size_t i = 0; i < text.size(); ++i)
        if ((static_cast<unsigned char>(text[i]) & 0xC0) != 0x80) offsets.push_back(i);
    offsets.push_back(text.size());
    return offsets;
}

}  // namespace

bool ParseEntityReply(const std::string& body, std::string_view text, double strong_at, double medium_at,
                      std::vector<entity::Match>* out, const std::vector<entity::Type>* asked_for) {
    const json j = common::ParseBounded(body, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("entities") || !j["entities"].is_array()) return false;
    const std::vector<std::size_t> offsets = CodePointOffsets(text);
    const std::size_t points = offsets.size() - 1;
    for (const json& e : j["entities"]) {
        if (!e.is_object()) continue;
        // `type` is ours; `entity_type` is what Presidio and many NER services call it
        const std::string name = e.contains("type") && e["type"].is_string() ? e["type"].get<std::string>()
            : e.contains("entity_type") && e["entity_type"].is_string()      ? e["entity_type"].get<std::string>()
                                                                             : std::string();
        entity::Type type;
        if (!EntityType(name, &type)) continue;
        // a service answers with what it was asked for: a type that was not asked for is not taken, however it is spelled
        if (asked_for && std::find(asked_for->begin(), asked_for->end(), type) == asked_for->end()) continue;
        if (!e.contains("start") || !e.contains("end") || !e["start"].is_number_integer() ||
            !e["end"].is_number_integer())
            continue;
        const long long start = e["start"].get<long long>(), end = e["end"].get<long long>();
        if (start < 0 || end <= start || static_cast<unsigned long long>(end) > points) continue;
        const double score = e.contains("score") && e["score"].is_number() ? e["score"].get<double>() : 0.5;
        entity::Match m;
        m.pos = offsets[static_cast<std::size_t>(start)];
        m.len = offsets[static_cast<std::size_t>(end)] - m.pos;
        m.type = type;
        m.confidence = score >= strong_at ? entity::Confidence::kStrong
            : score >= medium_at          ? entity::Confidence::kMedium
                                          : entity::Confidence::kWeak;
        out->push_back(m);
    }
    return true;
}

bool ParseSupportedReply(const std::string& body, std::vector<std::string>* entities,
                         std::vector<std::string>* languages) {
    const json j = common::ParseBounded(body, false);
    if (j.is_discarded() || !j.is_object() || !j.contains("entities") || !j["entities"].is_array()) return false;
    for (const json& e : j["entities"])
        if (e.is_string()) entities->push_back(e.get<std::string>());
    if (j.contains("languages") && j["languages"].is_array())
        for (const json& l : j["languages"])
            if (l.is_string()) languages->push_back(l.get<std::string>());
    return true;
}

entity::Recogniser MakeHttpRecogniser(EntityHttpConfig config) {
    std::vector<entity::Type> asked_for;
    for (const std::string& name : config.entities) {
        entity::Type t;
        if (EntityType(name, &t) && std::find(asked_for.begin(), asked_for.end(), t) == asked_for.end())
            asked_for.push_back(t);
    }
    auto shared_cfg = std::make_shared<const EntityHttpConfig>(std::move(config));
    return [shared_cfg = std::move(shared_cfg), asked_for = std::move(asked_for)](std::string_view text) {
        const auto& cfg = *shared_cfg;
        const auto [origin, base_path] = SplitBaseUrl(cfg.base_url);
        httplib::Client& cli = ClientFor(origin, cfg.timeout_ms);
        const json request = {{"text", std::string(text)},
                              {"language", cfg.language},
                              {"entities", cfg.entities},
                              {"score_threshold", cfg.score_threshold}};
        const auto res = cli.Post((base_path + "/v1/entities/analyze").c_str(), HeadersFor(cfg),
                                  request.dump(-1, ' ', false, json::error_handler_t::replace), "application/json");
        if (!res) throw std::runtime_error("entity service unreachable: " + httplib::to_string(res.error()));
        if (res->status < 200 || res->status >= 300)
            throw std::runtime_error("entity service answered HTTP " + std::to_string(res->status));
        std::vector<entity::Match> found;
        if (!ParseEntityReply(res->body, text, cfg.strong_at, cfg.medium_at, &found, &asked_for))
            throw std::runtime_error("entity service answered in a form not understood");
        return found;
    };
}

bool QuerySupportedEntities(const EntityHttpConfig& cfg, std::vector<std::string>* entities,
                            std::vector<std::string>* languages) {
    try {
        const auto [origin, base_path] = SplitBaseUrl(cfg.base_url);
        httplib::Client& cli = ClientFor(origin, cfg.timeout_ms);
        const auto res = cli.Get((base_path + "/v1/entities/supported").c_str(), HeadersFor(cfg));
        if (!res || res->status < 200 || res->status >= 300) return false;
        return ParseSupportedReply(res->body, entities, languages);
    } catch (...) {
        return false;
    }
}

entity::Recogniser MakeCachingRecogniser(entity::Recogniser inner, std::size_t max_entries, std::size_t max_bytes) {
    if (max_entries == 0 || !inner) return inner;
    struct Cache {
        std::mutex mu;
        std::list<std::pair<std::string, std::vector<entity::Match>>> lru;  // front = most recently used
        std::unordered_map<std::string_view, std::list<std::pair<std::string, std::vector<entity::Match>>>::iterator>
            index;
        std::size_t bytes = 0;
    };
    auto cache = std::make_shared<Cache>();
    return [inner = std::move(inner), cache = std::move(cache), max_entries,
            max_bytes](std::string_view text) -> std::vector<entity::Match> {
        const bool cacheable = text.size() <= max_bytes / 4;
        if (cacheable) {
            std::lock_guard<std::mutex> lock(cache->mu);
            const auto it = cache->index.find(text);
            if (it != cache->index.end()) {
                cache->lru.splice(cache->lru.begin(), cache->lru, it->second);
                return it->second->second;
            }
        }
        std::vector<entity::Match> result = inner(text);  // a throw is not cached: an outage must not stick
        if (!cacheable) return result;
        std::lock_guard<std::mutex> lock(cache->mu);
        if (cache->index.find(text) != cache->index.end()) return result;
        cache->lru.emplace_front(std::string(text), result);
        cache->index.emplace(std::string_view(cache->lru.front().first), cache->lru.begin());
        cache->bytes += text.size();
        while (cache->lru.size() > max_entries || cache->bytes > max_bytes) {
            auto& last = cache->lru.back();
            cache->index.erase(std::string_view(last.first));
            cache->bytes -= last.first.size();
            cache->lru.pop_back();
        }
        return result;
    };
}

}  // namespace curblane::models
