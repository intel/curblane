// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The HTTP entity recogniser: reading a service's reply (positions in code points), its cache, and a round trip against a mock
// service that is up, down, slow and wrong.
#include <gtest/gtest.h>

#include "test_features.h"

#include <httplib.h>

#include <atomic>
#include <thread>
#include <utility>

#include <nlohmann/json.hpp>

#include "curblane/guardrail_engine.h"
#include "curblane/models/entity_http.h"

using namespace curblane;
using namespace curblane::models;
using nlohmann::json;

namespace {

// A service on a free port that answers with whatever `handler` makes of the request.
class MockService {
public:
    explicit MockService(httplib::Server::Handler analyze, httplib::Server::Handler supported = nullptr) {
        server_.Post("/v1/entities/analyze", std::move(analyze));
        if (supported) server_.Get("/v1/entities/supported", std::move(supported));
        port_ = server_.bind_to_any_port("127.0.0.1");
        thread_ = std::thread([this] { server_.listen_after_bind(); });
        server_.wait_until_ready();
    }
    MockService(const MockService&) = delete;
    MockService& operator=(const MockService&) = delete;
    MockService(MockService&&) = delete;
    MockService& operator=(MockService&&) = delete;
    ~MockService() { server_.stop(); thread_.join(); }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }

private:
    httplib::Server server_;
    int port_ = 0;
    std::thread thread_;
};

// "Alex" in "Hi Alex" is code points 3..7; a reply in code points, as a Python service counts.
const char* kReply = R"({"entities": [{"type": "Person", "start": 3, "end": 7, "score": 0.93}], "model": "mock"})";

}  // namespace

TEST(EntityReply, PositionsAreCodePointsAndBecomeBytes) {
    // "Søren Jensen" has a two-byte ø: code points 0..12, bytes 0..13; the text before it shifts everything after
    const std::string text = "Hej, Søren Jensen og José García.";
    std::vector<entity::Match> m;
    ASSERT_TRUE(ParseEntityReply(
        R"({"entities": [{"type": "Person", "start": 5, "end": 17, "score": 0.9}, {"type": "Person", "start": 21, "end": 32, "score": 0.9}]})",
        text, 0.85, 0.6, &m));
    ASSERT_EQ(m.size(), 2u);
    EXPECT_EQ(text.substr(m[0].pos, m[0].len), "Søren Jensen");
    EXPECT_EQ(text.substr(m[1].pos, m[1].len), "José García");
}

TEST(EntityReply, ScoresBecomeConfidencesAndOddSpellingsAreAccepted) {
    std::vector<entity::Match> m;
    ASSERT_TRUE(ParseEntityReply(
        R"({"entities": [{"entity_type": "PERSON", "start": 0, "end": 2, "score": 0.95},
                         {"type": "GPE", "start": 3, "end": 5, "score": 0.7},
                         {"type": "STREET_ADDRESS", "start": 6, "end": 8, "score": 0.2},
                         {"type": "LOC", "start": 9, "end": 11}]})",
        "ab cd ef gh", 0.85, 0.6, &m));
    ASSERT_EQ(m.size(), 4u);
    EXPECT_EQ(m[0].type, entity::Type::kPerson);
    EXPECT_EQ(m[0].confidence, entity::Confidence::kStrong);
    EXPECT_EQ(m[1].type, entity::Type::kLocation);
    EXPECT_EQ(m[1].confidence, entity::Confidence::kMedium);
    EXPECT_EQ(m[2].type, entity::Type::kAddress);
    EXPECT_EQ(m[2].confidence, entity::Confidence::kWeak);
    EXPECT_EQ(m[3].confidence, entity::Confidence::kWeak);   // no score: not trusted
}

TEST(EntityReply, DatesAndLabelledIdentifiersAreAccepted) {
    std::vector<entity::Match> m;
    ASSERT_TRUE(ParseEntityReply(
        R"({"entities": [{"type": "DATE_TIME", "start": 0, "end": 2, "score": 0.9}, {"type": "Date", "start": 3, "end": 5, "score": 0.9},
                         {"type": "Identifier", "start": 6, "end": 8, "score": 0.9}]})",
        "ab cd ef gh", 0.85, 0.6, &m));
    ASSERT_EQ(m.size(), 3u);
    EXPECT_EQ(m[0].type, entity::Type::kDate);
    EXPECT_EQ(m[1].type, entity::Type::kDate);
    EXPECT_EQ(m[2].type, entity::Type::kIdentifier);
}

TEST(EntityReply, AnyTypeCurblaneHasIsAcceptedByItsName) {
    std::vector<entity::Match> m;
    ASSERT_TRUE(ParseEntityReply(
        R"({"entities": [{"type": "IBAN", "start": 0, "end": 2, "score": 0.9}, {"type": "creditcard", "start": 3, "end": 5, "score": 0.9},
                         {"entity_type": "SSN", "start": 6, "end": 8, "score": 0.5}, {"type": "NoSuchType", "start": 9, "end": 11}]})",
        "ab cd ef gh", 0.85, 0.6, &m));
    ASSERT_EQ(m.size(), 3u) << "the unknown name is skipped";
    EXPECT_EQ(m[0].type, entity::Type::kIban);
    EXPECT_EQ(m[1].type, entity::Type::kCreditCard);
    EXPECT_EQ(m[2].type, entity::Type::kSsn);
    EXPECT_EQ(m[2].confidence, entity::Confidence::kWeak);
}

TEST(EntityReply, ANameTheServerClaimedAtStartIsAcceptedAndOneItDidNotIsSkipped) {
    entity::Type claimed;
    ASSERT_TRUE(entity::RegisterCustomType("PresidioProbeId", &claimed));
    std::vector<entity::Match> m;
    ASSERT_TRUE(ParseEntityReply(
        R"({"entities": [{"type": "PresidioProbeId", "start": 0, "end": 2, "score": 0.9}, {"type": "PresidioNeverClaimed", "start": 3, "end": 5, "score": 0.9}]})",
        "ab cd ef gh", 0.85, 0.6, &m));
    ASSERT_EQ(m.size(), 1u);
    EXPECT_EQ(m[0].type, claimed);
}

TEST(EntityReply, OnlyWhatWasAskedForIsTaken) {
    std::vector<entity::Match> m;
    const std::vector<entity::Type> asked = {entity::Type::kPerson, entity::Type::kIban};
    ASSERT_TRUE(ParseEntityReply(
        R"({"entities": [{"type": "Person", "start": 0, "end": 2, "score": 0.9}, {"type": "IBAN", "start": 3, "end": 5, "score": 0.9},
                         {"type": "Email", "start": 6, "end": 8, "score": 0.9}, {"type": "ORG", "start": 9, "end": 11, "score": 0.9}]})",
        "ab cd ef gh", 0.85, 0.6, &m, &asked));
    ASSERT_EQ(m.size(), 2u) << "a service that answers with a type that was not asked for is not believed";
    EXPECT_EQ(m[0].type, entity::Type::kPerson);
    EXPECT_EQ(m[1].type, entity::Type::kIban);
}

TEST(EntityReply, WhatCannotBeTrustedIsSkippedAndWhatIsNotAReplyIsRefused) {
    std::vector<entity::Match> m;
    ASSERT_TRUE(ParseEntityReply(
        R"({"entities": [{"type": "Person", "start": -1, "end": 2}, {"type": "Person", "start": 3, "end": 3},
                         {"type": "Person", "start": 0, "end": 99}, {"type": "NoSuchType", "start": 0, "end": 2},
                         {"type": "Person", "start": "a", "end": 2}, "nonsense", {"type": "Person", "start": 0, "end": 2}]})",
        "ab cd", 0.85, 0.6, &m));
    ASSERT_EQ(m.size(), 1u) << "out of range, empty, another type, mistyped: all skipped";
    EXPECT_FALSE(ParseEntityReply("not json", "ab", 0.85, 0.6, &m));
    EXPECT_FALSE(ParseEntityReply(R"({"things": []})", "ab", 0.85, 0.6, &m));
    EXPECT_FALSE(ParseEntityReply(R"({"entities": "x"})", "ab", 0.85, 0.6, &m));
}

TEST(EntityReply, TheSupportedListIsRead) {
    std::vector<std::string> e, l;
    ASSERT_TRUE(ParseSupportedReply(R"({"entities": ["Person", "Location"], "languages": ["en", "da"]})", &e, &l));
    EXPECT_EQ(e, (std::vector<std::string>{"Person", "Location"}));
    EXPECT_EQ(l, (std::vector<std::string>{"en", "da"}));
    EXPECT_FALSE(ParseSupportedReply("{}", &e, &l));
}

TEST(EntityHttp, RoundTripSendsTheTextLanguageAndWantedEntities) {
    json seen;
    MockService svc([&](const httplib::Request& req, httplib::Response& res) {
        seen = json::parse(req.body);
        res.set_content(kReply, "application/json");
    });
    EntityHttpConfig cfg;
    cfg.base_url = svc.url();
    cfg.language = "da";
    cfg.score_threshold = 0.3;
    const auto make_recogniser = &MakeHttpRecogniser;
    const auto recognise = make_recogniser(cfg);
    cfg.language = "en";
    const auto found = recognise("Hi Alex");
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0].pos, 3u);
    EXPECT_EQ(found[0].len, 4u);
    EXPECT_EQ(found[0].type, entity::Type::kPerson);
    EXPECT_EQ(seen["text"], "Hi Alex");
    EXPECT_EQ(seen["language"], "da");
    EXPECT_EQ(seen["score_threshold"], 0.3);
    EXPECT_EQ(seen["entities"], json::array({"Person", "Address", "Location", "Date", "Identifier"}));
}

TEST(EntityHttp, SendsTheBearerTokenAndAsksWhatIsSupported) {
    std::string auth;
    MockService svc([&](const httplib::Request& req, httplib::Response& res) {
                        auth = req.get_header_value("Authorization");
                        res.set_content(kReply, "application/json");
                    },
                    [](const httplib::Request&, httplib::Response& res) {
                        res.set_content(R"({"entities": ["Person"], "languages": ["en"]})", "application/json");
                    });
    EntityHttpConfig cfg;
    cfg.base_url = svc.url();
    cfg.bearer_token = "s3cret";
    MakeHttpRecogniser(cfg)("Hi Alex");
    EXPECT_EQ(auth, "Bearer s3cret");
    std::vector<std::string> e, l;
    ASSERT_TRUE(QuerySupportedEntities(cfg, &e, &l));
    EXPECT_EQ(e, (std::vector<std::string>{"Person"}));
}

TEST(EntityHttp, AnOutageAnErrorAndGarbageAllThrow) {
    EntityHttpConfig down;
    down.base_url = "http://127.0.0.1:1";   // nothing listens
    down.timeout_ms = 500;
    EXPECT_THROW(MakeHttpRecogniser(down)("Hi Alex"), std::runtime_error);
    std::vector<std::string> e, l;
    EXPECT_FALSE(QuerySupportedEntities(down, &e, &l));

    MockService error([](const httplib::Request&, httplib::Response& res) { res.status = 503; });
    EntityHttpConfig c1;
    c1.base_url = error.url();
    EXPECT_THROW(MakeHttpRecogniser(std::move(c1))("Hi Alex"), std::runtime_error);

    MockService garbage([](const httplib::Request&, httplib::Response& res) { res.set_content("<html>", "text/html"); });
    EntityHttpConfig c2;
    c2.base_url = garbage.url();
    EXPECT_THROW(MakeHttpRecogniser(std::move(c2))("Hi Alex"), std::runtime_error);
}

TEST(EntityHttp, ASlowServiceTimesOutInsteadOfHangingTheRequest) {
    MockService slow([](const httplib::Request&, httplib::Response& res) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        res.set_content(kReply, "application/json");
    });
    EntityHttpConfig cfg;
    cfg.base_url = slow.url();
    cfg.timeout_ms = 300;
    EXPECT_THROW(MakeHttpRecogniser(std::move(cfg))("Hi Alex"), std::runtime_error);
}

TEST(EntityCache, AnswersARepeatedTextOnceAndNeverCachesAnOutage) {
    std::atomic<int> calls{0};
    std::atomic<bool> fail{true};
    entity::Recogniser inner = [&](std::string_view) -> std::vector<entity::Match> {
        ++calls;
        if (fail) throw std::runtime_error("down");
        return {entity::Match{3, 4, entity::Type::kPerson, entity::Confidence::kStrong}};
    };
    const auto cached = MakeCachingRecogniser(inner, 8);
    EXPECT_THROW(cached("Hi Alex"), std::runtime_error);
    EXPECT_THROW(cached("Hi Alex"), std::runtime_error);
    EXPECT_EQ(calls.load(), 2) << "an outage must not stick";
    fail = false;
    EXPECT_EQ(cached("Hi Alex").size(), 1u);
    EXPECT_EQ(cached("Hi Alex").size(), 1u);
    auto independent = cached("Hi Alex");
    independent.clear();
    EXPECT_EQ(cached("Hi Alex").size(), 1u);
    EXPECT_EQ(calls.load(), 3);
    EXPECT_EQ(cached("another text").size(), 1u);
    EXPECT_EQ(calls.load(), 4);
    EXPECT_TRUE(static_cast<bool>(MakeCachingRecogniser(std::move(inner), 0)));  // 0: no cache, the inner one back
}

TEST(EntityCache, IsBoundedByEntries) {
    std::atomic<int> calls{0};
    const auto cached = MakeCachingRecogniser(
        [&](std::string_view) { ++calls; return std::vector<entity::Match>{}; }, 2);
    cached("a"); cached("b"); cached("c");   // "a" is evicted
    EXPECT_EQ(calls.load(), 3);
    cached("c"); cached("b");
    EXPECT_EQ(calls.load(), 3);
    cached("a");
    EXPECT_EQ(calls.load(), 4);
}

TEST(EntityHttp, WorksThroughTheEngineAndAnOutageIsReported) {
    CURBLANE_REQUIRE(PII);
    MockService svc([](const httplib::Request& req, httplib::Response& res) {
        const std::string text = json::parse(req.body)["text"];
        const auto at = text.find("Alex Morgan");
        json entities = json::array();
        if (at != std::string::npos)
            entities.push_back({{"type", "Person"}, {"start", at}, {"end", at + 11}, {"score", 0.97}});
        res.set_content(json{{"entities", entities}}.dump(), "application/json");
    });
    EntityHttpConfig cfg;
    cfg.base_url = svc.url();
    const Policy p = Policy::FromJson(json{{"checks", {{"pii", {{"types", json::array({"+names"})}, {"outboundAction", "modify"}}}}}});
    GuardrailEngine e(p);
    e.SetEntityRecogniser(MakeCachingRecogniser(MakeHttpRecogniser(std::move(cfg))));
    e.RegisterDefaults();
    const Verdict v = e.Check(CheckContext::ForOutbound("Please ask Alex Morgan to call back."));
    EXPECT_EQ(v.action, Action::kModify);
    EXPECT_EQ(v.replacement, "Please ask {PERSON_1} to call back.");

    EntityHttpConfig down;
    down.base_url = "http://127.0.0.1:1";
    down.timeout_ms = 300;
    GuardrailEngine e2(p);
    e2.SetEntityRecogniser(MakeHttpRecogniser(std::move(down)));
    e2.RegisterDefaults();
    const Verdict w = e2.Check(CheckContext::ForOutbound("Please ask Alex Morgan to call back."));
    EXPECT_TRUE(w.failed);
    EXPECT_EQ(w.action, Action::kFlag);
}
