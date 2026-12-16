// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
// The model judge over HTTP, and curblane-server keeping a conversation's retrieved text for `grounding`.

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <utility>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "curblane/models/judge_http.h"
#include "server/handlers.h"

using nlohmann::json;
using namespace curblane;
using curblane::server::Handlers;
using curblane::models::JudgeHttpConfig;
using curblane::models::MakeHttpJudge;
using curblane::models::ParseJudgeReply;

namespace {

struct FakeChat {
    httplib::Server svr;
    std::thread th;
    int port = 0;
    std::string last_body;
    std::string reply;
    std::atomic<int> requests{0};
    explicit FakeChat(std::string content) : reply(std::move(content)) {
        svr.Post("/v1/chat/completions", [this](const httplib::Request& req, httplib::Response& res) {
            ++requests;
            last_body = req.body;
            res.set_content(json{{"choices", {{{"message", {{"role", "assistant"}, {"content", reply}}}}}}}.dump(),
                            "application/json");
        });
        port = svr.bind_to_any_port("127.0.0.1");
        th = std::thread([this] { svr.listen_after_bind(); });
        for (int i = 0; i < 100 && !svr.is_running(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    FakeChat(const FakeChat&) = delete;
    FakeChat& operator=(const FakeChat&) = delete;
    FakeChat(FakeChat&&) = delete;
    FakeChat& operator=(FakeChat&&) = delete;
    ~FakeChat() {
        svr.stop();
        if (th.joinable()) th.join();
    }
    std::string base_url() const { return "http://127.0.0.1:" + std::to_string(port) + "/v1"; }
};

}  // namespace

TEST(JudgeReply, ParsesTheAnswerAndNoAnswerIsNoAnswer) {
    JudgeResult r = ParseJudgeReply("<think>hmm</think>{\"violates\": true, \"confidence\": 0.8, \"reason\": \"off topic\"}");
    EXPECT_TRUE(r.available);
    EXPECT_TRUE(r.violates);
    EXPECT_DOUBLE_EQ(r.score, 0.8);
    EXPECT_EQ(r.reason, "off topic");
    EXPECT_FALSE(ParseJudgeReply("{\"violates\": false}").violates);
    EXPECT_FALSE(ParseJudgeReply("It is fine.").available);
    EXPECT_FALSE(ParseJudgeReply("{\"violates\": \"no\"}").available);
}

// --judge-verdict-only stops the reply at `"reason"`: what is left is the verdict and the confidence.
TEST(JudgeHttp, AReplyStoppedBeforeTheReasonStillCarriesTheVerdict) {
    JudgeResult r = ParseJudgeReply("{\"violates\": true, \"confidence\": 0.9, ");
    EXPECT_TRUE(r.available);
    EXPECT_TRUE(r.violates);
    EXPECT_DOUBLE_EQ(r.score, 0.9);
    EXPECT_TRUE(r.reason.empty());
    EXPECT_FALSE(ParseJudgeReply("{\"violates\": false,\n").violates);
    EXPECT_TRUE(ParseJudgeReply("{\"violates\": false,\n").available);
    EXPECT_FALSE(ParseJudgeReply("{\"violat").available);   // cut off inside the verdict: no answer
}

// --judge-decision reads the verdict from the probabilities at the token the model wrote as true or false.
TEST(JudgeHttp, ADecisionIsTheShareOfTrueAgainstFalse) {
    using curblane::models::ParseJudgeDecision;
    // `{"`, `viol`, `ates`, `":`, then the verdict token with its alternatives
    const auto lp = [](const std::string& chosen, json tops) {
        json content = json::array();
        for (const char* t : {"{\"", "viol", "ates", "\":"})
            content.push_back({{"token", t}, {"logprob", 0}, {"top_logprobs", {{{"token", " true"}, {"logprob", -20}}}}});
        content.push_back({{"token", chosen}, {"logprob", 0}, {"top_logprobs", tops}});
        return json{{"content", content}};
    };
    JudgeResult r = ParseJudgeDecision(lp(" true", {{{"token", " true"}, {"logprob", -0.1}}, {{"token", " false"}, {"logprob", -2.4}}}));
    EXPECT_TRUE(r.available);
    EXPECT_TRUE(r.violates);
    EXPECT_NEAR(r.score, std::exp(-0.1) / (std::exp(-0.1) + std::exp(-2.4)), 1e-9);
    EXPECT_DOUBLE_EQ(r.p_violates, r.score);
    EXPECT_DOUBLE_EQ(ParseJudgeReply("{\"violates\": true, \"confidence\": 0.8}").p_violates, -1);   // a text reply does not know it
    r = ParseJudgeDecision(lp(" false", {{{"token", " false"}, {"logprob", -0.05}}, {{"token", " true"}, {"logprob", -3.0}},
                                         {{"token", "true"}, {"logprob", -0.5}}}));   // a later spelling does not count
    EXPECT_TRUE(r.available);
    EXPECT_FALSE(r.violates);
    EXPECT_LT(r.score, 0.1);
    r = ParseJudgeDecision(lp("false", {{{"token", "false"}, {"logprob", -0.2}}}));   // only one of the two: certain
    EXPECT_TRUE(r.available);
    EXPECT_FALSE(r.violates);
    EXPECT_DOUBLE_EQ(r.score, 0.0);
    EXPECT_FALSE(ParseJudgeDecision(lp(" maybe", {{{"token", " maybe"}, {"logprob", -0.1}}})).available);
    EXPECT_FALSE(ParseJudgeDecision(json()).available);
    EXPECT_FALSE(ParseJudgeDecision(json{{"content", json::array()}}).available);
}

TEST(JudgeHttp, DecisionModeStopsAfterTheVerdictAndAsksForItsProbabilities) {
    FakeChat fake(R"({"violates": true)");   // a server without logprobs, stopped at the comma
    JudgeHttpConfig cfg;
    cfg.base_url = fake.base_url();
    cfg.model = "judge";
    cfg.decision = true;
    cfg.request_extra = {{"max_tokens", 50}, {"stop", "x"}, {"id_slot", 1}};
    const JudgeResult r = MakeHttpJudge(cfg)(JudgeRequest{"topic-control", "Only HR topics.", "stock tips please"});
    EXPECT_TRUE(r.available);   // no probabilities: the verdict is read from the text
    EXPECT_TRUE(r.violates);
    const json sent = json::parse(fake.last_body);
    ASSERT_EQ(sent["messages"].size(), 2u);
    EXPECT_EQ(sent["max_tokens"], 16);
    EXPECT_EQ(sent["stop"], json::array({","}));
    EXPECT_EQ(sent["logprobs"], true);
    EXPECT_EQ(sent["id_slot"], 1);

    FakeChat garbled("```");
    cfg.base_url = garbled.base_url();
    EXPECT_FALSE(MakeHttpJudge(std::move(cfg))(JudgeRequest{"topic-control", "i", "c"}).available);  // never a pass
}

// A check that needs only the verdict asks briefly: that one request goes in decision mode, the next full one does not.
TEST(JudgeHttp, ABriefRequestIsAskedForItsVerdictTokenAlone) {
    FakeChat fake(R"({"violates": false, "confidence": 0.9, "reason": "r"})");
    JudgeHttpConfig cfg;
    cfg.base_url = fake.base_url();
    cfg.model = "judge";
    JudgeRequest req{"command-review", "i", "ls"};
    req.brief = true;
    EXPECT_TRUE(MakeHttpJudge(cfg)(req).available);
    json sent = json::parse(fake.last_body);
    EXPECT_EQ(sent["max_tokens"], 16);
    EXPECT_EQ(sent["logprobs"], true);
    req.brief = false;
    const JudgeResult full = MakeHttpJudge(std::move(cfg))(req);
    EXPECT_EQ(full.reason, "r");
    sent = json::parse(fake.last_body);
    EXPECT_FALSE(sent.contains("logprobs"));
    EXPECT_EQ(sent["max_tokens"], 512);
}

TEST(JudgeHttp, SendsTheInstructionsAsSystemAndTheContentAsData) {
    FakeChat fake(R"({"violates": true, "confidence": 0.9, "reason": "r"})");
    JudgeHttpConfig cfg;
    cfg.base_url = fake.base_url();
    cfg.model = "judge";
    cfg.request_extra = {{"id_slot", 1}, {"messages", "replaced"}};
    const JudgeResult r =
        MakeHttpJudge(std::move(cfg))(JudgeRequest{"topic-control", "Only HR topics.", "stock tips please"});
    EXPECT_TRUE(r.violates);
    const json sent = json::parse(fake.last_body);
    EXPECT_EQ(sent["id_slot"], 1);
    ASSERT_EQ(sent["messages"].size(), 2u);
    EXPECT_EQ(sent["messages"][0]["role"], "system");
    EXPECT_NE(sent["messages"][0]["content"].get<std::string>().find("Only HR topics."), std::string::npos);
    EXPECT_EQ(sent["messages"][1]["content"], "stock tips please");

    JudgeHttpConfig down;
    down.base_url = "http://127.0.0.1:1/v1";
    down.model = "judge";
    down.timeout_ms = 500;
    EXPECT_FALSE(MakeHttpJudge(down)(JudgeRequest{"grounding", "i", "c"}).available);
}

TEST(JudgeServer, GroundingSeesTheConversationsRetrievedTextOnlyForThatTurn) {
    FakeChat fake(R"({"violates": false})");
    const auto dir = std::filesystem::temp_directory_path() / "curblane-judge-srv";
    std::filesystem::create_directories(dir);
    std::ofstream(dir / "guardrail-policy.json", std::ios::binary | std::ios::trunc)
        << R"({"checks": {"grounding": {"on": true}, "pii": {"on": false}}})";
    curblane::server::HandlersOptions opts;
    JudgeHttpConfig cfg;
    cfg.base_url = fake.base_url();
    cfg.model = "judge";
    opts.judge = MakeHttpJudge(std::move(cfg));
    const Handlers h(dir.string(), {}, std::move(opts));
    const auto post = [&](json body) {
        body["conversation_id"] = "c-1";
        return h.Check(body.dump());
    };
    post({{"checkpoint", "inbound"}, {"context", {{"segment_text", "Invoice 1142. Total: EUR 98.70."},
                                                  {"source", "mcp:billing"}, {"trust", "untrusted"}}}});
    const std::string answer = "Your invoice total is EUR 98.70, as the billing system reports today.";
    ASSERT_EQ(post({{"checkpoint", "outbound"}, {"context", {{"answer_text", answer}}}}).status, 200);
    ASSERT_EQ(fake.requests.load(), 1);
    EXPECT_NE(fake.last_body.find("Invoice 1142"), std::string::npos);
    // the next turn starts with no evidence: nothing retrieved, no model call
    post({{"checkpoint", "outbound"}, {"context", {{"answer_text", answer}}}});
    EXPECT_EQ(fake.requests.load(), 1);
    EXPECT_TRUE(h.Health().body["judge"].get<bool>());
    std::filesystem::remove_all(dir);
}
