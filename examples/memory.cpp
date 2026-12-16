// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Keeping personal data out of an assistant's long-term memory, from C++: the meaning-based recogniser, the privacy levels, the memory
// guard and the restore. It is built and run by the tests, so the snippets in docs/integrations/adapters-and-the-library.md and
// docs/contextual-privacy.md are known to compile and to work. A real host replaces the stand-in model below with a call to its own
// local runtime and keeps the store file somewhere private.
#include <filesystem>
#include <iostream>
#include <random>
#include <string>

#include "curblane/contextual.h"
#include "curblane/guardrail_engine.h"
#include "curblane/memory.h"

using namespace curblane;

// A stand-in for a local model: it answers the way a real one would for this text. A real function sends `system` and `user`
// to a model that runs on this machine and returns its reply.
static std::string StandInModel(const std::string& /*system*/, const std::string& user) {
    std::string reply = "[";
    const auto add = [&](const char* fragment, const char* category) {
        if (user.find(fragment) == std::string::npos) return;
        if (reply.size() > 1) reply += ",";
        reply += std::string("{\"text\": \"") + fragment + "\", \"category\": \"" + category + "\"}";
    };
    add("type 2 diabetes", "health");
    add("tk_8f3Qz2", "credential");
    return reply + "]";
}

int main() {
    int failures = 0;
    const auto expect = [&](bool ok, const char* what) {
        std::cout << (ok ? "ok   " : "FAIL ") << what << "\n";
        if (!ok) ++failures;
    };

    // 1. Before the policy is parsed: claim the type names the recogniser uses, so the pack below includes them.
    contextual::RegisterTypes();

    // 2. A policy: levels 3 and 4 found, and tags that can be put back instead of placeholders.
    std::vector<std::string> problems;
    const std::optional<Policy> policy = Policy::Parse(R"({
        "checks": { "pii": { "types": ["+pl3"], "substitute": true, "inboundAction": "modify", "outboundAction": "modify" } }
    })", &problems);
    for (const std::string& p : problems) std::cerr << "policy: " << p << "\n";
    if (!policy) return 2;

    GuardrailEngine engine(*policy);
    engine.SetEntityRecogniser(contextual::MakeRecogniser(StandInModel));
    engine.RegisterDefaults();

    // 3. A store that keeps the list between sessions, and a guard that keeps what is level 3 and above out of the memory.
    // a name of its own: two runs at once (two configurations, two machines on a shared temp folder) must not share a store, or delete each other's
    const std::filesystem::path dir = std::filesystem::temp_directory_path() / ("curblane-memory-example-" + std::to_string(std::random_device{}()));
    std::filesystem::remove_all(dir);
    const std::string file = (dir / "memory-privacy.json").string();
    memory::PrivacyStore store;
    std::string error;
    expect(memory::PrivacyStore::Open(file, {}, &store, &error), "the store opens (a file that does not exist yet is a new one)");
    memory::MemoryGuard guard(engine, store, /*level=*/3);

    // 4. What the memory and the model are given.
    const std::string said = "My doctor says it is type 2 diabetes. The deploy token is tk_8f3Qz2. Write to sam@example.com.";
    const auto r = guard.Protect(said);
    expect(r.ok, "the text could be checked");
    expect(r.text.find("diabetes") == std::string::npos && r.text.find("tk_8f3Qz2") == std::string::npos, "neither the diagnosis nor the token is in it");
    expect(r.text.find("{HealthInfo_1}") != std::string::npos && r.text.find("{Credential_1}") != std::string::npos, "they are readable tags");
    expect(r.text.find("sam@example.com") != std::string::npos, "level 2 (an e-mail address) is left as written at level 3");

    // 5. What the person reads: the real values back, whole or as the answer streams in.
    expect(guard.Restore("You told me about {HealthInfo_1}.") == "You told me about type 2 diabetes.", "restore puts the diagnosis back");
    auto stream = guard.RestoreStream();
    std::string shown = stream.RestoreChunk("It is {Health");
    shown += stream.RestoreChunk("Info_1}.");
    shown += stream.RestoreEnd();
    expect(shown == "It is type 2 diabetes.", "a tag cut by a chunk is put back whole");

    // 6. A level 4 value is never written to disk, so after a restart its tag is only a tag.
    memory::PrivacyStore after_restart;
    expect(memory::PrivacyStore::Open(file, {}, &after_restart, &error), "the store opens again, as a new process would");
    const memory::MemoryGuard later(engine, after_restart, 3);
    expect(later.Restore("{HealthInfo_1}") == "type 2 diabetes", "the diagnosis is still there");
    expect(later.Restore("{Credential_1}") == "{Credential_1}", "the token is gone, as intended");

    std::filesystem::remove_all(dir);
    std::cout << (failures ? "memory example FAILED\n" : "memory example ok\n");
    return failures ? 1 : 0;
}
