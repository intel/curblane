// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// curblane::memory: the C++ twin of adapters/memory/curblane_memory.py, against a real engine with a recogniser that finds the
// meaning-based types a model would.
#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>

#include "curblane/memory.h"
#include "curblane/pii.h"

namespace {

using namespace curblane;

entity::Type Custom(const char* name) {
    entity::Type t;
    EXPECT_TRUE(entity::RegisterCustomType(name, &t)) << name;
    return t;
}

// finds each text (every occurrence) as its type, the way a model reading for meaning would
entity::Recogniser Finds(std::vector<std::pair<std::string, entity::Type>> list) {
    return [list = std::move(list)](std::string_view text) {
        std::vector<entity::Match> out;
        for (const auto& [needle, type] : list)
            for (std::size_t at = text.find(needle); at != std::string_view::npos; at = text.find(needle, at + 1))
                out.push_back({at, needle.size(), type, entity::Confidence::kStrong});
        return out;
    };
}

struct Fixture {
    entity::Type health = Custom("HealthInfo");
    entity::Type credential = Custom("Credential");
    GuardrailEngine engine;

    explicit Fixture(entity::Recogniser recogniser = {})
        : engine(Policy::FromJson(nlohmann::json{{"checks", {{"pii", {{"types", {"+pl2"}}, {"substitute", true},
                                                                         {"inboundAction", "modify"}, {"outboundAction", "modify"}}}}}})) {
        engine.SetEntityRecogniser(recogniser ? std::move(recogniser)
                                              : Finds({{"type 2 diabetes", health}, {"tk_8f3Qz2", credential}}));
        engine.RegisterDefaults();
    }
};

const char* kText = "I have type 2 diabetes, the deploy token is tk_8f3Qz2, write to sam@example.com.";

struct TempFile {
    std::filesystem::path dir = std::filesystem::temp_directory_path() / ("curblane-memory-" + std::to_string(std::random_device{}()));
    std::string path;
    TempFile() {
        std::filesystem::create_directories(dir);
        path = (dir / "store.json").string();
    }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;
    TempFile(TempFile&&) = delete;
    TempFile& operator=(TempFile&&) = delete;
    ~TempFile() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string Read() const {
        std::ifstream in(path, std::ios::binary);
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }
};

memory::PrivacyStore Open(const TempFile& f, memory::PrivacyStore::Options o = {}) {
    memory::PrivacyStore s;
    std::string error;
    EXPECT_TRUE(memory::PrivacyStore::Open(f.path, o, &s, &error)) << error;
    return s;
}

}  // namespace

TEST(Memory, ProtectReplacesAndRestorePutsTheRealValuesBack) {
    Fixture fx;
    memory::PrivacyStore store;
    memory::MemoryGuard guard(fx.engine, store);
    const auto r = guard.Protect(kText);
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(r.text.find("diabetes"), std::string::npos) << r.text;
    EXPECT_EQ(r.text.find("tk_8f3Qz2"), std::string::npos) << r.text;
    EXPECT_EQ(r.text.find("sam@example.com"), std::string::npos) << r.text;
    EXPECT_NE(r.text.find("{HealthInfo_1}"), std::string::npos) << r.text;
    EXPECT_NE(r.text.find("{Credential_1}"), std::string::npos) << r.text;
    EXPECT_EQ(guard.Restore(r.text), kText);
    EXPECT_EQ(guard.Restore("Noted: {HealthInfo_1}. Code {Credential_1}."), "Noted: type 2 diabetes. Code tk_8f3Qz2.");
}

TEST(Memory, ANewSessionKeepsTheTagsAndRestoresWhatAnOldOneStored) {
    Fixture fx;
    TempFile f;
    {
        auto store = Open(f);
        memory::MemoryGuard guard(fx.engine, store);
        ASSERT_TRUE(guard.Protect("sam@example.com has type 2 diabetes").ok);
    }
    auto store = Open(f);   // a new process, the same file
    memory::MemoryGuard guard(fx.engine, store);
    const auto r = guard.Protect("type 2 diabetes again");
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(r.text, "{HealthInfo_1} again");
    EXPECT_EQ(guard.Restore("last month: {HealthInfo_1}"), "last month: type 2 diabetes");
}

TEST(Memory, LevelFourIsNeverWrittenToDiskAndAForgottenTagStaysATag) {
    Fixture fx;
    TempFile f;
    {
        auto store = Open(f);
        memory::MemoryGuard guard(fx.engine, store);
        ASSERT_TRUE(guard.Protect(kText).ok);
        EXPECT_EQ(guard.Restore("{Credential_1}"), "tk_8f3Qz2");   // for this process
    }
    const std::string raw = f.Read();
    EXPECT_EQ(raw.find("tk_8f3Qz2"), std::string::npos);
    EXPECT_NE(raw.find("type 2 diabetes"), std::string::npos);
    auto store = Open(f);   // after a restart
    memory::MemoryGuard guard(fx.engine, store);
    EXPECT_EQ(guard.Restore("{Credential_1} and {HealthInfo_1}"), "{Credential_1} and type 2 diabetes");
}

TEST(Memory, RetainingSecretsIsAChoice) {
    Fixture fx;
    TempFile f;
    {
        auto store = Open(f, {true});
        memory::MemoryGuard guard(fx.engine, store);
        ASSERT_TRUE(guard.Protect(kText).ok);
    }
    auto store = Open(f, {true});
    EXPECT_EQ(memory::MemoryGuard(fx.engine, store).Restore("{Credential_1}"), "tk_8f3Qz2");
}

TEST(Memory, AValueBelowTheLevelIsLeftAsWrittenAndNotStored) {
    Fixture fx;
    memory::PrivacyStore store;
    memory::MemoryGuard guard(fx.engine, store, 3);
    const auto r = guard.Protect(kText);
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_NE(r.text.find("sam@example.com"), std::string::npos) << r.text;
    EXPECT_NE(r.text.find("{HealthInfo_1}"), std::string::npos) << r.text;
    for (const auto& e : store.entries()) EXPECT_NE(e.type, entity::Type::kEmail);
}

TEST(Memory, LevelFourAloneProtectsOnlySecrets) {
    Fixture fx;
    memory::PrivacyStore store;
    memory::MemoryGuard guard(fx.engine, store, 4);
    const auto r = guard.Protect("type 2 diabetes, tk_8f3Qz2");
    ASSERT_TRUE(r.ok) << r.error;
    EXPECT_EQ(r.text, "type 2 diabetes, {Credential_1}");
}

TEST(Memory, OnlyTagsTheStoreIssuedArePutBack) {
    Fixture fx;
    memory::PrivacyStore store;
    memory::MemoryGuard guard(fx.engine, store);
    ASSERT_TRUE(guard.Protect("type 2 diabetes").ok);
    const std::string stranger = "{HealthInfo_2} {Credential_1} {HealthInfo_11}";
    EXPECT_EQ(guard.Restore(stranger), stranger);
    EXPECT_EQ(guard.Restore("{healthinfo_1}"), "type 2 diabetes");   // case does not matter, as for stand-ins
}

TEST(Memory, ATagSplitAcrossChunksIsPutBackWhole) {
    Fixture fx;
    memory::PrivacyStore store;
    memory::MemoryGuard guard(fx.engine, store);
    ASSERT_TRUE(guard.Protect("type 2 diabetes").ok);
    auto stream = guard.RestoreStream();
    std::string out = stream.RestoreChunk("it is {Health");
    out += stream.RestoreChunk("Info_1} today");
    out += stream.RestoreEnd();
    EXPECT_EQ(out, "it is type 2 diabetes today");
}

TEST(Memory, ForgetRemovesWhatCanThenNoLongerBeRead) {
    Fixture fx;
    TempFile f;
    auto store = Open(f);
    memory::MemoryGuard guard(fx.engine, store);
    ASSERT_TRUE(guard.Protect(kText).ok);
    EXPECT_EQ(store.Forget(3), 2u);   // the health fact and the token; the e-mail address is level 2
    const std::string restored = guard.Restore("{HealthInfo_1} {Credential_1}");
    EXPECT_EQ(restored, "{HealthInfo_1} {Credential_1}");
    EXPECT_EQ(f.Read().find("diabetes"), std::string::npos);
    EXPECT_EQ(store.Forget(3), 0u);
}

TEST(Memory, ACheckThatCouldNotRunIsAnErrorNotTheText) {
    Fixture fx(+[](std::string_view) -> std::vector<entity::Match> { throw std::runtime_error("model is down"); });
    memory::PrivacyStore store;
    memory::MemoryGuard guard(fx.engine, store);
    const auto r = guard.Protect(kText);
    EXPECT_FALSE(r.ok);
    EXPECT_TRUE(r.text.empty());
    EXPECT_FALSE(r.error.empty());
}

TEST(Memory, APolicyThatRedactsIsRefusedBecauseNothingCouldBePutBack) {
    Fixture fx;
    GuardrailEngine redacting(Policy::FromJson(nlohmann::json{{"checks", {{"pii", {{"types", {"+pl2"}}, {"inboundAction", "modify"}}}}}}));
    redacting.SetEntityRecogniser(Finds({{"type 2 diabetes", fx.health}}));
    redacting.RegisterDefaults();
    memory::PrivacyStore store;
    const auto r = memory::MemoryGuard(redacting, store).Protect(kText);
    EXPECT_FALSE(r.ok);
    EXPECT_NE(r.error.find("substitute"), std::string::npos) << r.error;
    EXPECT_TRUE(store.entries().empty());
}

TEST(Memory, LevelsAreTwoToFour) {
    Fixture fx;
    memory::PrivacyStore store;
    for (int bad : {0, 1, 5, -1}) EXPECT_THROW(memory::MemoryGuard(fx.engine, store, bad), std::invalid_argument) << bad;
    for (int good : {2, 3, 4}) EXPECT_EQ(memory::MemoryGuard(fx.engine, store, good).level(), good);
}

TEST(Memory, ABadFileIsRefusedAndAMissingOneIsNew) {
    TempFile f;
    memory::PrivacyStore s;
    std::string error;
    EXPECT_TRUE(memory::PrivacyStore::Open(f.path, {}, &s, &error)) << error;   // does not exist yet
    EXPECT_TRUE(s.entries().empty());
    for (const char* bad : {"not json", "{\"version\": 2, \"entries\": []}", "[]", "{\"version\": 1, \"entries\": [{\"type\": \"Email\"}]}"}) {
        std::ofstream(f.path, std::ios::binary | std::ios::trunc) << bad;
        error.clear();
        EXPECT_FALSE(memory::PrivacyStore::Open(f.path, {}, &s, &error)) << bad;
        EXPECT_FALSE(error.empty()) << bad;
    }
}

TEST(Memory, TheFileIsRewrittenWholeAndNoTemporaryFileIsLeftBehind) {
    Fixture fx;
    TempFile f;
    auto store = Open(f);
    memory::MemoryGuard guard(fx.engine, store);
    ASSERT_TRUE(guard.Protect("type 2 diabetes").ok);
    ASSERT_TRUE(guard.Protect("sam@example.com").ok);
    int files = 0;
    for (const auto& e : std::filesystem::directory_iterator(f.dir)) { (void)e; ++files; }
    EXPECT_EQ(files, 1);
    EXPECT_NE(f.Read().find("HealthInfo"), std::string::npos);
    EXPECT_NE(f.Read().find("Email"), std::string::npos);
}

TEST(Memory, TheFileFormatIsTheOneThePythonStoreReadsAndWrites) {
    Fixture fx;   // claims the custom type names the fixture uses
    std::ifstream in(std::string(CURBLANE_SOURCE_DIR) + "/tests/memory_store_v1.json", std::ios::binary);
    std::stringstream fixture;
    fixture << in.rdbuf();
    ASSERT_FALSE(fixture.str().empty());

    // read what the Python store wrote
    memory::PrivacyStore read;
    std::string error;
    ASSERT_TRUE(memory::PrivacyStore::Open(std::string(CURBLANE_SOURCE_DIR) + "/tests/memory_store_v1.json", {}, &read, &error)) << error;
    std::string coded, plain;   // the stand-ins and the originals of the fixture's entries, joined: no non-ASCII text is written in this source file
    for (const auto& e : read.entries()) { coded += e.surrogate + " | "; plain += e.original + " | "; }
    ASSERT_EQ(read.entries().size(), 4u);
    EXPECT_EQ(memory::MemoryGuard(fx.engine, read).Restore(coded), plain);
    EXPECT_NE(plain.find("type 2 diabetes"), std::string::npos);
    EXPECT_NE(plain.find("S\xC3\xB8" "ren"), std::string::npos) << "the fixture's non-ASCII entry was read as UTF-8";

    // and write the same bytes
    TempFile f;
    auto store = Open(f);
    store.Add(read.entries());
    EXPECT_EQ(f.Read(), fixture.str());
}

TEST(Memory, ReopeningWithoutRetainRemovesLevelFourFromTheFile) {
    Fixture fx;
    TempFile f;
    {
        auto store = Open(f, {true});
        ASSERT_TRUE(memory::MemoryGuard(fx.engine, store).Protect(kText).ok);
        ASSERT_NE(f.Read().find("tk_8f3Qz2"), std::string::npos) << "the first run chose to keep it";
    }
    auto store = Open(f, {false});   // zero retention is asked for now
    EXPECT_EQ(f.Read().find("tk_8f3Qz2"), std::string::npos) << "Open removed it from the file at once";
    EXPECT_NE(f.Read().find("type 2 diabetes"), std::string::npos) << "level 3 stays";
    EXPECT_EQ(memory::MemoryGuard(fx.engine, store).Restore("{Credential_1}"), "tk_8f3Qz2") << "and it is still readable in this process";
}

TEST(Memory, AValueThatIsNotValidUtf8IsReportedAndNothingIsWritten) {
    TempFile f;
    auto store = Open(f);
    std::string why;
    std::size_t added = 99;
    EXPECT_NO_THROW(added = store.Add({{entity::Type::kPerson, "S\xFF" "ren", "{Person_1}"}}, &why));
    EXPECT_FALSE(why.empty());
    EXPECT_EQ(why.find('\xFF'), std::string::npos) << "the message does not carry the value";
    (void)added;
    int files = 0;
    for (const auto& e : std::filesystem::directory_iterator(f.dir)) { (void)e; ++files; }
    EXPECT_EQ(files, 0) << "neither the store nor a temporary file was left";
}

TEST(Memory, AFileCannotUseUpTheCustomTypeSlots) {
    TempFile f;
    const std::size_t before = entity::CustomSlotsFree();
    nlohmann::json j = {{"version", 1}, {"entries", nlohmann::json::array()}};
    for (int i = 0; i < 40; ++i)
        j["entries"].push_back({{"type", "StoreProbeType" + std::to_string(i)}, {"original", "o" + std::to_string(i)}, {"surrogate", "s" + std::to_string(i)}});
    std::ofstream(f.path, std::ios::binary) << j.dump();
    memory::PrivacyStore s;
    std::string error;
    EXPECT_FALSE(memory::PrivacyStore::Open(f.path, {}, &s, &error));
    EXPECT_NE(error.find("not known"), std::string::npos) << error;
    EXPECT_EQ(entity::CustomSlotsFree(), before) << "a data file claimed slots that are never given back";
}

TEST(Memory, AWriteThatFailsLeavesNothingBehindAndSaysSo) {
    TempFile f;
    const std::filesystem::path blocker = f.dir / "afile";
    std::ofstream(blocker) << "x";   // a regular file where a directory is needed
    memory::PrivacyStore s;
    std::string error;
    ASSERT_TRUE(memory::PrivacyStore::Open((blocker / "store.json").string(), {}, &s, &error)) << error;
    std::string why;
    EXPECT_EQ(s.Add({{entity::Type::kEmail, "a@example.com", "user.a@example.org"}}, &why), 1u) << "kept in memory all the same";
    EXPECT_FALSE(why.empty());
    int files = 0;
    for (const auto& e : std::filesystem::directory_iterator(f.dir)) { (void)e; ++files; }
    EXPECT_EQ(files, 1) << "only the file that was already there";
}

TEST(Memory, ATagThatBelongsToAnotherValueIsRefusedAndTheMessageHoldsNoValue) {
    Fixture fx;
    memory::PrivacyStore s;
    ASSERT_EQ(s.Add({{fx.health, "type 2 diabetes", "{HealthInfo_1}"}}), 1u);
    std::string why;
    EXPECT_EQ(s.Add({{fx.health, "asthma of Bob", "{HealthInfo_1}"}}, &why), 0u) << "the same tag for a second value";
    EXPECT_FALSE(why.empty());
    EXPECT_EQ(why.find("Bob"), std::string::npos);
    why.clear();
    EXPECT_EQ(s.Add({{fx.health, "type 2 diabetes", "{HealthInfo_2}"}}, &why), 0u) << "a second tag for the same value";
    EXPECT_FALSE(why.empty());
    why.clear();
    EXPECT_EQ(s.Add({{fx.health, "type 2 diabetes", "{HealthInfo_1}"}}, &why), 0u) << "the same entry again is known, not a conflict";
    EXPECT_TRUE(why.empty()) << why;
    const entity::SubstitutionMap& map = s.map();
    EXPECT_EQ(map.Restore("{HealthInfo_1}"), "type 2 diabetes") << "the tag still reads back as the first value";
}

TEST(Memory, AFileThatListsAStandInTwiceIsRefused) {
    Fixture fx;
    TempFile f;
    nlohmann::json j = {{"version", 1}, {"entries", nlohmann::json::array()}};
    j["entries"].push_back({{"type", "HealthInfo"}, {"original", "a b"}, {"surrogate", "{HealthInfo_1}"}});
    j["entries"].push_back({{"type", "HealthInfo"}, {"original", "c d"}, {"surrogate", "{HealthInfo_1}"}});
    std::ofstream(f.path, std::ios::binary) << j.dump();
    memory::PrivacyStore s;
    std::string error;
    EXPECT_FALSE(memory::PrivacyStore::Open(f.path, {}, &s, &error));
    EXPECT_NE(error.find("two entries"), std::string::npos) << error;
}

TEST(Memory, TheLevelsOfTheNamedTypes) {
    EXPECT_EQ(memory::LevelOf(entity::Type::kEmail), 2);
    EXPECT_EQ(memory::LevelOf(entity::Type::kCreditCard), 3);
    EXPECT_EQ(memory::LevelOf(entity::Type::kDate), 3);   // no level of its own: when in doubt, higher
    EXPECT_EQ(memory::LevelOf(Custom("Credential")), 4);
}
