// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
#include "curblane/memory.h"

#include <algorithm>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <nlohmann/json.hpp>

#include "curblane/pii.h"

namespace curblane::memory {
namespace {

constexpr int kFileVersion = 1;

bool Fail(std::string* error, std::string why) {
    if (error) *error = std::move(why);
    return false;
}

bool SameType(const std::string& name, entity::Type t) { return name == entity::TypeName(t); }

// Removes the temporary file unless `Keep()` was called: a write that fails half way must not leave real values behind.
class TempFile {
public:
    explicit TempFile(std::filesystem::path path) : path_(std::move(path)) {}
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;
    ~TempFile() {
        if (!kept_) {
            std::error_code ec;
            std::filesystem::remove(path_, ec);
        }
    }
    void Keep() { kept_ = true; }
    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
    bool kept_ = false;
};

}  // namespace

int LevelOf(entity::Type type) {
    const int level = pii::PrivacyLevel(type);
    return level > 0 ? level : 3;
}

// --- the store ----------------------------------------------------------------------------------------------------

void PrivacyStore::Rebuild() {
    map_ = entity::SubstitutionMap();
    for (const auto& e : on_disk_) map_.Add(e);
    for (const auto& e : secrets_) map_.Add(e);
}

std::vector<entity::Substitution> PrivacyStore::entries() const {
    std::vector<entity::Substitution> out = on_disk_;
    out.insert(out.end(), secrets_.begin(), secrets_.end());
    return out;
}

bool PrivacyStore::Open(const std::string& path, Options options, PrivacyStore* out, std::string* error) {
    PrivacyStore store(options);
    store.path_ = path;
    std::error_code ec;
    const std::filesystem::path file(path);
    std::size_t moved_to_memory = 0;
    if (std::filesystem::exists(file, ec)) {
        std::ifstream in(file, std::ios::binary);
        if (!in) return Fail(error, "cannot read " + path);
        nlohmann::json j;
        try {
            j = nlohmann::json::parse(in);
        } catch (const std::exception& e) {
            return Fail(error, path + " is not a store: " + e.what());
        }
        in.close();   // Windows will not rename over a file that is still open, and the rewrite below may have to
        try {
            if (!j.is_object() || j.value("version", 0) != kFileVersion || !j.contains("entries") || !j["entries"].is_array())
                return Fail(error, path + " is not a store of version " + std::to_string(kFileVersion));
            entity::SubstitutionMap seen;   // a file that lists a value or a stand-in twice has been damaged
            for (const auto& e : j["entries"]) {
                const std::string type_name = e.at("type").get<std::string>();
                entity::Type type;
                // A type name is read from a file, which is data. It is never claimed here: claiming takes one of a process's custom type slots
                // for good, and a file must not be able to use them up. The host registers its types first.
                if (!entity::ParseType(type_name, &type))
                    return Fail(error, path + ": the type \"" + type_name + "\" is not known to this process (register it first: contextual::RegisterTypes() or entity::RegisterCustomType)");
                entity::Substitution entry{type, e.at("original").get<std::string>(), e.at("surrogate").get<std::string>()};
                if (!seen.Add(entry)) return Fail(error, path + " has an empty entry, or two entries for the same value or stand-in");
                store.on_disk_.push_back(std::move(entry));
            }
        } catch (const std::exception& e) {
            return Fail(error, path + " has a bad entry: " + e.what());
        }
        if (!options.retain_secrets) {
            // zero retention is asked for now, whatever an earlier run chose: level 4 entries are kept in memory only, and the file loses them
            const auto secrets = std::stable_partition(store.on_disk_.begin(), store.on_disk_.end(),
                                                       [](const entity::Substitution& e) { return LevelOf(e.type) < kSecretLevel; });
            moved_to_memory = static_cast<std::size_t>(store.on_disk_.end() - secrets);
            store.secrets_.assign(secrets, store.on_disk_.end());
            store.on_disk_.erase(secrets, store.on_disk_.end());
        }
        store.Rebuild();
        if (moved_to_memory > 0) {
            std::string why;
            if (!store.Save(&why)) return Fail(error, "cannot remove the level 4 entries from " + path + ": " + why);
        }
    }
    *out = std::move(store);
    return true;
}

std::size_t PrivacyStore::Add(const std::vector<entity::Substitution>& entries, std::string* error) {
    std::size_t added = 0;
    bool disk_changed = false;
    std::string problem;
    for (const auto& e : entries) {
        if (e.original.empty() || e.surrogate.empty()) continue;
        const entity::Substitution* by_value = map_.FindOriginal(e.type, e.original);
        const entity::Substitution* by_standin = map_.FindSurrogate(e.surrogate);
        if (by_value && by_value == by_standin) continue;   // the same entry, known already
        if (by_value || by_standin) {
            // The same stand-in for another value, or another stand-in for the same value. Two callers that checked against the same list can
            // do this. Taking either would make a tag read back as someone else's value, so the entry is refused, and the caller told.
            // The message holds no real value.
            if (problem.empty()) problem = "the stand-in or the value of an entry is already in the list under another one (" + e.surrogate + ")";
            continue;
        }
        if (!map_.Add(e)) continue;
        ++added;
        if (LevelOf(e.type) >= kSecretLevel && !options_.retain_secrets) {
            secrets_.push_back(e);
        } else {
            on_disk_.push_back(e);
            disk_changed = true;
        }
    }
    if (disk_changed && !path_.empty()) {
        std::string why;
        if (!Save(&why) && problem.empty()) problem = std::move(why);
    }
    if (error && !problem.empty()) *error = std::move(problem);
    return added;
}

std::size_t PrivacyStore::Forget(int min_level, std::string_view type_name, std::string* error) {
    const auto goes = [&](const entity::Substitution& e) {
        return LevelOf(e.type) >= min_level && (type_name.empty() || SameType(std::string(type_name), e.type));
    };
    const std::size_t before = on_disk_.size() + secrets_.size();
    on_disk_.erase(std::remove_if(on_disk_.begin(), on_disk_.end(), goes), on_disk_.end());
    secrets_.erase(std::remove_if(secrets_.begin(), secrets_.end(), goes), secrets_.end());
    const std::size_t gone = before - on_disk_.size() - secrets_.size();
    if (gone == 0) return 0;
    Rebuild();
    if (!path_.empty()) {
        std::string why;
        if (!Save(&why) && error) *error = std::move(why);
    }
    return gone;
}

bool PrivacyStore::Save(std::string* error) const {
    try {
        nlohmann::json j = {{"version", kFileVersion}, {"entries", nlohmann::json::array()}};
        for (const auto& e : on_disk_)
            j["entries"].push_back({{"type", entity::TypeName(e.type)}, {"level", LevelOf(e.type)}, {"original", e.original}, {"surrogate", e.surrogate}});
        const std::string text = j.dump(1) + "\n";   // throws on a value that is not valid UTF-8: caught below, nothing is written
        const std::filesystem::path file(path_);
        std::error_code ec;
        if (file.has_parent_path()) std::filesystem::create_directories(file.parent_path(), ec);
        TempFile tmp(file.string() + ".tmp");
        std::filesystem::remove(tmp.path(), ec);   // a leftover, or a link planted at this name, is removed and not written through
        {
            std::ofstream out(tmp.path(), std::ios::binary | std::ios::trunc);
            if (!out) return Fail(error, "cannot write " + tmp.path().string());
        }   // created empty first, so it can be made private before any value is written to it
#ifndef _WIN32
        std::filesystem::permissions(tmp.path(), std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                     std::filesystem::perm_options::replace, ec);
        if (ec) return Fail(error, "cannot make " + tmp.path().string() + " private: " + ec.message());
#endif
        {
            std::ofstream data(tmp.path(), std::ios::binary | std::ios::trunc);
            data << text;
            data.flush();
            if (!data) return Fail(error, "cannot write " + tmp.path().string());
        }
        std::filesystem::rename(tmp.path(), file, ec);
        if (ec) return Fail(error, "cannot replace " + path_ + ": " + ec.message());
        tmp.Keep();   // it is the store now
        return true;
    } catch (const std::exception& e) {
        return Fail(error, "cannot write " + path_ + ": " + e.what());
    }
}

// --- the guard ----------------------------------------------------------------------------------------------------

MemoryGuard::MemoryGuard(const GuardrailEngine& engine, PrivacyStore& store, int level, std::string model, std::string source)
    : engine_(&engine), store_(&store), level_(level), model_(std::move(model)), source_(std::move(source)) {
    if (level < 2 || level > 4) throw std::invalid_argument("level is 2, 3 or 4: level 1 is what the memory is for");
}

MemoryGuard::Result MemoryGuard::Protect(std::string_view text) {
    CheckContext ctx;
    ctx.checkpoint = Checkpoint::kInbound;
    ctx.segment_text = std::string(text);
    ctx.source = source_;
    ctx.trust = "untrusted";
    ctx.model = model_;
    // the store's map is read in place, not copied; the check is finished before the store changes
    ctx.substitution_map = std::shared_ptr<const entity::SubstitutionMap>(std::shared_ptr<void>(), &store_->map());

    Verdict verdict;
    try {
        verdict = engine_->Check(ctx);
    } catch (const std::exception& e) {
        return {false, {}, std::string("the check threw: ") + e.what()};
    }
    if (verdict.failed) return {false, {}, verdict.reason.empty() ? "the check was incomplete" : verdict.reason};
    if (verdict.action == Action::kBlock) return {false, {}, verdict.reason.empty() ? "blocked" : verdict.reason};
    if (verdict.action != Action::kModify) return {true, std::string(text), {}};

    if (verdict.substitutions.empty())   // the text changed and nothing can put it back: the policy redacts instead of substituting
        return {false, {}, "the policy changed the text but listed no substitutions: turn on `substitute` (config/privacy-levels.example.json)"};
    // a value below `level` was found, and the person said not to protect it at this level: leave it as written, and do not keep it
    std::vector<entity::Substitution> keep_as_written, to_store;
    for (const auto& e : verdict.substitutions) (LevelOf(e.type) < level_ ? keep_as_written : to_store).push_back(e);
    std::string replacement = std::move(verdict.replacement);
    if (!keep_as_written.empty()) replacement = entity::SubstitutionMap(keep_as_written).Restore(replacement);
    std::string why;
    try {
        store_->Add(to_store, &why);   // a refused entry or a file that could not be written is reported below
    } catch (const std::exception& e) {
        why = e.what();
    }
    if (!why.empty()) return {false, {}, "the list was not updated: " + why};
    return {true, std::move(replacement), {}};
}

}  // namespace curblane::memory
