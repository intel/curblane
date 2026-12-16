// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Personal data out of an assistant's long-term memory, and back for the person who reads (docs/contextual-privacy.md).
//
// An assistant that remembers keeps what it is told. This is the host's side of keeping real values out of it: the list of
// what was replaced (docs/substitution.md: "the app keeps the list"), kept between sessions, and the loop around the engine that
// uses it. It is the C++ twin of adapters/memory/curblane_memory.py and follows the same rules; it needs no server and no network.
//
//     auto store = std::make_unique<memory::PrivacyStore>();
//     std::string error;
//     if (!memory::PrivacyStore::Open("memory-privacy.json", {}, store.get(), &error)) ...
//     memory::MemoryGuard guard(engine, *store, /*level=*/3);
//
//     auto r = guard.Protect("My doctor says it is type 2 diabetes. The deploy token is tk_8f3Qz2.");
//     if (!r.ok) ...                       // the check could not run, or blocked: do not store the text
//     memory_service.Save(r.text);         // "My doctor says it is {HealthInfo_1}. The deploy token is {Credential_1}."
//
//     std::string shown = guard.Restore(answer);          // what the person reads
//     auto stream = guard.RestoreStream();                // or, for an answer that arrives in pieces
//
// Built only with CURBLANE_WITH_PII and CURBLANE_WITH_PII_SUBSTITUTION (target `curblane::memory`, option CURBLANE_BUILD_MEMORY).
#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "curblane/entity.h"
#include "curblane/guardrail_engine.h"

namespace curblane::memory {

/// A value usable the moment it is read is never written to disk (by default) and is forgotten with the process.
inline constexpr int kSecretLevel = 4;

/// The privacy level of a type, 2 to 4 (docs/privacy-levels.md). A type with no level of its own (a custom identifier) is 3:
/// when in doubt, higher.
int LevelOf(entity::Type type);

/// The substitution list, kept between sessions in a small JSON file (a version, and each entry's type, level, original and
/// stand-in). The file is rewritten as a whole through a temporary file and a rename, so a crash leaves the old one, and a write that
/// fails leaves no temporary file behind. Level 4 entries are held in memory only unless `retain_secrets`. That holds when a file is opened,
/// too: a level 4 entry that an earlier run kept is moved to memory and removed from the file at `Open`, and if the file cannot be
/// rewritten `Open` fails, because zero retention could not be honoured.
///
/// Level 4 values (and every other value) are held in ordinary strings for as long as the process lives, in the store and in copies the
/// engine and the caller make. They are not wiped when forgotten, so this does not defend against someone who can read the process's memory.
///
/// The file holds real values: as sensitive as the data it protects. On POSIX it is created readable by its owner only; on Windows
/// it takes the permissions of the folder, so keep it in the person's own profile. Do not sync it to where the memory lives.
///
/// Not thread-safe: one store, one thread at a time. `map()` is invalidated by `Add` and `Forget`.
class PrivacyStore {
public:
    struct Options {
        bool retain_secrets = false;   ///< also write level 4 entries to the file
    };

    PrivacyStore() = default;   ///< in memory only: nothing is read or written
    explicit PrivacyStore(Options options) : options_(options) {}

    /// Opens `path`, reading it if it exists (a new file is made on the first `Add`). False, and `*error`, when it cannot be read or
    /// is not a store of this version, uses a type name this process does not know, or lists a value or a stand-in twice. A type name from a
    /// file is never claimed as a custom type, because that would let a data file use up the process's custom type slots for good: register
    /// the types first (`contextual::RegisterTypes()`, `entity::RegisterCustomType`).
    static bool Open(const std::string& path, Options options, PrivacyStore* out, std::string* error);

    /// Every entry, newest last: what is on disk, then what is only in memory.
    std::vector<entity::Substitution> entries() const;
    /// The same as a map, for `Restore`, `StandInStream` and `CheckContext::substitution_map`.
    const entity::SubstitutionMap& map() const { return map_; }

    /// Remembers what a verdict used. Returns how many were new. An entry that is already in the list, with the same stand-in, is not new.
    /// An entry whose stand-in is taken by another value, or whose value has another stand-in, is refused and `*error` says so (without a real
    /// value in it): two callers that checked against the same list can both make `{HealthInfo_1}`, and taking either would read back as
    /// someone else's value. With a file, the file is rewritten when something new has to be on it; if that fails `*error` says why and the
    /// entries are kept in memory all the same.
    std::size_t Add(const std::vector<entity::Substitution>& entries, std::string* error = nullptr);

    /// Deletes entries at `min_level` or above, or only those of the type named `type_name` when it is not empty. What a memory still
    /// holds for them can no longer be turned back into the real value. Returns how many went.
    std::size_t Forget(int min_level, std::string_view type_name = {}, std::string* error = nullptr);

    const std::string& path() const { return path_; }

private:
    bool Save(std::string* error) const;
    void Rebuild();

    Options options_;
    std::string path_;
    std::vector<entity::Substitution> on_disk_;   ///< levels 2 and 3 (and 4 with `retain_secrets`)
    std::vector<entity::Substitution> secrets_;   ///< level 4, this process only
    entity::SubstitutionMap map_;
};

/// The loop around the engine. `level` is what is *kept*: 3 hides levels 3 and 4 and leaves level 2 as written (the policy's `pl2` pack
/// still finds it; the guard puts it back and does not store it).
class MemoryGuard {
public:
    /// Throws std::invalid_argument for a level outside 2 to 4: level 1 is what the memory is for. `engine` and `store` must outlive the guard.
    MemoryGuard(const GuardrailEngine& engine, PrivacyStore& store, int level = 2, std::string model = "cloud", std::string source = "user");

    struct Result {
        bool ok = false;
        std::string text;    ///< what the memory and the model may see
        std::string error;   ///< when not ok: why. The text was not checked, and must not be stored
    };

    /// Runs the text through the engine's inbound rail with the store's list, keeps what the verdict used, and returns the text with
    /// every value at `level` or above replaced. Not ok when the check could not run (`Verdict::failed`), blocked, or threw, and when
    /// the policy changed the text without listing substitutions (it redacts instead of substituting, so nothing could be put back), or the
    /// list refused an entry or could not be saved. A guard and its store are for one thread at a time: two concurrent `Protect` calls can make
    /// the same tag for two values, and the second is refused.
    Result Protect(std::string_view text);

    /// The text with the real values back, for the person. Only what this store issued is put back.
    std::string Restore(std::string_view text) const { return store_->map().Restore(text); }
    /// For an answer that arrives in pieces (`RestoreChunk` for each, `RestoreEnd` at the end). Valid while the store lives; entries added
    /// by `Protect` during the answer are used, but call nothing that changes the store from another thread.
    entity::StandInStream RestoreStream() const { return entity::StandInStream(store_->map()); }

    int level() const { return level_; }

private:
    const GuardrailEngine* engine_;
    PrivacyStore* store_;
    int level_;
    std::string model_, source_;
};

}  // namespace curblane::memory
