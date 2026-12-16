// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Finding what a text means, not what it looks like (docs/contextual-privacy.md): a diagnosis, a debt, a trip, an unreleased deal, a token.
// A scanner finds a value by its shape and a named-entity model finds a name; this asks an instruction-following model for fragments in
// twelve categories, each a curblane type with a privacy level, and does not trust the answer. It is the in-process twin of the `llm`
// backend of adapters/ner/entity_service.py and follows the same rules: a fragment is a finding only if it is in the text word for word, a
// reply that is no list is an error and not "found nothing", and a category or a length outside the limits is dropped.
//
//     contextual::RegisterTypes();                         // before the policy is parsed, so the `pl3` pack includes them
//     engine.SetEntityRecogniser(contextual::MakeRecogniser([&](const std::string& system, const std::string& user) {
//         return my_runtime.Chat(system, user);            // any local model: the host decides how to call it
//     }));
//
// Built with CURBLANE_WITH_PII. No model is included or named: which one runs, and whether its licence and training data are acceptable, is
// the host's decision (docs/entity-models.md).
#pragma once

#include <cstddef>
#include <functional>
#include <string>
#include <vector>

#include "curblane/entity.h"

namespace curblane::contextual {

/// One thing a model is asked to find. `type` is the curblane type its findings have: some are built in (`Person`, `Nrp`), the rest are types of the
/// deployment's own (`HealthInfo`, `Credential`, ...) and are claimed by `RegisterTypes`.
struct Category {
    std::string name;   ///< what the model answers with: "health"
    std::string type;   ///< "HealthInfo"
    int level;          ///< 2 to 4 (docs/privacy-levels.md)
    std::string what;   ///< how the model is told what it is
};
const std::vector<Category>& Categories();

/// The instructions the model is given, with the categories in them.
std::string Prompt();

/// Claims the type names of the categories that curblane does not have built in (`entity::RegisterCustomType`, so each takes one of a process's
/// custom type slots, once). Call it before the policy is parsed: `pl2`, `pl3` and `pl4` are read by type name. False, and `*error`, when a name
/// cannot be claimed (no slot left).
bool RegisterTypes(std::string* error = nullptr);

/// Asks the model: `system` is `Prompt()`, `user` is the text between markers. Returns the model's reply. Throw when the model cannot be reached or
/// fails: that is reported as the recogniser being unavailable (`entities.onUnavailable`), never as "nothing found".
using Complete = std::function<std::string(const std::string& system, const std::string& user)>;

struct Options {
    std::size_t window = 4000;      ///< a text longer than this (bytes) is read in overlapping pieces cut at whitespace
    std::size_t overlap = 300;
    std::size_t min_span = 2;       ///< a fragment of fewer characters is dropped
    std::size_t max_span = 300;     ///< a longer one is a sentence or a paragraph, which defeats the point
    std::size_t max_per_span = 50;  ///< occurrences of one fragment taken from one piece
    std::size_t max_reply_bytes = 1u << 20;   ///< a longer reply is an error: a hostile text can steer a model into a very long answer
    std::size_t max_items = 2000;   ///< items of one reply that are looked at; the rest are ignored
    entity::Confidence confidence = entity::Confidence::kStrong;   ///< a model reports no score: one fixed confidence is given, as for any recogniser here
};

/// A recogniser for `SetEntityRecogniser` or `pii::Config::recognisers`. It is thread-safe if `complete` is. It throws `std::runtime_error` when the
/// reply is no list or is over `max_reply_bytes`, and whatever `complete` throws; a category whose type this process does not know and cannot claim
/// is skipped. `MakeRecogniser` throws `std::invalid_argument` for options that make no sense (a window under 256 bytes, an overlap over half the
/// window, a minimum span of 0 or over the maximum, no occurrences or no items allowed): with a window of 0 it would ask the model once per byte.
entity::Recogniser MakeRecogniser(Complete complete, Options options = {});

}  // namespace curblane::contextual
