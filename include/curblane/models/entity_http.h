// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// An entity::Recogniser that asks an HTTP service for the entities in a text: the glue between curblane's `pii` check and a
// named-entity model that runs elsewhere (a spaCy or ONNX service, an OpenVINO model server, a GLiNER wrapper).
//
// The protocol is curblane's own and small. It borrows from Presidio's analyzer API the pieces that earn their keep: a
// language, a filter on the entities wanted, a score threshold, a score per finding, and a way to ask what a service supports.
// docs/entity-recognition.md has the full description; the shape is:
//
//   POST {base}/v1/entities/analyze
//     {"text": "...", "language": "en", "entities": ["Person", "Address", "Location"], "score_threshold": 0.0}
//   200 {"entities": [{"type": "Person", "start": 6, "end": 17, "score": 0.93, "recogniser": "spacy-en_core_web_lg"}],
//        "model": "en_core_web_lg"}
//
//   GET {base}/v1/entities/supported
//   200 {"entities": ["Person", "Address", "Location"], "languages": ["en", "da"]}
//
// `start` and `end` are positions in Unicode code points (not bytes: a Python service counts characters), `end` exclusive.
// A reply that is not understood, a status that is not 2xx and a transport error all throw: the `pii` check then reports the
// recogniser as unavailable instead of treating "could not ask" as "found nothing".
#pragma once

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "curblane/entity.h"

namespace curblane::models {

struct EntityHttpConfig {
    std::string base_url;  ///< e.g. "http://127.0.0.1:9201"
    std::string bearer_token;  ///< optional; sent as `Authorization: Bearer ...`
    std::string language = "en";
    int timeout_ms = 5000;
    /// The entity types to ask for (the names of curblane's types, or the deployment's own). A type the policy has not turned
    /// on is dropped by the detector anyway; asking only for the ones wanted saves the service the work. A reply is read for
    /// these types only.
    std::vector<std::string> entities = {"Person", "Address", "Location", "Date", "Identifier"};
    /// Sent to the service, which may use it to drop weak findings. curblane's own floor is the policy's `minConfidence`.
    double score_threshold = 0.0;
    /// How a score becomes a Confidence: at or above `strong_at` strong, at or above `medium_at` medium, else weak.
    double strong_at = 0.85;
    double medium_at = 0.6;
};

/// Reads a service's reply to `text`. Appends the entities of the types curblane has to `out`, with byte positions in `text`: the seven
/// of the protocol (Person, Address, Location, Organization, Nrp, Date, Identifier, with the usual NER spellings PER, LOC, GPE,
/// STREET_ADDRESS, DATE_TIME accepted), any other type curblane has (IBAN, CreditCard, SSN, ...) by its name, and a name of the
/// deployment's own once the server has claimed it (--ner-custom-entities). With `asked_for`, only those types: a service answers
/// with what it was asked for. False when the reply is not a well-formed reply; findings that are out of range or of another type
/// are skipped, not errors.
bool ParseEntityReply(const std::string& body, std::string_view text, double strong_at, double medium_at,
                      std::vector<entity::Match>* out, const std::vector<entity::Type>* asked_for = nullptr);

/// Reads the reply to `GET /v1/entities/supported`. False when it is not well formed.
bool ParseSupportedReply(const std::string& body, std::vector<std::string>* entities,
                         std::vector<std::string>* languages);

/// A recogniser that calls the service. Safe to call from several threads (one keep-alive connection per thread).
entity::Recogniser MakeHttpRecogniser(EntityHttpConfig cfg);

/// Asks the service what it supports. False when it cannot be reached or does not answer in the expected form.
bool QuerySupportedEntities(const EntityHttpConfig& cfg, std::vector<std::string>* entities,
                            std::vector<std::string>* languages);

/// Remembers the answers for texts it has seen (the same tool result is screened more than once: inbound, again as history).
/// An answer is kept only if `inner` did not throw, so an outage never sticks. `max_entries` 0 returns `inner` unchanged.
entity::Recogniser MakeCachingRecogniser(entity::Recogniser inner, std::size_t max_entries = 1024,
                                         std::size_t max_bytes = 16u * 1024 * 1024);

}  // namespace curblane::models
