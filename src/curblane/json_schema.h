// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Internal: a JSON Schema validator for tool-call arguments (the `tool-schema` check). A subset, without dependencies:
//   type (one or a list), properties, required, additionalProperties (true / false / a schema), enum, const,
//   items (a schema), minItems, maxItems, uniqueItems, minLength, maxLength, minimum, maximum, exclusiveMinimum,
//   exclusiveMaximum, multipleOf, minProperties, maxProperties, anyOf, oneOf, allOf, not, if/then/else,
//   dependentRequired, dependentSchemas (and draft 4-7's `dependencies`), local $ref ("#/$defs/x", "#/definitions/x";
//   what pydantic writes into an MCP tool's inputSchema), and `pattern` / `patternProperties` through a matcher that
//   cannot backtrack (safe_regex.h): a pattern over text a model wrote must not be able to run long. A pattern that is
//   not a regular expression, or too large, or a text too long to check, is a mismatch.
// Not supported, and ignored: `format` (an annotation unless a validator opts in), a pattern that uses syntax the matcher
// does not run (lookaround, backreferences, \b, \p), remote $refs.
#pragma once

#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace curblane::detail {

/// Where `value` breaks `schema`, as one message each with its JSON Pointer (`/to/0: expected a string`); empty when it
/// fits. At most `max_errors` messages. A schema that is not an object, or a $ref that does not resolve, is reported,
/// never assumed to pass. Depth and the number of steps are bounded, so a hostile schema or value cannot run long.
std::vector<std::string> ValidateJsonSchema(const nlohmann::json& schema, const nlohmann::json& value,
                                            std::size_t max_errors = 8);

}  // namespace curblane::detail
