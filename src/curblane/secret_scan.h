// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// Credential / secret shapes: API keys, tokens, private keys, `.env` secrets. A class distinct from PII.
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace curblane::detail {

/// The credential types present in `text`, each at most once, in a fixed order: OpenAIKey, AWSAccessKey,
/// GitHubToken, SlackToken, BearerToken, PrivateKey, EnvSecret, SessionCookie. Case-sensitive on purpose (the prefixes are defined
/// in one case).
///
/// One linear pass with bounded lookahead and no regular expressions. These shapes were once regexes ending in an
/// open-ended repeat (`\S{6,}`, `{20,}`, `{36,}`); libstdc++'s regex executor recurses once per character, so a 30 KB
/// run overflowed the stack and killed the process. Scanning cost is linear in `text` and the stack is constant.
std::vector<std::string> FindSecretTypes(std::string_view text);

}  // namespace curblane::detail
