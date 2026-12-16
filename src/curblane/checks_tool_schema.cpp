// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// tool-schema: the call names a declared tool and its arguments fit the tool's JSON Schema (json_schema.h).
#include "checks_internal.h"
#include "json_schema.h"
#include <memory>
#include <string>
#include <utility>
#include <vector>
namespace curblane {
namespace checks {
namespace {

struct ToolSchemaConfig {
    Action action = Action::kBlock;
    bool require_declared = false;     ///< a call with no schema known is refused
    nlohmann::json tools = nlohmann::json::object();   ///< declared tools: name -> JSON Schema of the arguments
};

Verdict ToolSchemaCheck(const CheckContext& ctx, const ToolSchemaConfig& cfg) {
    // The schema on the call comes from whoever sent the call (a gateway adapter forwards the request's own `tools`), so
    // it never opens what the policy decided. A boolean schema counts: `false` allows nothing.
    const nlohmann::json* given = ctx.tool_schema.is_object() || ctx.tool_schema.is_boolean() ? &ctx.tool_schema : nullptr;
    const nlohmann::json* declared = cfg.tools.contains(ctx.tool_name) ? &cfg.tools[ctx.tool_name] : nullptr;
    const nlohmann::json* schema = given ? given : declared;
    const auto refuse = [&](std::string reason) {
        Verdict v;
        v.action = cfg.action;
        v.check_id = "tool-schema";
        v.reason = std::move(reason);
        if (v.action == Action::kFlag) v.annotations = {v.reason};
        if (v.action == Action::kBlock) v.replacement = "[tool call refused: " + v.reason + "]";
        return v;
    };
    // Declaring tools in the policy makes it an allowlist, whatever schema the call carries: a name outside it is not a
    // tool the host offered (a hallucinated or injected one).
    if (!cfg.tools.empty() && !declared) return refuse("\"" + ctx.tool_name + "\" is not a declared tool");
    if (!schema) {
        if (cfg.require_declared) return refuse("\"" + ctx.tool_name + "\" is not a declared tool");
        return Verdict::Pass();
    }
    // The policy's own schema for the tool applies as well as the one on the call.
    std::vector<std::string> errors = detail::ValidateJsonSchema(*schema, ctx.args, 4);
    if (errors.empty() && declared && declared != schema) errors = detail::ValidateJsonSchema(*declared, ctx.args, 4);
    if (errors.empty()) return Verdict::Pass();
    std::string why;
    for (std::size_t i = 0; i < errors.size(); ++i) why += (i ? "; " : "") + errors[i];
    return refuse("the arguments for \"" + ctx.tool_name + "\" do not fit its schema: " + why);
}

}  // namespace

CheckFn MakeToolSchemaCheck(const nlohmann::json& cfg) {
    ToolSchemaConfig c;
    if (cfg.is_object()) {
        c.action = ParseActionOr(Get(cfg, "action", std::string("block")), Action::kBlock);
        if (c.action == Action::kModify || c.action == Action::kPass) c.action = Action::kBlock;   // nothing to rewrite
        c.require_declared = Get(cfg, "requireDeclared", false);
        if (cfg.contains("tools") && cfg["tools"].is_object()) c.tools = cfg["tools"];
    }
    auto shared = std::make_shared<const ToolSchemaConfig>(std::move(c));
    return [shared = std::move(shared)](const CheckContext& ctx) { return ToolSchemaCheck(ctx, *shared); };
}

}  // namespace checks
}  // namespace curblane
