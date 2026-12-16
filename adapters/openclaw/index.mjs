// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// The plugin entry. Settings come from api.pluginConfig (see openclaw.plugin.json). The handlers are in curblane-hooks.mjs.
import { definePluginEntry } from 'openclaw/plugin-sdk/plugin-entry';
import { CurblaneClient, resolveAuthToken, SyncCurblaneClient } from './curblane-client.mjs';
import { createHooks } from './curblane-hooks.mjs';

export default definePluginEntry({
  id: 'curblane',
  name: 'Curblane',
  description: 'Screens tool calls, tool results and outgoing messages with curblane',
  register(api) {
    const c = api.pluginConfig ?? {};
    const url = c.url ?? 'http://127.0.0.1:8731';
    const token = resolveAuthToken(c.token);
    const client = new CurblaneClient({ url, token, timeoutMs: c.timeoutMs ?? 5000 });
    const syncClient = c.screenToolResults ? new SyncCurblaneClient({ url, token, timeoutMs: c.syncTimeoutMs ?? 1500 }) : undefined;
    const log = (level, msg, data) => api.logger?.[level]?.(`curblane: ${msg}`, data);
    const hooks = createHooks({ client, syncClient, config: c, log });

    api.on('before_agent_run', hooks.beforeAgentRun);
    // A priority above the default so the check runs before other plugins' handlers; a block is terminal, and an approval freezes the
    // parameters. Only this plugin should rewrite `params`: rewrites do not stack (each handler sees the original event).
    api.on('before_tool_call', hooks.beforeToolCall, { priority: c.priority ?? 100 });
    api.on('message_sending', hooks.messageSending);
    if (c.screenToolResults) api.on('tool_result_persist', hooks.toolResultPersist);
  },
});
