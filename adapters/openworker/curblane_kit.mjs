// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//
// What an application needs around the hooks in curblane_hooks.mjs: the failure case, tool metadata for the
// harness's own tools, and wrapping of untrusted output. Design: docs/integrations/openworker-harness.md.
import { wrapUntrusted, fetchSystemNote } from "./curblane_hooks.mjs";

/**
 * Is the curblane server up and answering? Call it before an agent starts (and before `session.send` if you
 * want a friendly message instead of the exception). Returns `{ ready, reason }`, never throws.
 */
export async function checkReady({ url = "http://127.0.0.1:8731", token, fetchImpl = fetch, timeoutMs = 3000 } = {}) {
  try {
    const response = await fetchImpl(`${url}/healthz`, {
      headers: token ? { authorization: `Bearer ${token}` } : {},
      signal: AbortSignal.timeout(timeoutMs),
    });
    return response.ok ? { ready: true } : { ready: false, reason: `curblane answered ${response.status}` };
  } catch (error) {
    return { ready: false, reason: `curblane is not reachable: ${error?.message ?? error}` };
  }
}

/**
 * `session.send` throws when the first check (the user's message) cannot run. This turns that into a result
 * the application can show: `{ state: "sent", run }` or `{ state: "unavailable", reason }`. Anything that is not
 * a safety failure (a bad session, a closed harness) still throws.
 */
export async function sendGuarded(session, message, options = {}) {
  const ready = await checkReady(options);
  if (!ready.ready) return { state: "unavailable", reason: ready.reason };
  try {
    return { state: "sent", run: await session.send(message) };
  } catch (error) {
    // The server can still go down between the readiness check and the hook.
    if (isSafetyFailure(error)) return { state: "unavailable", reason: String(error?.message ?? error) };
    throw error;
  }
}

/** The harness's own words for "a required check could not run". */
export function isSafetyFailure(error) {
  const text = `${error?.code ?? ""} ${error?.message ?? ""}`;
  return /GUARDRAIL_UNAVAILABLE|safety check|unavailable|ECONNREFUSED|fetch failed|curblane/i.test(text);
}

/** The result of a run, as a state the application can switch on: "done", "needs-person", "safety-parked" or "other". */
export function runState(result) {
  const interruptions = result?.interruptions ?? [];
  if (interruptions.some((i) => i.kind === "safety")) return { state: "safety-parked", interruption: interruptions.find((i) => i.kind === "safety") };
  if (interruptions.some((i) => i.kind === "approval" || i.kind === "question")) return { state: "needs-person", interruptions };
  if (result?.status === "completed") return { state: "done" };
  return { state: "other", status: result?.status };
}

/**
 * The "safety check unavailable, resume" button. Waits for curblane to answer, then `resumeSafety()` (retry the
 * checks) and `resume()`. Resuming does not approve anything: the checks run again and can still block.
 * Returns `{ state: "unavailable", reason }` when the server is still down, or the resumed run.
 */
export async function resumeAfterOutage(session, options = {}) {
  const ready = await checkReady(options);
  if (!ready.ready) return { state: "unavailable", reason: ready.reason };
  await session.resumeSafety();
  const run = await session.resume();
  return { state: "resumed", run };
}

// ---- tool metadata for the tools the harness provides -------------------------------------------------------

const READ_TOOLS = /^(read_file|list_files|search_files|git_status|git_diff|git_log|process_status|process_logs)$/;
const UNTRUSTED_OUTPUT_TOOLS = /^(read_file|search_files|git_diff|git_log|process_logs)$/;

/**
 * Metadata for `createCurblaneHooks({ toolMeta })`. The harness's `coding.*` tools are first-party. The file and
 * process tools that return text from outside the model's own turn say so (`untrusted_output`), and the read tools
 * are marked read only. Any other tool, MCP tools included, gets nothing, which curblane reads as third party and
 * not read only. Add your own entries by wrapping this function.
 */
export function codingToolMeta(name = "") {
  const parts = String(name).split(".");
  if (parts[0] !== "coding") return undefined;
  const bare = parts.at(-1);
  const annotations = {};
  if (READ_TOOLS.test(bare)) annotations.read_only = true;
  if (UNTRUSTED_OUTPUT_TOOLS.test(bare)) annotations.untrusted_output = true;
  return { tool_provenance: "first-party", ...(Object.keys(annotations).length ? { tool_annotations: annotations } : {}) };
}

// ---- untrusted output in the application's own tools --------------------------------------------------------

/**
 * Wraps a tool's `execute` so its text output is tagged `<untrusted_content source="...">` by curblane. Only for
 * tools the application registers (a hook cannot change a result). If curblane cannot be reached the tool fails,
 * the same way the hooks do, rather than returning untagged text.
 *
 *   tools: { fetch_page: { ..., execute: wrapTool(guard, "tool:app.fetch_page", async (args) => fetchText(args.url)) } }
 */
export function wrapTool(options, source, execute) {
  return async (args, context) => {
    const out = await execute(args, context);
    if (typeof out === "string") return (await wrapUntrusted(options, out, source)).text;
    if (out && typeof out === "object" && typeof out.text === "string") return { ...out, text: (await wrapUntrusted(options, out.text, source)).text };
    return out;
  };
}

/** Agent instructions with curblane's one-sentence note on the tags appended. Fetch once, before `createAgent`. */
export async function instructionsWithNote(base, options = {}) {
  const note = await fetchSystemNote(options);
  return note ? `${base}\n\n${note}` : base;
}
