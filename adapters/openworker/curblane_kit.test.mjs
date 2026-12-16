// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkReady, sendGuarded, runState, resumeAfterOutage, codingToolMeta, wrapTool, instructionsWithNote } from "./curblane_kit.mjs";

const up = async () => ({ ok: true, status: 200, json: async () => ({}) });
const down = async () => { throw new Error("ECONNREFUSED"); };

test("checkReady reports up, a bad status and a dead server without throwing", async () => {
  assert.equal((await checkReady({ fetchImpl: up })).ready, true);
  assert.equal((await checkReady({ fetchImpl: async () => ({ ok: false, status: 503 }) })).ready, false);
  const r = await checkReady({ fetchImpl: down });
  assert.equal(r.ready, false);
  assert.match(r.reason, /not reachable/);
});

test("sendGuarded does not send while curblane is down, and turns a safety exception into a result", async () => {
  let sent = 0;
  const session = { send: async () => { sent++; return "run"; } };
  assert.equal((await sendGuarded(session, "hi", { fetchImpl: down })).state, "unavailable");
  assert.equal(sent, 0);
  assert.deepEqual(await sendGuarded(session, "hi", { fetchImpl: up }), { state: "sent", run: "run" });
  const racing = { send: async () => { throw new Error("GUARDRAIL_UNAVAILABLE: curblane-user-input"); } };
  assert.equal((await sendGuarded(racing, "hi", { fetchImpl: up })).state, "unavailable");
  const other = { send: async () => { throw new Error("session closed"); } };
  await assert.rejects(sendGuarded(other, "hi", { fetchImpl: up }), /session closed/);
});

test("runState tells a parked run, a person's turn and a finished run apart", () => {
  assert.equal(runState({ status: "interrupted", interruptions: [{ kind: "safety", code: "GUARDRAIL_UNAVAILABLE" }] }).state, "safety-parked");
  assert.equal(runState({ status: "interrupted", interruptions: [{ kind: "approval" }] }).state, "needs-person");
  assert.equal(runState({ status: "completed", interruptions: [] }).state, "done");
});

test("resumeAfterOutage waits for the server, then retries the checks and resumes", async () => {
  const calls = [];
  const session = { resumeSafety: async () => calls.push("resumeSafety"), resume: async () => { calls.push("resume"); return "run"; } };
  assert.equal((await resumeAfterOutage(session, { fetchImpl: down })).state, "unavailable");
  assert.deepEqual(calls, []);
  assert.deepEqual(await resumeAfterOutage(session, { fetchImpl: up }), { state: "resumed", run: "run" });
  assert.deepEqual(calls, ["resumeSafety", "resume"]);
});

test("codingToolMeta marks the harness tools and leaves everything else alone", () => {
  assert.deepEqual(codingToolMeta("coding.read_file"), { tool_provenance: "first-party", tool_annotations: { read_only: true, untrusted_output: true } });
  assert.deepEqual(codingToolMeta("coding.list_files"), { tool_provenance: "first-party", tool_annotations: { read_only: true } });
  assert.deepEqual(codingToolMeta("coding.run_shell"), { tool_provenance: "first-party" });
  assert.equal(codingToolMeta("github.create_issue"), undefined);
});

test("wrapTool tags text output and fails when curblane cannot be reached", async () => {
  const fetchImpl = async (_u, init) => ({ ok: true, status: 200, json: async () => ({ wrapped: true, text: `<untrusted_content>${JSON.parse(init.body).text}</untrusted_content>`, system_note: "note" }) });
  const tool = wrapTool({ fetchImpl }, "tool:app.page", async () => "hello");
  assert.equal(await tool({}, {}), "<untrusted_content>hello</untrusted_content>");
  assert.deepEqual(await wrapTool({ fetchImpl }, "s", async () => ({ n: 1 }))({}, {}), { n: 1 });
  await assert.rejects(wrapTool({ fetchImpl: down }, "s", async () => "x")({}, {}));
  assert.equal(await instructionsWithNote("base", { fetchImpl }), "base\n\nnote");
});
