import assert from "node:assert/strict";
import { register } from "node:module";
import test from "node:test";

// api.ts pulls in the whole client; swap its http() for a recorder.
register(
  `data:text/javascript,${encodeURIComponent(`
    export async function resolve(specifier, context, next) {
      if (specifier === "@/lib/api") {
        return {
          url: "data:text/javascript,export const http = (path, init) => globalThis.sideHTTP(path, init);",
          shortCircuit: true,
        };
      }
      return next(specifier, context);
    }
  `)}`,
);
const { isBtwCommand, sideAPI } = await import("./side-questions.ts");

function respond(body) {
  const calls = [];
  globalThis.sideHTTP = async (path, init) => {
    calls.push({ path, ...init });
    return body;
  };
  return calls;
}

test("history normalises a malformed payload instead of handing it to setState", async () => {
  for (const body of [null, undefined, {}, { items: "nope", next_cursor: "x" }]) {
    respond(body);
    assert.deepEqual(await sideAPI.history("/api/tasks/7"), {
      items: [],
      current: null,
      next_cursor: 0,
      snapshot: null,
    });
  }
});

test("history passes a valid payload through and strips the /api prefix", async () => {
  const item = { id: "1" };
  const snapshot = { captured_at: "t", available: true };
  const calls = respond({ items: [item], current: item, next_cursor: "12", snapshot });
  assert.deepEqual(await sideAPI.history("/api/tasks/7", 30), {
    items: [item],
    current: item,
    next_cursor: 12,
    snapshot,
  });
  assert.deepEqual(calls, [{ path: "/tasks/7/side-questions?before=30", method: "GET", body: undefined }]);
});

test("ask, clear and cancel send the right method and body", async () => {
  const calls = respond({});
  await sideAPI.ask("/api/tasks/7", "why?", "req-1");
  await sideAPI.clear("/api/tasks/7");
  await sideAPI.cancel("x9");
  assert.deepEqual(calls, [
    {
      path: "/tasks/7/side-questions",
      method: "POST",
      body: JSON.stringify({ question: "why?", client_request_id: "req-1" }),
    },
    { path: "/tasks/7/side-questions", method: "DELETE", body: undefined },
    { path: "/side-questions/x9/cancel", method: "POST", body: undefined },
  ]);
});

test("isBtwCommand matches only a leading /btw word", () => {
  for (const text of ["/btw", "/btw what is this", "  /btw\tx"]) assert.equal(isBtwCommand(text), true, text);
  for (const text of ["/btwx", "hi /btw", "btw", ""]) assert.equal(isBtwCommand(text), false, text);
});
