import assert from "node:assert/strict";
import test from "node:test";

const { deleteClientCookie, getClientCookie, setClientCookie } = await import("./cookie.client.ts");

test("setClientCookie writes a path-wide cookie expiring after the given days", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2026, 0, 1) });
  globalThis.document = { cookie: "" };
  setClientCookie("theme_mode", "dark", 2);
  assert.equal(document.cookie, "theme_mode=dark; expires=Sat, 03 Jan 2026 00:00:00 GMT; path=/");
});

test("getClientCookie finds the exact key", () => {
  globalThis.document = { cookie: "font=inter; theme_mode=dark; theme_mode_x=light" };
  assert.equal(getClientCookie("theme_mode"), "dark");
  assert.equal(getClientCookie("font"), "inter");
  assert.equal(getClientCookie("missing"), undefined);
});

test("deleteClientCookie expires the cookie", () => {
  globalThis.document = { cookie: "" };
  deleteClientCookie("font");
  assert.equal(document.cookie, "font=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/");
});
