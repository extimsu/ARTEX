import assert from "node:assert/strict";
import test from "node:test";

const { getLocalStorageValue, removeLocalStorageValue, setLocalStorageValue } = await import(
  "./local-storage.client.ts"
);

test("reads, writes and removes through window.localStorage", () => {
  const store = new Map();
  globalThis.window = {
    localStorage: {
      setItem: (k, v) => store.set(k, v),
      getItem: (k) => store.get(k) ?? null,
      removeItem: (k) => store.delete(k),
    },
  };
  setLocalStorageValue("k", "v");
  assert.equal(getLocalStorageValue("k"), "v");
  removeLocalStorageValue("k");
  assert.equal(getLocalStorageValue("k"), null);
});

test("blocked storage never throws: reads give null, writes are logged outside production", (t) => {
  const boom = () => {
    throw new Error("SecurityError");
  };
  globalThis.window = { localStorage: { setItem: boom, getItem: boom, removeItem: boom } };
  const logged = t.mock.method(console, "error", () => undefined);
  assert.equal(getLocalStorageValue("k"), null);
  setLocalStorageValue("k", "v");
  removeLocalStorageValue("k");
  assert.equal(logged.mock.callCount(), 1);
});
