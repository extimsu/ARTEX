import assert from "node:assert/strict";
import test from "node:test";

const store = new Map();
// i18n detects the locale from window when it exists, so give it an English browser.
globalThis.window = {
  navigator: { languages: ["en-US"] },
  localStorage: { setItem: (k, v) => store.set(k, v), getItem: (k) => store.get(k) ?? null },
};

const { CHAT_SEND_MODE_KEY, CHAT_SEND_MODE_OPTIONS, DEFAULT_CHAT_SEND_MODE, setChatSendMode, shouldSubmitOnKey } =
  await import("./chat-send-mode.ts");

const key = (k, mods = {}, native = {}) => ({
  key: k,
  ctrlKey: false,
  metaKey: false,
  shiftKey: false,
  ...mods,
  nativeEvent: { isComposing: false, keyCode: 13, ...native },
});

test("enter mode sends on Enter and on any modifier except Shift", () => {
  assert.equal(shouldSubmitOnKey(key("Enter"), "enter"), true);
  assert.equal(shouldSubmitOnKey(key("Enter", { ctrlKey: true }), "enter"), true);
  assert.equal(shouldSubmitOnKey(key("Enter", { shiftKey: true }), "enter"), false);
  assert.equal(shouldSubmitOnKey(key("a"), "enter"), false);
});

test("ctrl-enter mode needs Ctrl or Cmd", () => {
  assert.equal(shouldSubmitOnKey(key("Enter"), "ctrl-enter"), false);
  assert.equal(shouldSubmitOnKey(key("Enter", { ctrlKey: true }), "ctrl-enter"), true);
  assert.equal(shouldSubmitOnKey(key("Enter", { metaKey: true }), "ctrl-enter"), true);
  assert.equal(shouldSubmitOnKey(key("Enter", { shiftKey: true }), "ctrl-enter"), false);
});

test("an Enter that confirms an IME candidate never sends", () => {
  for (const mode of ["enter", "ctrl-enter"]) {
    assert.equal(shouldSubmitOnKey(key("Enter", { ctrlKey: true }, { isComposing: true }), mode), false);
    assert.equal(shouldSubmitOnKey(key("Enter", { ctrlKey: true }, { keyCode: 229 }), mode), false);
  }
});

test("setChatSendMode stores the mode under its key; options cover both modes", () => {
  setChatSendMode("ctrl-enter");
  assert.equal(store.get(CHAT_SEND_MODE_KEY), "ctrl-enter");
  assert.equal(DEFAULT_CHAT_SEND_MODE, "enter");
  assert.deepEqual(
    CHAT_SEND_MODE_OPTIONS.map((o) => o.value),
    ["enter", "ctrl-enter"],
  );
});
