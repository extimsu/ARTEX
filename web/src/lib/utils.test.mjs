import assert from "node:assert/strict";
import test from "node:test";

// utils.ts installs its capture-phase pointerdown listener at import time.
let pointerdown;
let openOverlay = null;
globalThis.document = {
  documentElement: {}, // i18n sets lang on it at import
  addEventListener: (type, fn, capture) => {
    if (type === "pointerdown" && capture === true) pointerdown = fn;
  },
  querySelector: () => openOverlay,
};
const { cn, copyText, formatCurrency, getInitials, radixOverlayWasOpenAtPointerDown } = await import("./utils.ts");

test("cn merges conflicting Tailwind classes, last wins", () => {
  assert.equal(cn("px-2 py-1", { hidden: false }, "px-4"), "py-1 px-4");
});

test("radixOverlayWasOpenAtPointerDown remembers the state at the last pointerdown", () => {
  assert.equal(radixOverlayWasOpenAtPointerDown(), false);
  openOverlay = {};
  pointerdown();
  openOverlay = null; // the popover closes before the sheet's handler runs
  assert.equal(radixOverlayWasOpenAtPointerDown(), true);
  pointerdown();
  assert.equal(radixOverlayWasOpenAtPointerDown(), false);
});

test("getInitials takes the first letter of each word", () => {
  assert.equal(getInitials("john ronald tolkien"), "JRT");
  assert.equal(getInitials("  ada   lovelace "), "AL");
  for (const value of ["", "   ", null, undefined, 42]) assert.equal(getInitials(value), "?");
});

test("formatCurrency formats with the locale and currency", () => {
  assert.equal(formatCurrency(1234.5, { locale: "en-US" }), "$1,234.50");
  assert.equal(formatCurrency(1234.5, { locale: "en-US", noDecimals: true }), "$1,235");
  assert.equal(formatCurrency(1234.5, { locale: "de-DE", currency: "EUR" }), "1.234,50 €");
});

function fakeDOM({ execCommand = () => true } = {}) {
  const body = new Set();
  const created = [];
  Object.assign(globalThis.document, {
    body: { appendChild: (el) => body.add(el), removeChild: (el) => body.delete(el) },
    createElement: () => {
      const el = {
        style: {},
        focus() {
          return undefined;
        },
        select() {
          return undefined;
        },
      };
      created.push(el);
      return el;
    },
    execCommand,
  });
  return { body, created };
}

function setClipboard(clipboard, isSecureContext) {
  globalThis.window = { isSecureContext };
  Object.defineProperty(globalThis, "navigator", { value: { clipboard }, configurable: true });
}

test("copyText uses the async clipboard in a secure context", async () => {
  const written = [];
  setClipboard({ writeText: async (text) => written.push(text) }, true);
  const { created } = fakeDOM();
  assert.equal(await copyText("hello"), true);
  assert.deepEqual(written, ["hello"]);
  assert.equal(created.length, 0);
});

test("copyText falls back to execCommand over plain HTTP or when the clipboard rejects", async () => {
  for (const [clipboard, secure] of [
    [undefined, false],
    [{ writeText: async () => undefined }, false],
    [{ writeText: async () => Promise.reject(new Error("denied")) }, true],
  ]) {
    setClipboard(clipboard, secure);
    const { body, created } = fakeDOM();
    assert.equal(await copyText("hello"), true);
    assert.equal(created[0].value, "hello");
    assert.equal(body.size, 0, "textarea removed");
  }
});

test("copyText reports failure when the fallback fails", async () => {
  setClipboard(undefined, false);
  fakeDOM({ execCommand: () => false });
  assert.equal(await copyText("x"), false);
  fakeDOM({
    execCommand: () => {
      throw new Error("unsupported");
    },
  });
  assert.equal(await copyText("x"), false);
});
