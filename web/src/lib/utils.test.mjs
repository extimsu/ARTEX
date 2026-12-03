// preventDismissUnlessOverlayClick: the onInteractOutside guard of SheetContent and DialogContent.
// No DOM here: a stub document records the capture-phase pointerdown listener and answers
// querySelector from a list of fake elements, matched by a small attribute-selector matcher.
import assert from "node:assert/strict";
import test from "node:test";

let elements = [];
let onPointerDown = null;
globalThis.document = {
  documentElement: {},
  addEventListener(type, fn, capture) {
    if (type === "pointerdown" && capture === true) onPointerDown = fn;
  },
  querySelector: (selector) => elements.find((el) => matchesAny(el, selector)) ?? null,
};

const { cn, copyText, formatCurrency, getInitials, preventDismissUnlessOverlayClick } = await import("@/lib/utils");

// Supports exactly the selector forms the guard uses: [a], [a='v'] and :not([a='v']), compounded,
// joined by commas. Anything else throws, so a new selector form fails this test instead of silently not matching.
function matchesAny(attrs, selectorList) {
  return selectorList.split(",").some((raw) => {
    const compound = raw.trim();
    const parts = [...compound.matchAll(/(:not\()?\[([\w-]+)(?:='([^']*)')?\]\)?/g)];
    if (parts.map((m) => m[0]).join("") !== compound) throw new Error(`unsupported selector: ${compound}`);
    return parts.every(([, negated, name, value]) => {
      const has = value === undefined ? name in attrs : attrs[name] === value;
      return negated ? !has : has;
    });
  });
}

// Runs one outside interaction: the elements present at pointerdown, then the guard on a target
// that is either the sheet overlay or something else. Returns whether the guard blocked the close.
function blocked(present, { onOverlay = true, slot = "sheet-overlay" } = {}) {
  elements = present;
  onPointerDown();
  const target = { closest: (sel) => (onOverlay && sel === `[data-slot='${slot}']` ? {} : null) };
  let prevented = false;
  preventDismissUnlessOverlayClick(
    { detail: { originalEvent: { target } }, preventDefault: () => (prevented = true) },
    slot,
  );
  return prevented;
}

const sheetTrigger = {
  "aria-haspopup": "dialog",
  "aria-expanded": "true",
  "data-state": "open",
  "data-slot": "button",
};

test("overlay click with nothing open closes the sheet and the dialog", () => {
  assert.equal(blocked([]), false);
  assert.equal(blocked([], { slot: "dialog-overlay" }), false);
});

test("a click that is not on the overlay never closes", () => {
  assert.equal(blocked([], { onOverlay: false }), true);
});

test("overlay click with an open Radix Select only closes the Select", () => {
  assert.equal(blocked([{ "data-slot": "select-content", "data-state": "open" }]), true);
  assert.equal(blocked([{ role: "listbox", "data-state": "open" }]), true);
});

test("overlay click with an open Radix popper (Popover, DropdownMenu content) only closes it", () => {
  assert.equal(blocked([{ "data-radix-popper-content-wrapper": "" }]), true);
});

test("overlay click with an open Base UI Combobox only closes the Combobox", () => {
  assert.equal(blocked([{ "data-slot": "combobox-content", "data-open": "" }]), true);
  assert.equal(blocked([{ "data-slot": "combobox-content", "data-closed": "" }]), false);
});

test("an open menu trigger counts as an open popup", () => {
  assert.equal(blocked([{ "aria-haspopup": "menu", "aria-expanded": "true", "data-state": "open" }]), true);
});

test("the trigger of the open sheet/dialog does not block its own overlay close", () => {
  assert.equal(blocked([sheetTrigger]), false);
  assert.equal(blocked([sheetTrigger], { slot: "dialog-overlay" }), false);
});

test("an expanded Collapsible (sidebar group) does not block the overlay close", () => {
  assert.equal(blocked([{ "aria-expanded": "true", "data-state": "open", "data-slot": "collapsible-trigger" }]), false);
});

test("cn merges conflicting Tailwind classes, last wins", () => {
  assert.equal(cn("px-2 py-1", { hidden: false }, "px-4"), "py-1 px-4");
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
