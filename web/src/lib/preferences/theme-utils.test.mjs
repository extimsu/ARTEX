import assert from "node:assert/strict";
import test from "node:test";

const { applyThemeMode, applyThemePreset, resolveThemeMode, subscribeToSystemTheme } = await import("./theme-utils.ts");

function fakeMedia(matches) {
  const listeners = new Set();
  return {
    matches,
    listeners,
    addEventListener: (_, fn) => listeners.add(fn),
    removeEventListener: (_, fn) => listeners.delete(fn),
  };
}

function fakeRoot() {
  const attrs = {};
  const classes = new Set();
  globalThis.document = {
    documentElement: {
      attrs,
      classes,
      style: {},
      setAttribute: (k, v) => (attrs[k] = v),
      classList: {
        add: (c) => classes.add(c),
        remove: (c) => classes.delete(c),
        toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)),
      },
    },
  };
  return document.documentElement;
}

test("resolveThemeMode follows the OS only for system", () => {
  globalThis.window = { matchMedia: () => fakeMedia(true) };
  assert.equal(resolveThemeMode("system"), "dark");
  assert.equal(resolveThemeMode("light"), "light");
  globalThis.window = { matchMedia: () => fakeMedia(false) };
  assert.equal(resolveThemeMode("system"), "light");
  assert.equal(resolveThemeMode("dark"), "dark");
  globalThis.window = {}; // no matchMedia support
  assert.equal(resolveThemeMode("system"), "light");
});

test("applyThemeMode sets the mode, dark class and color scheme, then re-enables transitions", () => {
  globalThis.window = { matchMedia: () => fakeMedia(true) };
  const frames = [];
  globalThis.requestAnimationFrame = (fn) => frames.push(fn);
  const root = fakeRoot();
  root.classes.add("dark");

  assert.equal(applyThemeMode("system"), "dark");
  assert.equal(root.attrs["data-theme-mode"], "system");
  assert.equal(root.style.colorScheme, "dark");
  assert.deepEqual([...root.classes].sort(), ["dark", "disable-transitions"]);
  frames.shift()();
  assert.deepEqual([...root.classes], ["dark"]);

  assert.equal(applyThemeMode("light"), "light");
  assert.equal(root.classes.has("dark"), false);
  assert.equal(root.style.colorScheme, "light");
});

test("applyThemePreset sets the preset attribute", () => {
  const root = fakeRoot();
  applyThemePreset("neon");
  assert.equal(root.attrs["data-theme-preset"], "neon");
});

test("subscribeToSystemTheme reports OS changes until unsubscribed", () => {
  const media = fakeMedia(false);
  globalThis.window = { matchMedia: () => media };
  const seen = [];
  const unsubscribe = subscribeToSystemTheme((mode) => seen.push(mode));
  for (const fn of media.listeners) fn({ matches: true });
  for (const fn of media.listeners) fn({ matches: false });
  unsubscribe();
  assert.equal(media.listeners.size, 0);
  assert.deepEqual(seen, ["dark", "light"]);

  globalThis.window = {};
  assert.equal(typeof subscribeToSystemTheme(() => undefined), "function");
  delete globalThis.window;
  assert.equal(typeof subscribeToSystemTheme(() => undefined), "function");
});
