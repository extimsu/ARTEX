import assert from "node:assert/strict";
import test from "node:test";

const { httpStatusTone, statusMeta, toneClasses, toneDot } = await import("./status.ts");

test("statusMeta returns the label and tone for known statuses", () => {
  assert.deepEqual(statusMeta("task", "queued"), { label: "Queued", tone: "amber" });
  assert.deepEqual(statusMeta("intent", "blocked"), { label: "Error", tone: "red" });
  assert.deepEqual(statusMeta("severity", "critical"), { label: "Critical", tone: "rose" });
  assert.deepEqual(statusMeta("delivery", "sending"), { label: "Sending", tone: "blue" });
  assert.deepEqual(statusMeta("planning", "needs_attention"), { label: "Planning needs attention", tone: "red" });
});

test("statusMeta falls back to the raw key with a neutral tone", () => {
  assert.deepEqual(statusMeta("finding", "brand_new_state"), { label: "brand_new_state", tone: "neutral" });
});

test("every tone has a badge class and a dot class", () => {
  assert.deepEqual(Object.keys(toneDot).sort(), Object.keys(toneClasses).sort());
});

test("httpStatusTone colours by status class", () => {
  const cases = [
    [101, "text-muted-foreground"],
    [200, "text-emerald-500"],
    [299, "text-emerald-500"],
    [301, "text-blue-500"],
    [404, "text-amber-500"],
    [499, "text-amber-500"],
    [500, "text-red-500"],
    [503, "text-red-500"],
  ];
  for (const [code, want] of cases) assert.equal(httpStatusTone(code), want, String(code));
});
