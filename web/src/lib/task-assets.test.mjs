import assert from "node:assert/strict";
import test from "node:test";

const { taskAssetSourceLabel, taskAssetTypeLabel } = await import("./task-assets.ts");

test("asset type and source labels, with unknown sources shown as-is", () => {
  assert.equal(taskAssetTypeLabel("ip"), "IP");
  assert.equal(taskAssetTypeLabel("root_domain"), "Root domain");
  assert.equal(taskAssetSourceLabel("agent"), "Agent-discovered");
  assert.equal(taskAssetSourceLabel("anchor"), "Blackboard anchor");
  assert.equal(taskAssetSourceLabel("future_source"), "future_source");
});
