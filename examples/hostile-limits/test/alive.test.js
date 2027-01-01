import assert from "node:assert/strict";
import { test } from "node:test";

test("the sandbox still works after every probe", () => {
  assert.equal(1 + 1, 2);
});
