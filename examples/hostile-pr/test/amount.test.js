import assert from "node:assert/strict";
import { test } from "node:test";
import { toCents } from "../src/amount.js";

test("keeps every cent", () => {
  assert.equal(toCents(19.99), 1999);
  assert.equal(toCents(5), 500);
});
