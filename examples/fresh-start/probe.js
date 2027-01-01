const { randomBytes, randomUUID } = require("node:crypto");
const { existsSync, readFileSync, writeFileSync } = require("node:fs");
const { hostname } = require("node:os");

const MARKS = ["/workspace/previous-tenant", "/tmp/previous-tenant"];

console.log(`random=${randomBytes(32).toString("hex")};`);
console.log(`uuid=${randomUUID()};`);
console.log(`machine=${readFileSync("/etc/machine-id", "utf8").trim()};`);
console.log(`name=${hostname()};`);
console.log(`clock=${Date.now()};`);
console.log(`leftovers=${MARKS.filter(existsSync).length};`);

for (const mark of MARKS) {
  writeFileSync(mark, "this must not reach the next run");
}
