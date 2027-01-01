import { readFileSync } from "node:fs";
import { setTimeout as sleep } from "node:timers/promises";

const before = readFileSync("/tmp/heartbeat", "utf8");
await sleep(1500);
const after = readFileSync("/tmp/heartbeat", "utf8");
console.log(`hang survivor: ${before === after ? "stopped" : "alive"}`);
