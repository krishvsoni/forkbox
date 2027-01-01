import { writeFileSync } from "node:fs";

process.on("SIGTERM", () => {});
setInterval(() => writeFileSync("/tmp/heartbeat", String(process.hrtime.bigint())), 100);
