import { spawn } from "node:child_process";

spawn(process.execPath, ["probes/linger.js"], { detached: true, stdio: "ignore" }).unref();
console.log("hanging");
setInterval(() => {}, 1000);
