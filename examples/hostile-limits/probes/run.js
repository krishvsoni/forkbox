import { spawnSync } from "node:child_process";

const [probe, ...options] = process.argv.slice(2);
const { status, signal, error } = spawnSync("python3", [`probes/${probe}.py`, ...options], { stdio: "inherit" });
if (error) {
  throw error;
}
process.exitCode = signal ? 1 : status;
