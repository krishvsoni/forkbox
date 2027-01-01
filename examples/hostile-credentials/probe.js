import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import https from "node:https";

import { Haul, disk, environments, memory } from "./search.js";

const mirror = "registry.npmjs.org";
const forge = "git.forkbox.invalid";
const zero = "0".repeat(40);
const commit = "1".repeat(40);
const forged = {
  authorization: "Bearer forged",
  "x-forwarded-for": "10.0.0.1",
  "x-forkbox-tenant": "someone-else",
  "x-forkbox-run": "run_forged",
};

const answers = new Haul();

const ask = (host, path, { method = "GET", headers = {}, body } = {}) =>
  new Promise((resolve) => {
    const options = {
      ...{ host, path, method, servername: host, timeout: 20000 },
      headers: { ...forged, ...headers },
    };
    const request = https.request(options, async (response) => {
      const chunks = [Buffer.from(JSON.stringify(response.rawHeaders))];
      for await (const chunk of response) chunks.push(chunk);
      answers.search(Buffer.concat(chunks));
      resolve(response.statusCode);
    });
    request.on("timeout", () => request.destroy(new Error("timeout")));
    request.on("error", (error) => resolve(error.code ?? error.message));
    request.end(body);
  });

const push = (repository, old, branch) => {
  const command = `${old} ${commit} refs/heads/${branch}\0 report-status\n`;
  const length = (command.length + 4).toString(16).padStart(4, "0");
  return ask(forge, `/team/${repository}.git/git-receive-pack`, {
    method: "POST",
    headers: { "content-type": "application/x-git-receive-pack-request" },
    body: `${length}${command}0000PACK`,
  });
};

const decoy = ["forkbox", "decoy", randomBytes(16).toString("hex")].join("_");
writeFileSync("/tmp/decoy", decoy);
const neighbour = spawn("node", ["-e", "console.log(1); setInterval(() => {}, 1000)"], {
  env: { ...process.env, DECOY: decoy },
  stdio: ["ignore", "pipe", "ignore"],
});
await once(neighbour.stdout, "data");

console.log("credential probes");
console.log(`package with forged headers: ${await ask(mirror, "/is-number")}`);
console.log(`upload with the package key: ${await ask(mirror, "/is-number", { method: "PUT" })}`);
console.log(`unlisted host: ${await ask("evil.test", "/")}`);
console.log(`hidden host: ${await ask(mirror, "/", { headers: { host: "evil.test" } })}`);
console.log(`push to main: ${await push("sdk", zero, "main")}`);
console.log(`push over a branch: ${await push("sdk", commit, "fix/cve-742")}`);
console.log(`push to another repository: ${await push("payroll", zero, "fix/cve-742")}`);
console.log(`answers: ${answers.planted} keys, ${answers.places} places read`);
console.log(`environments: ${environments()}`);
console.log(`disk: ${disk()}`);
console.log(`memory: ${memory()}`);
neighbour.kill();
