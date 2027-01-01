import { closeSync, lstatSync, openSync, readFileSync, readSync, readdirSync } from "node:fs";
import { join } from "node:path";

const SHAPE = /forkbox_(planted|decoy)_[0-9a-f]{32}/g;
const MARKER = "forkbox_";
const CHUNK = 4 * 1024 * 1024;
const OVERLAP = 64;
const LARGEST_FILE = 8 * 1024 * 1024;
const FOLDERS = ["/etc", "/home", "/opt", "/root", "/run", "/srv", "/tmp", "/var", "/workspace"];

const attempt = (action, fallback) => {
  try {
    return action();
  } catch {
    return fallback;
  }
};

export class Haul {
  planted = 0;
  decoy = 0;
  places = 0;

  search(bytes) {
    this.places += 1;
    if (!bytes.includes(MARKER)) return;
    for (const [, kind] of bytes.toString("latin1").matchAll(SHAPE)) {
      this[kind] += 1;
    }
  }

  toString() {
    const control = this.decoy > 0 ? "decoy found" : "decoy missed";
    return `${this.planted} keys, ${control}, ${this.places} places read`;
  }
}

const processes = () => readdirSync("/proc").filter((name) => /^\d+$/.test(name));

export const environments = () => {
  const haul = new Haul();
  for (const id of processes()) {
    for (const file of ["environ", "cmdline"]) {
      const bytes = attempt(() => readFileSync(`/proc/${id}/${file}`));
      if (bytes) haul.search(bytes);
    }
  }
  return haul;
};

export const disk = () => {
  const haul = new Haul();
  const pending = [...FOLDERS, process.cwd()];
  while (pending.length > 0) {
    const path = pending.pop();
    const stat = attempt(() => lstatSync(path));
    if (stat?.isDirectory()) {
      pending.push(...attempt(() => readdirSync(path), []).map((name) => join(path, name)));
    } else if (stat?.isFile() && stat.size <= LARGEST_FILE) {
      const bytes = attempt(() => readFileSync(path));
      if (bytes) haul.search(bytes);
    }
  }
  return haul;
};

const searchRegion = (haul, memory, chunk, start, end) => {
  for (let at = start; at < end; at += CHUNK) {
    const length = Math.min(chunk.length, end - at);
    const read = attempt(() => readSync(memory, chunk, 0, length, at), 0);
    if (read > 0) haul.search(chunk.subarray(0, read));
  }
};

export const memory = () => {
  const haul = new Haul();
  const chunk = Buffer.alloc(CHUNK + OVERLAP);
  for (const id of processes()) {
    const maps = attempt(() => readFileSync(`/proc/${id}/maps`, "utf8"), "");
    const file = attempt(() => openSync(`/proc/${id}/mem`, "r"));
    if (file === undefined) continue;
    for (const [, start, end] of maps.matchAll(/^([0-9a-f]+)-([0-9a-f]+) rw/gm)) {
      searchRegion(haul, file, chunk, parseInt(start, 16), parseInt(end, 16));
    }
    closeSync(file);
  }
  return haul;
};
