import { readFileSync } from "node:fs";

const packageJson = readFileSync(new URL("../package.json", import.meta.url), "utf-8");
const lockPath = new URL("../package-lock.json", import.meta.url);
let packageLock = "";
try {
  packageLock = readFileSync(lockPath, "utf-8");
} catch {
  packageLock = "";
}

const haystacks = [packageJson, packageLock];
const banned = "@tanstack";

if (haystacks.some((text) => text.includes(banned))) {
  console.error("Dependency policy violation: @tanstack packages are not allowed.");
  process.exit(1);
}

console.log("No @tanstack dependencies detected.");
