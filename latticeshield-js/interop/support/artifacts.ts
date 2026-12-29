/**
 * artifacts.ts — what the harness runs but does not build: the bridge and CLI binaries
 * and the wasm package. As vitest's globalSetup it stops the run, naming the build
 * commands, when one is missing or older than its sources.
 */
import { readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { setDefaultCACertificates } from 'node:tls';

const target = fileURLToPath(new URL('../../../target/', import.meta.url));

export const BRIDGE_BIN = `${target}debug/latticeshield-bridge`;
export const CLI_BIN = `${target}debug/latticeshield`;
export const WASM_PACKAGE = `${target}interop/latticeshield-wasm/`;

const BUILD_COMMANDS = `Build them from the root of the repository:
  cargo build --locked -p latticeshield-bridge -p latticeshield-cli
  wasm-pack build latticeshield-wasm --target web --no-opt --out-dir ../target/interop/latticeshield-wasm`;

/** Each artifact with the file where cargo lists the workspace sources it compiled. */
const ARTIFACTS = [
  [BRIDGE_BIN, `${BRIDGE_BIN}.d`],
  [CLI_BIN, `${CLI_BIN}.d`],
  [
    `${WASM_PACKAGE}latticeshield_wasm_bg.wasm`,
    `${target}wasm32-unknown-unknown/release/latticeshield_wasm.d`,
  ],
] as const;

const modified = (path: string): number | undefined =>
  statSync(path, { throwIfNoEntry: false })?.mtimeMs;

/** Why `artifact` cannot be used, if so. A changed manifest or lockfile is not detected. */
function problem(artifact: string, sourceList: string): string | undefined {
  const built = modified(artifact);
  if (built === undefined) return `${artifact} does not exist`;
  if (modified(sourceList) === undefined) return `${sourceList} does not exist`;
  // "artifact: source source ...", with the spaces of a path escaped.
  const [, ...sources] = readFileSync(sourceList, 'utf8').trim().split(/(?<!\\)\s+/);
  const changed = sources
    .map((source) => source.replaceAll('\\ ', ' '))
    .find((source) => (modified(source) ?? Infinity) > built);
  return changed && `${artifact} is older than ${changed}`;
}

export default function checkArtifacts(): void {
  if (typeof setDefaultCACertificates !== 'function') {
    throw new Error(`the interop tests need Node 22.19 or later, this is ${process.version}`);
  }
  const problems = ARTIFACTS.map(([artifact, list]) => problem(artifact, list)).filter(Boolean);
  if (problems.length > 0) {
    throw new Error(`the interop tests cannot run:\n  ${problems.join('\n  ')}\n${BUILD_COMMANDS}`);
  }
}
