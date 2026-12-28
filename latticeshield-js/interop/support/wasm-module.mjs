/**
 * wasm-module.mjs — the built `--target web` package as the worker imports it. Only the
 * initializer differs: its default reads the .wasm file with `fetch`, which in Node does
 * not take file URLs.
 */
import { readFile } from 'node:fs/promises';
import { workerData } from 'node:worker_threads';

const built = await import(new URL('latticeshield_wasm.js', workerData.wasmPackage).href);

export const { WasmClientSession } = built;
export default async () =>
  built.default({
    module_or_path: await readFile(new URL('latticeshield_wasm_bg.wasm', workerData.wasmPackage)),
  });
