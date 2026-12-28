/**
 * worker-thread.mjs — first module of the thread behind `ThreadWorker`: gives the
 * shipped worker the two things a browser and a bundler would, its global scope and the
 * bare import `latticeshield-wasm`, and loads it. Node strips the worker's types.
 */
import { registerHooks } from 'node:module';
import { parentPort, workerData } from 'node:worker_threads';

const wasmModule = new URL('./wasm-module.mjs', import.meta.url).href;
registerHooks({
  resolve: (specifier, context, next) =>
    specifier === 'latticeshield-wasm'
      ? { url: wasmModule, shortCircuit: true }
      : next(specifier, context),
});

// As in a browser, `self` is the global object: the wasm module looks for `crypto` there.
Object.assign(globalThis, {
  self: globalThis,
  // Messages that came before wait in the port until this call.
  addEventListener: (type, handler) => parentPort.on(type, (data) => handler({ data })),
  postMessage: (message, transfer) => parentPort.postMessage(message, transfer),
});

await import(workerData.url);
