/**
 * thread-worker.ts — the Web Worker interface the SDK uses, over a Node worker thread:
 * a real thread with its own module instances, real structured clone and transfer.
 */
import { pathToFileURL } from 'node:url';
import { Worker as Thread, type TransferListItem } from 'node:worker_threads';
import { WASM_PACKAGE } from './artifacts.js';

export class ThreadWorker extends EventTarget {
  private static readonly live = new Set<ThreadWorker>();
  private readonly thread: Thread;

  constructor(url: string) {
    super();
    this.thread = new Thread(new URL('./worker-thread.mjs', import.meta.url), {
      // The SDK names the compiled file; the source next to it is what runs here.
      workerData: {
        url: url.replace(/\.js$/, '.ts'),
        wasmPackage: pathToFileURL(WASM_PACKAGE).href,
      },
    });
    ThreadWorker.live.add(this);
    this.thread.on('message', (data) => {
      // A browser delivers nothing after terminate().
      if (ThreadWorker.live.has(this)) this.dispatchEvent(new MessageEvent('message', { data }));
    });
    this.thread.on('error', (e: Error) => {
      this.dispatchEvent(Object.assign(new Event('error'), { message: e.message }));
    });
  }

  postMessage(message: unknown, transfer: Transferable[] = []): void {
    this.thread.postMessage(message, transfer as unknown as TransferListItem[]);
  }

  terminate(): void {
    ThreadWorker.live.delete(this);
    void this.thread.terminate();
  }

  static terminateAll(): void {
    for (const worker of ThreadWorker.live) worker.terminate();
  }
}
