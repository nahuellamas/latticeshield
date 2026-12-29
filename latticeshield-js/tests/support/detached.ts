/**
 * detached.ts — a `Uint8Array` whose buffer was transferred away, as postMessage(…,
 * [buffer]) leaves it: still a `Uint8Array`, with no memory behind it.
 */
import { runInNewContext } from 'node:vm';

function detach(view: Uint8Array): Uint8Array {
  const buffer = view.buffer as ArrayBuffer;
  structuredClone(buffer, { transfer: [buffer] });
  return view;
}

/** Runs `action` as on a runtime older than `ArrayBuffer.prototype.detached` (ES2024). */
async function withoutDetachedGetter(action: () => unknown): Promise<void> {
  const getter = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'detached');
  Reflect.deleteProperty(ArrayBuffer.prototype, 'detached');
  try {
    await action();
  } finally {
    if (getter) Object.defineProperty(ArrayBuffer.prototype, 'detached', getter);
  }
}

type Around = (action: () => unknown) => Promise<void>;
const asIs: Around = async (action) => {
  await action();
};

/** `make` detaches an array that held `bytes`; the code under test runs inside `around`. */
export const DETACHED: [string, (bytes: Uint8Array) => Uint8Array, Around][] = [
  ['of this realm', (bytes) => detach(Uint8Array.from(bytes)), asIs],
  ['of another realm', (bytes) =>
    detach(runInNewContext('Uint8Array.from(bytes)', { bytes: [...bytes] }) as Uint8Array), asIs],
  ['on a runtime without ArrayBuffer.prototype.detached', (bytes) =>
    detach(Uint8Array.from(bytes)), withoutDetachedGetter],
];
