/**
 * vk.ts — VK bootstrap helper.
 *
 * Fetches the server verifying-key file from the bridge's /vk/:token endpoint.
 * The SDK NEVER calls this autonomously — the caller must explicitly invoke it
 * to bootstrap the VK (EC-1).
 */

import type { VerifyingKeyInfo } from './types.js';
import { PQCSessionError } from './types.js';

// ── LSK2 key file layout (match latticeshield-crypto/src/keyfile.rs) ──────────
// magic "LSK2" (4 B) | kind u8 | algorithm id u8 | verifying key

const MAGIC = [0x4c, 0x53, 0x4b, 0x32] as const;
const HEADER_LEN = 6;
const KIND_VERIFYING = 0x02;
const ALGORITHMS: Record<number, { name: VerifyingKeyInfo['algorithm']; keyLen: number }> = {
  0x01: { name: 'ML-DSA-65', keyLen: 1952 },
  0x02: { name: 'ML-DSA-87', keyLen: 2592 },
};

const FINGERPRINT_PREFIX = 'SHA-384:';

/**
 * Upper bound for the response body. The largest valid one is 5349 bytes: 5196 hex
 * digits of an ML-DSA-87 file, 96 of fingerprint, 9 of algorithm name and 48 of JSON
 * syntax and field names. 16 KiB leaves about three times that for extra fields.
 */
const MAX_RESPONSE_BYTES = 16384;
const MAX_STATUS_TEXT_CHARS = 64;

const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

/** The `SHA-384:` prefix is optional and case is ignored. */
export const normalizeFingerprint = (fingerprint: string): string =>
  FINGERPRINT_PREFIX + fingerprint.toLowerCase().replace(/^sha-384:/, '');

/** `fingerprint` may be anything: untyped callers are not held to the signature. */
export const isFingerprint = (fingerprint: unknown): boolean =>
  typeof fingerprint === 'string' && /^(?:sha-384:)?[0-9a-f]{96}$/i.test(fingerprint);

/** Reads the type name from the internal slot of a typed array; undefined for anything else. */
const typedArrayName = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
)!.get!;

/**
 * Whether `value` is a `Uint8Array` (a `Buffer` is one), also when an iframe or another
 * VM context created it: `instanceof` is false for those.
 */
export const isUint8Array = (value: unknown): value is Uint8Array =>
  typedArrayName.call(value) === 'Uint8Array';

/**
 * Whether the buffer of `view` was transferred away. A detached buffer refuses every new
 * view, also an empty one; `ArrayBuffer.prototype.detached` is too recent to rely on.
 */
export function isDetached(view: Uint8Array): boolean {
  try {
    new Uint8Array(view.buffer, 0, 0);
    return false;
  } catch {
    return true;
  }
}

/** Browsers offer `crypto.subtle` only to pages in a secure context. */
function webCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (subtle == null) {
    throw new PQCSessionError(
      'insecure_context',
      'Web Crypto (crypto.subtle) is not available: ' +
        'the page must be a secure context, served over HTTPS or from localhost',
    );
  }
  return subtle;
}

/**
 * Checks an `LSK2` verifying-key file and returns its algorithm and fingerprint,
 * both computed from the bytes. The fingerprint is `SHA-384:<96 lowercase hex>`
 * over the whole file, the same value `latticeshield vk-info` prints.
 *
 * Rejects when the bytes are not a well-formed verifying-key file or their buffer is
 * detached, and with a `PQCSessionError` of code `insecure_context` when Web Crypto is
 * not available.
 */
export async function verifyingKeyInfo(file: Uint8Array): Promise<VerifyingKeyInfo> {
  const subtle = webCrypto();
  if (!isUint8Array(file)) {
    throw new Error('verifying key file: must be a Uint8Array');
  }
  if (isDetached(file)) {
    throw new Error('verifying key file: the Uint8Array has a detached buffer');
  }
  // A copy: the digest takes no shared memory, which could also change after the checks.
  const bytes = new Uint8Array(file);
  if (bytes.length < HEADER_LEN) {
    throw new Error('verifying key file: shorter than its 6-byte header');
  }
  if (MAGIC.some((byte, i) => bytes[i] !== byte)) {
    throw new Error('verifying key file: missing LSK2 header');
  }
  const kind = bytes[4]!;
  if (kind !== KIND_VERIFYING) {
    throw new Error(
      `verifying key file: expected kind 0x02 (verifying key), got 0x${toHex(Uint8Array.of(kind))}`,
    );
  }
  const algorithmId = bytes[5]!;
  const algorithm = ALGORITHMS[algorithmId];
  if (algorithm === undefined) {
    throw new Error(
      `verifying key file: unknown algorithm id 0x${toHex(Uint8Array.of(algorithmId))}`,
    );
  }
  const keyLen = bytes.length - HEADER_LEN;
  if (keyLen !== algorithm.keyLen) {
    throw new Error(
      `verifying key file: ${algorithm.name} key must be ${algorithm.keyLen} bytes, got ${keyLen}`,
    );
  }

  const digest = await subtle.digest('SHA-384', bytes);
  return {
    algorithm: algorithm.name,
    fingerprint: FINGERPRINT_PREFIX + toHex(new Uint8Array(digest)),
  };
}

/**
 * Fetches the verifying-key file from the bridge over HTTPS.
 *
 * The base URL should point to the bridge's TLS listener (e.g. https://host:8440).
 * The install token is a one-time bootstrap token issued by the cloud API.
 *
 * Pass `expectedFingerprint` whenever you can: it is the only check that detects
 * a wrong or hostile server, because the fingerprint in the response comes from
 * that same server. Obtain it from the operator through another channel.
 *
 * @param baseUrl              HTTPS base URL of the bridge TLS listener
 * @param token                Install/registration token for /vk/:token
 * @param expectedFingerprint  SHA-384 fingerprint of the key file, 96 hex digits;
 *                             the `SHA-384:` prefix is optional, case is ignored.
 *                             Checked before the request, so a typo does not use up
 *                             the token. When omitted, any key the server sends is
 *                             accepted.
 * @returns                    The `LSK2` verifying-key file (6-byte header + key),
 *                             the `serverVkFile` option of PQCSession.
 * @throws                     `PQCSessionError` of code `insecure_context`, before the
 *                             request, when Web Crypto is not available.
 */
export async function fetchVK(
  baseUrl: string,
  token: string,
  expectedFingerprint?: string,
): Promise<Uint8Array> {
  if (!baseUrl.startsWith('https://')) {
    throw new Error('fetchVK: baseUrl must start with https://');
  }
  if (expectedFingerprint !== undefined && !isFingerprint(expectedFingerprint)) {
    throw new Error(
      'fetchVK: expectedFingerprint must be 96 hex digits with an optional SHA-384: prefix',
    );
  }
  webCrypto(); // before the request, which uses up the token

  const url = `${baseUrl.replace(/\/$/, '')}/vk/${encodeURIComponent(token)}`;
  const response = await fetch(url);

  if (response.status === 404) {
    throw new Error('fetchVK: server returned 404: unknown token');
  }
  if (response.status === 410) {
    throw new Error('fetchVK: server returned 410: token expired or already used');
  }
  if (!response.ok) {
    const statusText = response.statusText.replace(/\p{Cc}/gu, '').slice(0, MAX_STATUS_TEXT_CHARS);
    throw new Error(`fetchVK: server returned ${response.status} ${statusText}`);
  }

  const text = await readBoundedText(response);

  // Response is JSON: { "server_vk": "<LSK2 file, hex>", "algorithm": "ML-DSA-87",
  // "fingerprint": "<96 hex chars>" }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error('fetchVK: response is not valid JSON');
  }

  const hex = stringField(json, 'server_vk');
  const algorithm = stringField(json, 'algorithm');
  const fingerprint = stringField(json, 'fingerprint');

  if (!/^(?:[0-9a-fA-F]{2})+$/.test(hex)) {
    throw new Error('fetchVK: server_vk is not valid hex');
  }

  const file = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    file[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }

  const info = await verifyingKeyInfo(file);
  if (algorithm !== info.algorithm) {
    throw new Error(`fetchVK: algorithm field does not match the key file (${info.algorithm})`);
  }
  if (normalizeFingerprint(fingerprint) !== info.fingerprint) {
    throw new Error('fetchVK: fingerprint field does not match the key file');
  }
  if (
    expectedFingerprint !== undefined &&
    normalizeFingerprint(expectedFingerprint) !== info.fingerprint
  ) {
    throw new Error('fetchVK: key fingerprint does not match expectedFingerprint');
  }

  return file;
}

/** Reads the body as text; stops as soon as it is over MAX_RESPONSE_BYTES. */
async function readBoundedText(response: Response): Promise<string> {
  const tooLarge = `fetchVK: response is larger than ${MAX_RESPONSE_BYTES} bytes`;
  if (Number(response.headers.get('Content-Length')) > MAX_RESPONSE_BYTES) {
    throw new Error(tooLarge);
  }
  if (response.body === null) return '';

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.length;
    if (size > MAX_RESPONSE_BYTES) {
      // The size error is the one to report, whatever cancelling does.
      reader.cancel().catch(() => {});
      throw new Error(tooLarge);
    }
    text += decoder.decode(value, { stream: true });
  }
}

function stringField(json: unknown, name: string): string {
  const value =
    typeof json === 'object' && json !== null ? (json as Record<string, unknown>)[name] : undefined;
  if (typeof value !== 'string') {
    throw new Error(`fetchVK: missing ${name} field`);
  }
  return value;
}
