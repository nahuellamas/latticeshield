/**
 * vk.ts — VK bootstrap helper.
 *
 * Fetches the server verifying-key file from the bridge's /vk/:token endpoint.
 * The SDK NEVER calls this autonomously — the caller must explicitly invoke it
 * to bootstrap the VK (EC-1).
 */

import type { VerifyingKeyInfo } from './types.js';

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

const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

/** The `SHA-384:` prefix is optional and case is ignored. */
const normalizeFingerprint = (fingerprint: string): string =>
  FINGERPRINT_PREFIX + fingerprint.toLowerCase().replace(/^sha-384:/, '');

/**
 * Checks an `LSK2` verifying-key file and returns its algorithm and fingerprint,
 * both computed from the bytes. The fingerprint is `SHA-384:<96 lowercase hex>`
 * over the whole file, the same value `latticeshield vk-info` prints.
 *
 * Rejects when the bytes are not a well-formed verifying-key file.
 */
export async function verifyingKeyInfo(file: Uint8Array): Promise<VerifyingKeyInfo> {
  if (file.length < HEADER_LEN) {
    throw new Error('verifying key file: shorter than its 6-byte header');
  }
  if (MAGIC.some((byte, i) => file[i] !== byte)) {
    throw new Error('verifying key file: missing LSK2 header');
  }
  const kind = file[4]!;
  if (kind !== KIND_VERIFYING) {
    throw new Error(
      `verifying key file: expected kind 0x02 (verifying key), got 0x${toHex(Uint8Array.of(kind))}`,
    );
  }
  const algorithmId = file[5]!;
  const algorithm = ALGORITHMS[algorithmId];
  if (algorithm === undefined) {
    throw new Error(
      `verifying key file: unknown algorithm id 0x${toHex(Uint8Array.of(algorithmId))}`,
    );
  }
  const keyLen = file.length - HEADER_LEN;
  if (keyLen !== algorithm.keyLen) {
    throw new Error(
      `verifying key file: ${algorithm.name} key must be ${algorithm.keyLen} bytes, got ${keyLen}`,
    );
  }

  // Cast: crypto.subtle expects an ArrayBuffer-backed view
  const digest = await crypto.subtle.digest('SHA-384', file as Uint8Array<ArrayBuffer>);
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
 *                             the `SHA-384:` prefix is optional, case is ignored
 * @returns                    The `LSK2` verifying-key file (6-byte header + key)
 */
export async function fetchVK(
  baseUrl: string,
  token: string,
  expectedFingerprint?: string,
): Promise<Uint8Array> {
  if (!baseUrl.startsWith('https://')) {
    throw new Error('fetchVK: baseUrl must start with https://');
  }

  const url = `${baseUrl.replace(/\/$/, '')}/vk/${encodeURIComponent(token)}`;
  const response = await fetch(url);

  if (response.status === 404) {
    throw new Error('fetchVK: server returned 404: unknown token');
  }
  if (response.status === 410) {
    throw new Error('fetchVK: server returned 410: token expired or already used');
  }
  if (!response.ok) {
    throw new Error(`fetchVK: server returned ${response.status} ${response.statusText}`);
  }

  const text = await response.text();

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

function stringField(json: unknown, name: string): string {
  const value =
    typeof json === 'object' && json !== null ? (json as Record<string, unknown>)[name] : undefined;
  if (typeof value !== 'string') {
    throw new Error(`fetchVK: missing ${name} field`);
  }
  return value;
}
