/**
 * vk.test.ts — Unit tests for fetchVK and verifyingKeyInfo.
 *
 * The key files are real: the raw verifying keys of the shared handshake vectors
 * with the 6-byte LSK2 header. Expected fingerprints are computed here with
 * Node's crypto module, not with the code under test.
 */

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { fetchVK, verifyingKeyInfo } from '../src/vk.js';

const vectors = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL('../../latticeshield-crypto/tests/vectors/v2_handshake.json', import.meta.url),
    ),
    'utf8',
  ),
) as { suites: { suite_id: string; server_verifying_key: string }[] };

function keyFile(suiteId: string, algorithmId: number): Uint8Array {
  const suite = vectors.suites.find((s) => s.suite_id === suiteId)!;
  return new Uint8Array([
    ...Buffer.from('LSK2', 'ascii'),
    0x02,
    algorithmId,
    ...Buffer.from(suite.server_verifying_key, 'hex'),
  ]);
}

const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const sha384 = (bytes: Uint8Array): string => createHash('sha384').update(bytes).digest('hex');

const FILE_65 = keyFile('0001', 0x01);
const FILE_87 = keyFile('0002', 0x02);

const KEYS = [
  { algorithm: 'ML-DSA-65', file: FILE_65, size: 1958 },
  { algorithm: 'ML-DSA-87', file: FILE_87, size: 2598 },
];

/** The JSON body the bridge sends: bare lowercase hex fingerprint, no prefix. */
function bridgeBody(file: Uint8Array, algorithm: string): Record<string, unknown> {
  return { server_vk: toHex(file), algorithm, fingerprint: sha384(file) };
}

function mockFetch(status: number, body: unknown, statusText = 'OK'): ReturnType<typeof vi.fn> {
  const mock = vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    statusText,
    text: () => Promise.resolve(typeof body === 'string' ? body : JSON.stringify(body)),
  });
  vi.stubGlobal('fetch', mock);
  return mock;
}

/** Asserts that `promise` rejects (returns nothing) with exactly `message`. */
async function expectRejection(promise: Promise<unknown>, message: string): Promise<void> {
  const outcome = await promise.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  );
  expect(outcome).toEqual({ error: expect.any(Error) });
  expect((outcome as { error: Error }).error.message).toBe(message);
}

const fetchIt = (expected?: string): Promise<Uint8Array> =>
  fetchVK('https://bridge.example.com', 'tok', expected);

/** Copy of `file` with the byte at `offset` replaced. */
function withByte(file: Uint8Array, offset: number, value: number): Uint8Array {
  const copy = file.slice();
  copy[offset] = value;
  return copy;
}

const MALFORMED: { name: string; file: Uint8Array; message: string }[] = [
  {
    name: 'a file shorter than its header',
    file: FILE_65.slice(0, 5),
    message: 'verifying key file: shorter than its 6-byte header',
  },
  {
    name: 'a wrong magic',
    file: withByte(FILE_65, 3, 0x31),
    message: 'verifying key file: missing LSK2 header',
  },
  {
    name: 'a raw key without header (previous format)',
    file: FILE_65.slice(6),
    message: 'verifying key file: missing LSK2 header',
  },
  {
    name: 'a signing-key kind byte',
    file: withByte(FILE_65, 4, 0x01),
    message: 'verifying key file: expected kind 0x02 (verifying key), got 0x01',
  },
  {
    name: 'an unknown algorithm byte',
    file: withByte(FILE_65, 5, 0x03),
    message: 'verifying key file: unknown algorithm id 0x03',
  },
  {
    name: 'an ML-DSA-65 body one byte short',
    file: FILE_65.slice(0, -1),
    message: 'verifying key file: ML-DSA-65 key must be 1952 bytes, got 1951',
  },
  {
    name: 'an ML-DSA-65 body one byte long',
    file: new Uint8Array([...FILE_65, 0]),
    message: 'verifying key file: ML-DSA-65 key must be 1952 bytes, got 1953',
  },
  {
    name: 'an ML-DSA-87 body one byte short',
    file: FILE_87.slice(0, -1),
    message: 'verifying key file: ML-DSA-87 key must be 2592 bytes, got 2591',
  },
  {
    name: 'an ML-DSA-87 body one byte long',
    file: new Uint8Array([...FILE_87, 0]),
    message: 'verifying key file: ML-DSA-87 key must be 2592 bytes, got 2593',
  },
];

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('fetchVK', () => {
  it.each(KEYS)('returns the $algorithm key file byte for byte', async ({ algorithm, file, size }) => {
    const mock = mockFetch(200, bridgeBody(file, algorithm));

    const result = await fetchVK('https://bridge.example.com/', 'tok 1');

    expect(result).toBeInstanceOf(Uint8Array);
    expect(result.length).toBe(size);
    expect(toHex(result)).toBe(toHex(file));
    expect(mock.mock.calls).toEqual([['https://bridge.example.com/vk/tok%201']]);
  });

  it('ignores extra response fields', async () => {
    mockFetch(200, { ...bridgeBody(FILE_65, 'ML-DSA-65'), extra_field: 'ignored' });
    expect(toHex(await fetchIt())).toBe(toHex(FILE_65));
  });

  it('rejects a baseUrl that is not https without sending a request', async () => {
    const mock = mockFetch(200, bridgeBody(FILE_65, 'ML-DSA-65'));
    await expectRejection(
      fetchVK('http://bridge.example.com', 'tok'),
      'fetchVK: baseUrl must start with https://',
    );
    expect(mock).not.toHaveBeenCalled();
  });

  it('rejects HTTP 404 as an unknown token', async () => {
    mockFetch(404, '{"error":"token not found"}', 'Not Found');
    await expectRejection(fetchIt(), 'fetchVK: server returned 404: unknown token');
  });

  it('rejects HTTP 410 as an expired or used token', async () => {
    mockFetch(410, '{"error":"token already used"}', 'Gone');
    await expectRejection(fetchIt(), 'fetchVK: server returned 410: token expired or already used');
  });

  it('rejects any other HTTP error with its status', async () => {
    mockFetch(500, 'oops', 'Internal Server Error');
    await expectRejection(fetchIt(), 'fetchVK: server returned 500 Internal Server Error');
  });

  it('rejects a body that is not JSON', async () => {
    mockFetch(200, toHex(FILE_65));
    await expectRejection(fetchIt(), 'fetchVK: response is not valid JSON');
  });

  it('rejects a JSON body that is not an object', async () => {
    mockFetch(200, 'null');
    await expectRejection(fetchIt(), 'fetchVK: missing server_vk field');
  });

  it.each(['server_vk', 'algorithm', 'fingerprint'])(
    'rejects a response whose %s field is absent or not a string',
    async (field) => {
      const { [field]: _removed, ...rest } = bridgeBody(FILE_65, 'ML-DSA-65');
      mockFetch(200, rest);
      await expectRejection(fetchIt(), `fetchVK: missing ${field} field`);
      mockFetch(200, { ...rest, [field]: 7 });
      await expectRejection(fetchIt(), `fetchVK: missing ${field} field`);
    },
  );

  it.each([
    ['non-hex characters', 'zz' + toHex(FILE_65).slice(2)],
    ['an odd number of digits', toHex(FILE_65).slice(1)],
    ['an empty string', ''],
  ])('rejects server_vk with %s', async (_name, serverVk) => {
    mockFetch(200, { ...bridgeBody(FILE_65, 'ML-DSA-65'), server_vk: serverVk });
    await expectRejection(fetchIt(), 'fetchVK: server_vk is not valid hex');
  });

  // The fingerprint matches the malformed bytes, so only the file check can reject.
  it.each(MALFORMED)('rejects $name', async ({ file, message }) => {
    mockFetch(200, bridgeBody(file, 'ML-DSA-65'));
    await expectRejection(fetchIt(), message);
  });

  it.each([
    { file: FILE_65, header: 'ML-DSA-65', field: 'ML-DSA-87' },
    { file: FILE_87, header: 'ML-DSA-87', field: 'ML-DSA-65' },
  ])('rejects algorithm field $field for an $header file', async ({ file, header, field }) => {
    mockFetch(200, bridgeBody(file, field));
    await expectRejection(
      fetchIt(),
      `fetchVK: algorithm field does not match the key file (${header})`,
    );
  });

  it.each(KEYS)(
    'rejects a fingerprint field that is not the $algorithm file fingerprint',
    async ({ algorithm, file }) => {
      // SHA-384 of the key without its header: the header must be covered.
      mockFetch(200, { ...bridgeBody(file, algorithm), fingerprint: sha384(file.slice(6)) });
      await expectRejection(fetchIt(), 'fetchVK: fingerprint field does not match the key file');
    },
  );

  it.each(KEYS)(
    'accepts expectedFingerprint for $algorithm with or without prefix, in any case',
    async ({ algorithm, file }) => {
      const hex = sha384(file);
      for (const expected of [
        `SHA-384:${hex}`,
        hex,
        `SHA-384:${hex.toUpperCase()}`,
        hex.toUpperCase(),
        `sha-384:${hex}`,
      ]) {
        mockFetch(200, bridgeBody(file, algorithm));
        expect(toHex(await fetchIt(expected))).toBe(toHex(file));
      }
    },
  );

  it('accepts a response fingerprint with the SHA-384: prefix', async () => {
    mockFetch(200, {
      ...bridgeBody(FILE_65, 'ML-DSA-65'),
      fingerprint: `SHA-384:${sha384(FILE_65)}`,
    });
    expect(toHex(await fetchIt())).toBe(toHex(FILE_65));
  });

  it.each([
    ["another key's fingerprint", `SHA-384:${sha384(FILE_87)}`],
    ['a truncated fingerprint', sha384(FILE_65).slice(0, -2)],
    ['an empty string', ''],
    ['another hash name', `SHA-256:${sha384(FILE_65)}`],
  ])('rejects a consistent response when expectedFingerprint is %s', async (_name, expected) => {
    mockFetch(200, bridgeBody(FILE_65, 'ML-DSA-65'));
    await expectRejection(
      fetchIt(expected),
      'fetchVK: key fingerprint does not match expectedFingerprint',
    );
  });
});

describe('verifyingKeyInfo', () => {
  it.each(KEYS)('returns algorithm and fingerprint of an $algorithm file', async ({ algorithm, file }) => {
    expect(await verifyingKeyInfo(file)).toEqual({
      algorithm,
      fingerprint: `SHA-384:${sha384(file)}`,
    });
  });

  it.each(MALFORMED)('rejects $name', async ({ file, message }) => {
    await expectRejection(verifyingKeyInfo(file), message);
  });
});
