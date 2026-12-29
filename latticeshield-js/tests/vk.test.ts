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
import { runInNewContext } from 'node:vm';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { PQCSessionError } from '../src/types.js';
import { fetchVK, verifyingKeyInfo } from '../src/vk.js';
import { DETACHED } from './support/detached.js';

// The React hook is part of the entry point, but react is an optional peer dependency.
vi.mock('../src/hooks/usePQCSession.js', () => ({ usePQCSession: vi.fn() }));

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

const HEX_65 = sha384(FILE_65);

const EXPECTED_MALFORMED =
  'fetchVK: expectedFingerprint must be 96 hex digits with an optional SHA-384: prefix';
const EXPECTED_MISMATCH = 'fetchVK: key fingerprint does not match expectedFingerprint';
const TOO_LARGE = 'fetchVK: response is larger than 16384 bytes';

const KEYS = [
  { algorithm: 'ML-DSA-65', file: FILE_65, size: 1958 },
  { algorithm: 'ML-DSA-87', file: FILE_87, size: 2598 },
];

/** The JSON body the bridge sends: bare lowercase hex fingerprint, no prefix. */
function bridgeBody(file: Uint8Array, algorithm: string): Record<string, unknown> {
  return { server_vk: toHex(file), algorithm, fingerprint: sha384(file) };
}

type FetchMock = ReturnType<typeof vi.fn>;

function stubResponse(response: Response): FetchMock {
  const mock = vi.fn().mockResolvedValue(response);
  vi.stubGlobal('fetch', mock);
  return mock;
}

function mockFetch(status: number, body: unknown, statusText = 'OK'): FetchMock {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return stubResponse(new Response(text, { status, statusText }));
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

const NO_WEB_CRYPTO =
  'Web Crypto (crypto.subtle) is not available: ' +
  'the page must be a secure context, served over HTTPS or from localhost';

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
  {
    name: 'an ML-DSA-65 header with an ML-DSA-87 body',
    file: withByte(FILE_87, 5, 0x01),
    message: 'verifying key file: ML-DSA-65 key must be 1952 bytes, got 2592',
  },
  {
    name: 'an ML-DSA-87 header with an ML-DSA-65 body',
    file: withByte(FILE_65, 5, 0x02),
    message: 'verifying key file: ML-DSA-87 key must be 2592 bytes, got 1952',
  },
  {
    name: 'a signing-key file (32-byte seed)',
    file: new Uint8Array([...Buffer.from('LSK2', 'ascii'), 0x01, 0x01, ...Buffer.alloc(32, 7)]),
    message: 'verifying key file: expected kind 0x02 (verifying key), got 0x01',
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

  it.each([{}, { subtle: null }])('rejects without Web Crypto before the request, which would use up the token (%o)', async (crypto) => {
    const mock = mockFetch(200, bridgeBody(FILE_65, 'ML-DSA-65'));
    vi.stubGlobal('crypto', crypto);
    const failure = await fetchIt().catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(PQCSessionError);
    expect(failure).toMatchObject({ code: 'insecure_context', message: NO_WEB_CRYPTO });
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
      for (const value of [7, null, [], {}, true]) {
        mockFetch(200, { ...rest, [field]: value });
        await expectRejection(fetchIt(), `fetchVK: missing ${field} field`);
      }
    },
  );

  it.each([
    ['non-hex characters', 'zz' + toHex(FILE_65).slice(2)],
    ['an odd number of digits', toHex(FILE_65).slice(1)],
    ['an empty string', ''],
    ['leading whitespace', ` ${toHex(FILE_65)}`],
    ['trailing whitespace', `${toHex(FILE_65)}\n`],
    ['a 0x prefix', `0x${toHex(FILE_65)}`],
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
    { algorithm: 'ML-DSA-65', file: FILE_65, other: FILE_87 },
    { algorithm: 'ML-DSA-87', file: FILE_87, other: FILE_65 },
  ])(
    "rejects a consistent $algorithm response when another key's fingerprint is expected",
    async ({ algorithm, file, other }) => {
      mockFetch(200, bridgeBody(file, algorithm));
      await expectRejection(fetchIt(`SHA-384:${sha384(other)}`), EXPECTED_MISMATCH);
    },
  );

  it.each(KEYS)(
    'rejects every single-digit change of the expected $algorithm fingerprint',
    async ({ algorithm, file }) => {
      const hex = sha384(file);
      for (let i = 0; i < hex.length; i++) {
        for (const digit of '0123456789abcdef'.replace(hex[i]!, '')) {
          mockFetch(200, bridgeBody(file, algorithm));
          await expectRejection(
            fetchIt(hex.slice(0, i) + digit + hex.slice(i + 1)),
            EXPECTED_MISMATCH,
          );
        }
      }
    },
  );

  it('rejects every proper prefix of the expected fingerprint without a request', async () => {
    const mock = mockFetch(200, bridgeBody(FILE_65, 'ML-DSA-65'));
    const hex = sha384(FILE_65);
    for (const full of [hex, `SHA-384:${hex}`]) {
      for (let length = 0; length < full.length; length++) {
        await expectRejection(fetchIt(full.slice(0, length)), EXPECTED_MALFORMED);
      }
    }
    expect(mock).toHaveBeenCalledTimes(0);
  });

  it.each<[string, unknown]>([
    ['an empty string', ''],
    ['the prefix alone', 'SHA-384:'],
    ['95 digits', HEX_65.slice(1)],
    ['97 digits', `${HEX_65}0`],
    ['leading whitespace', ` ${HEX_65}`],
    ['trailing whitespace', `${HEX_65}\n`],
    ['a double prefix', `SHA-384:SHA-384:${HEX_65}`],
    ['another hash name', `SHA-256:${HEX_65}`],
    ['non-hex characters', `g${HEX_65.slice(1)}`],
    ['null', null],
    ['a number', 384],
    ['an object', { fingerprint: HEX_65 }],
  ])('rejects expectedFingerprint given as %s without a request', async (_name, expected) => {
    const mock = mockFetch(200, bridgeBody(FILE_65, 'ML-DSA-65'));
    await expectRejection(fetchIt(expected as string), EXPECTED_MALFORMED);
    expect(mock).toHaveBeenCalledTimes(0);
  });

  it('does not pin the key when expectedFingerprint is undefined', async () => {
    mockFetch(200, bridgeBody(FILE_87, 'ML-DSA-87'));
    expect(toHex(await fetchIt(undefined))).toBe(toHex(FILE_87));
  });

  it('rejects another key whose fingerprint field repeats expectedFingerprint', async () => {
    mockFetch(200, { ...bridgeBody(FILE_87, 'ML-DSA-87'), fingerprint: HEX_65 });
    await expectRejection(
      fetchIt(HEX_65),
      'fetchVK: fingerprint field does not match the key file',
    );
  });

  it.each(KEYS)('accepts upper-case hex in the $algorithm response', async ({ algorithm, file }) => {
    const body = bridgeBody(file, algorithm);
    mockFetch(200, {
      ...body,
      server_vk: toHex(file).toUpperCase(),
      fingerprint: sha384(file).toUpperCase(),
    });
    expect(toHex(await fetchIt())).toBe(toHex(file));
  });

  it.each(['', ' ML-DSA-65', 'ML-DSA-65 ', 'ml-dsa-65'])(
    'rejects algorithm field "%s"',
    async (algorithm) => {
      mockFetch(200, bridgeBody(FILE_65, algorithm));
      await expectRejection(
        fetchIt(),
        'fetchVK: algorithm field does not match the key file (ML-DSA-65)',
      );
    },
  );

  it('strips control characters from the status text and truncates it', async () => {
    const response = new Response('oops', { status: 500 });
    // The Response constructor refuses CR and LF, so set the property directly.
    Object.defineProperty(response, 'statusText', {
      value: `Bad\r\nInjected: 1\u0000\u001b\u007f\u0085${'x'.repeat(1000)}`,
    });
    stubResponse(response);
    await expectRejection(
      fetchIt(),
      `fetchVK: server returned 500 BadInjected: 1${'x'.repeat(64 - 14)}`,
    );
  });

  it('accepts a body of exactly 16384 bytes and rejects one more before parsing', async () => {
    const body = JSON.stringify(bridgeBody(FILE_87, 'ML-DSA-87'));
    mockFetch(200, body.padEnd(16384));
    expect(toHex(await fetchIt())).toBe(toHex(FILE_87));

    // Not JSON: the size message proves that the size is checked first.
    mockFetch(200, 'x'.repeat(16385));
    await expectRejection(fetchIt(), TOO_LARGE);
  });

  it('stops reading a body without Content-Length once it is over the limit', async () => {
    let chunks = 0;
    const cancel = vi.fn();
    const endless = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          chunks++;
          if (chunks > 100) controller.close();
          else controller.enqueue(new Uint8Array(1024));
        },
        cancel,
      },
      { highWaterMark: 0 },
    );
    stubResponse(new Response(endless));
    await expectRejection(fetchIt(), TOO_LARGE);
    expect(chunks).toBe(17);
    expect(cancel).toHaveBeenCalledTimes(1);
  });

  it('rejects a Content-Length over the limit without reading the body', async () => {
    const pull = vi.fn();
    const body = new ReadableStream<Uint8Array>({ pull }, { highWaterMark: 0 });
    stubResponse(new Response(body, { headers: { 'Content-Length': '16385' } }));
    await expectRejection(fetchIt(), TOO_LARGE);
    expect(pull).not.toHaveBeenCalled();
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

  it('accepts a Buffer', async () => {
    expect((await verifyingKeyInfo(Buffer.from(FILE_65))).algorithm).toBe('ML-DSA-65');
  });

  it('accepts a Uint8Array created in another realm', async () => {
    const foreign = runInNewContext('Uint8Array.from(bytes)', { bytes: [...FILE_65] }) as Uint8Array;
    expect(foreign).not.toBeInstanceOf(Uint8Array);
    expect(await verifyingKeyInfo(foreign)).toEqual({
      algorithm: 'ML-DSA-65',
      fingerprint: `SHA-384:${HEX_65}`,
    });
  });

  it('hashes a private copy of an array on a SharedArrayBuffer', async () => {
    const shared = new Uint8Array(new SharedArrayBuffer(FILE_65.length + 2), 1, FILE_65.length);
    shared.set(FILE_65);
    const info = verifyingKeyInfo(shared);
    expect(toHex(shared)).toBe(toHex(FILE_65));
    shared.fill(0); // another thread may write at any time
    expect(await info).toEqual({ algorithm: 'ML-DSA-65', fingerprint: `SHA-384:${HEX_65}` });
  });

  it.each(DETACHED)('rejects a detached array %s', async (_kind, make, around) => {
    const file = make(FILE_65);
    await around(() =>
      expectRejection(
        verifyingKeyInfo(file),
        'verifying key file: the Uint8Array has a detached buffer',
      ));
  });

  it.each([
    ['crypto.subtle', {}],
    ['crypto.subtle (null)', { subtle: null }],
    ['a crypto object', undefined],
  ])('rejects with insecure_context without %s', async (_missing, crypto) => {
    vi.stubGlobal('crypto', crypto);
    const failure = await verifyingKeyInfo(FILE_65).catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(PQCSessionError);
    expect(failure).toMatchObject({ code: 'insecure_context', message: NO_WEB_CRYPTO });
  });

  it.each<[string, unknown]>([
    ...['Uint16Array.from(bytes)', 'Uint8Array.from(bytes).buffer',
      'new DataView(Uint8Array.from(bytes).buffer)', 'Array.from(bytes)',
    ].map((code): [string, unknown] => [
      `${code} from another realm`, runInNewContext(code, { bytes: [...FILE_65] }),
    ]),
    ['a Uint16Array with the same elements', Uint16Array.from(FILE_65)],
    ['a plain array', Array.from(FILE_65)],
    ['an ArrayBuffer', FILE_65.slice().buffer],
    ['a hex string', toHex(FILE_65)],
    ['null', null],
    ['undefined', undefined],
  ])('rejects %s', async (_name, file) => {
    await expectRejection(
      verifyingKeyInfo(file as Uint8Array),
      'verifying key file: must be a Uint8Array',
    );
  });

  it.each(KEYS)(
    'rejects every single-byte change in the $algorithm header and leaves the input untouched',
    async ({ file }) => {
      for (let offset = 0; offset < 6; offset++) {
        for (let value = 0; value < 256; value++) {
          if (value === file[offset]) continue;
          const changed = withByte(file, offset, value);
          const before = Buffer.from(changed);
          await expect(verifyingKeyInfo(changed)).rejects.toThrow(/^verifying key file: /);
          expect(before.equals(changed)).toBe(true);
        }
      }
    },
  );

  it('is exported from the package entry point with fetchVK', async () => {
    const entry = await import('../src/index.js');
    expect(entry.verifyingKeyInfo).toBe(verifyingKeyInfo);
    expect(entry.fetchVK).toBe(fetchVK);
  });
});
