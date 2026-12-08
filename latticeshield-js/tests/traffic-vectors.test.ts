/**
 * traffic-vectors.test.ts — per-direction traffic keys, shared with Rust.
 *
 * Reads latticeshield-crypto/tests/vectors/traffic_keys.json, the same file
 * consumed by latticeshield-crypto/tests/traffic_key_vectors.rs, so both
 * implementations are proven to derive the same keys and frames.
 */

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import {
  encodeFrame,
  decodeFrame,
  importSessionKey,
  rotateSessionKey,
  processKeyRotate,
  frameAad,
} from '../src/framing.js';
import type { SessionKey } from '../src/framing.js';
import { FRAME_KEY_ROTATE, KEY_ROTATE_FRAME_LEN } from '../src/types.js';

const vectors = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL('../../latticeshield-crypto/tests/vectors/traffic_keys.json', import.meta.url),
    ),
    'utf8',
  ),
) as Record<string, string>;

function hex(name: string): Uint8Array {
  const s = vectors[name];
  if (s === undefined) throw new Error(`missing vector ${name}`);
  return Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)));
}

/** Encrypts 32 known raw bytes with an imported key to fingerprint it (keys are non-extractable). */
async function fingerprint(aes: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, aes, new Uint8Array(16)),
  );
}

async function rawAes(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
}

describe('traffic key vectors (shared with Rust)', () => {
  it('session key derives both traffic keys', async () => {
    const client = await importSessionKey(hex('session_key'));
    expect(await fingerprint(client.send.aes)).toEqual(
      await fingerprint(await rawAes(hex('traffic_key_c2s'))),
    );
    expect(await fingerprint(client.recv.aes)).toEqual(
      await fingerprint(await rawAes(hex('traffic_key_s2c'))),
    );
  });

  it('frame 0 in each direction, before and after one rotation', async () => {
    const pt = hex('plaintext');
    let client: SessionKey = await importSessionKey(hex('session_key'));
    let bridge: SessionKey = await importSessionKey(hex('session_key'), 'server');

    expect(await encodeFrame(client, 0n, pt)).toEqual(hex('frame0_c2s_epoch0'));
    expect(await encodeFrame(bridge, 0n, pt)).toEqual(hex('frame0_s2c_epoch0'));
    expect((await decodeFrame(client, hex('frame0_s2c_epoch0'), 0n, false)).plaintext).toEqual(pt);

    client = await rotateSessionKey(client, hex('rotation_nonce'));
    bridge = await rotateSessionKey(bridge, hex('rotation_nonce'));
    expect(client.epoch).toBe(1);

    expect(await encodeFrame(client, 0n, pt)).toEqual(hex('frame0_c2s_epoch1'));
    expect(await encodeFrame(bridge, 0n, pt)).toEqual(hex('frame0_s2c_epoch1'));
    expect((await decodeFrame(client, hex('frame0_s2c_epoch1'), 0n, false)).plaintext).toEqual(pt);
  });
});

describe('epoch tracking across KEY_ROTATE (regression)', () => {
  /** KEY_ROTATE frame as the bridge sends it: rotation nonce sealed under the s2c key. */
  async function bridgeKeyRotate(bridge: SessionKey, rotationNonce: Uint8Array): Promise<Uint8Array> {
    const gcmNonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: gcmNonce, additionalData: frameAad(FRAME_KEY_ROTATE, 0n), tagLength: 128 },
        bridge.send.aes,
        rotationNonce,
      ),
    );
    const frame = new Uint8Array(KEY_ROTATE_FRAME_LEN);
    frame[0] = FRAME_KEY_ROTATE;
    frame.set(gcmNonce, 1);
    frame.set(ct, 13);
    return frame;
  }

  it('after a KEY_ROTATE, a bridge frame with epoch 1 decodes and the client sends with epoch 1', async () => {
    const pt = hex('plaintext');
    const client0 = await importSessionKey(hex('session_key'));
    const bridge0 = await importSessionKey(hex('session_key'), 'server');

    const client1 = await processKeyRotate(client0, await bridgeKeyRotate(bridge0, hex('rotation_nonce')), 0n);
    expect(client1.epoch).toBe(1);

    // Bridge frame produced by Rust at epoch 1 (nonce bytes 8..12 = 00 00 00 01).
    const bridgeFrame = hex('frame0_s2c_epoch1');
    expect(Array.from(bridgeFrame.slice(13 + 8, 13 + 12))).toEqual([0, 0, 0, 1]);
    expect((await decodeFrame(client1, bridgeFrame, 0n, false)).plaintext).toEqual(pt);

    // The client now sends with epoch 1, byte-identical to the Rust vector.
    const sent = await encodeFrame(client1, 0n, pt);
    expect(Array.from(sent.slice(13 + 8, 13 + 12))).toEqual([0, 0, 0, 1]);
    expect(sent).toEqual(hex('frame0_c2s_epoch1'));

    // Previous-epoch frames are rejected by the nonce check.
    await expect(decodeFrame(client1, hex('frame0_s2c_epoch0'), 0n, false)).rejects.toThrow(
      'nonce mismatch',
    );
  });

  it('a KEY_ROTATE sealed under the client send key (wrong direction) is rejected', async () => {
    const client = await importSessionKey(hex('session_key'));
    const reflected = await bridgeKeyRotate(client, hex('rotation_nonce'));
    await expect(processKeyRotate(client, reflected, 0n)).rejects.toThrow();
    expect(client.epoch).toBe(0);
  });
});
