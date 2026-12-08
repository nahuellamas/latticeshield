/**
 * record-layer-adversarial.test.ts — the JS client against a committed Rust bridge
 * transcript (latticeshield-crypto/tests/vectors/interop_transcript.json, produced by
 * latticeshield-crypto/tests/record_layer_adversarial.rs) and adversarial frames.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import {
  encodeFrame, decodeFrame, importSessionKey, rotateSessionKey, processKeyRotate, frameAad,
} from '../src/framing.js';
import type { SessionKey, ChannelRole } from '../src/framing.js';
import { FRAME_DATA, FRAME_KEY_ROTATE, KEY_ROTATE_FRAME_LEN } from '../src/types.js';

const SK = () => new Uint8Array(32).fill(0x5a);
const ROT = () => new Uint8Array(32).fill(0xa1);
const PT = new TextEncoder().encode('probe plaintext');
const unhex = (s: string) => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)));
const tx = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL('../../latticeshield-crypto/tests/vectors/interop_transcript.json', import.meta.url),
    ),
    'utf8',
  ),
);

async function sealKr(
  k: SessionKey,
  rot: Uint8Array,
  krSeq: bigint,
  n: Uint8Array = crypto.getRandomValues(new Uint8Array(12)),
): Promise<Uint8Array> {
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: n, additionalData: frameAad(FRAME_KEY_ROTATE, krSeq), tagLength: 128 },
    k.send.aes, rot));
  const f = new Uint8Array(KEY_ROTATE_FRAME_LEN);
  f[0] = FRAME_KEY_ROTATE; f.set(n, 1); f.set(ct, 13);
  return f;
}

describe('Rust transcript interop', () => {
  it('JS client follows a Rust bridge through two KEY_ROTATEs byte for byte', async () => {
    let key = await importSessionKey(unhex(tx.session_key));
    let sendSeq = 0n, recvSeq = 0n, recvInit = false, krr = 0n;
    const n = { s2c: 0, c2s: 0, kr: 0 };
    for (const st of tx.steps) {
      if (st.t === 's2c') {
        const r = await decodeFrame(key, unhex(st.hex), recvSeq, recvInit);
        expect(r.plaintext).toEqual(unhex(st.pt));
        recvSeq = r.seq; recvInit = true; n.s2c++;
      } else if (st.t === 'c2s') {
        expect(key.epoch).toBe(st.epoch);
        expect(sendSeq).toBe(BigInt(st.seq));
        expect(await encodeFrame(key, sendSeq, unhex(st.pt))).toEqual(unhex(st.hex));
        sendSeq += 1n; n.c2s++;
      } else {
        key = await processKeyRotate(key, unhex(st.hex), krr);
        krr += 1n; sendSeq = 0n; recvSeq = 0n; recvInit = false; n.kr++;
      }
    }
    expect(n).toEqual({ s2c: 6, c2s: 6, kr: 2 });
    expect(key.epoch).toBe(2);
  });
});

describe('adversarial frames', () => {
  it('reflection: neither role decodes its own DATA or KEY_ROTATE', async () => {
    for (const role of ['client', 'server'] as ChannelRole[]) {
      const k = await importSessionKey(SK(), role);
      await expect(decodeFrame(k, await encodeFrame(k, 0n, PT), 0n, false)).rejects.toThrow();
      await expect(processKeyRotate(k, await sealKr(k, ROT(), 0n), 0n)).rejects.toThrow();
      expect(k.epoch).toBe(0);
    }
  });

  it('same role on both ends never interoperates', async () => {
    for (const role of ['client', 'server'] as ChannelRole[]) {
      const a = await importSessionKey(SK(), role);
      const b = await importSessionKey(SK(), role);
      await expect(decodeFrame(b, await encodeFrame(a, 0n, PT), 0n, false)).rejects.toThrow();
      await expect(processKeyRotate(b, await sealKr(a, ROT(), 0n), 0n)).rejects.toThrow();
      const a1 = await rotateSessionKey(a, ROT());
      const b1 = await rotateSessionKey(b, ROT());
      await expect(decodeFrame(b1, await encodeFrame(a1, 0n, PT), 0n, false)).rejects.toThrow();
    }
  });

  it('every tampered nonce byte is rejected as nonce mismatch', async () => {
    const client = await importSessionKey(SK());
    const bridge = await importSessionKey(SK(), 'server');
    const f = await encodeFrame(bridge, 0n, PT);
    for (let i = 0; i < 12; i++) {
      const g = f.slice(); g[13 + i] ^= 0x04;
      await expect(decodeFrame(client, g, 0n, false)).rejects.toThrow('nonce mismatch');
    }
    expect((await decodeFrame(client, f, 0n, false)).plaintext).toEqual(PT);
  });

  it('cross-epoch and other-direction frames are rejected; key object stays usable', async () => {
    const client0 = await importSessionKey(SK());
    const bridge0 = await importSessionKey(SK(), 'server');
    const old = await encodeFrame(bridge0, 5n, PT);
    const client1 = await rotateSessionKey(client0, ROT());
    const bridge1 = await rotateSessionKey(bridge0, ROT());
    await expect(decodeFrame(client1, old, 0n, false)).rejects.toThrow('nonce mismatch');
    const rew = old.slice(); rew[24] = 1;
    await expect(decodeFrame(client1, rew, 0n, false)).rejects.not.toThrow('nonce mismatch');
    await expect(decodeFrame(client1, rew, 0n, false)).rejects.toThrow();
    const own = await encodeFrame(client1, 0n, PT);
    const peer = await encodeFrame(bridge1, 0n, PT);
    expect(own.slice(0, 25)).toEqual(peer.slice(0, 25));
    expect(own.slice(25)).not.toEqual(peer.slice(25));
    await expect(decodeFrame(client1, own, 0n, false)).rejects.toThrow();
    // after all the rejections the same key object still works and is at epoch 1
    expect(client1.epoch).toBe(1);
    expect((await decodeFrame(client1, peer, 0n, false)).plaintext).toEqual(PT);
    expect(await encodeFrame(client1, 0n, PT)).toEqual(own);
    // the epoch-0 key object was not mutated by the rotation
    expect(client0.epoch).toBe(0);
  });

  it('a DATA frame re-tagged as KEY_ROTATE is rejected and the key is unchanged', async () => {
    // 32-byte payload: the DATA body has exactly the KEY_ROTATE layout, and seq 0
    // equals the KEY_ROTATE counter 0, so only the authenticated type tells them apart.
    const client = await importSessionKey(SK());
    const bridge = await importSessionKey(SK(), 'server');
    const data = await encodeFrame(bridge, 0n, new Uint8Array(32).fill(0x77));
    const retagged = new Uint8Array(KEY_ROTATE_FRAME_LEN);
    retagged[0] = FRAME_KEY_ROTATE;
    retagged.set(data.slice(13), 1);
    await expect(processKeyRotate(client, retagged, 0n)).rejects.toThrow();
    expect(client.epoch).toBe(0);
    expect((await decodeFrame(client, data, 0n, false)).plaintext).toEqual(new Uint8Array(32).fill(0x77));
  });

  it('a KEY_ROTATE frame re-tagged as DATA is rejected and the key is unchanged', async () => {
    // GCM nonce chosen equal to the DATA nonce for seq 0 / epoch 0 so the nonce check passes.
    const client = await importSessionKey(SK());
    const bridge = await importSessionKey(SK(), 'server');
    const kr = await sealKr(bridge, new Uint8Array(32).fill(0x77), 0n, new Uint8Array(12));
    const retagged = new Uint8Array(1 + 4 + 8 + 12 + 48);
    retagged[0] = FRAME_DATA;
    new DataView(retagged.buffer).setUint32(1, 48, false);
    retagged.set(kr.slice(1), 13);
    await expect(decodeFrame(client, retagged, 0n, false)).rejects.toThrow();
    expect(client.epoch).toBe(0);
    const k1 = await processKeyRotate(client, kr, 0n);
    expect(k1.epoch).toBe(1);
  });
});
