/**
 * framing.ts — Wire framing v3 encode/decode for latticeshield-js.
 *
 * Reimplements `latticeshield-crypto/src/channel.rs` in TypeScript using
 * `crypto.subtle` (AES-256-GCM) and BigInt for u64 sequence counters.
 *
 * DATA frame layout (sent/received per frame):
 *   [0x01][4B u32 BE len][8B u64 BE seq][12B nonce][ciphertext][16B GCM tag]
 *
 *   - len     = ciphertext.length + 16 (tag is included in the count)
 *   - seq     = monotonically increasing BigInt counter
 *   - nonce   = deterministic (EC-7): [seq as 8B BE][epoch as 4B BE]
 *   - AAD     = 0x01 || seq as 8B BE (frame type and seq authenticated, not encrypted)
 *
 * KEY_ROTATE frame layout (61 bytes total):
 *   [0x02][12B GCM nonce][32B encrypted rotation nonce][16B GCM tag]
 *   - AAD = 0x02 || key_rotate_recv_seq as 8B BE
 *
 * Key schedule (matches channel.rs): the handshake session key is never used
 * directly. Two traffic keys are derived with HKDF-SHA256 expand (session key
 * as PRK): "latticeshield-v1-traffic-c2s" (browser to bridge) and
 * "latticeshield-v1-traffic-s2c" (bridge to browser). The browser is the
 * client: it sends with c2s and receives with s2c. KEY_ROTATE ratchets each
 * direction separately and increments the epoch carried in nonce bytes 8..12.
 */

import { FRAME_DATA, FRAME_KEY_ROTATE, KEY_ROTATE_FRAME_LEN } from "./types";

// ── u64 range constant ────────────────────────────────────────────────────────

/** Maximum value of a u64: 2^64 - 1. Used for overflow guards in seqToNonce/seqToAad. */
export const MAX_U64 = (1n << 64n) - 1n;

// ── Session key type ──────────────────────────────────────────────────────────

/**
 * One traffic direction: an AES-GCM key for encrypt/decrypt and a companion
 * HKDF key imported from the same raw bytes for the rotation ratchet.
 *
 * Web Crypto requires the baseKey for HKDF to have algorithm.name === 'HKDF',
 * so the same 32 raw bytes are imported twice. Both are non-extractable (EC-2)
 * and the raw bytes are zeroized after import.
 */
export interface DirectionKey {
  /** AES-256-GCM key. Non-extractable. */
  aes: CryptoKey;
  /** HKDF base key for the KEY_ROTATE ratchet. Non-extractable. */
  hkdf: CryptoKey;
}

/** Side of the connection. The browser SDK is always the client. */
export type ChannelRole = "client" | "server";

/** Per-direction traffic keys plus the current key epoch. */
export interface SessionKey {
  role: ChannelRole;
  /** Key for frames this side sends (c2s for the client). */
  send: DirectionKey;
  /** Key for frames this side receives (s2c for the client). */
  recv: DirectionKey;
  /** Key epoch: 0 at session start, +1 on every KEY_ROTATE. Nonce bytes 8..12. */
  epoch: number;
}

const TRAFFIC_INFO_C2S = "latticeshield-v1-traffic-c2s";
const TRAFFIC_INFO_S2C = "latticeshield-v1-traffic-s2c";
const ROTATION_INFO_C2S = "latticeshield-v1-key-rotation-c2s";
const ROTATION_INFO_S2C = "latticeshield-v1-key-rotation-s2c";

/** Imports 32 raw bytes as a DirectionKey and zeroizes them. */
async function importDirectionKey(raw: Uint8Array): Promise<DirectionKey> {
  const [aes, hkdf] = await Promise.all([
    crypto.subtle.importKey(
      "raw",
      raw as Uint8Array<ArrayBuffer>,
      { name: "AES-GCM", length: 256 },
      false, // non-extractable (EC-2)
      ["encrypt", "decrypt"],
    ),
    crypto.subtle.importKey(
      "raw",
      raw as Uint8Array<ArrayBuffer>,
      { name: "HKDF" },
      false, // non-extractable (EC-2)
      ["deriveKey", "deriveBits"],
    ),
  ]);
  raw.fill(0);
  return { aes, hkdf };
}

// ── Nonce helpers ─────────────────────────────────────────────────────────────

/**
 * Derives the deterministic 12-byte AES-GCM nonce for a DATA frame.
 *
 * Layout: [seq as 8B big-endian (bytes 0-7)][epoch as 4B big-endian (bytes 8-11)]
 *
 * Matches the Rust EncryptedChannel wire format: nonce[0..8] = seq_be, nonce[8..12] = epoch_be.
 * This matches EC-7 (deterministic nonce derived from seq) and avoids the
 * birthday problem that random nonces would introduce with AES-GCM.
 */
export function seqToNonce(seq: bigint, epoch: number): Uint8Array {
  if (seq < 0n || seq > MAX_U64) {
    throw new RangeError(`seq out of u64 range: ${seq}`);
  }
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
    throw new RangeError(`epoch out of u32 range: ${epoch}`);
  }
  const nonce = new Uint8Array(12);
  const view = new DataView(nonce.buffer);
  view.setBigUint64(0, seq, false);
  view.setUint32(8, epoch, false);
  return nonce;
}

/**
 * Encodes seq as an 8-byte big-endian Uint8Array — used as AEAD AAD.
 */
export function seqToAad(seq: bigint): Uint8Array {
  if (seq < 0n || seq > MAX_U64) {
    throw new RangeError(`seq out of u64 range: ${seq}`);
  }
  const aad = new Uint8Array(8);
  const view = new DataView(aad.buffer);
  view.setBigUint64(0, seq, false);
  return aad;
}

/**
 * GCM associated data for a frame: the frame type byte followed by the counter
 * (DATA seq or KEY_ROTATE counter) as 8B BE. Binding the type stops a DATA frame
 * being accepted as KEY_ROTATE or the reverse. Matches Rust `frame_aad`.
 */
export function frameAad(frameType: number, counter: bigint): Uint8Array {
  const aad = new Uint8Array(9);
  aad[0] = frameType;
  aad.set(seqToAad(counter), 1);
  return aad;
}

// ── DATA frame encode ─────────────────────────────────────────────────────────

/**
 * Encrypts `plaintext` under the send key and encodes it as a v3 DATA frame.
 *
 * The caller is responsible for incrementing `send_seq` after each call.
 *
 * @param key       SessionKey (uses key.send.aes and key.epoch)
 * @param seq       Current send sequence number (BigInt)
 * @param plaintext Plaintext bytes to encrypt
 * @returns Full wire frame: [0x01][4B len][8B seq][12B nonce][ct+16B tag]
 */
export async function encodeFrame(
  key: SessionKey,
  seq: bigint,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  const nonce = seqToNonce(seq, key.epoch);
  const aad = frameAad(FRAME_DATA, seq);

  // AES-256-GCM: returns ciphertext || 16B tag as a single buffer
  // Cast to Uint8Array<ArrayBuffer> — crypto.subtle expects ArrayBuffer-backed views
  const ctWithTag = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
        tagLength: 128,
      },
      key.send.aes,
      plaintext as Uint8Array<ArrayBuffer>,
    ),
  );

  // len field = ciphertext_len + tag_len (16) — tag is part of ctWithTag
  const len = ctWithTag.length; // already includes 16B tag from AES-GCM

  // Frame layout: tag(1) + len(4) + seq(8) + nonce(12) + ct+tag
  const frame = new Uint8Array(1 + 4 + 8 + 12 + ctWithTag.length);
  const view = new DataView(frame.buffer);

  let offset = 0;
  frame[offset] = FRAME_DATA;
  offset += 1;

  view.setUint32(offset, len, false); // big-endian u32
  offset += 4;

  view.setBigUint64(offset, seq, false); // big-endian u64
  offset += 8;

  frame.set(nonce, offset);
  offset += 12;

  frame.set(ctWithTag, offset);

  return frame;
}

// ── DATA frame decode ─────────────────────────────────────────────────────────

/**
 * Decodes and decrypts a v3 DATA frame.
 *
 * Validates:
 *   - Tag byte is 0x01
 *   - Frame is large enough to contain the declared payload
 *   - seq > recv_seq (replay protection — throws on violation)
 *   - the carried nonce equals seqToNonce(seq, key.epoch)
 *
 * @param key       SessionKey (uses key.recv.aes and key.epoch)
 * @param buf       Raw wire bytes (exactly one frame)
 * @param recvSeq   Current recv_seq counter value
 * @param recvInitialized  Whether any frame has been received yet (false = bootstrap)
 * @returns { plaintext, seq } — caller updates recv_seq to seq
 */
export async function decodeFrame(
  key: SessionKey,
  buf: Uint8Array,
  recvSeq: bigint,
  recvInitialized: boolean,
): Promise<{ plaintext: Uint8Array; seq: bigint }> {
  if (buf.length < 1 + 4 + 8 + 12) {
    throw new Error(`frame too short: ${buf.length} bytes`);
  }

  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let offset = 0;

  const tag = buf[offset];
  offset += 1;

  if (tag !== FRAME_DATA) {
    throw new Error(`unexpected frame tag: 0x${tag?.toString(16) ?? "??"}`);
  }

  const len = view.getUint32(offset, false); // big-endian u32
  offset += 4;

  const seq = view.getBigUint64(offset, false); // big-endian u64
  offset += 8;

  const nonce = buf.slice(offset, offset + 12);
  offset += 12;

  // Minimum frame total: 1 + 4 + 8 + 12 + len bytes after the header
  const expectedTotal = 1 + 4 + 8 + 12 + len;
  if (buf.length < expectedTotal) {
    throw new Error(
      `frame body truncated: expected ${expectedTotal} bytes, got ${buf.length}`,
    );
  }

  const ctWithTag = buf.slice(offset, offset + len);

  // Replay check: seq must be strictly monotonically increasing
  if (recvInitialized && seq <= recvSeq) {
    throw new Error(
      `replay detected: received seq=${seq}, expected >${recvSeq}`,
    );
  }

  // Verify nonce matches deterministic derivation (EC-7), including the epoch
  const expectedNonce = seqToNonce(seq, key.epoch);
  for (let i = 0; i < 12; i++) {
    if (nonce[i] !== expectedNonce[i]) {
      throw new Error(
        `nonce mismatch at byte ${i}: frame nonce does not match seq-derived nonce`,
      );
    }
  }

  const aad = frameAad(FRAME_DATA, seq);

  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
        tagLength: 128,
      },
      key.recv.aes,
      ctWithTag as Uint8Array<ArrayBuffer>,
    ),
  );

  return { plaintext, seq };
}

// ── KEY_ROTATE frame parse ────────────────────────────────────────────────────

/**
 * Parses the header of a KEY_ROTATE frame without decrypting.
 *
 * KEY_ROTATE wire format (61 bytes):
 *   [0x02][12B GCM nonce][32B encrypted rotation nonce][16B GCM tag]
 *
 * @param buf  Raw wire bytes (must be exactly KEY_ROTATE_FRAME_LEN = 61 bytes)
 * @returns { nonce: Uint8Array(12), ciphertextWithTag: Uint8Array(48) }
 */
export function parseKeyRotateFrame(buf: Uint8Array): {
  nonce: Uint8Array;
  ciphertextWithTag: Uint8Array;
} {
  if (buf.length !== KEY_ROTATE_FRAME_LEN) {
    throw new Error(
      `KEY_ROTATE frame must be ${KEY_ROTATE_FRAME_LEN} bytes, got ${buf.length}`,
    );
  }

  if (buf[0] !== FRAME_KEY_ROTATE) {
    throw new Error(
      `not a KEY_ROTATE frame: tag=0x${buf[0]?.toString(16) ?? "??"}`,
    );
  }

  const nonce = buf.slice(1, 13); // 12 bytes
  const ciphertextWithTag = buf.slice(13, 61); // 32B ct + 16B tag = 48B

  return { nonce, ciphertextWithTag };
}

// ── KEY_ROTATE processing ─────────────────────────────────────────────────────

/** `next = HKDF-SHA256(ikm = current, salt = rotationNonce, info)`. */
async function ratchet(
  current: DirectionKey,
  rotationNonce: Uint8Array,
  info: string,
): Promise<DirectionKey> {
  const raw = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: rotationNonce as Uint8Array<ArrayBuffer>,
        info: new TextEncoder().encode(info) as Uint8Array<ArrayBuffer>,
      },
      current.hkdf,
      256,
    ),
  );
  return importDirectionKey(raw); // zeroizes raw
}

/**
 * Ratchets both direction keys and increments the epoch. Matches Rust
 * EncryptedChannel::rotate_key():
 *   next_c2s = HKDF(ikm=c2s, salt=rotation_nonce, info="latticeshield-v1-key-rotation-c2s")
 *   next_s2c = HKDF(ikm=s2c, salt=rotation_nonce, info="latticeshield-v1-key-rotation-s2c")
 */
export async function rotateSessionKey(
  key: SessionKey,
  rotationNonce: Uint8Array,
): Promise<SessionKey> {
  if (rotationNonce.length !== 32) {
    throw new Error(`rotation nonce must be 32 bytes, got ${rotationNonce.length}`);
  }
  const [sendInfo, recvInfo] =
    key.role === "client"
      ? [ROTATION_INFO_C2S, ROTATION_INFO_S2C]
      : [ROTATION_INFO_S2C, ROTATION_INFO_C2S];
  const [send, recv] = await Promise.all([
    ratchet(key.send, rotationNonce, sendInfo),
    ratchet(key.recv, rotationNonce, recvInfo),
  ]);
  return { role: key.role, send, recv, epoch: (key.epoch + 1) >>> 0 };
}

/**
 * Processes a KEY_ROTATE frame: decrypts the rotation nonce under the receive
 * key (AAD = 0x02 || key_rotate_recv_seq as 8B BE, EC-8), then ratchets both direction
 * keys and increments the epoch (see rotateSessionKey).
 *
 * After this function returns the new SessionKey, the caller MUST:
 *   - Replace the session key reference
 *   - Reset send_seq = 0n, recv_seq = 0n, recv_initialized = false
 *   - Increment key_rotate_recv_seq
 *
 * @param currentKey        Current SessionKey
 * @param frame             Raw KEY_ROTATE frame bytes (61B)
 * @param keyRotateRecvSeq  Current key_rotate_recv_seq counter
 * @returns New SessionKey (epoch + 1)
 */
export async function processKeyRotate(
  currentKey: SessionKey,
  frame: Uint8Array,
  keyRotateRecvSeq: bigint,
): Promise<SessionKey> {
  const { nonce, ciphertextWithTag } = parseKeyRotateFrame(frame);

  const aad = frameAad(FRAME_KEY_ROTATE, keyRotateRecvSeq);

  const rotationNonceBytes = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce as Uint8Array<ArrayBuffer>,
        additionalData: aad as Uint8Array<ArrayBuffer>,
        tagLength: 128,
      },
      currentKey.recv.aes,
      ciphertextWithTag as Uint8Array<ArrayBuffer>,
    ),
  );

  try {
    return await rotateSessionKey(currentKey, rotationNonceBytes);
  } finally {
    rotationNonceBytes.fill(0);
  }
}

// ── Session key import ────────────────────────────────────────────────────────

/** HKDF-SHA256 expand to 32 bytes: T(1) = HMAC(PRK, info || 0x01). */
async function hkdfExpand32(prk: CryptoKey, info: string): Promise<Uint8Array> {
  const label = new TextEncoder().encode(info);
  const msg = new Uint8Array(label.length + 1);
  msg.set(label);
  msg[label.length] = 0x01;
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", prk, msg as Uint8Array<ArrayBuffer>),
  );
}

/**
 * Derives the two traffic keys from the raw session key and imports them as a
 * non-extractable SessionKey for `role` (default: client, the browser side).
 *
 * c2s = HKDF-SHA256-Expand(PRK = session key, info = "latticeshield-v1-traffic-c2s", 32)
 * s2c = HKDF-SHA256-Expand(PRK = session key, info = "latticeshield-v1-traffic-s2c", 32)
 *
 * The input buffer and the derived raw keys are zeroized after import (EC-3).
 *
 * @param keyBytes  32-byte session key from WASM handshake
 * @param role      Side this key schedule plays
 */
export async function importSessionKey(
  keyBytes: Uint8Array,
  role: ChannelRole = "client",
): Promise<SessionKey> {
  if (keyBytes.length !== 32) {
    throw new Error(`session key must be 32 bytes, got ${keyBytes.length}`);
  }

  const prk = await crypto.subtle.importKey(
    "raw",
    keyBytes as Uint8Array<ArrayBuffer>,
    { name: "HMAC", hash: "SHA-256" },
    false, // non-extractable (EC-2)
    ["sign"],
  );
  // Zeroize the raw bytes immediately after import (EC-3)
  keyBytes.fill(0);

  const [c2sRaw, s2cRaw] = await Promise.all([
    hkdfExpand32(prk, TRAFFIC_INFO_C2S),
    hkdfExpand32(prk, TRAFFIC_INFO_S2C),
  ]);
  const [c2s, s2c] = await Promise.all([
    importDirectionKey(c2sRaw),
    importDirectionKey(s2cRaw),
  ]);

  return role === "client"
    ? { role, send: c2s, recv: s2c, epoch: 0 }
    : { role, send: s2c, recv: c2s, epoch: 0 };
}
