'use strict';
/**
 * Independent NTP reference implementation (JavaScript).
 *
 * Written from the frozen specification corpora in `spec/ntp_interop/` and
 * `spec/ntp05_interop/`, not ported from the Rust or Python sources; it shares no code
 * with either reference implementation. Only Node.js built-ins (`crypto`) are used.
 */
const crypto = require('crypto');
const fs = require('fs');

const NTP2_MAGIC = Buffer.from('NTP2', 'ascii');
const MASK64 = (1n << 64n) - 1n;
const SEQ48_MASK = (1n << 48n) - 1n;
const BABYBEAR_PRIME = 0x78000001;
const DEFAULT_BASIS_DESCRIPTOR = Buffer.from('neuralese-mera16x-givens0.42-haar4-sspj32-v1', 'ascii');
const SENDER_CLAIMED_WITNESS = 0x03ffn | (14142n << 16n) | (729n << 32n);

const FLAG_SSPJ = 0x01;
const FLAG_LINDBLAD = 0x02;
const FLAG_MERA_16X = 0x04;
const FLAG_TOPOS_SHEAF = 0x08;
const FLAG_SPLIT_PRIVACY = 0x10;
const FLAG_RESERVED_MASK = 0xe0;

const NTP05_WIRE_VERSION = 0x06;
const NTP05_FLAGS = FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
const NTP05_FRAME_HEADER_LEN = 64;
const NTP05_TRAILER_LEN = 32;
const NTP05_MAX_PROOF_BYTES = 256 * 1024;
const NTP05_COMMIT_DOMAIN = Buffer.from('NTPv0.5-Poseidon2-Commit-v1', 'ascii');
const COORD_SCALE_BITS = 28;
const COORD_MAX = 4.0;

class NtpError extends Error {}

function fail(message) {
  throw new NtpError(message);
}

// ---------------------------------------------------------------- primitives
function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function hkdfExtract(salt, ikm) {
  return hmacSha256(salt.length ? salt : Buffer.alloc(32), ikm);
}

function hkdfExpand(prk, info, length) {
  const out = [];
  let prev = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(out).length < length) {
    prev = hmacSha256(prk, Buffer.concat([prev, info, Buffer.from([counter])]));
    out.push(prev);
    counter += 1;
  }
  return Buffer.concat(out).subarray(0, length);
}

function u64le(value) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(value) & MASK64);
  return buf;
}

function u32le(value) {
  const buf = Buffer.alloc(4);
  buf.writeUInt32LE(Number(value) >>> 0);
  return buf;
}

function u16le(value) {
  const buf = Buffer.alloc(2);
  buf.writeUInt16LE(Number(value) & 0xffff);
  return buf;
}

function computeBasisId(descriptor = DEFAULT_BASIS_DESCRIPTOR) {
  return sha256(descriptor).readBigUInt64LE(0);
}

// ---------------------------------------------------------------- X25519
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

function x25519PrivateKey(scalar) {
  const k = Buffer.from(scalar);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, k]),
    format: 'der',
    type: 'pkcs8',
  });
}

function x25519PublicKey(uPoint) {
  try {
    return crypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(uPoint)]),
      format: 'der',
      type: 'spki',
    });
  } catch (error) {
    fail(`invalid X25519 peer public key: ${error.message}`);
  }
}

function x25519(scalar, uPoint) {
  let shared;
  try {
    shared = crypto.diffieHellman({
      privateKey: x25519PrivateKey(scalar),
      publicKey: x25519PublicKey(uPoint),
    });
  } catch (error) {
    fail(`X25519 exchange failed: ${error.message}`);
  }
  for (const byte of shared) {
    if (byte !== 0) return shared;
  }
  fail('X25519 produced an all-zero (low-order) shared secret');
}

function x25519Public(scalar) {
  const der = crypto.createPublicKey(x25519PrivateKey(scalar)).export({
    type: 'spki',
    format: 'der',
  });
  if (der.length !== 44) fail('unexpected X25519 public key length');
  return der.subarray(12);
}

// ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)
function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function chachaBlock(key, counter, nonce) {
  const init = new Uint32Array(16);
  init[0] = 0x61707865;
  init[1] = 0x3320646e;
  init[2] = 0x79622d32;
  init[3] = 0x6b206574;
  for (let i = 0; i < 8; i += 1) init[4 + i] = key.readUInt32LE(i * 4);
  init[12] = counter >>> 0;
  for (let i = 0; i < 3; i += 1) init[13 + i] = nonce.readUInt32LE(i * 4);
  const w = Uint32Array.from(init);
  const qr = (a, b, c, d) => {
    w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 16);
    w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 12);
    w[a] = (w[a] + w[b]) >>> 0; w[d] = rotl32(w[d] ^ w[a], 8);
    w[c] = (w[c] + w[d]) >>> 0; w[b] = rotl32(w[b] ^ w[c], 7);
  };
  for (let i = 0; i < 10; i += 1) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = Buffer.allocUnsafe(64);
  for (let i = 0; i < 16; i += 1) out.writeUInt32LE((w[i] + init[i]) >>> 0, i * 4);
  return out;
}

function chachaXor(key, counter, nonce, data) {
  const out = Buffer.allocUnsafe(data.length);
  for (let off = 0; off < data.length; off += 64) {
    const ks = chachaBlock(key, counter + (off >> 6), nonce);
    const chunk = data.subarray(off, Math.min(off + 64, data.length));
    for (let i = 0; i < chunk.length; i += 1) out[off + i] = chunk[i] ^ ks[i];
  }
  return out;
}

function poly1305(key, msg) {
  const rBytes = Buffer.from(key.subarray(0, 16));
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = BigInt('0x' + Buffer.from(rBytes).reverse().toString('hex'));
  const s = BigInt('0x' + Buffer.from(key.subarray(16, 32)).reverse().toString('hex'));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const block = msg.subarray(off, Math.min(off + 16, msg.length));
    const padded = Buffer.concat([block, Buffer.from([1])]);
    const n = BigInt('0x' + Buffer.from(padded).reverse().toString('hex'));
    acc = ((acc + n) * r) % p;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const out = Buffer.alloc(16);
  let v = acc;
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function aeadTag(key, nonce, aad, ct) {
  const polyKey = chachaBlock(key, 0, nonce).subarray(0, 32);
  const pad = (n) => Buffer.alloc((16 - (n % 16)) % 16);
  const macData = Buffer.concat([
    aad, pad(aad.length),
    ct, pad(ct.length),
    u64le(BigInt(aad.length)), u64le(BigInt(ct.length)),
  ]);
  return poly1305(polyKey, macData);
}

function aeadSeal(key, nonce, aad, pt) {
  const ct = chachaXor(key, 1, nonce, pt);
  return { ct, tag: aeadTag(key, nonce, aad, ct) };
}

function aeadOpen(key, nonce, aad, ct, tag) {
  const expected = aeadTag(key, nonce, aad, ct);
  if (!crypto.timingSafeEqual(expected, tag)) {
    fail('ChaCha20-Poly1305 AEAD tag authentication failed');
  }
  return chachaXor(key, 1, nonce, ct);
}

function makeNonce(iv12, epochSeq) {
  const seq = u64le(epochSeq);
  const out = Buffer.from(iv12);
  for (let i = 0; i < 8; i += 1) out[4 + i] ^= seq[i];
  return out;
}

// ---------------------------------------------------------------- replay window
class ReplayWindow {
  constructor() {
    this.highest = 0n;
    this.bitmap = 0n;
    this.initialized = false;
  }

  checkFresh(seq) {
    if (seq <= 0n) fail('seq_nonce=0 is reserved and invalid');
    if (!this.initialized || seq > this.highest) return;
    const diff = Number(this.highest - seq);
    if (diff >= 64) fail('sequence outside the 64-packet replay window');
    if (((this.bitmap >> BigInt(diff)) & 1n) === 1n) fail(`replay detected for seq=${seq}`);
  }

  accept(seq) {
    if (!this.initialized) {
      this.initialized = true;
      this.highest = seq;
      this.bitmap = 1n;
      return;
    }
    if (seq > this.highest) {
      const shift = seq - this.highest;
      this.bitmap = shift >= 64n ? 1n : (((this.bitmap << shift) | 1n) & MASK64);
      this.highest = seq;
    } else {
      const diff = Number(this.highest - seq);
      if (diff < 64) this.bitmap = (this.bitmap | (1n << BigInt(diff))) & MASK64;
    }
  }
}

// ---------------------------------------------------------------- SSPJ + MERA
class SplitMix64 {
  constructor(seed) {
    this.state = BigInt.asUintN(64, BigInt(seed));
  }

  nextU64() {
    this.state = (this.state + 0x9e3779b97f4a7c15n) & MASK64;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
    return (z ^ (z >> 31n)) & MASK64;
  }

  nextF64() {
    return Number(this.nextU64() >> 11n) * (1.0 / 9007199254740992.0);
  }

  nextGaussian() {
    const u1 = Math.max(this.nextF64(), 1e-15);
    const u2 = this.nextF64();
    return Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
  }
}

function sspjSanitizeVector(vec, rCut = 32, sigmaPerp = 0.02, seed = 20261216) {
  const rng = new SplitMix64(seed);
  const cut = Math.min(Math.max(0, rCut), vec.length);
  const out = vec.map((v) => Number(v));
  for (let idx = cut; idx < out.length; idx += 1) out[idx] = rng.nextGaussian() * sigmaPerp;
  return out;
}

function meraCompress(boundary) {
  let n = 64;
  let cur = [];
  for (let i = 0; i < n; i += 1) cur.push(i < boundary.length ? Number(boundary[i]) : 0.0);
  const theta = 0.42;
  const c = Math.cos(theta);
  const s = Math.sin(theta);
  const invSqrt2 = 1.0 / Math.sqrt(2.0);
  const details = [];
  for (let level = 0; level < 4; level += 1) {
    const dis = cur.slice();
    for (let i = 0; i < n; i += 2) {
      const j = (i + 1) % n;
      const a = cur[i];
      const b = cur[j];
      dis[i] = c * a - s * b;
      dis[j] = s * a + c * b;
    }
    const coarse = [];
    const detail = [];
    for (let i = 0; i < n; i += 2) {
      coarse.push((dis[i] + dis[i + 1]) * invSqrt2);
      detail.push((dis[i] - dis[i + 1]) * invSqrt2);
    }
    details.push(detail);
    cur = coarse;
    n = n >> 1;
  }
  return cur;
}

function phaseCommit(vec64, commitKey) {
  let reAcc = 0.0;
  let imAcc = 0.0;
  const len = Math.max(1, vec64.length);
  for (let k = 0; k < vec64.length; k += 1) {
    const ang = (2.0 * Math.PI * k) / len;
    reAcc += vec64[k] * Math.cos(ang);
    imAcc += vec64[k] * Math.sin(ang);
  }
  const phaseQ = BigInt(Math.trunc((Math.atan2(imAcc, reAcc) + Math.PI) * 1e6)) & MASK64;
  const normQ = BigInt(Math.trunc(Math.sqrt(vec64.reduce((acc, x) => acc + x * x, 0)) * 1e6)) & MASK64;
  const mac = hmacSha256(commitKey, Buffer.concat([u64le(phaseQ), u64le(normQ)]));
  return mac.readBigUInt64LE(0);
}

function finishAudioWitness() {
  return SENDER_CLAIMED_WITNESS;
}

function toFloat32LE(values) {
  const buf = Buffer.alloc(4 * values.length);
  values.forEach((v, i) => buf.writeFloatLE(Number(v), i * 4));
  return buf;
}

function readFloat32LE(buf) {
  const out = [];
  for (let off = 0; off < buf.length; off += 4) out.push(buf.readFloatLE(off));
  return out;
}

function checkedThought(thought, versionLabel) {
  const arr = Array.from(thought).slice(0, 64);
  arr.forEach((v, idx) => {
    if (!Number.isFinite(Number(v))) fail(`${versionLabel} non-finite input value at index ${idx}`);
  });
  const padded = [];
  for (let i = 0; i < 64; i += 1) padded.push(i < arr.length ? Number(arr[i]) : 0.0);
  return padded;
}

// ---------------------------------------------------------------- NTP v0.1 (NTP/2)
function keyedMac64(data, key) {
  const k = BigInt.asUintN(64, BigInt(key));
  let h = k ^ 0x9e3779b97f4a7c15n ^ ((BigInt(data.length) * 0xbf58476d1ce4e5b9n) & MASK64);
  for (let off = 0; off < data.length; off += 8) {
    let word = 0n;
    for (let i = 0; i < 8 && off + i < data.length; i += 1) word |= BigInt(data[off + i]) << BigInt(i * 8);
    h ^= (word * 0x94d049bb133111ebn) & MASK64;
    h = ((((h << 29n) | (h >> 35n)) & MASK64) + 0xd6e8feb86659fd93n) & MASK64;
    h ^= h >> 31n;
  }
  return h & MASK64;
}

function zkPhaseTag(vec64, nonce) {
  let reAcc = 0.0;
  let imAcc = 0.0;
  const len = Math.max(1, vec64.length);
  for (let k = 0; k < vec64.length; k += 1) {
    const ang = (2.0 * Math.PI * k) / len;
    reAcc += vec64[k] * Math.cos(ang);
    imAcc += vec64[k] * Math.sin(ang);
  }
  const phaseQ = BigInt(Math.trunc((Math.atan2(imAcc, reAcc) + Math.PI) * 1e6)) & MASK64;
  const normQ = BigInt(Math.trunc(Math.sqrt(vec64.reduce((acc, x) => acc + x * x, 0)) * 1e6)) & MASK64;
  return keyedMac64(u64le(phaseQ), (BigInt(nonce) ^ normQ) & MASK64);
}

function ntp2Pack(input, sessionKey = 0x20261216cafebeefn) {
  const padded = checkedThought(input, 'NTP v0.1');
  const sanitized = sspjSanitizeVector(padded, 32, 0.02, 20261216);
  const bulk = meraCompress(sanitized);
  const tagValue = zkPhaseTag(sanitized, BigInt(sessionKey) ^ 0x517cc1b727220a95n);
  const flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
  const headerAndPayload = Buffer.concat([
    NTP2_MAGIC,
    Buffer.from([0x02, flags]),
    u16le(64),
    u16le(4),
    u16le(4),
    u64le(tagValue),
    u64le(finishAudioWitness()),
    toFloat32LE(bulk.slice(0, 4).map((x) => Math.fround(x))),
  ]);
  const mac = keyedMac64(headerAndPayload, sessionKey);
  return Buffer.concat([headerAndPayload, u64le(mac)]);
}

function ntp2Unpack(frame, sessionKey = 0x20261216cafebeefn) {
  if (frame.length !== 52) fail(`NTP v0.1 frame length ${frame.length} != 52`);
  if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
  if (frame[4] !== 0x02) fail(`Unsupported NTP v0.1 wire version 0x${frame[4].toString(16)}`);
  const flags = frame[5];
  if (flags & FLAG_RESERVED_MASK) fail('NTP v0.1 reserved flag bits non-zero');
  if (!(flags & FLAG_MERA_16X)) fail('NTP v0.1 missing required FLAG_MERA_16X');
  const boundaryDim = frame.readUInt16LE(6);
  const bulkDim = frame.readUInt16LE(8);
  const nFloats = frame.readUInt16LE(10);
  if (boundaryDim !== 64 || bulkDim !== 4 || nFloats !== 4) fail('NTP v0.1 dimension mismatch');
  const header = frame.subarray(0, 44);
  const mac = frame.readBigUInt64LE(44);
  if (keyedMac64(header, sessionKey) !== mac) fail('NTP v0.1 keyed MAC verification failed');
  const witness = header.readBigUInt64LE(20);
  if (witness & 0xffff00000000fc00n) fail('NTP v0.1 reserved witness bits non-zero');
  const mask10 = Number(witness & 0x03ffn);
  const chsh = Number((witness >> 16n) & 0xffffn);
  const heyting = Number((witness >> 32n) & 0xffffn);
  if (mask10 !== 0x03ff || chsh > 20000 || heyting !== 729) {
    fail('NTP v0.1 sender-claimed witness compatibility policy violation');
  }
  const floats = readFloat32LE(frame.subarray(28, 44));
  floats.forEach((v, idx) => {
    if (!Number.isFinite(v)) fail(`NTP v0.1 decrypted non-finite payload float at index ${idx}`);
  });
  return {
    version: frame[4],
    flags,
    boundary_dim: boundaryDim,
    bulk_ir_dim: bulkDim,
    zk_phase_tag: header.readBigUInt64LE(12).toString(),
    certified_10layer_mask: mask10,
    chsh_x10000: chsh,
    heyting_triples: heyting,
    bulk_ir_state: floats,
  };
}

// ---------------------------------------------------------------- NTP v0.2 (HMAC-SHA-256-128)
const NTP02_VERSION = 0x03;
const NTP02_FRAME_LEN = 76;

function ntp02Pack(thought, key, kid, seqNonce, basisDescriptor = DEFAULT_BASIS_DESCRIPTOR) {
  const seq = BigInt(seqNonce);
  if (seq <= 0n) fail('NTP v0.2 seq_nonce must be >= 1');
  const padded = checkedThought(thought, 'NTP v0.2');
  const sanitized = sspjSanitizeVector(padded, 32, 0.02, 20261216);
  const bulk = meraCompress(sanitized);
  const basisId = computeBasisId(basisDescriptor);
  const flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
  const header = Buffer.concat([
    NTP2_MAGIC,
    Buffer.from([NTP02_VERSION, flags]),
    u16le(kid), u16le(64), u16le(4),
    u64le(seq), u64le(basisId),
    u64le(phaseCommit(sanitized, key)),
    u64le(finishAudioWitness()),
  ]);
  const payload = toFloat32LE(bulk.slice(0, 4).map((x) => Math.fround(x)));
  const mac = hmacSha256(key, Buffer.concat([header, payload])).subarray(0, 16);
  return Buffer.concat([header, payload, mac]);
}

function ntp02Unpack(frame, kid, key, basisDescriptor = DEFAULT_BASIS_DESCRIPTOR, window = new ReplayWindow()) {
  if (frame.length !== NTP02_FRAME_LEN) fail(`NTP v0.2 frame length ${frame.length} != 76`);
  if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
  if (frame[4] !== NTP02_VERSION) fail(`Unsupported NTP v0.2 wire version 0x${frame[4].toString(16)}`);
  const flags = frame[5];
  if (flags & FLAG_RESERVED_MASK) fail('NTP v0.2 reserved flag bits non-zero');
  if (!(flags & FLAG_MERA_16X)) fail('NTP v0.2 missing required FLAG_MERA_16X');
  const gotKid = frame.readUInt16LE(6);
  const boundaryDim = frame.readUInt16LE(8);
  const bulkDim = frame.readUInt16LE(10);
  if (gotKid !== Number(kid)) fail(`NTP v0.2 kid mismatch: got ${gotKid}, expected ${kid}`);
  if (boundaryDim !== 64 || bulkDim !== 4) fail('NTP v0.2 dimension mismatch');
  const seq = frame.readBigUInt64LE(12);
  const basisId = frame.readBigUInt64LE(20);
  if (basisId !== computeBasisId(basisDescriptor)) fail('NTP v0.2 basis_id mismatch');
  const expectedMac = hmacSha256(key, frame.subarray(0, 60)).subarray(0, 16);
  if (!crypto.timingSafeEqual(expectedMac, frame.subarray(60, 76))) {
    fail('NTP v0.2 HMAC-SHA-256-128 verification failed');
  }
  window.checkFresh(seq);
  const witness = frame.readBigUInt64LE(36);
  if (witness & 0xffff00000000fc00n) fail('NTP v0.2 reserved witness bits non-zero');
  const mask10 = Number(witness & 0x03ffn);
  const chsh = Number((witness >> 16n) & 0xffffn);
  const heyting = Number((witness >> 32n) & 0xffffn);
  if (mask10 !== 0x03ff || chsh > 20000 || heyting !== 729) {
    fail('NTP v0.2 sender-claimed witness compatibility policy violation');
  }
  const floats = readFloat32LE(frame.subarray(44, 60));
  floats.forEach((v, idx) => {
    if (!Number.isFinite(v)) fail(`NTP v0.2 payload non-finite at index ${idx}`);
  });
  window.accept(seq);
  return {
    version: frame[4],
    flags,
    kid: gotKid,
    boundary_dim: boundaryDim,
    bulk_ir_dim: bulkDim,
    seq_nonce: Number(seq),
    basis_id: basisId.toString(),
    phase_commit: frame.readBigUInt64LE(28).toString(),
    certified_10layer_mask: mask10,
    chsh_x10000: chsh,
    heyting_triples: heyting,
    bulk_ir_state: floats,
  };
}

// ---------------------------------------------------------------- NTP v0.3 (AEAD + HKDF)
const NTP03_VERSION = 0x04;

function deriveNtp03Subkeys(ikm, kid, basisId) {
  const salt = Buffer.concat([u16le(kid), u64le(basisId)]);
  const prk = hkdfExtract(salt, ikm);
  return {
    aeadKey: hkdfExpand(prk, Buffer.from('NTPv0.3-ChaCha20Poly1305-Key', 'ascii'), 32),
    nonceIv: hkdfExpand(prk, Buffer.from('NTPv0.3-ChaCha20Poly1305-IV12', 'ascii'), 12),
    commitKey: hkdfExpand(prk, Buffer.from('NTPv0.3-PhaseCommit-HMAC', 'ascii'), 32),
  };
}

function ntp03Pack(thought, ikm, kid, seqNonce, basisDescriptor = DEFAULT_BASIS_DESCRIPTOR) {
  const seq = BigInt(seqNonce);
  if (seq <= 0n) fail('NTP v0.3 seq_nonce must be >= 1');
  const padded = checkedThought(thought, 'NTP v0.3');
  const sanitized = sspjSanitizeVector(padded, 32, 0.02, 20261216);
  const bulk = meraCompress(sanitized);
  const basisId = computeBasisId(basisDescriptor);
  const sub = deriveNtp03Subkeys(ikm, kid, basisId);
  const flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
  const header = Buffer.concat([
    NTP2_MAGIC,
    Buffer.from([NTP03_VERSION, flags]),
    u16le(kid), u16le(64), u16le(4),
    u64le(seq), u64le(basisId),
    u64le(phaseCommit(sanitized, sub.commitKey)),
    u64le(finishAudioWitness()),
  ]);
  const pt = toFloat32LE(bulk.slice(0, 4).map((x) => Math.fround(x)));
  const { ct, tag } = aeadSeal(sub.aeadKey, makeNonce(sub.nonceIv, seq), header, pt);
  return Buffer.concat([header, ct, tag]);
}

function ntp03Unpack(frame, kid, ikm, basisDescriptor = DEFAULT_BASIS_DESCRIPTOR, window = new ReplayWindow()) {
  if (frame.length !== 76) fail(`NTP v0.3 frame length ${frame.length} != 76`);
  if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
  if (frame[4] !== NTP03_VERSION) fail(`Unsupported NTP v0.3 wire version 0x${frame[4].toString(16)}`);
  const flags = frame[5];
  if (flags & FLAG_RESERVED_MASK) fail('NTP v0.3 reserved flag bits non-zero');
  if (!(flags & FLAG_MERA_16X)) fail('NTP v0.3 missing required FLAG_MERA_16X');
  const gotKid = frame.readUInt16LE(6);
  if (gotKid !== Number(kid)) fail(`NTP v0.3 kid mismatch: got ${gotKid}, expected ${kid}`);
  if (frame.readUInt16LE(8) !== 64 || frame.readUInt16LE(10) !== 4) fail('NTP v0.3 dimension mismatch');
  const seq = frame.readBigUInt64LE(12);
  const basisId = frame.readBigUInt64LE(20);
  if (basisId !== computeBasisId(basisDescriptor)) fail('NTP v0.3 basis_id mismatch');
  const sub = deriveNtp03Subkeys(ikm, kid, basisId);
  const pt = aeadOpen(sub.aeadKey, makeNonce(sub.nonceIv, seq), frame.subarray(0, 44), frame.subarray(44, 60), frame.subarray(60, 76));
  window.checkFresh(seq);
  const witness = frame.readBigUInt64LE(36);
  if (witness & 0xffff00000000fc00n) fail('NTP v0.3 reserved witness bits non-zero');
  const mask10 = Number(witness & 0x03ffn);
  const chsh = Number((witness >> 16n) & 0xffffn);
  const heyting = Number((witness >> 32n) & 0xffffn);
  if (mask10 !== 0x03ff || chsh > 20000 || heyting !== 729) {
    fail('NTP v0.3 sender-claimed witness compatibility policy violation');
  }
  const floats = readFloat32LE(pt);
  floats.forEach((v, idx) => {
    if (!Number.isFinite(v)) fail(`NTP v0.3 decrypted non-finite payload float at index ${idx}`);
  });
  window.accept(seq);
  const phase = frame.readBigUInt64LE(28);
  return {
    version: frame[4],
    flags,
    kid: gotKid,
    seq_nonce: Number(seq),
    basis_id: basisId.toString(),
    phase_commit: phase.toString(),
    certified_10layer_mask: mask10,
    chsh_x10000: chsh,
    heyting_triples: heyting,
    bulk_ir_state: floats,
  };
}

// ---------------------------------------------------------------- NTP v0.4 (X25519 sessions)
const NTP04_VERSION = 0x05;
const NTP04_FRAME_LEN = 76;

function computeTranscriptHash(basisId, cPub, sPub, cNonce, sNonce, authMode) {
  return sha256(Buffer.concat([
    Buffer.from('NTPv0.4-X25519-Handshake-v1', 'ascii'),
    u64le(basisId), cPub, sPub, cNonce, sNonce, Buffer.from([authMode & 0xff]),
  ]));
}

function deriveDirKeys(epochSecret, direction) {
  return {
    aeadKey: hkdfExpand(epochSecret, Buffer.from(`NTPv0.4-AEAD-Key-${direction}`, 'ascii'), 32),
    nonceIv: hkdfExpand(epochSecret, Buffer.from(`NTPv0.4-AEAD-IV12-${direction}`, 'ascii'), 12),
    commitKey: hkdfExpand(epochSecret, Buffer.from(`NTPv0.4-Commit-${direction}`, 'ascii'), 32),
  };
}

class Ntp04Session {
  constructor(role, sessionId, basisId, authMode, epochSecret) {
    if (role !== 'client' && role !== 'server') fail(`role must be client or server, got ${role}`);
    this.role = role;
    this.sessionId = sessionId;
    this.basisId = basisId;
    this.authMode = authMode;
    this.epoch = 0;
    this.sendSeq = 0n;
    this.window = new ReplayWindow();
    this.epochSecret = Buffer.from(epochSecret);
    const [sDir, rDir] = role === 'client' ? ['C2S', 'S2C'] : ['S2C', 'C2S'];
    this.sendKeys = deriveDirKeys(this.epochSecret, sDir);
    this.recvKeys = deriveDirKeys(this.epochSecret, rDir);
  }

  static fromHandshake(role, myPriv, peerPub, cNonce, sNonce, basisDescriptor = DEFAULT_BASIS_DESCRIPTOR, psk = Buffer.alloc(0)) {
    const myPub = x25519Public(myPriv);
    const cPub = role === 'client' ? myPub : peerPub;
    const sPub = role === 'client' ? peerPub : myPub;
    const dh = x25519(myPriv, peerPub);
    const basisId = computeBasisId(basisDescriptor);
    const authMode = psk.length ? 0x01 : 0x00;
    const transcript = computeTranscriptHash(basisId, cPub, sPub, cNonce, sNonce, authMode);
    const master = hkdfExtract(transcript, Buffer.concat([dh, psk]));
    const sessionId = hkdfExpand(master, Buffer.from('NTPv0.4-SessionID', 'ascii'), 2).readUInt16LE(0);
    const cConfirm = hmacSha256(hkdfExpand(master, Buffer.from('NTPv0.4-Confirm-C2S', 'ascii'), 32), transcript);
    const sConfirm = hmacSha256(hkdfExpand(master, Buffer.from('NTPv0.4-Confirm-S2C', 'ascii'), 32), transcript);
    const epochSecret = hkdfExpand(master, Buffer.from('NTPv0.4-Epoch-0', 'ascii'), 32);
    const session = new Ntp04Session(role, sessionId, basisId, authMode, epochSecret);
    return {
      session,
      transcript: {
        basisId, cPub, sPub, cNonce, sNonce, authMode,
        transcriptHash: transcript, sessionId, sConfirm, cConfirm,
      },
    };
  }

  static verifyPeerConfirm(expected, received) {
    if (!crypto.timingSafeEqual(expected, received)) {
      fail('NTP v0.4 handshake peer confirmation HMAC failed');
    }
  }

  rotate() {
    if (this.epoch >= 0xffff) fail('NTP v0.4 epoch exhausted');
    const next = this.epoch + 1;
    this.epochSecret = hkdfExpand(this.epochSecret, Buffer.concat([Buffer.from('NTPv0.4-Epoch-Rotate', 'ascii'), u32le(next)]), 32);
    const [sDir, rDir] = this.role === 'client' ? ['C2S', 'S2C'] : ['S2C', 'C2S'];
    this.sendKeys = deriveDirKeys(this.epochSecret, sDir);
    this.recvKeys = deriveDirKeys(this.epochSecret, rDir);
    this.epoch = next;
    this.sendSeq = 0n;
    this.window = new ReplayWindow();
    return next;
  }

  packFrame(thought) {
    if (this.sendSeq >= SEQ48_MASK) fail('NTP v0.4 send_seq exhausted for epoch');
    const padded = checkedThought(thought, 'NTP v0.4');
    const sanitized = sspjSanitizeVector(padded, 32, 0.02, 20261216);
    const bulk = meraCompress(sanitized);
    const nextSeq = this.sendSeq + 1n;
    const epochSeq = (BigInt(this.epoch & 0xffff) << 48n) | nextSeq;
    const flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
    const aad = Buffer.concat([
      NTP2_MAGIC, Buffer.from([NTP04_VERSION, flags]),
      u16le(this.sessionId), u16le(64), u16le(4),
      u64le(epochSeq), u64le(this.basisId),
      u64le(phaseCommit(sanitized, this.sendKeys.commitKey)),
      u64le(finishAudioWitness()),
    ]);
    const pt = toFloat32LE(bulk.slice(0, 4).map((x) => Math.fround(x)));
    const { ct, tag } = aeadSeal(this.sendKeys.aeadKey, makeNonce(this.sendKeys.nonceIv, epochSeq), aad, pt);
    this.sendSeq = nextSeq;
    return Buffer.concat([aad, ct, tag]);
  }

  counterStateMac(data) {
    const payload = `session_id=${Number(data.session_id)}\nepoch=${Number(data.epoch)}\nsend_seq=${Number(data.send_seq)}\nrecv_highest=${Number(data.recv_highest)}\nrecv_bitmap=${Number(data.recv_bitmap)}\nrecv_init=${data.recv_init ? 'True' : 'False'}\n`;
    const key = hkdfExpand(this.epochSecret, Buffer.from('NTPv0.4-CounterState-MAC-v1', 'ascii'), 32);
    return hmacSha256(key, Buffer.from(payload, 'utf8'));
  }

  saveCounterState(path) {
    const data = {
      session_id: this.sessionId,
      epoch: this.epoch,
      send_seq: Number(this.sendSeq),
      recv_highest: Number(this.window.highest),
      recv_bitmap: Number(this.window.bitmap),
      recv_init: this.window.initialized,
    };
    data.mac_hex = this.counterStateMac(data).toString('hex');
    fs.writeFileSync(path, JSON.stringify(data) + '\n', 'utf8');
  }

  loadCounterState(path) {
    const data = JSON.parse(fs.readFileSync(path, 'utf8'));
    if (Number(data.session_id) !== this.sessionId || Number(data.epoch) !== this.epoch) {
      fail('State mismatch: session_id or epoch differs');
    }
    if (typeof data.mac_hex !== 'string') fail('counter state missing mac_hex');
    let received;
    try {
      received = Buffer.from(data.mac_hex, 'hex');
    } catch (error) {
      fail('counter state malformed mac_hex');
    }
    if (received.length !== 32 || !crypto.timingSafeEqual(received, this.counterStateMac(data))) {
      fail('counter state MAC verification failed');
    }
    this.sendSeq = BigInt(Math.max(Number(this.sendSeq), Number(data.send_seq)));
    this.window.highest = BigInt(data.recv_highest);
    this.window.bitmap = BigInt(data.recv_bitmap);
    this.window.initialized = Boolean(data.recv_init);
  }

  verifyAndUnpack(frame) {
    if (frame.length !== NTP04_FRAME_LEN) fail(`NTP v0.4 frame length ${frame.length} != 76`);
    if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
    if (frame[4] !== NTP04_VERSION) fail(`Unsupported NTP v0.4 wire version 0x${frame[4].toString(16)}`);
    const flags = frame[5];
    if (flags & FLAG_RESERVED_MASK) fail('NTP v0.4 reserved flag bits non-zero');
    if (!(flags & FLAG_MERA_16X)) fail('NTP v0.4 missing required FLAG_MERA_16X');
    const sessionId = frame.readUInt16LE(6);
    if (sessionId !== this.sessionId) fail(`NTP v0.4 session_id mismatch: got ${sessionId}, expected ${this.sessionId}`);
    if (frame.readUInt16LE(8) !== 64 || frame.readUInt16LE(10) !== 4) fail('NTP v0.4 dimension mismatch');
    const epochSeq = frame.readBigUInt64LE(12);
    const epoch = Number((epochSeq >> 48n) & 0xffffn);
    const seq = epochSeq & SEQ48_MASK;
    if (epoch !== this.epoch) fail(`NTP v0.4 epoch mismatch: got ${epoch}, active ${this.epoch}`);
    if (seq === 0n) fail('NTP v0.4 seq=0 is invalid');
    const basisId = frame.readBigUInt64LE(20);
    if (basisId !== this.basisId) fail('NTP v0.4 basis_id mismatch');
    const pt = aeadOpen(this.recvKeys.aeadKey, makeNonce(this.recvKeys.nonceIv, epochSeq), frame.subarray(0, 44), frame.subarray(44, 60), frame.subarray(60, 76));
    this.window.checkFresh(seq);
    const witness = frame.readBigUInt64LE(36);
    if (witness & 0xffff00000000fc00n) fail('NTP v0.4 reserved witness bits non-zero');
    const mask10 = Number(witness & 0x03ffn);
    const chsh = Number((witness >> 16n) & 0xffffn);
    const heyting = Number((witness >> 32n) & 0xffffn);
    if (mask10 !== 0x03ff || chsh > 20000 || heyting !== 729) {
      fail('NTP v0.4 sender-claimed witness compatibility policy violation');
    }
    const floats = readFloat32LE(pt);
    floats.forEach((v, idx) => {
      if (!Number.isFinite(v)) fail(`NTP v0.4 decrypted non-finite payload float at index ${idx}`);
    });
    this.window.accept(seq);
    const phase = frame.readBigUInt64LE(28);
    return {
      version: frame[4],
      flags,
      session_id: sessionId,
      epoch,
      seq: Number(seq),
      basis_id: this.basisId.toString(),
      phase_commit: phase.toString(),
      certified_10layer_mask: mask10,
      chsh_x10000: chsh,
      heyting_triples: heyting,
      bulk_ir_state: floats,
    };
  }
}

// ---------------------------------------------------------------- NTP v0.5 (Poseidon2 commitment + frame)
const RC_INITIAL = [
  [0x69cbb6af, 0x46ad93f9, 0x60a00f4e, 0x6b1297cd, 0x23189afe, 0x732e7bef, 0x72c246de, 0x2c941900, 0x0557eede, 0x1580496f, 0x3a3ea77b, 0x54f3f271, 0x0f49b029, 0x47872fe1, 0x221e2e36, 0x1ab7202e],
  [0x487779a6, 0x3851c9d8, 0x38dc17c0, 0x209f8849, 0x268dcee8, 0x350c48da, 0x5b9ad32e, 0x0523272b, 0x3f89055b, 0x01e894b2, 0x13ddedde, 0x1b2ef334, 0x7507d8b4, 0x6ceeb94e, 0x52eb6ba2, 0x50642905],
  [0x05453f3f, 0x06349efc, 0x6922787c, 0x04bfff9c, 0x768c714a, 0x3e9ff21a, 0x15737c9c, 0x2229c807, 0x0d47f88c, 0x097e0ecc, 0x27eadba0, 0x2d7d29e4, 0x3502aaa0, 0x0f475fd7, 0x29fbda49, 0x018afffd],
  [0x0315b618, 0x6d4497d1, 0x1b171d9e, 0x52861abd, 0x2e5d0501, 0x3ec8646c, 0x6e5f250a, 0x148ae8e6, 0x17f5fa4a, 0x3e66d284, 0x0051aa3b, 0x483f7913, 0x2cfe5f15, 0x023427ca, 0x2cc78315, 0x1e36ea47],
];
const RC_FINAL = [
  [0x7290a80d, 0x6f7e5329, 0x598ec8a8, 0x76a859a0, 0x6559e868, 0x657b83af, 0x13271d3f, 0x1f876063, 0x0aeeae37, 0x706e9ca6, 0x46400cee, 0x72a05c26, 0x2c589c9e, 0x20bd37a7, 0x6a2d3d10, 0x20523767],
  [0x5b8fe9c4, 0x2aa501d6, 0x1e01ac3e, 0x1448bc54, 0x5ce5ad1c, 0x4918a14d, 0x2c46a83f, 0x4fcf6876, 0x61d8d5c8, 0x6ddf4ff9, 0x11fda4d3, 0x02933a8f, 0x170eaf81, 0x5a9c314f, 0x49a12590, 0x35ec52a1],
  [0x58eb1611, 0x5e481e65, 0x367125c9, 0x0eba33ba, 0x1fc28ded, 0x066399ad, 0x0cbec0ea, 0x75fd1af0, 0x50f5bf4e, 0x643d5f41, 0x6f4fe718, 0x5b3cbbde, 0x1e3afb3e, 0x296fb027, 0x45e1547b, 0x4a8db2ab],
  [0x59986d19, 0x30bcdfa3, 0x1db63932, 0x1d7c2824, 0x53b33681, 0x0673b747, 0x038a98a3, 0x2c5bce60, 0x351979cd, 0x5008fb73, 0x547bca78, 0x711af481, 0x3f93bf64, 0x644d987b, 0x3c8bcd87, 0x608758b8],
];
const RC_INTERNAL = [0x5a8053c0, 0x693be639, 0x3858867d, 0x19334f6b, 0x128f0fd8, 0x4e2b1ccb, 0x61210ce0, 0x3c318939, 0x0b5b2f22, 0x2edb11d5, 0x213effdf, 0x0cac4606, 0x241af16d];

const P = BigInt(BABYBEAR_PRIME);
function inv(x) {
  return modPow(BigInt(x), P - 2n);
}
function modPow(base, exp) {
  let result = 1n;
  let b = base % P;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}
const INTERNAL_V = [
  P - 2n, 1n, 2n, inv(2), 3n, 4n, (P - inv(2)) % P, P - 3n, P - 4n,
  inv(256), inv(4), inv(8), inv(1 << 27), (P - inv(256)) % P, (P - inv(16)) % P, (P - inv(1 << 27)) % P,
];

function sbox(x) {
  const m = ((x % P) + P) % P;
  const x2 = (m * m) % P;
  const x3 = (x2 * m) % P;
  const x6 = (x3 * x3) % P;
  return (x6 * m) % P;
}

function externalLinear(state) {
  const y = state.map((v) => ((v % P) + P) % P);
  for (let base = 0; base < 16; base += 4) {
    const [x0, x1, x2, x3] = [y[base], y[base + 1], y[base + 2], y[base + 3]];
    const t01 = x0 + x1;
    const t23 = x2 + x3;
    const t0123 = t01 + t23;
    const t01123 = t0123 + x1;
    const t01233 = t0123 + x3;
    y[base + 3] = (t01233 + 2n * x0) % P;
    y[base + 1] = (t01123 + 2n * x2) % P;
    y[base] = (t01123 + t01) % P;
    y[base + 2] = (t01233 + t23) % P;
  }
  const sums = [0, 1, 2, 3].map((k) => {
    let acc = 0n;
    for (let i = k; i < 16; i += 4) acc = (acc + y[i]) % P;
    return acc;
  });
  for (let i = 0; i < 16; i += 1) y[i] = (y[i] + sums[i % 4]) % P;
  return y;
}

function internalLinear(state) {
  const s = state.map((v) => ((v % P) + P) % P);
  let partSum = 0n;
  for (let i = 1; i < 16; i += 1) partSum = (partSum + s[i]) % P;
  const fullSum = (partSum + s[0]) % P;
  const out = new Array(16);
  out[0] = (((partSum - s[0]) % P) + P) % P;
  for (let i = 1; i < 16; i += 1) out[i] = (fullSum + INTERNAL_V[i] * s[i]) % P;
  return out;
}

function poseidon2Permute(input) {
  if (input.length !== 16) fail('Poseidon2 width must be 16');
  let s = externalLinear(input.map((v) => BigInt(v)));
  for (const rc of RC_INITIAL) {
    s = s.map((v, i) => sbox(v + BigInt(rc[i])));
    s = externalLinear(s);
  }
  for (const rc of RC_INTERNAL) {
    s[0] = sbox(s[0] + BigInt(rc));
    s = internalLinear(s);
  }
  for (const rc of RC_FINAL) {
    s = s.map((v, i) => sbox(v + BigInt(rc[i])));
    s = externalLinear(s);
  }
  return s;
}

function canonicalCoordinate(x) {
  const value = Number(x);
  if (!Number.isFinite(value) || Math.abs(value) > COORD_MAX) return null;
  const scaled = value * 2 ** COORD_SCALE_BITS;
  const rounded = scaled >= 0 ? Math.floor(scaled + 0.5) : Math.ceil(scaled - 0.5);
  if (Math.abs(scaled - rounded) > 1e-9) return null;
  if (rounded < -(2 ** 30) || rounded > 2 ** 30) return null;
  return rounded >>> 0;
}

function coordinateLimbs(word) {
  const buf = u32le(word);
  return Array.from(buf).map((b) => (b < 128 ? b : b - 256));
}

function limbField(limb) {
  return BigInt(((limb % BABYBEAR_PRIME) + BABYBEAR_PRIME) % BABYBEAR_PRIME);
}

function ntp05Header(context) {
  const out = [BigInt(NTP05_COMMIT_DOMAIN.length)];
  for (const byte of NTP05_COMMIT_DOMAIN) out.push(BigInt(byte));
  const fields = [
    [BigInt(context.session_id), 4],
    [BigInt(context.basis_id), 5],
    [BigInt(context.epoch), 4],
    [BigInt(context.seq), 5],
  ];
  for (const [value, limbs] of fields) {
    for (let i = 0; i < limbs; i += 1) out.push((value >> BigInt(15 * i)) & 0x7fffn);
  }
  return out;
}

function ntp05CommitmentWords(vector, context) {
  if (vector.length !== 64) fail('NTP v0.5 requires exactly 64 coordinates');
  const words = vector.map((v, i) => {
    const word = canonicalCoordinate(v);
    if (word === null) fail(`coordinate ${i} is off the canonical 2^-28 grid in [-4, 4]`);
    return word;
  });
  const header = ntp05Header(context);
  const blocks = [];
  for (let i = 0; i < 25; i += 1) blocks.push(new Array(15).fill(0n));
  for (let lane = 0; lane < 15; lane += 1) {
    blocks[0][lane] = header[lane];
    blocks[1][lane] = header[15 + lane];
    blocks[2][lane] = header[30 + lane];
  }
  blocks[3][14] = header[45];
  coordinateLimbs(words[0]).forEach((limb, i) => { blocks[3][i] = limbField(limb); });
  for (let index = 0; index < 21; index += 1) {
    const block = 4 + index;
    for (let coordinate = 0; coordinate < 3; coordinate += 1) {
      coordinateLimbs(words[1 + index * 3 + coordinate]).forEach((limb, i) => {
        blocks[block][coordinate * 4 + i] = limbField(limb);
      });
    }
  }
  let state = new Array(16).fill(0n);
  for (const block of blocks) {
    for (let lane = 0; lane < 15; lane += 1) state[lane] = (state[lane] + block[lane]) % P;
    state = poseidon2Permute(state);
  }
  return state.slice(0, 8).map((v) => Number(v));
}

function ntp05CommitmentBytes(vector, context) {
  return Buffer.concat(ntp05CommitmentWords(vector, context).map((w) => u32le(w)));
}

function parseNtp05Header(frame) {
  if (frame.length < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN) fail('NTP v0.5 frame too short');
  if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
  if (frame[4] !== NTP05_WIRE_VERSION) fail(`Unsupported NTP v0.5 wire version 0x${frame[4].toString(16)}`);
  const flags = frame[5];
  if (flags & FLAG_RESERVED_MASK) fail('NTP v0.5 reserved flag bits non-zero');
  if (!(flags & FLAG_MERA_16X)) fail('NTP v0.5 missing required FLAG_MERA_16X');
  if (flags !== NTP05_FLAGS) fail(`NTP v0.5 flags mismatch: got 0x${flags.toString(16)}, expected 0x${NTP05_FLAGS.toString(16)}`);
  const sessionId = frame.readUInt16LE(6);
  if (frame.readUInt16LE(8) !== 64 || frame.readUInt16LE(10) !== 4) fail('NTP v0.5 dimension mismatch');
  const epochSeq = frame.readBigUInt64LE(12);
  const basisId = frame.readBigUInt64LE(20);
  const epoch = Number((epochSeq >> 48n) & 0xffffn);
  const seq = epochSeq & SEQ48_MASK;
  if (seq === 0n) fail('NTP v0.5 seq=0 is invalid');
  const commitment = [];
  for (let i = 0; i < 8; i += 1) commitment.push(frame.readUInt32LE(28 + i * 4));
  if (commitment.some((w) => w >= BABYBEAR_PRIME)) fail('NTP v0.5 commitment word is not canonical BabyBear');
  const proofLen = frame.readUInt32LE(60);
  if (proofLen === 0) fail('NTP v0.5 proof is empty');
  if (proofLen > NTP05_MAX_PROOF_BYTES) fail(`v0.5 proof length ${proofLen} exceeds cap`);
  const expected = NTP05_FRAME_HEADER_LEN + proofLen + NTP05_TRAILER_LEN;
  if (frame.length !== expected) fail(`NTP v0.5 frame length ${frame.length} != ${expected}`);
  const aadEnd = NTP05_FRAME_HEADER_LEN + proofLen;
  return {
    version: frame[4],
    flags,
    session_id: sessionId,
    basis_id: basisId,
    epoch,
    seq: Number(seq),
    epoch_seq: epochSeq,
    commitment,
    proof_len: proofLen,
    proof: frame.subarray(NTP05_FRAME_HEADER_LEN, aadEnd),
    ciphertext: frame.subarray(aadEnd, aadEnd + 16),
    tag: frame.subarray(aadEnd + 16, aadEnd + 32),
    aad_end: aadEnd,
  };
}

function packNtp05Frame(session, vector, proof) {
  if (!proof || proof.length === 0) fail('v0.5 proof is empty');
  if (proof.length > NTP05_MAX_PROOF_BYTES) fail('v0.5 proof exceeds cap');
  const nextSeq = session.sendSeq + 1n;
  const context = { session_id: session.sessionId, basis_id: session.basisId, epoch: session.epoch, seq: Number(nextSeq) };
  const words = ntp05CommitmentWords(vector, context);
  const header = Buffer.concat([
    NTP2_MAGIC,
    Buffer.from([NTP05_WIRE_VERSION, NTP05_FLAGS]),
    u16le(session.sessionId), u16le(64), u16le(4),
    u64le((BigInt(session.epoch) << 48n) | nextSeq),
    u64le(session.basisId),
    Buffer.concat(words.map((w) => u32le(w))),
    u32le(proof.length),
  ]);
  const prefix = Buffer.concat([header, proof]);
  const bulk = meraCompress(vector);
  const pt = toFloat32LE(bulk.slice(0, 4).map((x) => Math.fround(x)));
  const { ct, tag } = aeadSeal(session.sendKeys.aeadKey, makeNonce(session.sendKeys.nonceIv, (BigInt(session.epoch) << 48n) | nextSeq), prefix, pt);
  session.sendSeq = nextSeq;
  return Buffer.concat([prefix, ct, tag]);
}

function verifyNtp05Frame(session, frame, verifyProof) {
  if (typeof verifyProof !== 'function') fail('verify_proof callback is required for NTP v0.5');
  const header = parseNtp05Header(frame);
  if (header.session_id !== session.sessionId) fail('NTP v0.5 session_id mismatch');
  if (header.epoch !== session.epoch) fail('NTP v0.5 epoch mismatch');
  if (header.basis_id !== session.basisId) fail('NTP v0.5 basis_id mismatch');
  const pt = aeadOpen(session.recvKeys.aeadKey, makeNonce(session.recvKeys.nonceIv, header.epoch_seq), frame.subarray(0, header.aad_end), header.ciphertext, header.tag);
  const floats = readFloat32LE(pt);
  floats.forEach((v) => {
    if (!Number.isFinite(v)) fail('NTP v0.5 decrypted non-finite payload float');
  });
  if (!verifyProof(header.commitment, { session_id: header.session_id, basis_id: header.basis_id, epoch: header.epoch, seq: header.seq }, header.proof)) {
    fail('NTP v0.5 proof verification failed');
  }
  session.window.checkFresh(BigInt(header.seq));
  session.window.accept(BigInt(header.seq));
  return {
    version: header.version,
    flags: header.flags,
    context: { session_id: header.session_id, basis_id: header.basis_id.toString(), epoch: header.epoch, seq: header.seq },
    commitment: header.commitment,
    bulk_ir_state: floats,
  };
}

// ---------------------------------------------------------------- NTP v0.6 (SSPJ-mask statement, deterministic helpers)
const NTP06_WIRE_VERSION = 0x07;
const NTP06_FLAGS = 0x1f;
const NTP06_SSPJ_MASK_WORDS = [
  6852173, 9498775, 4289239067, 4291065249, 4291241876, 4292206420, 1897271, 4292921137,
  4294199835, 4290372545, 4286418728, 4282936929, 4292369287, 4293330404, 4293196708, 6615797,
  5329845, 4290874999, 4291139851, 4290346444, 4293670984, 7978511, 4290825543, 6196154,
  4290783889, 4291853065, 1459753, 4293502254, 1824528, 4294329955, 4940969, 2463218,
];

function coordinateToF64(word) {
  const signed = word >= 0x80000000 ? word - 0x100000000 : word;
  return signed * (1.0 / 2 ** COORD_SCALE_BITS);
}

function ntp06MaskF64() {
  return NTP06_SSPJ_MASK_WORDS.map(coordinateToF64);
}

function ntp06CanonicalSspjVector() {
  return new Array(32).fill(0.0).concat(ntp06MaskF64());
}

function ntp06CommitmentWords(vector, context) {
  return ntp05CommitmentWords(vector, context);
}

function ntp06CommitmentBytes(vector, context) {
  return Buffer.concat(ntp06CommitmentWords(vector, context).map((w) => u32le(w)));
}

function parseNtp06Header(frame) {
  if (frame.length < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN) fail('NTP v0.6 frame too short');
  if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
  if (frame[4] !== NTP06_WIRE_VERSION) fail(`Unsupported NTP v0.6 wire version 0x${frame[4].toString(16)}`);
  if (frame[5] !== NTP06_FLAGS) fail(`NTP v0.6 flags mismatch: got 0x${frame[5].toString(16)}, expected 0x${NTP06_FLAGS.toString(16)}`);
  const patched = Buffer.from(frame);
  patched[4] = NTP05_WIRE_VERSION;
  patched[5] = NTP05_FLAGS;
  const parsed = parseNtp05Header(patched);
  return { ...parsed, version: NTP06_WIRE_VERSION, flags: NTP06_FLAGS };
}

// ---------------------------------------------------------------- NTP v0.7 (linear field-canonical payload)
const NTP07_WIRE_VERSION = 0x08;
const NTP07_FLAGS = 0x1f;
const BIG_MASK64 = (1n << 64n) - 1n;

function rotl64(x, k) {
  const v = x & BIG_MASK64;
  return ((v << BigInt(k)) | (v >> BigInt(64 - k))) & BIG_MASK64;
}

function ntp07ProjectionMatrix() {
  const P = BigInt(BABYBEAR_PRIME);
  const rows = [];
  for (let j = 0; j < 4; j += 1) {
    const row = [];
    for (let i = 0; i < 64; i += 1) {
      const idx = BigInt(j * 64 + i + 1);
      const x = rotl64((0x9e3779b9n * idx + 0x7f4a7c15n) & BIG_MASK64, 13);
      row.push(Number(x % P));
    }
    rows.push(row);
  }
  return rows;
}

function ntp07PayloadWordsFromWords(words) {
  const matrix = ntp07ProjectionMatrix();
  const P = BigInt(BABYBEAR_PRIME);
  const signed = words.map((w) => (w >= 0x80000000 ? BigInt(w - 0x100000000) : BigInt(w)));
  return matrix.map((row) => {
    let acc = 0n;
    for (let i = 0; i < 64; i += 1) acc = (acc + BigInt(row[i]) * signed[i]) % P;
    if (acc < 0n) acc += P;
    return Number(acc);
  });
}

function ntp07PayloadWords(vector) {
  const words = vector.map((v, i) => {
    const word = canonicalCoordinate(v);
    if (word === null) fail(`coordinate ${i} is off the canonical 2^-28 grid in [-4, 4]`);
    return word;
  });
  return ntp07PayloadWordsFromWords(words);
}

function ntp07CanonicalWords(vector) {
  if (vector.length !== 64) fail('NTP v0.7 requires exactly 64 coordinates');
  return vector.map((v, i) => {
    const word = canonicalCoordinate(v);
    if (word === null) fail(`coordinate ${i} is off the canonical 2^-28 grid in [-4, 4]`);
    return word;
  });
}

function ntp07SanitizeVector(vector) {
  if (vector.length !== 64) fail('NTP v0.7 requires exactly 64 coordinates');
  for (let i = 0; i < 64; i += 1) {
    if (!Number.isFinite(Number(vector[i]))) fail(`NTP v0.7 non-finite input value at index ${i}`);
  }
  const head = vector.slice(0, 32).map(Number);
  return head.concat(ntp06MaskF64());
}

function packNtp07Frame(session, vector, proof) {
  if (!proof || proof.length === 0) fail('v0.7 proof is empty');
  if (proof.length > NTP05_MAX_PROOF_BYTES) fail('v0.7 proof exceeds cap');
  const sanitized = ntp07SanitizeVector(vector);
  const words = ntp07CanonicalWords(sanitized);
  const payload = ntp07PayloadWordsFromWords(words);
  const nextSeq = session.sendSeq + 1n;
  const context = { session_id: session.sessionId, basis_id: session.basisId, epoch: session.epoch, seq: Number(nextSeq) };
  const commitment = ntp05CommitmentWords(sanitized, context);
  const epochSeq = (BigInt(session.epoch) << 48n) | nextSeq;
  const header = Buffer.concat([
    NTP2_MAGIC,
    Buffer.from([NTP07_WIRE_VERSION, NTP07_FLAGS]),
    u16le(session.sessionId), u16le(64), u16le(4),
    u64le(epochSeq),
    u64le(session.basisId),
    Buffer.concat(commitment.map((w) => u32le(w))),
    u32le(proof.length),
  ]);
  const prefix = Buffer.concat([header, proof]);
  const pt = Buffer.alloc(16);
  payload.forEach((w, i) => pt.writeUInt32LE(w >>> 0, i * 4));
  const { ct, tag } = aeadSeal(session.sendKeys.aeadKey, makeNonce(session.sendKeys.nonceIv, epochSeq), prefix, pt);
  session.sendSeq = nextSeq;
  return Buffer.concat([prefix, ct, tag]);
}

function parseNtp07Header(frame) {
  if (frame.length < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN) fail('NTP v0.7 frame too short');
  if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
  if (frame[4] !== NTP07_WIRE_VERSION) fail(`Unsupported NTP v0.7 wire version 0x${frame[4].toString(16)}`);
  if (frame[5] !== NTP07_FLAGS) fail(`NTP v0.7 flags mismatch: got 0x${frame[5].toString(16)}, expected 0x${NTP07_FLAGS.toString(16)}`);
  const patched = Buffer.from(frame);
  patched[4] = NTP05_WIRE_VERSION;
  patched[5] = NTP05_FLAGS;
  const parsed = parseNtp05Header(patched);
  return { ...parsed, version: NTP07_WIRE_VERSION, flags: NTP07_FLAGS };
}

function verifyNtp07Frame(session, frame, verifyProof) {
  if (typeof verifyProof !== 'function') fail('verify_proof callback is required for NTP v0.7');
  const header = parseNtp07Header(frame);
  if (header.session_id !== session.sessionId) fail('NTP v0.7 session_id mismatch');
  if (header.epoch !== session.epoch) fail('NTP v0.7 epoch mismatch');
  if (header.basis_id !== session.basisId) fail('NTP v0.7 basis_id mismatch');
  const pt = aeadOpen(session.recvKeys.aeadKey, makeNonce(session.recvKeys.nonceIv, header.epoch_seq), frame.subarray(0, header.aad_end), header.ciphertext, header.tag);
  if (pt.length !== 16) fail('NTP v0.7 payload length mismatch');
  const payload = [0, 4, 8, 12].map((off) => pt.readUInt32LE(off));
  if (payload.some((w) => w >= BABYBEAR_PRIME)) fail('NTP v0.7 payload field word is not canonical BabyBear');
  if (!verifyProof(header.commitment, { session_id: header.session_id, basis_id: header.basis_id.toString(), epoch: header.epoch, seq: header.seq }, header.proof, payload)) {
    fail('NTP v0.7 proof/payload verification failed');
  }
  session.window.checkFresh(BigInt(header.seq));
  session.window.accept(BigInt(header.seq));
  return {
    version: header.version,
    flags: header.flags,
    context: { session_id: header.session_id, basis_id: header.basis_id.toString(), epoch: header.epoch, seq: header.seq },
    commitment: header.commitment,
    bulk_projection: payload,
  };
}

// ---------------------------------------------------------------- NTP v0.8 (quantized-MERA payload)
const NTP08_WIRE_VERSION = 0x09;
const NTP08_FLAGS = 0x1f;
let NTP08_MATRIX_CACHE = null;

function ntp08MeraMatrix() {
  if (NTP08_MATRIX_CACHE) return NTP08_MATRIX_CACHE;
  const rows = Array.from({ length: 4 }, () => new Array(64).fill(0));
  for (let i = 0; i < 64; i += 1) {
    const basis = new Array(64).fill(0);
    basis[i] = 1;
    const bulk = meraCompress(basis);
    for (let j = 0; j < 4; j += 1) {
      const q = Math.round(bulk[j] * 2 ** 30);
      rows[j][i] = ((q % BABYBEAR_PRIME) + BABYBEAR_PRIME) % BABYBEAR_PRIME;
    }
  }
  NTP08_MATRIX_CACHE = rows;
  return rows;
}

function ntp08PayloadWordsFromWords(words) {
  const matrix = ntp08MeraMatrix();
  const P = BigInt(BABYBEAR_PRIME);
  const signed = words.map((w) => (w >= 0x80000000 ? BigInt(w - 0x100000000) : BigInt(w)));
  return matrix.map((row) => {
    let acc = 0n;
    for (let i = 0; i < 64; i += 1) acc = (acc + BigInt(row[i]) * signed[i]) % P;
    if (acc < 0n) acc += P;
    return Number(acc);
  });
}

function ntp08CanonicalWords(vector) {
  if (vector.length !== 64) fail('NTP v0.8 requires exactly 64 coordinates');
  return vector.map((v, i) => {
    const word = canonicalCoordinate(v);
    if (word === null) fail(`coordinate ${i} is off the canonical 2^-28 grid in [-4, 4]`);
    return word;
  });
}

function ntp08SanitizeVector(vector) {
  if (vector.length !== 64) fail('NTP v0.8 requires exactly 64 coordinates');
  for (let i = 0; i < 64; i += 1) {
    if (!Number.isFinite(Number(vector[i]))) fail(`NTP v0.8 non-finite input value at index ${i}`);
  }
  return vector.slice(0, 32).map(Number).concat(ntp06MaskF64());
}

function ntp08PayloadWords(vector) {
  return ntp08PayloadWordsFromWords(ntp08CanonicalWords(vector));
}

function packNtp08Frame(session, vector, proof) {
  if (!proof || proof.length === 0) fail('v0.8 proof is empty');
  if (proof.length > NTP05_MAX_PROOF_BYTES) fail('v0.8 proof exceeds cap');
  const sanitized = ntp08SanitizeVector(vector);
  const words = ntp08CanonicalWords(sanitized);
  const payload = ntp08PayloadWordsFromWords(words);
  const nextSeq = session.sendSeq + 1n;
  const context = { session_id: session.sessionId, basis_id: session.basisId, epoch: session.epoch, seq: Number(nextSeq) };
  const commitment = ntp05CommitmentWords(sanitized, context);
  const epochSeq = (BigInt(session.epoch) << 48n) | nextSeq;
  const header = Buffer.concat([
    NTP2_MAGIC,
    Buffer.from([NTP08_WIRE_VERSION, NTP08_FLAGS]),
    u16le(session.sessionId), u16le(64), u16le(4),
    u64le(epochSeq),
    u64le(session.basisId),
    Buffer.concat(commitment.map((w) => u32le(w))),
    u32le(proof.length),
  ]);
  const prefix = Buffer.concat([header, proof]);
  const pt = Buffer.alloc(16);
  payload.forEach((w, i) => pt.writeUInt32LE(w >>> 0, i * 4));
  const { ct, tag } = aeadSeal(session.sendKeys.aeadKey, makeNonce(session.sendKeys.nonceIv, epochSeq), prefix, pt);
  session.sendSeq = nextSeq;
  return Buffer.concat([prefix, ct, tag]);
}

function parseNtp08Header(frame) {
  if (frame.length < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN) fail('NTP v0.8 frame too short');
  if (!frame.subarray(0, 4).equals(NTP2_MAGIC)) fail('Invalid NTP magic bytes');
  if (frame[4] !== NTP08_WIRE_VERSION) fail(`Unsupported NTP v0.8 wire version 0x${frame[4].toString(16)}`);
  if (frame[5] !== NTP08_FLAGS) fail(`NTP v0.8 flags mismatch: got 0x${frame[5].toString(16)}, expected 0x${NTP08_FLAGS.toString(16)}`);
  const patched = Buffer.from(frame);
  patched[4] = NTP05_WIRE_VERSION;
  patched[5] = NTP05_FLAGS;
  const parsed = parseNtp05Header(patched);
  return { ...parsed, version: NTP08_WIRE_VERSION, flags: NTP08_FLAGS };
}

function verifyNtp08Frame(session, frame, verifyProof) {
  if (typeof verifyProof !== 'function') fail('verify_proof callback is required for NTP v0.8');
  const header = parseNtp08Header(frame);
  if (header.session_id !== session.sessionId) fail('NTP v0.8 session_id mismatch');
  if (header.epoch !== session.epoch) fail('NTP v0.8 epoch mismatch');
  if (header.basis_id !== session.basisId) fail('NTP v0.8 basis_id mismatch');
  const pt = aeadOpen(session.recvKeys.aeadKey, makeNonce(session.recvKeys.nonceIv, header.epoch_seq), frame.subarray(0, header.aad_end), header.ciphertext, header.tag);
  if (pt.length !== 16) fail('NTP v0.8 payload length mismatch');
  const payload = [0, 4, 8, 12].map((off) => pt.readUInt32LE(off));
  if (payload.some((w) => w >= BABYBEAR_PRIME)) fail('NTP v0.8 payload field word is not canonical BabyBear');
  if (!verifyProof(header.commitment, { session_id: header.session_id, basis_id: header.basis_id.toString(), epoch: header.epoch, seq: header.seq }, header.proof, payload)) {
    fail('NTP v0.8 proof/payload verification failed');
  }
  session.window.checkFresh(BigInt(header.seq));
  session.window.accept(BigInt(header.seq));
  return {
    version: header.version,
    flags: header.flags,
    context: { session_id: header.session_id, basis_id: header.basis_id.toString(), epoch: header.epoch, seq: header.seq },
    commitment: header.commitment,
    bulk_projection: payload,
  };
}

module.exports = {
  NtpError,
  sha256,
  hmacSha256,
  hkdfExtract,
  hkdfExpand,
  computeBasisId,
  x25519,
  x25519Public,
  chacha20Poly1305Seal: aeadSeal,
  chacha20Poly1305Open: aeadOpen,
  ReplayWindow,
  sspjSanitizeVector,
  meraCompress,
  keyedMac64,
  Ntp04Session,
  ntp2Pack,
  ntp2Unpack,
  ntp02Pack,
  ntp02Unpack,
  ntp03Pack,
  ntp03Unpack,
  poseidon2Permute,
  canonicalCoordinate,
  ntp05Header,
  ntp05CommitmentWords,
  ntp05CommitmentBytes,
  parseNtp05Header,
  packNtp05Frame,
  verifyNtp05Frame,
  DEFAULT_BASIS_DESCRIPTOR,
  NTP06_WIRE_VERSION,
  NTP06_FLAGS,
  NTP06_SSPJ_MASK_WORDS,
  coordinateToF64,
  ntp06MaskF64,
  ntp06CanonicalSspjVector,
  ntp06CommitmentWords,
  ntp06CommitmentBytes,
  parseNtp06Header,
  NTP07_WIRE_VERSION,
  NTP07_FLAGS,
  ntp07ProjectionMatrix,
  ntp07PayloadWordsFromWords,
  ntp07PayloadWords,
  ntp07CanonicalWords,
  ntp07SanitizeVector,
  packNtp07Frame,
  parseNtp07Header,
  verifyNtp07Frame,
  NTP08_WIRE_VERSION,
  NTP08_FLAGS,
  ntp08MeraMatrix,
  ntp08PayloadWordsFromWords,
  ntp08PayloadWords,
  ntp08CanonicalWords,
  ntp08SanitizeVector,
  packNtp08Frame,
  parseNtp08Header,
  verifyNtp08Frame,
};
