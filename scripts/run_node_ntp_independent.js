#!/usr/bin/env node
'use strict';
/**
 * Run frozen NTP v0.1-v0.5 interop corpora against the independent JavaScript/Node implementation.
 *
 * Separate language + Node.js/OpenSSL primitives (not sharing Rust/Python code). Author-written
 * like the other implementations, so this is a third-language cross-check, not an external audit.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const ntp = require('../node/ntp.js');

const ROOT = path.resolve(__dirname, '..');
const VOLD = path.join(ROOT, 'spec', 'ntp_interop', 'vectors_v1.json');
const V05 = path.join(ROOT, 'spec', 'ntp05_interop', 'vectors_v1.json');

function loadJsonPreservingU64(file) {
  let text = fs.readFileSync(file, 'utf8');
  // JSON.parse would lose u64 precision for these fields; quote large integer literals first.
  text = text.replace(/("(?:basis_id|phase_commit|zk_phase_tag|seq)":\s*)(\d{16,})/g, '$1"$2"');
  return JSON.parse(text);
}

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function loadAndVerifyOld() {
  const manifestPath = VOLD.replace(/vectors_v1\.json$/, 'manifest_v1.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const actual = sha256File(VOLD);
  if (manifest.vectors_file_sha256 !== actual) {
    throw new Error('v0.1-v0.4 corpus SHA-256 mismatch against manifest');
  }
  return loadJsonPreservingU64(VOLD);
}

function loadAndVerifyV05() {
  const manifestPath = V05.replace(/vectors_v1\.json$/, 'manifest_v1.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const actual = sha256File(V05);
  if (manifest.vectors_file_sha256 !== actual) {
    throw new Error('v0.5 corpus SHA-256 mismatch against manifest');
  }
  return loadJsonPreservingU64(V05);
}

function asNumber(v) {
  return typeof v === 'bigint' ? Number(v) : Number(v);
}

function makeThought(corpus, vector) {
  const thoughts = corpus.thoughts;
  const name = vector.thought;
  let base = name && Object.prototype.hasOwnProperty.call(thoughts, name)
    ? Array.from(thoughts[name])
    : Array.from(thoughts.zeros64);
  const override = vector.thought_override;
  if (override && typeof override === 'object') {
    const idx = Number(override.index);
    const value = override.value;
    if (typeof value === 'string') {
      const special = { nan: Number.NaN, inf: Number.POSITIVE_INFINITY, '-inf': Number.NEGATIVE_INFINITY };
      if (!(value in special)) throw new Error(`unknown thought_override value ${value}`);
      base[idx] = special[value];
    } else {
      base[idx] = Number(value);
    }
  }
  return base;
}

function basisBytes(params) {
  return Buffer.from(String(params.basis_descriptor || ntp.DEFAULT_BASIS_DESCRIPTOR.toString('ascii')), 'utf8');
}

function v04Pair(corpus, handshakeId) {
  const spec = corpus.handshakes[handshakeId];
  const cPriv = Buffer.from(spec.client_priv_hex, 'hex');
  const sPriv = Buffer.from(spec.server_priv_hex, 'hex');
  const cPub = ntp.x25519Public(cPriv);
  const sPub = ntp.x25519Public(sPriv);
  const cNonce = Buffer.from(spec.c_nonce_hex, 'hex');
  const sNonce = Buffer.from(spec.s_nonce_hex, 'hex');
  const psk = Buffer.from(spec.psk_hex || '', 'hex');
  const basis = Buffer.from(String(spec.basis_descriptor || ntp.DEFAULT_BASIS_DESCRIPTOR.toString('ascii')), 'utf8');
  const c = ntp.Ntp04Session.fromHandshake('client', cPriv, sPub, cNonce, sNonce, basis, psk);
  const s = ntp.Ntp04Session.fromHandshake('server', sPriv, cPub, cNonce, sNonce, basis, psk);
  if (!c.transcript.transcriptHash.equals(s.transcript.transcriptHash) || c.transcript.sessionId !== s.transcript.sessionId) {
    throw new Error('handshake transcript mismatch between client and server');
  }
  return { client: c.session, server: s.session, trC: c.transcript, trS: s.transcript };
}

function executeOld(vector, corpus) {
  const version = vector.version;
  const op = vector.operation || 'verify';
  const params = vector.params || {};
  if (op === 'verify') {
    const frame = Buffer.from(vector.frame_hex, 'hex');
    try {
      if (version === 'v0.1') {
        return { accepted: true, unpacked: ntp.ntp2Unpack(frame, BigInt('0x' + params.key_hex)) };
      }
      if (version === 'v0.2') {
        const key = Buffer.from(params.key_hex, 'hex');
        return { accepted: true, unpacked: ntp.ntp02Unpack(frame, params.kid, key, basisBytes(params), new ntp.ReplayWindow()) };
      }
      if (version === 'v0.3') {
        const ikm = Buffer.from(params.ikm_hex, 'hex');
        return { accepted: true, unpacked: ntp.ntp03Unpack(frame, params.kid, ikm, basisBytes(params), new ntp.ReplayWindow()) };
      }
      if (version === 'v0.4') {
        const pair = v04Pair(corpus, params.handshake_id);
        const sess = params.role === 'client' ? v04Pair(corpus, params.handshake_id).client : pair.server;
        return { accepted: true, unpacked: sess.verifyAndUnpack(frame) };
      }
      throw new Error(`unsupported version ${version}`);
    } catch (error) {
      return { accepted: false, error: error.message };
    }
  }
  if (op === 'reject_pack') {
    const thought = makeThought(corpus, vector);
    try {
      if (version === 'v0.1') ntp.ntp2Pack(thought, BigInt('0x' + params.key_hex));
      else if (version === 'v0.2') ntp.ntp02Pack(thought, Buffer.from(params.key_hex, 'hex'), params.kid, params.seq_nonce || 1, basisBytes(params));
      else if (version === 'v0.3') ntp.ntp03Pack(thought, Buffer.from(params.ikm_hex, 'hex'), params.kid, params.seq_nonce || 1, basisBytes(params));
      else if (version === 'v0.4') v04Pair(corpus, params.handshake_id).client.packFrame(thought);
      else throw new Error(`unsupported version ${version}`);
    } catch (error) {
      return { accepted: false, error: error.message };
    }
    return { accepted: true };
  }
  if (op === 'pack') {
    const thought = makeThought(corpus, vector);
    try {
      if (version === 'v0.1') {
        const frame = ntp.ntp2Pack(thought, BigInt('0x' + params.key_hex));
        return { accepted: true, frame_hex: frame.toString('hex'), unpacked: ntp.ntp2Unpack(frame, BigInt('0x' + params.key_hex)) };
      }
      if (version === 'v0.2') {
        const key = Buffer.from(params.key_hex, 'hex');
        const frame = ntp.ntp02Pack(thought, key, params.kid, params.seq_nonce || 1, basisBytes(params));
        return { accepted: true, frame_hex: frame.toString('hex'), unpacked: ntp.ntp02Unpack(frame, params.kid, key, basisBytes(params), new ntp.ReplayWindow()) };
      }
      if (version === 'v0.3') {
        const ikm = Buffer.from(params.ikm_hex, 'hex');
        const frame = ntp.ntp03Pack(thought, ikm, params.kid, params.seq_nonce || 1, basisBytes(params));
        return { accepted: true, frame_hex: frame.toString('hex'), unpacked: ntp.ntp03Unpack(frame, params.kid, ikm, basisBytes(params), new ntp.ReplayWindow()) };
      }
      if (version === 'v0.4') {
        const pair = v04Pair(corpus, params.handshake_id);
        const frame = pair.client.packFrame(thought);
        const unp = pair.server.verifyAndUnpack(frame);
        return { accepted: true, frame_hex: frame.toString('hex'), unpacked: unp };
      }
      throw new Error(`unsupported version ${version}`);
    } catch (error) {
      return { accepted: false, error: error.message };
    }
  }
  if (op === 'handshake') {
    const pair = v04Pair(corpus, params.handshake_id);
    try {
      ntp.Ntp04Session.verifyPeerConfirm(pair.trC.sConfirm, pair.trS.sConfirm);
      ntp.Ntp04Session.verifyPeerConfirm(pair.trS.cConfirm, pair.trC.cConfirm);
    } catch (error) {
      return { accepted: false, error: error.message };
    }
    const tr = pair.trC;
    return {
      accepted: true,
      handshake: {
        session_id: tr.sessionId,
        transcript_hash_hex: tr.transcriptHash.toString('hex'),
        auth_mode: tr.authMode,
        c_confirm_hex: tr.cConfirm.toString('hex'),
        s_confirm_hex: tr.sConfirm.toString('hex'),
        c_pub_hex: tr.cPub.toString('hex'),
        s_pub_hex: tr.sPub.toString('hex'),
        basis_id: tr.basisId.toString(),
      },
    };
  }
  if (op === 'low_order_handshake') {
    const spec = corpus.handshakes[params.handshake_id];
    const cPriv = Buffer.from(spec.client_priv_hex, 'hex');
    const sPriv = Buffer.from(spec.server_priv_hex, 'hex');
    const cNonce = Buffer.from(spec.c_nonce_hex, 'hex');
    const sNonce = Buffer.from(spec.s_nonce_hex, 'hex');
    const psk = Buffer.from(spec.psk_hex || '', 'hex');
    const basis = Buffer.from(String(spec.basis_descriptor || ntp.DEFAULT_BASIS_DESCRIPTOR.toString('ascii')), 'utf8');
    try {
      ntp.Ntp04Session.fromHandshake('server', sPriv, Buffer.alloc(32), cNonce, sNonce, basis, psk);
      ntp.Ntp04Session.fromHandshake('client', cPriv, Buffer.alloc(32), cNonce, sNonce, basis, psk);
    } catch (error) {
      return { accepted: false, error: error.message };
    }
    return { accepted: true };
  }
  if (op === 'replay') {
    const frame = Buffer.from(vector.frame_hex, 'hex');
    if (version === 'v0.2' || version === 'v0.3') {
      const window = new ntp.ReplayWindow();
      try {
        if (version === 'v0.2') ntp.ntp02Unpack(frame, params.kid, Buffer.from(params.key_hex, 'hex'), basisBytes(params), window);
        else ntp.ntp03Unpack(frame, params.kid, Buffer.from(params.ikm_hex, 'hex'), basisBytes(params), window);
      } catch (error) {
        return { accepted: false, setup_accepted: false, error: error.message };
      }
      try {
        if (version === 'v0.2') ntp.ntp02Unpack(frame, params.kid, Buffer.from(params.key_hex, 'hex'), basisBytes(params), window);
        else ntp.ntp03Unpack(frame, params.kid, Buffer.from(params.ikm_hex, 'hex'), basisBytes(params), window);
      } catch (error) {
        return { accepted: false, setup_accepted: true, error: error.message };
      }
      return { accepted: true, setup_accepted: true };
    }
    if (version === 'v0.4') {
      const pair = v04Pair(corpus, params.handshake_id);
      try {
        pair.server.verifyAndUnpack(frame);
      } catch (error) {
        return { accepted: false, setup_accepted: false, error: error.message };
      }
      try {
        pair.server.verifyAndUnpack(frame);
      } catch (error) {
        return { accepted: false, setup_accepted: true, error: error.message };
      }
      return { accepted: true, setup_accepted: true };
    }
    return { accepted: false, setup_accepted: false, error: 'unsupported version' };
  }
  if (op === 'out_of_window') {
    if (version !== 'v0.2' && version !== 'v0.3') {
      return { accepted: false, setup_accepted: false, error: 'unsupported version' };
    }
    const setupFrame = Buffer.from(vector.setup_frame_hex, 'hex');
    const frame = Buffer.from(vector.frame_hex, 'hex');
    const window = new ntp.ReplayWindow();
    const verify = (f) => (version === 'v0.2'
      ? ntp.ntp02Unpack(f, params.kid, Buffer.from(params.key_hex, 'hex'), basisBytes(params), window)
      : ntp.ntp03Unpack(f, params.kid, Buffer.from(params.ikm_hex, 'hex'), basisBytes(params), window));
    try {
      verify(setupFrame);
    } catch (error) {
      return { accepted: false, setup_accepted: false, error: error.message };
    }
    try {
      verify(frame);
    } catch (error) {
      return { accepted: false, setup_accepted: true, error: error.message };
    }
    return { accepted: true, setup_accepted: true };
  }
  if (op === 'rotate_old_epoch') {
    if (version !== 'v0.4') return { accepted: false, setup_accepted: false, error: 'unsupported version' };
    const frame = Buffer.from(vector.frame_hex, 'hex');
    const pair = v04Pair(corpus, params.handshake_id);
    try {
      pair.server.verifyAndUnpack(frame);
    } catch (error) {
      return { accepted: false, setup_accepted: false, error: error.message };
    }
    pair.client.rotate();
    pair.server.rotate();
    try {
      pair.server.verifyAndUnpack(frame);
    } catch (error) {
      return { accepted: false, setup_accepted: true, new_epoch: pair.server.epoch, error: error.message };
    }
    return { accepted: true, setup_accepted: true, new_epoch: pair.server.epoch };
  }
  if (op === 'pack_verify_rotate') {
    if (version !== 'v0.4') return { accepted: false, error: 'unsupported version' };
    const thought = makeThought(corpus, vector);
    const pair = v04Pair(corpus, params.handshake_id);
    try {
      const f0 = pair.client.packFrame(thought);
      const u0 = pair.server.verifyAndUnpack(f0);
      pair.client.rotate();
      pair.server.rotate();
      const f1 = pair.client.packFrame(thought);
      const u1 = pair.server.verifyAndUnpack(f1);
      return {
        accepted: true,
        epochs: [u0.epoch, u1.epoch],
        seqs: [u0.seq, u1.seq],
        final_frame_hex: f1.toString('hex'),
        final_unpacked: u1,
      };
    } catch (error) {
      return { accepted: false, error: error.message };
    }
  }
  if (op === 'persist_reload') {
    if (version !== 'v0.4') return { accepted: false, error: 'unsupported version' };
    const thought = makeThought(corpus, vector);
    const pair = v04Pair(corpus, params.handshake_id);
    try {
      const f1 = pair.client.packFrame(thought);
      const u1 = pair.server.verifyAndUnpack(f1);
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ntp-node-'));
      const statePath = path.join(tmpDir, 'state.json');
      try {
        pair.client.saveCounterState(statePath);
        const fresh = v04Pair(corpus, params.handshake_id);
        fresh.client.loadCounterState(statePath);
        const f2 = fresh.client.packFrame(thought);
        const u2 = pair.server.verifyAndUnpack(f2);
        return { accepted: true, seqs: [u1.seq, u2.seq], second_frame_hex: f2.toString('hex') };
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    } catch (error) {
      return { accepted: false, error: error.message };
    }
  }
  throw new Error(`unknown operation ${op}`);
}

function context04(obj) {
  return {
    session_id: Number(obj.session_id),
    basis_id: BigInt(obj.basis_id),
    epoch: Number(obj.epoch),
    seq: BigInt(obj.seq),
  };
}

function executeV05(vector) {
  const op = vector.operation;
  if (op === 'canonical') {
    const failures = [];
    vector.cases.forEach((c, index) => {
      let raw = c.input;
      if (typeof raw === 'string') {
        raw = { nan: Number.NaN, inf: Number.POSITIVE_INFINITY, '-inf': Number.NEGATIVE_INFINITY }[raw];
      }
      const word = ntp.canonicalCoordinate(raw);
      const accepted = word !== null;
      if (accepted !== Boolean(c.expect.accepted)) failures.push(`case ${index}: accepted ${accepted}, expected ${c.expect.accepted}`);
      else if (accepted && Number(word) !== Number(c.expect.word)) failures.push(`case ${index}: word ${word}, expected ${c.expect.word}`);
    });
    return { accepted: failures.length === 0, failures };
  }
  if (op === 'commitment') {
    const ctx = context04(vector.context);
    const words = ntp.ntp05CommitmentWords(vector.vector, ctx);
    const hex = ntp.ntp05CommitmentBytes(vector.vector, ctx).toString('hex');
    const accepted = words.length === vector.expect.words.length
      && words.every((w, i) => w === vector.expect.words[i])
      && hex === vector.expect.commitment_hex;
    return { accepted, words, commitment_hex: hex };
  }
  if (op === 'frame_header') {
    try {
      const parsed = ntp.parseNtp05Header(Buffer.from(vector.frame_hex, 'hex'));
      return {
        accepted: true,
        version: parsed.version,
        flags: parsed.flags,
        session_id: parsed.session_id,
        basis_id: parsed.basis_id.toString(),
        epoch: parsed.epoch,
        seq: parsed.seq,
        commitment: parsed.commitment,
        proof_hex: parsed.proof.toString('hex'),
      };
    } catch (error) {
      return { accepted: false, error: error.message };
    }
  }
  if (op === 'frame_aead') {
    const hs = vector.handshake;
    const cPriv = Buffer.from(hs.client_priv_hex, 'hex');
    const sPriv = Buffer.from(hs.server_priv_hex, 'hex');
    const cNonce = Buffer.from(hs.client_nonce_hex, 'hex');
    const sNonce = Buffer.from(hs.server_nonce_hex, 'hex');
    const psk = Buffer.from(hs.psk, 'utf8');
    const basis = Buffer.from(hs.basis_descriptor_hex, 'hex');
    const proof = Buffer.from(hs.proof_hex, 'hex');
    const cli = ntp.Ntp04Session.fromHandshake('client', cPriv, ntp.x25519Public(sPriv), cNonce, sNonce, basis, psk).session;
    const srv = ntp.Ntp04Session.fromHandshake('server', sPriv, ntp.x25519Public(cPriv), cNonce, sNonce, basis, psk).session;
    const frame = ntp.packNtp05Frame(cli, vector.vector, proof);
    let seen = null;
    const unp = ntp.verifyNtp05Frame(srv, frame, (commitment, context, rawProof) => {
      seen = { commitment, context, proof: rawProof };
      return true;
    });
    const ctx = unp.context;
    return {
      accepted: true,
      frame_hex: frame.toString('hex'),
      context: { session_id: ctx.session_id, basis_id: ctx.basis_id, epoch: ctx.epoch, seq: ctx.seq },
      words: unp.commitment,
      commitment_hex: Buffer.concat(unp.commitment.map((w) => {
        const b = Buffer.alloc(4); b.writeUInt32LE(w); return b;
      })).toString('hex'),
      bulk_ir_state: unp.bulk_ir_state,
      proof_echoed: seen && seen.proof.equals(proof),
    };
  }
  throw new Error(`unsupported v0.5 operation ${op}`);
}

function closeEnough(a, b) {
  if (typeof b === 'number' || typeof a === 'number') {
    const x = Number(a);
    const y = Number(b);
    if (!Number.isFinite(x) || !Number.isFinite(y)) return false;
    return Math.abs(x - y) <= 1e-6 + 1e-6 * Math.abs(y);
  }
  if (typeof b === 'string' && typeof a === 'string') return a === b;
  return a === b;
}

function compareValue(actual, expected, pathStr) {
  const errors = [];
  if (expected === null) {
    if (actual !== null) errors.push(`${pathStr}: expected null, got ${JSON.stringify(actual)}`);
    return errors;
  }
  if (typeof expected === 'boolean') {
    if (actual !== expected) errors.push(`${pathStr}: expected ${expected}, got ${JSON.stringify(actual)}`);
    return errors;
  }
  if (typeof expected === 'number' && Number.isInteger(expected)) {
    if (typeof actual === 'string' && /^\d+$/.test(actual)) {
      if (BigInt(actual) !== BigInt(expected)) errors.push(`${pathStr}: expected ${expected}, got ${actual}`);
      return errors;
    }
    if (typeof actual === 'number' && Number.isInteger(actual) && actual === expected) return errors;
    // allow float integral values per Python runner
    if (typeof actual === 'number' && Number.isFinite(actual) && Number.isInteger(actual) && actual === expected) return errors;
    errors.push(`${pathStr}: expected integer ${expected}, got ${JSON.stringify(actual)}`);
    return errors;
  }
  if (typeof expected === 'number') {
    if (typeof actual === 'number' && closeEnough(actual, expected)) return errors;
    if (typeof actual === 'string' && /^-?\d+(\.\d+)?(e[+-]?\d+)?$/i.test(actual) && closeEnough(Number(actual), expected)) return errors;
    errors.push(`${pathStr}: expected ${expected}, got ${JSON.stringify(actual)}`);
    return errors;
  }
  if (typeof expected === 'string') {
    if (typeof actual === 'string' && expected === actual) return errors;
    // Large u64 literals were quoted in expected; actual may be decimal string.
    if (/^\d+$/.test(expected) && (typeof actual === 'string' || typeof actual === 'number') && /^\d+$/.test(String(actual))) {
      if (BigInt(expected) !== BigInt(actual)) errors.push(`${pathStr}: expected ${expected}, got ${actual}`);
      return errors;
    }
    errors.push(`${pathStr}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
    return errors;
  }
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) {
      errors.push(`${pathStr}: expected sequence length ${expected.length}, got ${JSON.stringify(actual)}`);
      return errors;
    }
    expected.forEach((e, i) => errors.push(...compareValue(actual[i], e, `${pathStr}[${i}]`)));
    return errors;
  }
  if (typeof expected === 'object') {
    if (typeof actual !== 'object' || actual === null) {
      errors.push(`${pathStr}: expected object, got ${JSON.stringify(actual)}`);
      return errors;
    }
    for (const key of Object.keys(expected)) {
      if (!(key in actual)) errors.push(`${pathStr}.${key}: missing key`);
      else errors.push(...compareValue(actual[key], expected[key], `${pathStr}.${key}`));
    }
    return errors;
  }
  if (actual !== expected) errors.push(`${pathStr}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  return errors;
}

function runOld(corpus) {
  const failures = [];
  const perVersion = {};
  for (const vec of corpus.vectors) {
    perVersion[vec.version] = perVersion[vec.version] || { total: 0, passed: 0, failed: 0 };
    perVersion[vec.version].total += 1;
    let result;
    try {
      result = executeOld(vec, corpus);
    } catch (error) {
      result = { accepted: false, error: `${error.name}: ${error.message}` };
    }
    const mismatches = compareValue(result, vec.expect, '$');
    if (mismatches.length) {
      perVersion[vec.version].failed += 1;
      failures.push({ id: vec.id, version: vec.version, category: vec.category, mismatches, result });
    } else {
      perVersion[vec.version].passed += 1;
    }
  }
  return { total: corpus.vectors.length, per_version: perVersion, failures };
}

function runV05(corpus) {
  const failures = [];
  let passed = 0;
  for (const vec of corpus.vectors) {
    let result;
    try {
      result = executeV05(vec);
    } catch (error) {
      result = { accepted: false, error: `${error.name}: ${error.message}` };
    }
    let mismatches;
    if (vec.operation === 'canonical') {
      mismatches = result.failures || [];
    } else {
      mismatches = compareValue(result, vec.expect, '$');
    }
    if (mismatches.length) failures.push({ id: vec.id, operation: vec.operation, mismatches, result });
    else passed += 1;
  }
  const proofVectors = [];
  for (const vec of corpus.proof_vectors) {
    const ctx = context04(vec.context);
    const words = ntp.ntp05CommitmentWords(vec.vector, ctx);
    const hex = ntp.ntp05CommitmentBytes(vec.vector, ctx).toString('hex');
    const commitmentMatches = words.length === vec.expect.words.length
      && words.every((w, i) => w === vec.expect.words[i])
      && hex === vec.expect.commitment_hex;
    proofVectors.push({
      id: vec.id,
      commitment_matches: commitmentMatches,
      proof_verified: null,
      requires_backend: 'rust-plonky3-verifier',
    });
  }
  return {
    total: corpus.vectors.length,
    passed,
    failed: failures.length,
    failures,
    proof_vectors: proofVectors,
  };
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function sha256Buf(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function runV05PlusCorpus() {
  const vdir = path.join(ROOT, 'spec', 'ntp05plus_interop');
  const vpath = path.join(vdir, 'vectors_v1.json');
  const mpath = path.join(vdir, 'manifest_v1.json');
  const manifest = JSON.parse(fs.readFileSync(mpath, 'utf8'));
  const fileSha = sha256Buf(fs.readFileSync(vpath));
  const corpus = loadJsonPreservingU64(vpath);
  const manifestOk = manifest.vectors_file === 'vectors_v1.json'
    && manifest.vectors_file_sha256 === fileSha;
  const checks = [];
  const add = (name, fn) => {
    try {
      checks.push({ name, ok: Boolean(fn()) });
    } catch (error) {
      checks.push({ name, ok: false, error: error.message });
    }
  };
  add('manifest_hashes', () => manifestOk);
  add('sspj_mask_words', () => {
    const san = ntp.sspjSanitizeVector(new Array(64).fill(0), 32, 0.02, 20261216);
    const derived = san.slice(32).map((v) => {
      const scaled = v * 2 ** 28;
      const rounded = scaled >= 0 ? Math.floor(scaled + 0.5) : Math.ceil(scaled - 0.5);
      return rounded >>> 0;
    });
    return derived.length === 32
      && derived.every((w, i) => w === ntp.NTP06_SSPJ_MASK_WORDS[i] && w === corpus.sspj_mask_words[i]);
  });
  add('v07_matrix_and_hash', () => {
    const matrix = ntp.ntp07ProjectionMatrix();
    return canonicalJson(matrix) === canonicalJson(corpus.projection.v07_matrix)
      && sha256Buf(Buffer.from(canonicalJson(matrix), 'utf8')) === corpus.projection.v07_matrix_sha256;
  });
  add('v08_matrix_and_hash', () => {
    const matrix = ntp.ntp08MeraMatrix();
    return canonicalJson(matrix) === canonicalJson(corpus.projection.v08_mera_matrix)
      && sha256Buf(Buffer.from(canonicalJson(matrix), 'utf8')) === corpus.projection.v08_mera_matrix_sha256;
  });
  const ctxObj = corpus.context;
  const ctx = {
    session_id: Number(ctxObj.session_id),
    basis_id: BigInt(ctxObj.basis_id),
    epoch: Number(ctxObj.epoch),
    seq: BigInt(ctxObj.seq),
  };
  const vector = corpus.commitment.vector.map(Number);
  add('commitment_and_payloads', () => {
    const words = ntp.ntp05CommitmentWords(vector, ctx);
    const hex = ntp.ntp05CommitmentBytes(vector, ctx).toString('hex');
    const coordWords = ntp.ntp08CanonicalWords(vector);
    const p07 = ntp.ntp07PayloadWordsFromWords(coordWords);
    const p08 = ntp.ntp08PayloadWordsFromWords(coordWords);
    return canonicalJson(words) === canonicalJson(corpus.commitment.words)
      && hex === corpus.commitment.hex
      && canonicalJson(p07) === canonicalJson(corpus.payloads['v0.7'])
      && canonicalJson(p08) === canonicalJson(corpus.payloads['v0.8']);
  });
  let headerOk = true;
  for (const hv of corpus.headers) {
    let parsed = null;
    let accepted = false;
    try {
      const frame = Buffer.from(hv.frame_hex, 'hex');
      if (hv.protocol === 'v0.6') parsed = ntp.parseNtp06Header(frame);
      else if (hv.protocol === 'v0.7') parsed = ntp.parseNtp07Header(frame);
      else parsed = ntp.parseNtp08Header(frame);
      accepted = true;
    } catch (_) {
      accepted = false;
    }
    const exp = hv.expect;
    if (accepted !== Boolean(exp.accepted)) headerOk = false;
    if (accepted && exp.accepted) {
      if (parsed.version !== exp.version || parsed.flags !== exp.flags
        || parsed.session_id !== exp.session_id
        || parsed.basis_id.toString() !== String(exp.basis_id)
        || parsed.epoch !== exp.epoch || parsed.seq !== exp.seq
        || canonicalJson(parsed.commitment) !== canonicalJson(exp.commitment)
        || parsed.proof.toString('hex') !== exp.proof_hex) headerOk = false;
    }
  }
  add('frozen_headers', () => headerOk);
  let framesOk = true;
  for (const fv of corpus.aead_frames) {
    const hs = fv.handshake;
    const cPriv = Buffer.from(hs.client_priv_hex, 'hex');
    const sPriv = Buffer.from(hs.server_priv_hex, 'hex');
    const cNonce = Buffer.from(hs.client_nonce_hex, 'hex');
    const sNonce = Buffer.from(hs.server_nonce_hex, 'hex');
    const psk = Buffer.from(hs.psk, 'ascii');
    const basis = Buffer.from(hs.basis_descriptor, 'ascii');
    const cli = ntp.Ntp04Session.fromHandshake('client', cPriv, ntp.x25519Public(sPriv), cNonce, sNonce, basis, psk).session;
    const srv = ntp.Ntp04Session.fromHandshake('server', sPriv, ntp.x25519Public(cPriv), cNonce, sNonce, basis, psk).session;
    const vec = fv.vector.map(Number);
    const proof = Buffer.from(hs.proof_hex, 'hex');
    const exp = fv.expect;
    let frame; let unp;
    const cb = (commitment, context, rawProof, payload) => canonicalJson(payload) === canonicalJson(exp.payload);
    try {
      if (fv.protocol === 'v0.7') {
        frame = ntp.packNtp07Frame(cli, vec, proof);
        unp = ntp.verifyNtp07Frame(srv, frame, cb);
      } else {
        frame = ntp.packNtp08Frame(cli, vec, proof);
        unp = ntp.verifyNtp08Frame(srv, frame, cb);
      }
    } catch (_) {
      framesOk = false;
      continue;
    }
    if (frame.toString('hex') !== exp.frame_hex
      || canonicalJson(unp.bulk_projection) !== canonicalJson(exp.payload)
      || canonicalJson(unp.commitment) !== canonicalJson(exp.commitment)
      || unp.context.session_id !== exp.context.session_id
      || unp.context.basis_id !== String(exp.context.basis_id)
      || unp.context.epoch !== exp.context.epoch
      || unp.context.seq !== exp.context.seq) framesOk = false;
  }
  add('frozen_aead_frames', () => framesOk);
  const failed = checks.filter((c) => !c.ok);
  return { total: checks.length, passed: checks.length - failed.length, failed: failed.length, checks, failures: failed };
}

function runV06() {
  const checks = [];
  const add = (name, fn) => {
    try {
      const ok = fn();
      checks.push({ name, ok: Boolean(ok) });
    } catch (error) {
      checks.push({ name, ok: false, error: error.message });
    }
  };
  add('sspj_mask_matches_sanitizer', () => {
    const san = ntp.sspjSanitizeVector(new Array(64).fill(0), 32, 0.02, 20261216);
    const words = san.slice(32).map((v) => {
      const scaled = v * 2 ** 28;
      const rounded = scaled >= 0 ? Math.floor(scaled + 0.5) : Math.ceil(scaled - 0.5);
      return rounded >>> 0;
    });
    return words.length === 32 && words.every((w, i) => w === ntp.NTP06_SSPJ_MASK_WORDS[i]);
  });
  add('commitment_conformance_vector', () => {
    const vector = new Array(32).fill(0).map((_, i) => (i - 16) * 0.03125).concat(ntp.ntp06MaskF64());
    const ctx = { session_id: 0xc6a2, basis_id: 0x46275b69c8950cb6n, epoch: 3, seq: 9n };
    const words = ntp.ntp06CommitmentWords(vector, ctx);
    const expected = [1313528107, 216133193, 769623564, 869039398, 1865226793, 684030931, 1101937594, 1670391600];
    return words.length === 8
      && words.every((w, i) => w === expected[i])
      && ntp.ntp06CommitmentBytes(vector, ctx).toString('hex')
        === '2bd94a4e49eee10c0c86df2d267dcc33291a2d6fd37bc528ba3bae4130279063';
  });
  const makeFrame = () => {
    const header = Buffer.alloc(64);
    Buffer.from('NTP2', 'ascii').copy(header, 0);
    header[4] = 0x07;
    header[5] = 0x1f;
    header.writeUInt16LE(0xc6a2, 6);
    header.writeUInt16LE(64, 8);
    header.writeUInt16LE(4, 10);
    header.writeBigUInt64LE((3n << 48n) | 9n, 12);
    header.writeBigUInt64LE(0x46275b69c8950cb6n, 20);
    for (let i = 0; i < 8; i += 1) header.writeUInt32LE(i + 1, 28 + i * 4);
    header.writeUInt32LE(2, 60);
    return Buffer.concat([header, Buffer.from('ab', 'ascii'), Buffer.alloc(32)]);
  };
  add('header_accept', () => {
    const h = ntp.parseNtp06Header(makeFrame());
    return h.version === 0x07 && h.flags === 0x1f && h.session_id === 0xc6a2
      && h.epoch === 3 && h.seq === 9 && h.proof.toString('hex') === '6162';
  });
  add('header_reject_version', () => {
    const f = makeFrame();
    f[4] = 0x06;
    try { ntp.parseNtp06Header(f); return false; } catch (_) { return true; }
  });
  add('header_reject_flags', () => {
    const f = makeFrame();
    f[5] = 0x1e;
    try { ntp.parseNtp06Header(f); return false; } catch (_) { return true; }
  });
  add('v07_linear_payload_conformance', () => {
    const vec = new Array(32).fill(0).map((_, i) => (i - 16) * 0.03125).concat(ntp.ntp06MaskF64());
    const payload = ntp.ntp07PayloadWords(vec);
    return payload.length === 4
      && payload[0] === 248348048
      && payload[1] === 375345159
      && payload[2] === 502342270
      && payload[3] === 629339381;
  });
  add('v07_frame_aead_conformance', () => {
    const cPriv = Buffer.alloc(32, 0x71);
    const sPriv = Buffer.alloc(32, 0x72);
    const cNonce = Buffer.alloc(32, 0x73);
    const sNonce = Buffer.alloc(32, 0x74);
    const psk = Buffer.from('ntp07-python-frame-psk', 'ascii');
    const cli = ntp.Ntp04Session.fromHandshake('client', cPriv, ntp.x25519Public(sPriv), cNonce, sNonce, ntp.DEFAULT_BASIS_DESCRIPTOR, psk).session;
    const srv = ntp.Ntp04Session.fromHandshake('server', sPriv, ntp.x25519Public(cPriv), cNonce, sNonce, ntp.DEFAULT_BASIS_DESCRIPTOR, psk).session;
    const vec = new Array(32).fill(0).map((_, i) => (i - 16) * 0.03125).concat(ntp.ntp06MaskF64());
    const proof = Buffer.from('N7B1dummy', 'ascii');
    const frame = ntp.packNtp07Frame(cli, vec, proof);
    const expected = '4e545032081fc543400004000100000000000000b60c95c8695b2746708ffc16044c8e08ab59ba3cc8fb431452feec76a14f900f67b85c6fb7667500090000004e37423164756d6d79b0a07c157e3425e3ea41779f158e1a37ea11cf1fae2d0b790f7036d9f5ed3f9e';
    let seen = null;
    const unp = ntp.verifyNtp07Frame(srv, frame, (commitment, context, rawProof, payload) => {
      seen = { commitment, context, rawProof, payload };
      return payload.length === 4
        && payload[0] === 248348048
        && payload[1] === 375345159
        && payload[2] === 502342270
        && payload[3] === 629339381;
    });
    let replayRejected = false;
    try {
      ntp.verifyNtp07Frame(srv, frame, () => true);
    } catch (_) {
      replayRejected = true;
    }
    return frame.toString('hex') === expected
      && unp.bulk_projection.join(',') === '248348048,375345159,502342270,629339381'
      && seen.rawProof.equals(proof)
      && seen.context.seq === 1
      && replayRejected;
  });
  add('v08_quantized_mera_payload_conformance', () => {
    const vec = new Array(32).fill(0).map((_, i) => (i - 16) * 0.03125).concat(ntp.ntp06MaskF64());
    const payload = ntp.ntp08PayloadWords(vec);
    return payload.length === 4
      && payload[0] === 910761952
      && payload[1] === 577513129
      && payload[2] === 792857880
      && payload[3] === 209276199;
  });
  add('v08_frame_aead_conformance', () => {
    const cPriv = Buffer.alloc(32, 0x75);
    const sPriv = Buffer.alloc(32, 0x76);
    const cNonce = Buffer.alloc(32, 0x77);
    const sNonce = Buffer.alloc(32, 0x78);
    const psk = Buffer.from('ntp08-python-frame-psk', 'ascii');
    const cli = ntp.Ntp04Session.fromHandshake('client', cPriv, ntp.x25519Public(sPriv), cNonce, sNonce, ntp.DEFAULT_BASIS_DESCRIPTOR, psk).session;
    const srv = ntp.Ntp04Session.fromHandshake('server', sPriv, ntp.x25519Public(cPriv), cNonce, sNonce, ntp.DEFAULT_BASIS_DESCRIPTOR, psk).session;
    const vec = new Array(32).fill(0).map((_, i) => (i - 16) * 0.03125).concat(ntp.ntp06MaskF64());
    const proof = Buffer.from('N8B1dummy', 'ascii');
    const frame = ntp.packNtp08Frame(cli, vec, proof);
    const expected = '4e545032091faab4400004000100000000000000b60c95c8695b2746aacbb70cdb481c0f9959222b593aaf2be5b2f8470d9c5b6453ac3d4c04184e15090000004e38423164756d6d797afb1063a5433931b463bf802d42ebc7d09092555eefb467a206d7cb2ac6d48a';
    let replayRejected = false;
    let seen = null;
    const unp = ntp.verifyNtp08Frame(srv, frame, (commitment, context, rawProof, payload) => {
      seen = { commitment, context, rawProof, payload };
      return payload.length === 4
        && payload[0] === 910761952
        && payload[1] === 577513129
        && payload[2] === 792857880
        && payload[3] === 209276199;
    });
    try {
      ntp.verifyNtp08Frame(srv, frame, () => true);
    } catch (_) {
      replayRejected = true;
    }
    return frame.toString('hex') === expected
      && seen.rawProof.equals(proof)
      && seen.context.seq === 1
      && unp.bulk_projection.join(',') === '910761952,577513129,792857880,209276199'
      && replayRejected;
  });
  const failed = checks.filter((c) => !c.ok);
  return { total: checks.length, passed: checks.length - failed.length, failed: failed.length, checks, failures: failed };
}

function main() {
  const oldCorpus = loadAndVerifyOld();
  const v05Corpus = loadAndVerifyV05();
  const oldReport = runOld(oldCorpus);
  const v05Report = runV05(v05Corpus);
  const v05PlusReport = runV05PlusCorpus();
  const v06Report = runV06();
  const allPassed = oldReport.failures.length === 0
    && v05Report.failures.length === 0
    && v05Report.proof_vectors.every((v) => v.commitment_matches)
    && v05PlusReport.failed === 0
    && v06Report.failed === 0;
  const report = {
    schema: 'neuralese.ntp-node-independent.report.v1',
    implementation: {
      language: 'javascript',
      runtime: `node ${process.version}`,
      crypto_backend: 'node:crypto (OpenSSL) + pure-JS RFC 8439/HKDF/X25519/Poseidon2/v0.1-v0.5',
      shares_rust_or_python_code: false,
      external_audit: false,
    },
    all_passed: allPassed,
    v01_v04: oldReport,
    v05: v05Report,
    v05plus_interop: v05PlusReport,
    v06: v06Report,
  };
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  process.exit(allPassed ? 0 : 1);
}

main();
