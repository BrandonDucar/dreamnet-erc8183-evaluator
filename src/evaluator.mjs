// @dreamnet/erc8183-evaluator v0.3.0 — Reference Implementation (MIT · 0 npm deps)
// Enforces pairwise role separation, ERC-8183 testnet allowlist, strict schema allowlists,
// real-calendar RFC-3339 timestamps, RFC-8785 canonical JSON, and offline Ed25519 verification.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

export const ALLOWED_CHAIN_IDS = Object.freeze([84532]);
export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX64_RE = /^[a-f0-9]{64}$/;
const UINT256_RE = /^(0|[1-9][0-9]{0,77})$/;
const MAX_UINT256 = (1n << 256n) - 1n;
const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const NONCE_RE = /^[\x21-\x7E]{16,64}$/;
const INVISIBLE_OR_CONTROL_RE = /[\u0000-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_RECEIPT_KEYS = new Set([
  'schema_version', 'chain_id', 'mainnet_enabled', 'authority_granted',
  'escrow_contract', 'job_id', 'client_address', 'provider_address',
  'evaluator_address', 'evaluator_ed25519_pubkey', 'issued_at', 'nonce',
  'deliverable_sha256', 'verdict', 'checks_run', 'signature_ed25519',
]);
const ALLOWED_CHECK_KEYS = new Set(['name', 'exit_code']);

// Ed25519 SPKI DER prefix for 32-byte raw public keys (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function assertCleanKeys(obj, allowlist, label) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`INVALID_OBJECT:${label}`);
  }
  const ownKeys = Object.keys(obj);
  for (const k of ownKeys) {
    if (FORBIDDEN_KEYS.has(k)) throw new Error(`FORBIDDEN_KEY:${k}`);
    if (allowlist && !allowlist.has(k)) throw new Error(`UNEXPECTED_KEY:${label}.${k}`);
  }
  if (allowlist) {
    for (const req of allowlist) {
      if (!Object.prototype.hasOwnProperty.call(obj, req)) {
        throw new Error(`MISSING_KEY:${label}.${req}`);
      }
    }
  }
}

export function validateRfc3339Utc(ts) {
  if (typeof ts !== 'string' || !RFC3339_UTC_RE.test(ts)) {
    throw new Error('INVALID_ISSUED_AT_RFC3339');
  }
  const parsedMs = Date.parse(ts);
  if (Number.isNaN(parsedMs) || new Date(parsedMs).toISOString() !== ts) {
    throw new Error('INVALID_ISSUED_AT_CALENDAR_DATE');
  }
  return ts;
}

export function validateNonce(nonce) {
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) {
    throw new Error('INVALID_NONCE');
  }
  return nonce;
}

export function validateChecksRun(checksRun) {
  if (!Array.isArray(checksRun) || checksRun.length === 0) {
    throw new Error('CHECKS_RUN_REQUIRED');
  }
  const clean = [];
  for (const c of checksRun) {
    assertCleanKeys(c, ALLOWED_CHECK_KEYS, 'checks_run');
    if (typeof c.name !== 'string' || c.name.trim().length === 0 || c.name.length > 128) {
      throw new Error('INVALID_CHECK_NAME');
    }
    if (INVISIBLE_OR_CONTROL_RE.test(c.name)) {
      throw new Error('INVALID_CHECK_NAME_INVISIBLE_OR_CONTROL_CHAR');
    }
    if (!Number.isSafeInteger(c.exit_code) || c.exit_code < 0) {
      throw new Error('INVALID_CHECK_EXIT_CODE');
    }
    clean.push({ name: c.name, exit_code: c.exit_code });
  }
  return clean;
}

export function canonicalJson(value) {
  if (value === undefined) throw new Error('CANONICAL_JSON_UNDEFINED_FORBIDDEN');
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('CANONICAL_JSON_NON_FINITE_NUMBER');
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    for (const k of keys) {
      if (FORBIDDEN_KEYS.has(k)) throw new Error(`FORBIDDEN_KEY:${k}`);
    }
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
  }
  throw new Error('CANONICAL_JSON_UNSUPPORTED_TYPE');
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(typeof data === 'string' ? data : Buffer.from(data)).digest('hex');
}

export function normalizeAddress(addr, fieldName) {
  if (typeof addr !== 'string' || !ADDR_RE.test(addr)) {
    throw new Error(`INVALID_ADDRESS:${fieldName}`);
  }
  const lower = addr.toLowerCase();
  if (lower === ZERO_ADDRESS) {
    throw new Error(`ZERO_ADDRESS_FORBIDDEN:${fieldName}`);
  }
  return lower;
}

export function validateUint256String(jobId) {
  if (typeof jobId !== 'string' || !UINT256_RE.test(jobId)) {
    throw new Error('INVALID_UINT256_JOB_ID');
  }
  if (BigInt(jobId) > MAX_UINT256) {
    throw new Error('UINT256_OVERFLOW_JOB_ID');
  }
  return jobId;
}

export function generateEvaluatorKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPubHex = spkiDer.subarray(ED25519_SPKI_PREFIX.length).toString('hex');
  return { publicKey, privateKey, publicKeyHex: rawPubHex };
}

function publicKeyFromRawHex(pubHex) {
  if (typeof pubHex !== 'string' || !HEX64_RE.test(pubHex)) {
    throw new Error('INVALID_ED25519_PUBKEY_HEX');
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubHex, 'hex')]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function evaluateAndSignReceipt({
  chainId = 84532,
  mainnetEnabled = false,
  authorityGranted = false,
  escrowContract,
  jobId,
  clientAddress,
  providerAddress,
  evaluatorAddress,
  evaluatorPrivateKey,
  evaluatorPublicKeyHex,
  deliverableBytes,
  expectedDeliverableSha256,
  checksRun,
  issuedAt = new Date().toISOString(),
  nonce = crypto.randomBytes(16).toString('hex'),
}) {
  if (!ALLOWED_CHAIN_IDS.includes(chainId)) throw new Error(`CHAIN_ID_NOT_ALLOWED:${chainId}`);
  if (mainnetEnabled !== false) throw new Error('MAINNET_MUST_BE_FALSE');
  if (authorityGranted !== false) throw new Error('AUTHORITY_GRANTED_MUST_BE_FALSE');

  const escrow = normalizeAddress(escrowContract, 'escrow_contract');
  const client = normalizeAddress(clientAddress, 'client_address');
  const provider = normalizeAddress(providerAddress, 'provider_address');
  const evaluator = normalizeAddress(evaluatorAddress, 'evaluator_address');

  if (provider === evaluator) throw new Error('COI_VIOLATION:PROVIDER_EQUALS_EVALUATOR');
  if (provider === client) throw new Error('COI_VIOLATION:PROVIDER_EQUALS_CLIENT');
  if (evaluator === client) throw new Error('COI_VIOLATION:EVALUATOR_EQUALS_CLIENT');

  validateUint256String(jobId);
  validateRfc3339Utc(issuedAt);
  validateNonce(nonce);
  if (typeof evaluatorPublicKeyHex !== 'string' || !HEX64_RE.test(evaluatorPublicKeyHex)) {
    throw new Error('INVALID_ED25519_PUBKEY_HEX');
  }

  const actualSha = sha256Hex(deliverableBytes);
  if (expectedDeliverableSha256 && actualSha !== String(expectedDeliverableSha256).toLowerCase()) {
    throw new Error(`DELIVERABLE_HASH_MISMATCH:expected=${expectedDeliverableSha256},actual=${actualSha}`);
  }

  const cleanChecks = validateChecksRun(checksRun);
  const verdict = cleanChecks.every((c) => c.exit_code === 0) ? 'PASS' : 'REJECT';

  const core = {
    schema_version: 'dreamnet.erc8183-eval-receipt.v1',
    chain_id: chainId,
    mainnet_enabled: false,
    authority_granted: false,
    escrow_contract: escrow,
    job_id: jobId,
    client_address: client,
    provider_address: provider,
    evaluator_address: evaluator,
    evaluator_ed25519_pubkey: evaluatorPublicKeyHex,
    issued_at: issuedAt,
    nonce,
    deliverable_sha256: actualSha,
    verdict,
    checks_run: cleanChecks,
  };

  const canonical = canonicalJson(core);
  const sigHex = crypto.sign(null, Buffer.from(canonical, 'utf8'), evaluatorPrivateKey).toString('hex');
  const receipt = { ...core, signature_ed25519: sigHex };
  const receiptSha256 = sha256Hex(canonicalJson(receipt));

  const settlementIntent = {
    method: verdict === 'PASS' ? 'complete' : 'reject',
    args: { jobId, receiptSha256: `0x${receiptSha256}` },
    chain_id: chainId,
    mainnet_enabled: false,
    signed_tx: null,
  };

  return { receipt, receipt_sha256: receiptSha256, settlement_intent: settlementIntent };
}

export function verifyReceiptOffline(receipt, deliverableBytes = null) {
  try {
    assertCleanKeys(receipt, ALLOWED_RECEIPT_KEYS, 'receipt');
    if (receipt.schema_version !== 'dreamnet.erc8183-eval-receipt.v1') return { ok: false, error: 'INVALID_SCHEMA_VERSION' };
    if (!ALLOWED_CHAIN_IDS.includes(receipt.chain_id)) return { ok: false, error: `CHAIN_ID_NOT_ALLOWED:${receipt.chain_id}` };
    if (receipt.mainnet_enabled !== false) return { ok: false, error: 'MAINNET_MUST_BE_FALSE' };
    if (receipt.authority_granted !== false) return { ok: false, error: 'AUTHORITY_GRANTED_MUST_BE_FALSE' };

    const escrow = normalizeAddress(receipt.escrow_contract, 'escrow_contract');
    const client = normalizeAddress(receipt.client_address, 'client_address');
    const provider = normalizeAddress(receipt.provider_address, 'provider_address');
    const evaluator = normalizeAddress(receipt.evaluator_address, 'evaluator_address');
    if (provider === evaluator || provider === client || evaluator === client) {
      return { ok: false, error: 'COI_PAIRWISE_INEQUALITY_FAILED' };
    }
    if (escrow !== receipt.escrow_contract || client !== receipt.client_address || provider !== receipt.provider_address || evaluator !== receipt.evaluator_address) {
      return { ok: false, error: 'ADDRESS_NOT_CANONICAL_LOWERCASE' };
    }

    validateUint256String(receipt.job_id);
    validateRfc3339Utc(receipt.issued_at);
    validateNonce(receipt.nonce);
    if (typeof receipt.deliverable_sha256 !== 'string' || !HEX64_RE.test(receipt.deliverable_sha256)) {
      return { ok: false, error: 'INVALID_DELIVERABLE_SHA256' };
    }
    if (deliverableBytes !== null && sha256Hex(deliverableBytes) !== receipt.deliverable_sha256) {
      return { ok: false, error: 'DELIVERABLE_BYTES_MISMATCH' };
    }

    // Validate checks_run structure AND strict verdict consistency
    const cleanChecks = validateChecksRun(receipt.checks_run);
    const expectedVerdict = cleanChecks.every((c) => c.exit_code === 0) ? 'PASS' : 'REJECT';
    if (receipt.verdict !== 'PASS' && receipt.verdict !== 'REJECT') {
      return { ok: false, error: 'INVALID_VERDICT_ENUM' };
    }
    if (receipt.verdict !== expectedVerdict) {
      return { ok: false, error: `VERDICT_CHECKS_MISMATCH:verdict=${receipt.verdict},expected=${expectedVerdict}` };
    }

    const { signature_ed25519: sigHex, ...core } = receipt;
    if (typeof sigHex !== 'string' || !/^[a-f0-9]{128}$/.test(sigHex)) {
      return { ok: false, error: 'INVALID_SIGNATURE_FORMAT' };
    }
    const pubKey = publicKeyFromRawHex(receipt.evaluator_ed25519_pubkey);
    const valid = crypto.verify(null, Buffer.from(canonicalJson(core), 'utf8'), pubKey, Buffer.from(sigHex, 'hex'));
    if (!valid) return { ok: false, error: 'ED25519_SIGNATURE_INVALID' };

    return { ok: true, verdict: receipt.verdict, receipt_sha256: sha256Hex(canonicalJson(receipt)) };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

export function runVerifyCli(argv = process.argv.slice(2)) {
  const idx = argv.indexOf('--verify');
  if (idx === -1 || !argv[idx + 1]) {
    return { exitCode: 2, output: { ok: false, error: 'USAGE: node src/evaluator.mjs --verify <receipt.json> [deliverable-file]' } };
  }
  const receiptPath = argv[idx + 1];
  const deliverablePath = argv[idx + 2] && !argv[idx + 2].startsWith('--') ? argv[idx + 2] : null;
  try {
    const raw = fs.readFileSync(receiptPath, 'utf8');
    const parsed = JSON.parse(raw);
    const deliverableBytes = deliverablePath ? fs.readFileSync(deliverablePath) : null;
    const res = verifyReceiptOffline(parsed, deliverableBytes);
    return { exitCode: res.ok ? 0 : 1, output: res };
  } catch (err) {
    return { exitCode: 1, output: { ok: false, error: err.message } };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { exitCode, output } = runVerifyCli(process.argv.slice(2));
  process.stdout.write(JSON.stringify(output, null, 2) + '\n');
  process.exit(exitCode);
}
