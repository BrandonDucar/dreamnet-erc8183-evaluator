import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  canonicalJson,
  evaluateAndSignReceipt,
  generateEvaluatorKeypair,
  verifyReceiptOffline,
  ZERO_ADDRESS,
} from '../src/evaluator.mjs';

const ESCROW = '0x1111111111111111111111111111111111111111';
const CLIENT = '0x2222222222222222222222222222222222222222';
const PROVIDER = '0x3333333333333333333333333333333333333333';
const EVALUATOR = '0x4444444444444444444444444444444444444444';

test('01. PASS receipt signs, verifies offline with deliverable bytes, and produces unsigned complete() intent', () => {
  const kp = generateEvaluatorKeypair();
  const payload = Buffer.from('deterministic-deliverable-v1', 'utf8');
  const out = evaluateAndSignReceipt({
    escrowContract: ESCROW, jobId: '42', clientAddress: CLIENT, providerAddress: PROVIDER, evaluatorAddress: EVALUATOR,
    evaluatorPrivateKey: kp.privateKey, evaluatorPublicKeyHex: kp.publicKeyHex, deliverableBytes: payload,
    checksRun: [{ name: 'unit-tests', exit_code: 0 }],
  });
  assert.equal(out.receipt.verdict, 'PASS');
  assert.equal(out.settlement_intent.method, 'complete');
  assert.equal(out.settlement_intent.signed_tx, null);
  assert.equal(verifyReceiptOffline(out.receipt, payload).ok, true);
  assert.equal(verifyReceiptOffline({ ...out.receipt, job_id: '43' }, payload).ok, false);
});

test('02. REJECT receipt commits receiptSha256 on reject() intent', () => {
  const kp = generateEvaluatorKeypair();
  const out = evaluateAndSignReceipt({
    escrowContract: ESCROW, jobId: '99', clientAddress: CLIENT, providerAddress: PROVIDER, evaluatorAddress: EVALUATOR,
    evaluatorPrivateKey: kp.privateKey, evaluatorPublicKeyHex: kp.publicKeyHex, deliverableBytes: Buffer.from('bad-code'),
    checksRun: [{ name: 'security-gate', exit_code: 1 }],
  });
  assert.equal(out.receipt.verdict, 'REJECT');
  assert.equal(out.settlement_intent.method, 'reject');
  assert.match(out.settlement_intent.args.receiptSha256, /^0x[a-f0-9]{64}$/);
  assert.equal(verifyReceiptOffline(out.receipt).ok, true);
});

test('03. Blocks EIP-55 mixed-case COI bypass, zero-address, and mainnet/authority_granted/jobId violations', () => {
  const kp = generateEvaluatorKeypair();
  const mixed = '0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa';
  for (const overrides of [
    { providerAddress: mixed, evaluatorAddress: mixed.toLowerCase() },
    { clientAddress: ZERO_ADDRESS },
    { chainId: 8453 },
    { mainnetEnabled: true },
    { authorityGranted: true },
    { jobId: '-1' },
    { jobId: '01' },
  ]) {
    assert.throws(() => evaluateAndSignReceipt({
      escrowContract: ESCROW, jobId: '7', clientAddress: CLIENT, providerAddress: PROVIDER, evaluatorAddress: EVALUATOR,
      evaluatorPrivateKey: kp.privateKey, evaluatorPublicKeyHex: kp.publicKeyHex, deliverableBytes: 'x',
      checksRun: [{ name: 't', exit_code: 0 }], ...overrides,
    }));
  }
});

test('04. Hardened invariants: rejects null exit_code, impossible calendar dates, numeric nonce, zero-width names, verdict mismatch, and __proto__ keys', () => {
  const kp = generateEvaluatorKeypair();
  // null exit_code, impossible calendar date, numeric nonce, zero-width name
  for (const overrides of [
    { checksRun: [{ name: 't', exit_code: null }] },
    { checksRun: [{ name: 't\u200b', exit_code: 0 }] },
    { issuedAt: '9999-99-99T99:99:99.999Z' },
    { issuedAt: '2026-02-30T12:00:00.000Z' },
    { nonce: 12345678901234567 },
  ]) {
    assert.throws(() => evaluateAndSignReceipt({
      escrowContract: ESCROW, jobId: '8', clientAddress: CLIENT, providerAddress: PROVIDER, evaluatorAddress: EVALUATOR,
      evaluatorPrivateKey: kp.privateKey, evaluatorPublicKeyHex: kp.publicKeyHex, deliverableBytes: 'x',
      checksRun: [{ name: 't', exit_code: 0 }], ...overrides,
    }));
  }

  // Signed forged PASS verdict with exit_code: 1 must fail offline verify
  const base = evaluateAndSignReceipt({
    escrowContract: ESCROW, jobId: '9', clientAddress: CLIENT, providerAddress: PROVIDER, evaluatorAddress: EVALUATOR,
    evaluatorPrivateKey: kp.privateKey, evaluatorPublicKeyHex: kp.publicKeyHex, deliverableBytes: 'x',
    checksRun: [{ name: 't', exit_code: 1 }],
  }).receipt;
  const { signature_ed25519: _s, ...core } = base;
  const forgedCore = { ...core, verdict: 'PASS' };
  const forgedSig = crypto.sign(null, Buffer.from(canonicalJson(forgedCore), 'utf8'), kp.privateKey).toString('hex');
  const forgedRes = verifyReceiptOffline({ ...forgedCore, signature_ed25519: forgedSig });
  assert.equal(forgedRes.ok, false);
  assert.match(forgedRes.error, /VERDICT_CHECKS_MISMATCH/);

  // __proto__ own-key rejected
  const protoReceipt = JSON.parse('{"__proto__":{"polluted":true}}');
  Object.assign(protoReceipt, base);
  assert.equal(verifyReceiptOffline(protoReceipt).ok, false);
});
