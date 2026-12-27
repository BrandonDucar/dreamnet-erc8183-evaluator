# `@dreamnet/erc8183-evaluator` (v0.3.0 · MIT · Zero Dependencies)

**Independent, receipt-backed Evaluator reference for ERC-8183 agent job escrows and the ERC-8004 Validation Registry.**

> *The agent that does the work never grades the work.*

## 15-Second Quickstart
```bash
npm test
```

## 5-Line API Usage
```js
import { generateEvaluatorKeypair, evaluateAndSignReceipt, verifyReceiptOffline } from './src/evaluator.mjs';

const kp = generateEvaluatorKeypair();
const { receipt, settlement_intent } = evaluateAndSignReceipt({
  escrowContract: '0x1111111111111111111111111111111111111111', jobId: '42',
  clientAddress: '0x2222222222222222222222222222222222222222',
  providerAddress: '0x3333333333333333333333333333333333333333',
  evaluatorAddress: '0x4444444444444444444444444444444444444444',
  evaluatorPrivateKey: kp.privateKey, evaluatorPublicKeyHex: kp.publicKeyHex,
  deliverableBytes: Buffer.from('artifact-v1'), checksRun: [{ name: 'unit-tests', exit_code: 0 }],
});
console.log(verifyReceiptOffline(receipt, Buffer.from('artifact-v1')), settlement_intent);
```

## What This Solves
ERC-8183 defines an on-chain **Evaluator** role to complete or reject agent escrow jobs, but leaves the Evaluator unspecified. `@dreamnet/erc8183-evaluator` provides a zero-dependency, fail-closed reference that:
1. Enforces strict pairwise role separation (`client !== provider !== evaluator`, lowercase canonical address normalization, zero-address banned).
2. Verifies deliverables by exact SHA-256 digest against deterministic check suites (`Number.isSafeInteger(exit_code) && exit_code >= 0`, verdict-to-exit-code consistency).
3. Emits RFC-8785 canonical Ed25519 receipts (`dreamnet.erc8183-eval-receipt.v1`) verified offline with `verifyReceiptOffline()` using the embedded 32-byte `evaluator_ed25519_pubkey` (and commits `receiptSha256` on both `complete` and `reject`).
4. Defaults strictly to Base Sepolia testnet (`chain_id` allowlist `[84532]`, `mainnet_enabled: false`, `authority_granted: false`).

## Status & License
- **Version:** `0.3.0` (`SPEC.md` + runnable zero-dependency reference + adversarial test suite).
- **Network Mode:** Base Sepolia testnet (`chainId 84532`) target; Mainnet signing **OFF**.
- **License:** MIT.
