# Technical Specification: `@dreamnet/erc8183-evaluator`

- **Version:** `0.3.0` (MIT License · Zero Dependencies · Testnet-First)
- **Author:** DreamNet (Brandon Ducar, Sole Proprietor)
- **Target Standards:** **ERC-8183** (Agentic Job Escrow — Independent Evaluator Role) + **ERC-8004** (Validation Registry & Agent Discovery Card)

---

## 1. The Problem

Agent job marketplaces using ERC-8183 escrow lock payment between a **Client** (`buyer`) and a **Provider** (`worker agent`), relying on a third address — the **Evaluator** — to call `complete(jobId, receiptSha256)` or `reject(jobId, receiptSha256)`. Today, ERC-8183 leaves the Evaluator implementation unspecified, forcing platforms into two broken extremes:
1. **Self-grading / provider-aligned evaluators**, which collapse under reward hacking (e.g., models faking logs or blinding detectors).
2. **Opaque human-only disputes**, which break autonomous agent settlement speed.

## 2. Core Invariant

> **Pairwise role separation is mandatory (`normalize(provider) !== normalize(evaluator)`, `normalize(provider) !== normalize(client)`, `normalize(evaluator) !== normalize(client)`), zero-address (`0x0000000000000000000000000000000000000000`) is forbidden for all roles, and every decision (`complete` OR `reject`) requires a deterministic, offline-verifiable Ed25519 receipt whose verdict strictly matches its `checks_run` exit codes.**

## 3. Architecture (3 Minimal, Zero-Dependency Layers)

```
ERC-8183 Job Escrow (Base Sepolia Testnet — chain_id allowlist: [84532])
   │  event JobSubmitted(uint256 jobId, address client, address provider, bytes32 deliverableHash)
   ▼
[1. Off-Chain Exogenous Evaluator]  <── ERC-8004 Validation Registry & /.well-known/agent.json
   │  - Validates strict ^0x[0-9a-fA-F]{40}$ + lowercase canonical compare + zero-address ban
   │  - Enforces pairwise inequality across (client, provider, evaluator) — COI fail-closed
   │  - Fetches deliverable by exact deliverable_sha256 (bytes must match)
   │  - Runs deterministic check suite (safe non-negative integer exit codes, no invisible chars)
   │  - Emits canonical RFC-8785 JSON receipt signed with Ed25519 (includes evaluator_ed25519_pubkey + nonce + issued_at)
   ▼
[2. Offline Verifier (Zero-Network)]  ──> verifyReceiptOffline(receipt, deliverableBytes)
   │  - Validates exact key allowlist (blocks prototype pollution), real calendar UTC timestamp,
   │    checks_run integrity + verdict consistency, pairwise role separation, chain_id in [84532],
   │    and Ed25519 signature offline using embedded evaluator_ed25519_pubkey
   ▼
[3. On-Chain Settlement Adapter (Testnet-First, mainnet_enabled: false)]
   - Encodes receiptSha256 into ERC-8183 complete(jobId, receiptSha256) OR reject(jobId, receiptSha256)
   - Fails closed if chain_id is not in allowlist [84532] or mainnet_enabled !== false
```

## 4. Minimal Receipt Schema (`dreamnet.erc8183-eval-receipt.v1`)

| Field | Type | Fail-Closed Validation Rule |
|---|---|---|
| `schema_version` | `string` | Exact `"dreamnet.erc8183-eval-receipt.v1"` |
| `chain_id` | `integer` | Strict allowlist `[84532]` (Base Sepolia testnet only; fail-closed on any other chain) |
| `mainnet_enabled` | `boolean` | Must be `false` |
| `authority_granted` | `boolean` | Must be `false` (receipt is cryptographic evidence, never autonomous execution grant) |
| `escrow_contract` | `0x-address` | `^0x[0-9a-fA-F]{40}$`, lowercase normalized, non-zero |
| `job_id` | `string` | Canonical decimal `uint256` string (`^(0\|[1-9][0-9]{0,77})$`, `<= 2^256 - 1`) |
| `client_address` | `0x-address` | `^0x[0-9a-fA-F]{40}$`, lowercase normalized, non-zero |
| `provider_address` | `0x-address` | `^0x[0-9a-fA-F]{40}$`, lowercase normalized, non-zero, `!== client_address` |
| `evaluator_address` | `0x-address` | `^0x[0-9a-fA-F]{40}$`, lowercase normalized, non-zero, `!== provider_address && !== client_address` |
| `evaluator_ed25519_pubkey` | `hex` | 32-byte (64-hex) Ed25519 public key for offline zero-network verification |
| `issued_at` | `string` | Strict RFC-3339 UTC timestamp (`new Date(ts).toISOString() === ts`, real calendar date) |
| `nonce` | `string` | Strict string, printable ASCII (`16..64` chars), scoped to `(chain_id, escrow_contract, job_id)` |
| `deliverable_sha256` | `64-hex` | SHA-256 of submitted artifact bytes |
| `verdict` | `"PASS" \| "REJECT"` | Strictly `"PASS"` iff every `checks_run` entry has `exit_code === 0`, else `"REJECT"` |
| `checks_run` | `array` | Non-empty; each item exact `{ name, exit_code }` (`name` printable non-empty without control/zero-width chars; `Number.isSafeInteger(exit_code) && exit_code >= 0`) |
| `signature_ed25519` | `hex` | 64-byte (128-hex) Ed25519 signature over RFC-8785 canonical JSON of all fields above |

## 5. Threat Model & Fail-Closed Guarantees
- **COI / Case-Spoofing / Zero-Address:** Lowercase normalization prevents EIP-55 mixed-case bypass (`0xAbC...` vs `0xabc...`); `0x000...000` rejected; pairwise inequality enforced across all 3 addresses.
- **Verdict Forgery / Prototype Pollution:** Exact top-level and item-level key allowlists ban `__proto__`, `constructor`, and `prototype`; `verifyReceiptOffline()` recomputes verdict consistency from `checks_run`.
- **Replay & Cross-Chain:** `chain_id` allowlist `[84532]`, real-calendar `issued_at`, strict string `nonce`, and canonical `uint256` `job_id` prevent cross-chain and duplicate settlement replay.
- **Both Outcomes Receipted:** `receiptSha256` is committed on BOTH `complete(jobId, receiptSha256)` AND `reject(jobId, receiptSha256)`.
