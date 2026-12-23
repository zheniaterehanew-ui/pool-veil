# PoolVeil — Privacy Pools v2 Compliant Private Payroll & Stealth Console on BNB Chain

> **BNB Privacy Hackathon — `Privacy Pools — Private Payments, Swaps, and Yield` Track**  
> Built directly on the official **`@0xbow/privacy-pools-v2-sdk@1.1.0`** (`root`, `/stealth`, `/batch-fee`) and verified live against all 9 canonical **Privacy Pools v2** contracts deployed on **BNB Smart Chain (Chain ID 56)**.

- **Live Studio:** https://zheniaterehanew-ui.github.io/pool-veil/
- **HD Demo Video:** https://zheniaterehanew-ui.github.io/pool-veil/PoolVeil_Demo.mp4
- **Privacy & Leakage Analysis:** [PRIVACY_DESIGN.md](PRIVACY_DESIGN.md)

---

## Real-World Problem Solved (30% Judging Criterion)

On-chain DAOs, startups, and global teams paying contractors on **BNB Chain** face an impossible trade-off:
- **Public treasury transfers** expose every employee's salary, payout cadence, personal spending habits, and corporate burn rate to competitors and attackers.
- **Unscreened mixers** trigger exchange freezes and fail corporate compliance audits.

**PoolVeil** solves both sides simultaneously using **Privacy Pools v2 (`@0xbow/privacy-pools-v2-sdk`)**:
1. **Treasury deposits BNB into Privacy Pools v2 (`Entrypoint` `0xca1e0722...`)** with real BN254 Poseidon commitments screened into an **Association Set (ASP)** (`ASPRegistry` `0x259C0BEa...`), while keeping a **non-custodial `Ragequit`** escape hatch if any deposit is ever rejected.
2. **Contractors publish EIP-5564 Canonical Stealth Meta-Addresses (`st:bnb:...`)** separating viewing keys from spending keys.
3. **Anti-Cherry-Pick Batch Withdrawals (`computeBatchFees`, `MAX_BATCH = 10`)** pay all 4 global contractors into brand-new unlinkable stealth addresses atomically alongside ERC-5564 `announce()` calls (`0x55649e01...5564`) with **STLTH-18 same-tx destination binding**!

---

## Official `@0xbow/privacy-pools-v2-sdk@1.1.0` Features Used (25% Judging Criterion)

| SDK Module | Exact APIs Used in PoolVeil | Verified Result |
|---|---|---|
| **Live BNB Chain Interactors** | `ViemRPCInteractor`, `createEvmEntrypointInteractor`, `createEvmPoolVaultInteractor`, `ASPRegistryInteractor`, `NATIVE_ASSET_ADDRESS` | Reads live `PoolVault` (`0x0Eb42804...`), `Entrypoint` (`0xca1e0722...`), `ASPRegistry` (`0x259C0BEa...`) + 6 verifier/router contracts on BSC Mainnet (56) |
| **BN254 Poseidon & LeanIMT ASP** | `PoseidonHashService`, `MerkleService` (`generateMerkleProof`, `verifyMerkleProof`) | Real BN254 Poseidon commitments + 4/4 LeanIMT ASP Merkle proofs verified + quarantined note Ragequit check |
| **EIP-5564 Stealth Withdrawals** | `resolveRecipient`, `generateEphemeralKeyPair`, `deriveStealthAddress`, `deriveStealthSharedSecret`, `composeWithdrawalBundle`, `scanAnnouncement`, `recoverStealthSharedSecret`, `deriveStealthPrivateKey`, `verifyAnnouncementBindsToWithdrawal` | 4/4 contractors scan announcements, verify STLTH-18 binding, and recover the exact secp256k1 private key controlling each stealth address |
| **Camouflaged Dust-Rescue** | `encodeStealthDepositPayload`, `decodeStealthDepositPayload` | Packs encrypted stealth note secret inside ordinary `noteData.data` with zero distinguishing event |
| **Anti-Cherry-Pick Batch Fees** | `computeBatchFees`, `MAX_BATCH` (`10`) | Exact standalone per-item relayer fees (`0.002 BNB + 25 bps`, capped at `0.05 BNB`), `0 wei` drift |
| **Trusted Setup Integrity** | `DEFAULT_CIRCUIT_MANIFEST` | Pins verified ceremony circuit keys for `deposit`, `ragequit`, and `transact_NxM` |

---

## Quickstart & Verification

```bash
npm install
npm run typecheck
npm run build
npm test
npm run demo
```

`npm run demo` connects live to **BNB Smart Chain (Chain ID 56)** using the official SDK interactors, runs the full BN254 Poseidon ASP + EIP-5564 Stealth Payroll + Batch Fee pipeline, and writes [`docs/pool-veil-report.json`](docs/pool-veil-report.json).

---

## Visual Walkthrough

![PoolVeil Studio — Live BNB Chain Privacy Pools v2 Deployment & Payroll Overview](demo/poolveil_overview.png)
![PoolVeil Studio — EIP-5564 Stealth Payouts & Key Recovery Verification](demo/poolveil_stealth.png)
![PoolVeil Studio — ASP Compliance, Ragequit & Privacy Leakage Analysis](demo/poolveil_privacy.png)

## License

MIT
