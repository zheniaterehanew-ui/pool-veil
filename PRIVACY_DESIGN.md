# PoolVeil Privacy Design & Leakage Analysis

## 1. What Stays Private

- **Employer ↔ Contractor Payment Graph:** Treasury funds enter `PoolVault` (`0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed`) via `Entrypoint` (`0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3`), while contractors receive payouts at fresh one-time **EIP-5564 canonical stealth addresses** derived via ECDH (`SCHEME_CANONICAL = 1`). No public observer can link the treasury's deposit to any contractor's stealth payout address.
- **Salary Ratios & Individual Identities:** Each contractor's note commitment (`Poseidon(value, label, precommitment)`) and nullifier remain cryptographically hidden inside the LeanIMT state tree; viewing keys scan `Announcement` events locally without ever exposing spending keys.
- **Compliance Without Surveillance (ASP Proofs):** Every withdrawal proves membership inside the ASP's approved Association Set (`ASPRegistry` `0x259C0BEa...`) via a zero-knowledge inclusion proof—proving funds are **not** associated with illicit sources without revealing which specific deposit funded the payout.
- **Non-Custodial Escape Hatch (`Ragequit`):** If an ASP ever rejects or stalls a deposit, the depositor retains unilateral permissionless exit back to their original funding address via `RagequitVerifier` (`0x687059Fc...`).

## 2. What Could Still Leak & How PoolVeil Reduces Exposure

| Residual Leakage Vector | Why It Happens | PoolVeil Mitigation |
|---|---|---|
| **Exact withdrawal amounts & timing correlation** | Withdrawing a unique salary (e.g., `2.49173 BNB`) seconds after a matching deposit narrows the anonymity set. | Split treasury deposits into standard denominations and delay/stagger batch withdrawals across multiple blocks while keeping `batch <= MAX_BATCH (10)`. |
| **Byzantine relayer announcement swapping** | A malicious relayer could alter an ERC-5564 `Announcement` destination independently of the `PoolVault` withdrawal. | Enforces **STLTH-03** atomic bundle (`composeWithdrawalBundle`) + recipient-side **STLTH-18** same-tx verification (`verifyAnnouncementBindsToWithdrawal`). |
| **Relayer fee cherry-picking** | If batch fees were concentrated on a single proof, a relayer could submit only that proof and drop the rest. | Uses `@0xbow/privacy-pools-v2-sdk/batch-fee` (`computeBatchFees`) so every withdrawal pays its exact standalone fee. |
| **Dust-rescue event fingerprinting** | Emitting a dedicated `DustRescued` event shrinks the anonymity set of rescued notes. | Uses `encodeStealthDepositPayload` inside standard `noteData.data` so stealth deposits are indistinguishable from ordinary deposits. |
| **RPC IP-level correlation** | Standard JSON-RPC broadcasts can link a contractor's IP to their stealth claim tx. | Recommend routing relayer submissions and stealth claims over a mixnet/Tor transport. |
