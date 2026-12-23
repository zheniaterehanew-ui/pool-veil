import { describe, expect, it } from 'vitest';
import { CANONICAL_ANNOUNCER_ADDRESS } from '@0xbow/privacy-pools-v2-sdk/stealth';
import { MAX_BATCH } from '@0xbow/privacy-pools-v2-sdk/batch-fee';
import { BNB_PRIVACY_POOLS_V2, runPoolVeilPayrollEngine } from '../core/pool-veil.js';

describe('PoolVeil — @0xbow/privacy-pools-v2-sdk Private Payroll Engine', () => {
  it('computes real BN254 Poseidon commitments and verifies all LeanIMT ASP Merkle proofs', async () => {
    const report = await runPoolVeilPayrollEngine();

    expect(report.sdkPackage).toBe('@0xbow/privacy-pools-v2-sdk');
    expect(report.aspCompliance.approvedLeafCount).toBe(4);
    expect(report.aspCompliance.poseidonAspRoot.startsWith('0x')).toBe(true);
    expect(report.contractors.every((c) => c.aspMerkleVerified)).toBe(true);
    expect(report.aspCompliance.quarantinedInAspSet).toBe(false);
    expect(report.aspCompliance.ragequitFallbackReady).toBe(true);
  });

  it('derives EIP-5564 canonical stealth addresses, scans announcements, and recovers matching stealth private keys', async () => {
    const report = await runPoolVeilPayrollEngine();

    expect(report.stealthSecurity.canonicalAnnouncer).toBe(CANONICAL_ANNOUNCER_ADDRESS);
    expect(report.stealthSecurity.allRecipientsDiscovered).toBe(true);
    expect(report.stealthSecurity.allPrivateKeysRecoveredAndMatched).toBe(true);
    expect(report.stealthSecurity.allStlth18BindingsVerified).toBe(true);
    expect(report.contractors.every((c) => c.sharedSecretMatch)).toBe(true);
  });

  it('computes anti-cherry-pick batch withdrawal fees within MAX_BATCH with zero rounding drift', async () => {
    const report = await runPoolVeilPayrollEngine();

    expect(report.batchPayrollSummary.maxBatchLimit).toBe(MAX_BATCH);
    expect(report.batchPayrollSummary.contractorCount).toBe(4);
    expect(report.batchPayrollSummary.totalGrossBnb).toBe('7');
    expect(report.batchPayrollSummary.zeroDriftVerified).toBe(true);
  });

  it('round-trips camouflaged stealth dust-rescue deposit payload and encodes BNB Entrypoint deposit calldata', async () => {
    const report = await runPoolVeilPayrollEngine();

    expect(report.stealthSecurity.camouflagedDustPayloadRoundTripOk).toBe(true);
    expect(report.stealthSecurity.camouflagedDustPayloadBytes).toBeGreaterThan(60);
    expect(report.entrypointDepositPreview.target).toBe(BNB_PRIVACY_POOLS_V2.entrypoint);
    expect(report.entrypointDepositPreview.calldataBytes).toBeGreaterThan(64);
  });
});
