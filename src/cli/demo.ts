import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { probeLiveBnbPrivacyPools, runPoolVeilPayrollEngine } from '../core/pool-veil.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..', '..');

async function main() {
  console.log('=== PoolVeil — Privacy Pools v2 Private Payroll & Stealth Console (BNB Chain) ===\n');

  const liveBnbProbe = await probeLiveBnbPrivacyPools();
  if (liveBnbProbe.status === 'live') {
    const deployedCount = liveBnbProbe.contracts.filter((c) => c.deployed).length;
    console.log(
      `[LIVE BNB CHAIN #56] Block #${liveBnbProbe.blockNumber} | ` +
        `${deployedCount}/${liveBnbProbe.contracts.length} Privacy Pools v2 contracts verified deployed`
    );
    if (liveBnbProbe.sdkEntrypointPoolVault) {
      console.log(`  Entrypoint.getPoolVaultAddress():  ${liveBnbProbe.sdkEntrypointPoolVault}`);
    }
    if (liveBnbProbe.sdkEntrypointAspRegistry) {
      console.log(`  Entrypoint.getASPRegistryAddress(): ${liveBnbProbe.sdkEntrypointAspRegistry}`);
    }
    if (liveBnbProbe.sdkLatestAspRoot) {
      console.log(`  ASPRegistry.getLatestASPRoot():    ${liveBnbProbe.sdkLatestAspRoot}`);
    }
    if (liveBnbProbe.sdkLatestAspCid) {
      console.log(`  ASPRegistry IPFS CID:              ${liveBnbProbe.sdkLatestAspCid}`);
    }
    if (liveBnbProbe.sdkPoolVaultNextIndex) {
      console.log(`  PoolVault Next Leaf Index:         ${liveBnbProbe.sdkPoolVaultNextIndex}`);
    }
  } else {
    console.log(`[OFFLINE] BNB Chain RPC unreachable: ${liveBnbProbe.error}`);
  }

  const report = await runPoolVeilPayrollEngine({ liveBnbProbe });

  console.log('\n--- Official @0xbow/privacy-pools-v2-sdk@1.1.0 Cryptographic Engine ---');
  console.log(`BN254 Poseidon ASP Root:   ${report.aspCompliance.poseidonAspRoot}`);
  console.log(`Approved ASP Leaves:       ${report.aspCompliance.approvedLeafCount}`);
  console.log(`Quarantined Ragequit Ready:${report.aspCompliance.ragequitFallbackReady ? ' YES (non-custodial exit)' : ' NO'}`);
  console.log(`Batch Payroll Total:       ${report.batchPayrollSummary.totalGrossBnb} BNB gross -> ${report.batchPayrollSummary.totalNetStealthBnb} BNB net (${report.batchPayrollSummary.totalRelayFeeBnb} BNB relay fees, MAX_BATCH=${report.batchPayrollSummary.maxBatchLimit})`);
  console.log(`EIP-5564 Stealth Recovery: ${report.stealthSecurity.allPrivateKeysRecoveredAndMatched ? '4/4 MATCHED' : 'FAILED'}`);
  console.log(`STLTH-18 Tx Binding:       ${report.stealthSecurity.allStlth18BindingsVerified ? '4/4 VERIFIED' : 'FAILED'}`);
  console.log(`Camouflaged Dust Payload:  ${report.stealthSecurity.camouflagedDustPayloadRoundTripOk ? `PASS (${report.stealthSecurity.camouflagedDustPayloadBytes} bytes)` : 'FAIL'}`);
  console.log(`Circuit Ceremony Manifest: ${report.circuitManifestSummary.circuitCount} pinned circuits`);

  for (const c of report.contractors) {
    console.log(
      `  • ${c.id} (${c.role}, ${c.location}): ${c.grossBnb} BNB -> ${c.netStealthBnb} BNB (fee ${c.relayFeeBnb}) ` +
        `| stealth ${c.stealthAddress} | viewTag=0x${c.viewTag.toString(16).padStart(2, '0')} | ASP=${c.aspMerkleVerified ? 'OK' : 'FAIL'} | privKeyMatch=${c.recoveredPrivateKeyMatchesAddress}`
    );
  }

  const outPath = resolve(rootDir, 'docs', 'pool-veil-report.json');
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(report, null, 2), 'utf8');
  console.log(`\nWrote verified report to ${outPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
