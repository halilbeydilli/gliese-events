/**
 * ZKsync ProtocolUpgradeHandler helpers (2026-11-02, queue item dl).
 *
 * The L1 ProtocolUpgradeHandler (PUH, proxy 0xE30D…5aB3) runs every ZKsync protocol upgrade: `UpgradeStarted(id,
 * proposal)` when a ZK Token Assembly proposal arrives from L2, a legal veto window, approval by the Security Council
 * (or the Guardians), then `UpgradeExecuted(id)`; the Emergency Upgrade Board can skip all of it
 * (`EmergencyUpgradeExecuted`). None of these was decoded before: the five emergency upgrades of 8 and 16 Aug 2026 and
 * the three ZIP-18 (v31) proposals of 21 Oct have no row.
 *
 * The proposal is (calls[], executor, salt). One v31 proposal carries 132 KB of calldata, which is not a control fact,
 * so the stored args keep the call count and the distinct targets only (`compactPuhProposal`).
 */

/**
 * Upgrades we can name, by proposal id (lowercase). Read from the UpgradeStarted logs of 21 Oct 2026 (txs 0x7ba30e2a…,
 * 0x5fd40b1a…, 0xfbcc3401…) against ZIP-18 (forum.zknation.io/t/1163): the preparation proposal starts the two
 * GovernanceUpgradeTimers and takes ownership of the new contracts; stage 1 (23 calls) calls `checkDeadline()` on both
 * timers, so it cannot run before 1 Nov 2026 10:42:59 UTC; stage 2 has 7 calls. All three were approved by the
 * Security Council on 28 Oct; the preparation proposal ran on 30 Oct 10:42:59.
 */
export const ZKSYNC_UPGRADE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  '0xd0b892663947d43cf35585cd69ac4232273ef3815636bafbe619a49f04cd6520': 'ZIP-18 (v31) preparation',
  '0xa22a67fa0ea12868c8e244dba6cdc254fb6d694216422568854f1204db8b0bd8': 'ZIP-18 (v31) stage 1 of 2',
  '0x2b466fa6f9b958e2d3b34d77c80b2d7e6d35c096b3e4145558be84e965c7a3dd': 'ZIP-18 (v31) stage 2 of 2',
});

export function zksyncUpgradeLabel(id: unknown): string | null {
  return typeof id === 'string' ? (ZKSYNC_UPGRADE_LABELS[id.toLowerCase()] ?? null) : null;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * `UpgradeStarted` args with the proposal reduced to `callCount`, `targets` (distinct, lowercase, first-seen order),
 * `executor` and `salt`. Args that are not that shape are returned as they are.
 */
export function compactPuhProposal(args: Record<string, unknown>): Record<string, unknown> {
  const p = args['_proposal'];
  if (!isRecord(p) || !Array.isArray(p['calls'])) return args;
  const targets: string[] = [];
  for (const c of p['calls']) {
    const t = isRecord(c) && typeof c['target'] === 'string' ? c['target'].toLowerCase() : null;
    if (t && !targets.includes(t)) targets.push(t);
  }
  const { _proposal: _drop, ...rest } = args;
  return { ...rest, callCount: p['calls'].length, targets, executor: p['executor'] ?? null, salt: p['salt'] ?? null };
}
