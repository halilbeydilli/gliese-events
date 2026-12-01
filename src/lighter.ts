/**
 * Lighter UpgradeGatekeeper (2026-10-16): which proxy each position of `newTargets` belongs to.
 *
 * `NoticePeriodStart` and `UpgradeComplete` carry one target per managed contract, in the order of
 * `managedContracts(i)`, and the zero address for "not upgraded this time". The list is append-only (the
 * gatekeeper has `addUpgradeable` and no removal), and the `lighter.*` keys are scoped to the one gatekeeper
 * `0x94da…6f67` (scope.ts), so the positions below are those of that contract, read on chain on 2026-10-16:
 * `managedContracts(0)` = Governance proxy `0xa464…81A1`, `(1)` = verifier proxy `0xac3C…2BaA`,
 * `(2)` = ZkLighter proxy `0x3B4D…5ca7` (the three `NewUpgradable` logs of 17 Jan 2025, versionId 0).
 */
export const LIGHTER_MANAGED_CONTRACTS: readonly string[] = ['Governance', 'Verifier', 'ZkLighter rollup contract'];

export interface LighterTarget {
  /** Position in `managedContracts`. */
  index: number;
  /** Name of the managed proxy, or `managed contract #i` past the known three. */
  name: string;
  /** The new implementation. */
  target: string;
}

const ZERO = /^0x0{40}$/i;

/** The positions of `newTargets` that change (non-zero), with the managed proxy's name. Anything else is []. */
export function lighterUpgradedTargets(newTargets: unknown): LighterTarget[] {
  if (!Array.isArray(newTargets)) return [];
  const out: LighterTarget[] = [];
  newTargets.forEach((t, index) => {
    if (typeof t !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(t) || ZERO.test(t)) return;
    out.push({ index, name: LIGHTER_MANAGED_CONTRACTS[index] ?? `managed contract #${index}`, target: t });
  });
  return out;
}

/** Seconds in the gatekeeper's `UPGRADE_NOTICE_PERIOD` (3 weeks), the value every finish and cancel restores. */
export const LIGHTER_UPGRADE_NOTICE_PERIOD = 1_814_400;
