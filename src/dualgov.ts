/**
 * Lido Dual Governance and a.DI helpers for the describers (2026-10-19).
 *
 * `State` of DualGovernanceStateMachine (verified source "DualGovernance"): 0 NotInitialized, 1 Normal, 2 VetoSignalling,
 * 3 VetoSignallingDeactivation, 4 VetoCooldown, 5 RageQuit. A number outside the enum is shown as itself.
 */
export const DUAL_GOVERNANCE_STATES: readonly string[] = Object.freeze(['Not initialized', 'Normal', 'Veto Signalling', 'Veto Signalling Deactivation', 'Veto Cooldown', 'Rage Quit']);

function int(v: unknown): number | null {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^\d{1,6}$/.test(v)) return Number(v);
  return null;
}

export function dualGovernanceStateName(v: unknown): string {
  const n = int(v);
  return n !== null && n >= 0 && n < DUAL_GOVERNANCE_STATES.length ? DUAL_GOVERNANCE_STATES[n]! : `state ${String(v)}`;
}

/** How many calls a timelock ProposalSubmitted carries; null when the args are not the decoded array. */
export function dualGovernanceCallCount(args: Readonly<Record<string, unknown>>): number | null {
  return Array.isArray(args.calls) ? args.calls.length : null;
}

/** Chain names for a.DI chain ids (the chains a.DI forwards to today, read from the controllers' configurations). */
const ADI_CHAINS: Readonly<Record<number, string>> = Object.freeze({
  1: 'Ethereum',
  10: 'Optimism',
  56: 'BNB Chain',
  100: 'Gnosis',
  137: 'Polygon',
  146: 'Sonic',
  324: 'ZKsync',
  1088: 'Metis',
  5000: 'Mantle',
  8453: 'Base',
  42161: 'Arbitrum',
  42220: 'Celo',
  43114: 'Avalanche',
  57073: 'Ink',
  59144: 'Linea',
  534352: 'Scroll',
});

export function adiChainName(v: unknown): string {
  const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d{1,10}$/.test(v) ? Number(v) : null;
  if (n === null) return 'an unknown chain';
  return ADI_CHAINS[n] ?? `chain ${n}`;
}
