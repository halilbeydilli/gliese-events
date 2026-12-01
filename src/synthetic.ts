import type { Category, Severity } from './registry.js';

/**
 * Synthetic event keys produced by the slot poller.
 *
 * These are not on-chain logs: the poller compares EIP-1967 storage slots,
 * `owner()`, Safe owners/threshold, timelock delay and (2026-09-22) MetaMorpho
 * vault timelock / curator between two hourly snapshots and emits one of these
 * when a tracked field changed and no decoded event explains it. That is a
 * state diff, not yet a "silent" change: since 2026-10-05 the poller also asks
 * the chain whether the contract emitted any log between the two snapshots and
 * stores the answer as `args.logs` (`none` / `present` / `unknown`). Only
 * `none` may be described as "without an on-chain event". They live in the
 * same `events` table as decoded logs.
 *
 * Where the change happened (2026-10-19, gap scan az / ar): the poller looks for the block of the change inside
 * (sinceBlock, readBlock] and for the transaction in that block that wrote the new value. `args.located` says how
 * far it got: `tx` (the row's block and `tx_hash` are the change's own; `args.txHash` repeats the hash), `block`
 * (the block is the change's, the transaction is not known) or `range` (only the span is known; the row keeps the
 * block of the read). A row's `tx_hash` is a real transaction only when `located` is `tx`. Otherwise it is a
 * `slot:` key that only keeps the unique index working, and rows written before 19 Oct carry a derived hex hash
 * that does not exist on chain. Read the transaction through `eventTxHash`, never from `tx_hash` directly.
 */
export interface SyntheticEvent {
  /** Unique stable key, always prefixed with `slot.` */
  key: string;
  category: Category;
  severity: Severity;
  /** One-line English description */
  description: string;
}

type Spec = readonly [string, Category, Severity, string];

const SPECS: readonly Spec[] = [
  ['slot.implementation_changed', 'upgrade', 'critical', 'EIP-1967 implementation slot points at a new address.'],
  ['slot.admin_changed', 'upgrade', 'critical', 'EIP-1967 admin slot points at a new address.'],
  ['slot.beacon_changed', 'upgrade', 'critical', 'EIP-1967 beacon slot points at a new address.'],
  ['slot.owner_changed', 'ownership', 'critical', 'owner() returns a different address than the last snapshot.'],
  ['slot.safe_owners_changed', 'multisig', 'critical', 'Safe getOwners() set differs from the last snapshot.'],
  ['slot.safe_threshold_changed', 'multisig', 'critical', 'Safe getThreshold() differs from the last snapshot.'],
  ['slot.timelock_delay_changed', 'timelock', 'critical', 'Timelock minimum delay differs from the last snapshot.'],
  // MetaMorpho vault governance (2026-09-22): category `parameters`, like the vault.* log events.
  ['slot.vault_timelock_changed', 'parameters', 'critical', 'MetaMorpho vault timelock() differs from the last snapshot.'],
  ['slot.curator_changed', 'parameters', 'critical', 'MetaMorpho vault curator() returns a different address than the last snapshot.'],
  // Safe silent surface (2026-09-23, coverage batch 2): the four things a delegatecall attack changes
  // without an event (Bybit 2025 swapped the master copy silently). Slot 0, the guard slot
  // keccak256("guard_manager.guard.address"), the fallback slot keccak256("fallback_manager.handler.address")
  // and getModulesPaginated(0x1, 50). Args of the modules event carry {added, removed} as well.
  ['slot.safe_singleton_changed', 'multisig', 'critical', 'Safe singleton (storage slot 0) points at a different master copy than the last snapshot.'],
  ['slot.safe_guard_changed', 'multisig', 'critical', 'Safe guard slot differs from the last snapshot.'],
  ['slot.safe_fallback_changed', 'multisig', 'high', 'Safe fallback handler slot differs from the last snapshot.'],
  ['slot.safe_modules_changed', 'multisig', 'critical', 'Safe module list (getModulesPaginated) differs from the last snapshot.'],
  // AccessControl admin (2026-09-23): the set of DEFAULT_ADMIN_ROLE holders, rebuilt from RoleGranted /
  // RoleRevoked logs for proxies that expose no owner() / admin() (e.g. UltraVault UUPS proxies).
  ['slot.admin_role_holders_changed', 'access', 'critical', 'The set of DEFAULT_ADMIN_ROLE holders differs from the last snapshot.'],
];

export const SYNTHETIC_EVENTS: Readonly<Record<string, SyntheticEvent>> = Object.freeze(
  Object.fromEntries(
    SPECS.map(([key, category, severity, description]) => [
      key,
      Object.freeze({ key, category, severity, description }) as SyntheticEvent,
    ]),
  ),
);

export const SYNTHETIC_EVENT_KEYS: readonly string[] = Object.freeze(SPECS.map((s) => s[0]));

/** A transaction hash: 0x + 64 hex. */
export const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;

/** How far the poller pinned a `slot.*` change (2026-10-19). */
export type SlotLocated = 'tx' | 'block' | 'range';

/** Where a `slot.*` change happened, as far as its row says. */
export interface SlotChangeWhere {
  /** `legacy`: a row written before 19 Oct 2026, which only knows the span (if that). */
  located: SlotLocated | 'legacy';
  /** Block of the change; set for `tx` and `block`. */
  block: number | null;
  /** Real transaction of the change; set for `tx` only. */
  txHash: string | null;
  /** The previous read: the change happened after this block. Null when the row does not carry it. */
  sinceBlock: number | null;
  /** The read that saw the new value: the change happened at or before this block. */
  readBlock: number | null;
}

function blockOf(v: unknown): number | null {
  if (typeof v === 'number' && Number.isInteger(v) && v > 0) return v;
  if (typeof v === 'string' && /^\d{1,12}$/.test(v) && Number(v) > 0) return Number(v);
  return null;
}

/**
 * Where a `slot.*` row's change happened (pure). A transaction is reported only when the poller located it (`located:
 * 'tx'`), the hash is a real one and it is the row's own `tx_hash` (when given); a block only when it pinned one.
 * Everything else is the span (sinceBlock, readBlock], which is what "between blocks X and Y" says.
 */
export function slotChangeWhere(args: Readonly<Record<string, unknown>> | null | undefined, rowTxHash?: string | null): SlotChangeWhere {
  const a = args ?? {};
  const sinceBlock = blockOf(a['sinceBlock']);
  const readBlock = blockOf(a['readBlock']) ?? blockOf(a['blockNumber']);
  const located = a['located'];
  const block = blockOf(a['changeBlock']);
  const tx = typeof a['txHash'] === 'string' && TX_HASH_RE.test(a['txHash']) ? (a['txHash'] as string).toLowerCase() : null;
  const rowTx = typeof rowTxHash === 'string' ? rowTxHash.toLowerCase() : null;
  if (located === 'tx' && block !== null && tx !== null && (rowTx === null || rowTx === tx)) return { located: 'tx', block, txHash: tx, sinceBlock, readBlock };
  if ((located === 'tx' || located === 'block') && block !== null) return { located: 'block', block, txHash: null, sinceBlock, readBlock };
  return { located: located === 'range' ? 'range' : 'legacy', block: null, txHash: null, sinceBlock, readBlock };
}

/**
 * The real transaction of an event row, or null (2026-10-19). A decoded log's `tx_hash` is its transaction. A
 * `slot.*` row has one only when the poller located it (`slotChangeWhere(...).txHash`); its `tx_hash` column is
 * otherwise a key of ours and must never become an explorer link or be shown as a transaction.
 */
export function eventTxHash(e: { eventKey: string; txHash: string | null | undefined; args?: Readonly<Record<string, unknown>> | null }): string | null {
  if (e.eventKey.startsWith('slot.')) return slotChangeWhere(e.args, e.txHash ?? null).txHash;
  return typeof e.txHash === 'string' && TX_HASH_RE.test(e.txHash) ? e.txHash : null;
}
