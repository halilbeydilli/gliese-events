import { LIGHTER_UPGRADE_NOTICE_PERIOD } from './lighter.js';
import { moonwellCall } from './moonwell.js';
import type { Severity, WatchedEvent } from './registry.js';

/**
 * Per-log severity (2026-10-14). The registry gives each key one severity; a few keys cover changes of
 * very different weight, told apart only by an argument. A rule here decides from the decoded args, at
 * decode time, and the result is what the watcher stores in `events.severity` — which the site badge,
 * subscriber alerts and the daily score all read. Existing rows are not rewritten.
 *
 * The registry severity of a key with a rule is its ceiling (what the catalogue shows); a rule only
 * lowers it for the arguments that do not deserve it, and anything it does not recognise stays at the
 * ceiling.
 */
type SeverityRule = (args: Readonly<Record<string, unknown>>) => Severity;

/**
 * OP Stack SystemConfig.UpdateType values that decide who may post or sign L2 blocks: 0 BATCHER (the
 * address whose batches are the chain) and 3 UNSAFE_BLOCK_SIGNER (the key the sequencer's gossip is
 * trusted under). The others — 1 FEE_SCALARS, 2 GAS_LIMIT, 4 EIP_1559_PARAMS, 5 OPERATOR_FEE_PARAMS,
 * 6 MIN_BASE_FEE and anything newer — are fee and capacity tuning.
 */
export const OP_SYSTEM_CONFIG_CRITICAL_UPDATE_TYPES: ReadonlySet<number> = new Set([0, 3]);

/**
 * Reserve factor share (0..1) from either shape of `lending.reserve_factor_changed`: Aave `ReserveFactorChanged` in
 * basis points, Compound-style `NewReserveFactor` as a 1e18 mantissa. Null when the value cannot be read.
 */
export function reserveFactorShare(args: Readonly<Record<string, unknown>>, which: 'old' | 'new'): number | null {
  const mantissa = args[which === 'new' ? 'newReserveFactorMantissa' : 'oldReserveFactorMantissa'];
  const bps = args[which === 'new' ? 'newReserveFactor' : 'oldReserveFactor'];
  try {
    if (mantissa !== undefined) return Number(BigInt(String(mantissa)) / 10n ** 12n) / 1e6;
    if (bps !== undefined) return Number(BigInt(String(bps))) / 10_000;
  } catch {
    return null;
  }
  return null;
}

/** A reserve factor at or above this share leaves suppliers half the interest or less. */
export const RESERVE_FACTOR_HIGH_SHARE = 0.5;
/** A single raise of at least this many points (0.25 = 25 percentage points) is high whatever the level. */
export const RESERVE_FACTOR_HIGH_RAISE = 0.25;

/**
 * Swell AccessControlManager pause flags (2026-10-23): one event per method group carrying the new status. A pause
 * keeps the key's ceiling; an unpause (`newPausedStatus` false) is info, as `pause.unpaused` is. A value that is
 * not a boolean keeps the ceiling.
 */
const pauseFlagRule =
  (ceiling: Severity): SeverityRule =>
  (args) =>
    args.newPausedStatus === false ? 'info' : ceiling;

export const SEVERITY_RULES: Readonly<Record<string, SeverityRule>> = Object.freeze({
  // Reserve factor (2026-10-20, gap scan 19 Oct): Moonwell's Base batch raised mcbBTC's reserve factor from 10% to 99%,
  // i.e. suppliers keep 1% of the interest, and it was stored as "info" like a 10% -> 15% tweak. A new value at or
  // above 50%, or a raise of 25 points or more in one step, is high; anything else info; an unreadable value keeps
  // the ceiling.
  'lending.reserve_factor_changed': (args) => {
    const next = reserveFactorShare(args, 'new');
    const prev = reserveFactorShare(args, 'old');
    if (next === null) return 'high';
    if (next >= RESERVE_FACTOR_HIGH_SHARE) return 'high';
    if (prev !== null && next - prev >= RESERVE_FACTOR_HIGH_RAISE) return 'high';
    return 'info';
  },
  // Every ConfigUpdate used to be critical: on 13 Oct 2026 Soneium's SystemConfig set a minimum base fee
  // (updateType 6, event 14768936) and the site badge, subscriber alerts and the daily score treated it
  // like a batcher swap. 39 of the 64 stored rows (types 1, 2 and 6) would be info under this rule.
  'rollup.config_updated': (args) => {
    // SuperchainConfig's ConfigUpdate has no `version` (its only type is GUARDIAN): stays critical.
    if (!('version' in args)) return 'critical';
    const type = typeof args.updateType === 'number' ? args.updateType : Number.NaN;
    // A type we cannot read keeps the ceiling rather than being quietly downgraded.
    if (!Number.isInteger(type)) return 'critical';
    return OP_SYSTEM_CONFIG_CRITICAL_UPDATE_TYPES.has(type) ? 'critical' : 'info';
  },
  // Lighter UpgradeGatekeeper (2026-10-16): NoticePeriodChange fires when the security council cuts the notice of
  // a pending upgrade to 0 (the change that matters) and again at every finish or cancel, which restores 3 weeks
  // (routine bookkeeping: 78 of the gatekeeper's 155 such logs, 77 resets and the constructor's; the other 77 are
  // cuts). Anything else (a value the source cannot produce today) keeps the ceiling.
  'lighter.notice_period_changed': (args) => {
    let value: bigint;
    try {
      value = BigInt(String(args.newNoticePeriod));
    } catch {
      return 'high';
    }
    return value === BigInt(LIGHTER_UPGRADE_NOTICE_PERIOD) ? 'info' : 'high';
  },
  // Moonwell TemporalGovernor (2026-10-17): one row per call of an executed proposal. A known call that changes a risk
  // parameter, a price source, code or control (`_setCollateralFactor`, `_setPriceOracle`, `upgrade`, trusted senders
  // ...) keeps the ceiling; a known routine call (reward speeds, emission end times, reserve moves) is info, as the
  // other executed-call keys are; a selector the list does not know is high: shown, not auto-posted.
  'moonwell.transaction_executed': (args) => {
    const risk = moonwellCall(args.target, args.data, args.value).risk;
    return risk === true ? 'critical' : risk === false ? 'info' : 'high';
  },
  'swell.bot_methods_paused': pauseFlagRule('high'),
  'swell.core_methods_paused': pauseFlagRule('high'),
  'swell.operator_methods_paused': pauseFlagRule('high'),
  'swell.withdrawals_paused': pauseFlagRule('critical'),
});

/** Severity of one decoded log: the key's rule when it has one, the registry severity otherwise. */
export function severityOf(event: Pick<WatchedEvent, 'key' | 'severity'>, args: Readonly<Record<string, unknown>>): Severity {
  const rule = SEVERITY_RULES[event.key];
  return rule ? rule(args) : event.severity;
}
