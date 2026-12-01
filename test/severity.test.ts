import { describe, expect, it } from 'vitest';
import { encodeAbiParameters, encodeEventTopics, type AbiEvent, type Hex } from 'viem';
import { EVENTS, SEVERITY_RULES, decodeWatchedLog, severityOf, type WatchedEvent } from '../src/index.js';

function encodeLog(abi: AbiEvent, args: Record<string, unknown>): { topics: Hex[]; data: Hex } {
  const topics = encodeEventTopics({ abi: [abi], eventName: abi.name, args } as never) as Hex[];
  const nonIndexed = abi.inputs.filter((i) => !i.indexed);
  const data = nonIndexed.length === 0 ? ('0x' as Hex) : encodeAbiParameters(nonIndexed, nonIndexed.map((i) => args[i.name as string]));
  return { topics, data };
}

const configUpdated = EVENTS.filter((e) => e.key === 'rollup.config_updated');
const systemConfig = configUpdated.find((e) => e.abi.inputs.length === 3) as WatchedEvent;
const superchainConfig = configUpdated.find((e) => e.abi.inputs.length === 2) as WatchedEvent;
const word = `0x${'0'.repeat(63)}1` as Hex;

describe('per-log severity (2026-10-14)', () => {
  it('rollup.config_updated, lighter.notice_period_changed (2026-10-16), moonwell.transaction_executed (2026-10-17) and the Swell pause flags (2026-10-23) have an args rule', () => {
    expect(Object.keys(SEVERITY_RULES)).toEqual([
      'lending.reserve_factor_changed',
      'rollup.config_updated',
      'lighter.notice_period_changed',
      'moonwell.transaction_executed',
      'swell.bot_methods_paused',
      'swell.core_methods_paused',
      'swell.operator_methods_paused',
      'swell.withdrawals_paused',
    ]);
  });

  it('Swell pause flags (2026-10-23): a pause keeps the ceiling, an unpause is info, anything else keeps the ceiling', () => {
    for (const key of ['swell.bot_methods_paused', 'swell.core_methods_paused', 'swell.operator_methods_paused', 'swell.withdrawals_paused']) {
      const e = EVENTS.find((x) => x.key === key)!;
      expect(severityOf(e, { newPausedStatus: true }), key).toBe(e.severity);
      expect(severityOf(e, { newPausedStatus: false }), key).toBe('info');
      expect(severityOf(e, {}), key).toBe(e.severity);
    }
    expect(EVENTS.find((x) => x.key === 'swell.withdrawals_paused')?.severity).toBe('critical');
  });

  it('reserve factor (2026-10-20): 50% or more, or a raise of 25 points in one step, is high; ordinary changes info', () => {
    const rf = EVENTS.filter((e) => e.key === 'lending.reserve_factor_changed');
    expect(rf).toHaveLength(2);
    for (const e of rf) expect(e.severity).toBe('high');
    const e = rf[0]!;
    const m = (pct: number) => (BigInt(pct * 100) * 10n ** 14n).toString();
    // Moonwell Base mcbBTC, 19 Oct gap scan: 10% -> 99% (1e18 mantissa).
    expect(severityOf(e, { oldReserveFactorMantissa: m(10), newReserveFactorMantissa: m(99) })).toBe('high');
    expect(severityOf(e, { oldReserveFactorMantissa: '0', newReserveFactorMantissa: m(10) })).toBe('info');
    expect(severityOf(e, { oldReserveFactorMantissa: m(10), newReserveFactorMantissa: m(15) })).toBe('info');
    expect(severityOf(e, { oldReserveFactorMantissa: m(10), newReserveFactorMantissa: m(40) })).toBe('high');
    expect(severityOf(e, { oldReserveFactorMantissa: m(60), newReserveFactorMantissa: m(55) })).toBe('high');
    // Aave basis points.
    expect(severityOf(e, { asset: '0x0', oldReserveFactor: '1000', newReserveFactor: '1500' })).toBe('info');
    expect(severityOf(e, { asset: '0x0', oldReserveFactor: '1000', newReserveFactor: '5000' })).toBe('high');
    // Unreadable keeps the ceiling.
    expect(severityOf(e, { newReserveFactorMantissa: 'x' })).toBe('high');
    expect(severityOf(e, {})).toBe('high');
  });

  it('Moonwell ExecutedTransaction: risk call critical, routine call info, unknown or junk high', () => {
    const executed = EVENTS.find((e) => e.key === 'moonwell.transaction_executed')!;
    expect(executed.severity).toBe('critical');
    const C = '0xca889f40aae37fff165bccf69aef1e82b5c511b9';
    // _setCollateralFactor(mVELO, 55%), the first call of the 16 Oct OP queue.
    const cf = '0xe4028eee000000000000000000000000866b838b97ee43f2c818b3cb5cc77a0dc22003fc00000000000000000000000000000000000000000000000007a1fe1602770000';
    expect(severityOf(executed, { target: C, value: '0', data: cf })).toBe('critical');
    // _pauseRewards(): routine.
    expect(severityOf(executed, { target: C, value: '0', data: '0x375fea29' })).toBe('info');
    expect(severityOf(executed, { target: C, value: '0', data: '0x12345678' })).toBe('high');
    expect(severityOf(executed, {})).toBe('high');
  });

  it('the registry keeps critical as the ceiling of rollup.config_updated', () => {
    expect(configUpdated).toHaveLength(2);
    for (const e of configUpdated) expect(e.severity).toBe('critical');
  });

  it('SystemConfig BATCHER (0) and UNSAFE_BLOCK_SIGNER (3) stay critical, the other types are info', () => {
    const at = (updateType: number) => decodeWatchedLog(encodeLog(systemConfig.abi, { version: 0n, updateType, data: word }))!;
    expect(at(0).severity).toBe('critical');
    expect(at(3).severity).toBe('critical');
    // 13 Oct, Soneium SystemConfig, event 14768936: minimum base fee (type 6). Was critical.
    expect(at(6).severity).toBe('info');
    for (const t of [1, 2, 4, 5, 7]) expect(at(t).severity, `type ${t}`).toBe('info');
    // The decoded event itself is unchanged: only the per-log severity differs.
    expect(at(6).event.severity).toBe('critical');
  });

  it('SuperchainConfig ConfigUpdate (no version arg, GUARDIAN) stays critical', () => {
    const d = decodeWatchedLog(encodeLog(superchainConfig.abi, { updateType: 0, data: '0x' }))!;
    expect(d.event.key).toBe('rollup.config_updated');
    expect(d.args).not.toHaveProperty('version');
    expect(d.severity).toBe('critical');
  });

  it('an unreadable updateType keeps the ceiling', () => {
    expect(severityOf(systemConfig, { version: '0', data: '0x' })).toBe('critical');
    expect(severityOf(systemConfig, { version: '0', updateType: '6', data: '0x' })).toBe('critical');
  });

  it('Lighter NoticePeriodChange: the council cut (0) is high, the 3-week reset is info, junk keeps the ceiling', () => {
    const change = EVENTS.find((e) => e.key === 'lighter.notice_period_changed')!;
    expect(change.severity).toBe('high');
    expect(severityOf(change, { newNoticePeriod: '0' })).toBe('high');
    expect(severityOf(change, { newNoticePeriod: '1814400' })).toBe('info');
    expect(severityOf(change, { newNoticePeriod: 1814400n })).toBe('info');
    expect(severityOf(change, { newNoticePeriod: '86400' })).toBe('high');
    expect(severityOf(change, {})).toBe('high');
    expect(severityOf(change, { newNoticePeriod: 'x' })).toBe('high');
  });

  it('every other key: the per-log severity is the registry severity', () => {
    const upgraded = EVENTS.find((e) => e.key === 'proxy.upgraded')!;
    const d = decodeWatchedLog(encodeLog(upgraded.abi, { implementation: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045' }))!;
    expect(d.severity).toBe(d.event.severity);
    for (const e of EVENTS) if (!(e.key in SEVERITY_RULES)) expect(severityOf(e, {})).toBe(e.severity);
  });
});
