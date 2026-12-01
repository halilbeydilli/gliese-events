import { describe, expect, it } from 'vitest';
import type { Hex } from 'viem';
import { decodeWatchedLog, fixArgOrder } from '../src/index.js';

/**
 * 2026-10-23 (GAP-SCAN-2026-10-23 row 1): Dual Governance proposal 15, tx 0x59a76899…3bf8. The Node Operators Registry
 * logs (targetValidatorsCount, targetLimitMode), CuratedModule v2 (targetLimitMode, targetValidatorsCount), same topic0.
 * Chain: operator 21 on the registry and operator 6 on CuratedModule v2 are both soft mode (1), target 0.
 */
const TOPIC0 = '0xf92eb109ce5b449e9b121c352c6aeb4319538a90738cb95d84f08e41274e92d2' as Hex;
const word = (n: number) => n.toString(16).padStart(64, '0');

describe('TargetValidatorsCountChanged argument order', () => {
  it('registry layout: (count, mode) as logged by NodeOperatorsRegistry (log 75)', () => {
    const d = decodeWatchedLog({ chainId: 1, address: '0x55032650b14df07b85bf18a3a3ec8e0af2e028d5', topics: [TOPIC0, `0x${word(21)}`], data: `0x${word(0)}${word(1)}` });
    expect(d?.event.key).toBe('staking.operator_target_limit_set');
    expect(d?.args).toMatchObject({ nodeOperatorId: '21', targetValidatorsCount: '0', targetLimitMode: '1' });
  });

  it('CSM code base: (mode, count) as logged by CuratedModule v2 (log 81) reads soft mode, target 0', () => {
    const d = decodeWatchedLog({ chainId: 1, address: '0xDA5f930CE326eB5205085d66c72a4e79d60cB8c1', topics: [TOPIC0, `0x${word(6)}`], data: `0x${word(1)}${word(0)}` });
    expect(d?.args).toMatchObject({ nodeOperatorId: '6', targetValidatorsCount: '0', targetLimitMode: '1' });
  });

  it('leaves other keys, chains and emitters alone', () => {
    const a = { targetValidatorsCount: '5', targetLimitMode: '2' };
    expect(fixArgOrder('staking.operator_target_limit_set', a, 1, '0x55032650b14df07b85bf18a3a3ec8e0af2e028d5')).toBe(a);
    expect(fixArgOrder('staking.operator_target_limit_set', a, 8453, '0xda5f930ce326eb5205085d66c72a4e79d60cb8c1')).toBe(a);
    expect(fixArgOrder('pause.paused', a, 1, '0xda5f930ce326eb5205085d66c72a4e79d60cb8c1')).toBe(a);
    expect(fixArgOrder('staking.operator_target_limit_set', a, 1, '0x792cd25e4ae3578375031fb55e048e163a804f7b')).toEqual({ targetValidatorsCount: '2', targetLimitMode: '5' });
  });
});
