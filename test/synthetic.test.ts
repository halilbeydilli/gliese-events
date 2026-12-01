import { describe, expect, it } from 'vitest';
import { EVENTS, SYNTHETIC_EVENTS, SYNTHETIC_EVENT_KEYS, eventTxHash, slotChangeWhere } from '../src/index.js';

const EXPECTED: Record<string, { category: string; severity: string }> = {
  'slot.implementation_changed': { category: 'upgrade', severity: 'critical' },
  'slot.admin_changed': { category: 'upgrade', severity: 'critical' },
  'slot.beacon_changed': { category: 'upgrade', severity: 'critical' },
  'slot.owner_changed': { category: 'ownership', severity: 'critical' },
  'slot.safe_owners_changed': { category: 'multisig', severity: 'critical' },
  'slot.safe_threshold_changed': { category: 'multisig', severity: 'critical' },
  'slot.timelock_delay_changed': { category: 'timelock', severity: 'critical' },
  'slot.vault_timelock_changed': { category: 'parameters', severity: 'critical' },
  'slot.curator_changed': { category: 'parameters', severity: 'critical' },
  // Safe silent surface + AccessControl admin (2026-09-23)
  'slot.safe_singleton_changed': { category: 'multisig', severity: 'critical' },
  'slot.safe_guard_changed': { category: 'multisig', severity: 'critical' },
  'slot.safe_fallback_changed': { category: 'multisig', severity: 'high' },
  'slot.safe_modules_changed': { category: 'multisig', severity: 'critical' },
  'slot.admin_role_holders_changed': { category: 'access', severity: 'critical' },
};

describe('SYNTHETIC_EVENTS', () => {
  it('contains exactly the expected keys', () => {
    expect(Object.keys(SYNTHETIC_EVENTS).sort()).toEqual(Object.keys(EXPECTED).sort());
    expect([...SYNTHETIC_EVENT_KEYS].sort()).toEqual(Object.keys(EXPECTED).sort());
  });

  it('has the expected category and severity per key', () => {
    for (const [key, want] of Object.entries(EXPECTED)) {
      const ev = SYNTHETIC_EVENTS[key];
      expect(ev, key).toBeDefined();
      expect(ev?.key).toBe(key);
      expect(ev?.category).toBe(want.category);
      expect(ev?.severity).toBe(want.severity);
      expect(ev?.description.length).toBeGreaterThan(10);
    }
  });

  it('all keys use the slot. prefix and never collide with log-event keys', () => {
    const logKeys = new Set(EVENTS.map((e) => e.key));
    for (const key of Object.keys(SYNTHETIC_EVENTS)) {
      expect(key.startsWith('slot.')).toBe(true);
      expect(logKeys.has(key)).toBe(false);
    }
  });

  it('is frozen', () => {
    expect(Object.isFrozen(SYNTHETIC_EVENTS)).toBe(true);
    expect(Object.isFrozen(SYNTHETIC_EVENTS['slot.owner_changed'])).toBe(true);
  });
});

describe('slotChangeWhere / eventTxHash (2026-10-19)', () => {
  const TX = '0x69e217f115ea6b98822ca30aec1684377f4468232f92b36ddd9069cda5d5ee14';
  const DERIVED = '0x7b6ae946' + 'a'.repeat(56); // a pre-19-Oct row: a hash that does not exist on chain

  it('a located row names its block and transaction, and only its own', () => {
    const args = { sinceBlock: 26155167, blockNumber: 26203987, readBlock: 26203987, located: 'tx', changeBlock: 26190337, txHash: TX };
    expect(slotChangeWhere(args, TX)).toEqual({ located: 'tx', block: 26190337, txHash: TX, sinceBlock: 26155167, readBlock: 26203987 });
    expect(eventTxHash({ eventKey: 'slot.implementation_changed', txHash: TX, args })).toBe(TX);
    // A row whose column disagrees with its args is not trusted with a transaction.
    expect(eventTxHash({ eventKey: 'slot.implementation_changed', txHash: DERIVED, args })).toBeNull();
    expect(slotChangeWhere(args, DERIVED).located).toBe('block');
  });

  it('a block-only row has no transaction; a range row and an old row only the span', () => {
    expect(slotChangeWhere({ located: 'block', changeBlock: 100, sinceBlock: 90, readBlock: 120 })).toMatchObject({ located: 'block', block: 100, txHash: null });
    expect(slotChangeWhere({ located: 'range', sinceBlock: 90, blockNumber: 120 })).toEqual({ located: 'range', block: null, txHash: null, sinceBlock: 90, readBlock: 120 });
    expect(slotChangeWhere({ logs: 'present', sinceBlock: 90, blockNumber: 120 })).toEqual({ located: 'legacy', block: null, txHash: null, sinceBlock: 90, readBlock: 120 });
    expect(slotChangeWhere(null)).toEqual({ located: 'legacy', block: null, txHash: null, sinceBlock: null, readBlock: null });
    expect(eventTxHash({ eventKey: 'slot.owner_changed', txHash: DERIVED, args: { logs: 'none' } })).toBeNull();
    expect(eventTxHash({ eventKey: 'slot.owner_changed', txHash: 'slot:1:0xabc:owner:1-2', args: { located: 'range' } })).toBeNull();
    // A "tx" claim without a block or with a malformed hash degrades.
    expect(slotChangeWhere({ located: 'tx', txHash: TX }).located).toBe('legacy');
    expect(slotChangeWhere({ located: 'tx', changeBlock: 5, txHash: '0x1234' }).located).toBe('block');
  });

  it('decoded logs keep their own transaction', () => {
    expect(eventTxHash({ eventKey: 'proxy.upgraded', txHash: TX })).toBe(TX);
    expect(eventTxHash({ eventKey: 'proxy.upgraded', txHash: 'nope' })).toBeNull();
  });
});
