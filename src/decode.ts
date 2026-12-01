import { decodeAbiParameters, decodeEventLog, decodeFunctionData, type AbiFunction, type Hex } from 'viem';
import { EVENTS_BY_TOPIC0, type Severity, type WatchedEvent } from './registry.js';
import { emitterInScope } from './scope.js';
import { severityOf } from './severity.js';
import { compactPuhProposal } from './zksync-puh.js';

export interface DecodedEvent {
  event: WatchedEvent;
  /** JSON-safe: bigint -> decimal string, nested arrays/objects converted recursively, addresses lowercased */
  args: Record<string, unknown>;
  /**
   * Severity of this log, the one to store (2026-10-14): `event.severity` unless the key has a per-args
   * rule in severity.ts (`rollup.config_updated`: only batcher / unsafe block signer / SuperchainConfig
   * updates are critical).
   */
  severity: Severity;
  /**
   * The log *looks* like a construction / first-initialization marker (`Initialized(1)`,
   * `SafeSetup`, `OwnershipTransferred(0x0, …)`).
   *
   * A hint for diagnostics only — **never** a reason to set `events.is_init`. OP Stack proxies
   * re-emit `Initialized(1)` on every upgrade, so the shape of a log says nothing about whether
   * the contract is being born or being changed. That question is answered by the contract's age
   * (`decideInit` in @gliese/evm); see docs/RUNBOOK.md "The init layer".
   */
  initAnchor: boolean;
}

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

/** Recursively convert a decoded value into a JSON-safe shape. */
export function normalizeValue(value: unknown): unknown {
  if (typeof value === 'bigint') return value.toString(10);
  if (typeof value === 'string') return ADDRESS_RE.test(value) ? value.toLowerCase() : value;
  if (typeof value === 'number' || typeof value === 'boolean' || value === null || value === undefined) {
    return value;
  }
  if (Array.isArray(value)) return value.map(normalizeValue);
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = normalizeValue(v);
    return out;
  }
  // Anything exotic (Uint8Array, class instances...) — stringify defensively.
  return String(value);
}

/** Normalize viem's `args` (object for named params, array for unnamed) to a flat record. */
export function normalizeArgs(args: unknown): Record<string, unknown> {
  if (args === undefined || args === null) return {};
  if (Array.isArray(args)) {
    const out: Record<string, unknown> = {};
    args.forEach((v, i) => {
      out[`arg${i}`] = normalizeValue(v);
    });
    return out;
  }
  if (isPlainObject(args)) {
    return normalizeValue(args) as Record<string, unknown>;
  }
  return { arg0: normalizeValue(args) };
}

function detectInitAnchor(event: WatchedEvent, args: Record<string, unknown>): boolean {
  switch (event.key) {
    case 'ownable.transferred': {
      const prev = args['previousOwner'] ?? args['arg0'];
      return typeof prev === 'string' && prev.toLowerCase() === ZERO_ADDRESS;
    }
    case 'proxy.new_implementation': {
      // First assignment of a Compound-style delegator (old implementation is the zero address).
      const prev = args['oldImplementation'] ?? args['arg0'];
      return typeof prev === 'string' && prev.toLowerCase() === ZERO_ADDRESS;
    }
    case 'proxy.initialized':
    case 'proxy.initialized_v5': {
      const version = args['version'] ?? args['arg0'];
      return version === '1' || version === 1;
    }
    case 'safe.setup':
      return true;
    // 'auth.rely' (2026-09-07): the constructor of every MakerDAO-style module emits Rely(msg.sender),
    // but a log does not carry the tx sender, so there is no anchor here. It needs none: since
    // 2026-09-25 the watcher flags a Rely as setup when the emitting contract's code first appeared
    // in that transaction, which is exactly the constructor case.
    default:
      return false;
  }
}

/**
 * `File(ilk, what, value)` with these `what` values is an oracle writing a price, not a ward setting a parameter
 * (2026-10-07). Two Maker-style engines on Arbitrum get `spot` and `spotExpiry` filed by a keeper's `poke` every one
 * to five minutes: 2,324 of the 9,415 "real control changes" of one morning, 799 of the day before and 2,242 of a
 * weekly digest's total. In Maker itself `spot` is what Spotter.poke pushes into the Vat. Such a log is not stored.
 */
export const ORACLE_FILE_WHATS: ReadonlySet<string> = new Set(['spot', 'spotExpiry']);

/** ASCII of a right-padded bytes32 (`0x73706f74…00` -> "spot"); '' when it is not one. */
function bytes32Ascii(value: unknown): string {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(value)) return '';
  const hex = value.slice(2).replace(/(00)+$/, '');
  let out = '';
  for (let i = 0; i < hex.length; i += 2) {
    const code = Number.parseInt(hex.slice(i, i + 2), 16);
    if (code < 0x20 || code > 0x7e) return '';
    out += String.fromCharCode(code);
  }
  return out;
}

export function isOraclePriceFile(eventKey: string, args: Record<string, unknown>): boolean {
  return eventKey === 'auth.file' && ORACLE_FILE_WHATS.has(bytes32Ascii(args['what']));
}

/**
 * A DSNote record (2026-10-10): four topics [selector padded, caller, first argument, second argument] and
 * data = abi.encode(uint256 wad, bytes msg.data). The call is decoded from the full calldata in the data, so the
 * arguments past the second (the ETA of a `plot`) are read too. Null when the log is not that shape or the
 * calldata is not a call to `fn`.
 */
function decodeNote(fn: AbiFunction, log: { topics: readonly Hex[]; data: Hex }): Record<string, unknown> | null {
  if (log.topics.length !== 4) return null;
  try {
    const [wad, fax] = decodeAbiParameters([{ type: 'uint256' }, { type: 'bytes' }], log.data);
    const call = decodeFunctionData({ abi: [fn], data: fax });
    const named: Record<string, unknown> = {};
    fn.inputs.forEach((input, i) => {
      named[input.name ?? `arg${i}`] = (call.args as readonly unknown[] | undefined)?.[i];
    });
    const args = normalizeArgs(named);
    // The inner calldata of a spell is not a control fact and can be long; its length is enough.
    if (typeof args['fax'] === 'string') args['fax'] = `${(args['fax'].length - 2) / 2} bytes`;
    return { caller: `0x${(log.topics[1] as string).slice(26)}`.toLowerCase(), ...args, value: wad.toString(10) };
  } catch {
    return null;
  }
}

/**
 * Emitters that log `TargetValidatorsCountChanged(uint256 indexed, uint256, uint256)` as (targetLimitMode,
 * targetValidatorsCount) instead of the registry layout (2026-10-23, GAP-SCAN-2026-10-23 row 1). The topic0 is the same:
 * lidofinance/core `NodeOperatorsRegistry.sol` declares (targetValidatorsCount, targetLimitMode), the community staking
 * module code base (`src/interfaces/IBaseModule.sol`: CSModule, CuratedModule v2, the 0x02 CSM) (targetLimitMode,
 * targetValidatorsCount). Dual Governance proposal 15 set operator 6 of CuratedModule v2 to soft mode, target 0 (chain:
 * getNodeOperatorSummary(6) = 1, 0), and we posted "Target: 1, Mode: off". chainId -> lowercase addresses.
 */
export const TARGET_LIMIT_MODE_FIRST: Readonly<Record<number, readonly string[]>> = {
  1: [
    '0xda7de2ecddfccc6c3af10108db212acbbf9ea83f', // Lido Community Staking Module (CSModule)
    '0xda5f930ce326eb5205085d66c72a4e79d60cb8c1', // Lido Curated Module v2 (CuratedModule)
    '0x792cd25e4ae3578375031fb55e048e163a804f7b', // Lido Community Staking 0x02 (StakingRouter module 5, 23 Oct 2026)
  ],
};

/** Puts the two values of a mode-first emitter back under their names (pure). Other keys and emitters are untouched. */
export function fixArgOrder(key: string, args: Record<string, unknown>, chainId?: number, address?: string): Record<string, unknown> {
  if (key !== 'staking.operator_target_limit_set' || chainId === undefined || !address) return args;
  if (!TARGET_LIMIT_MODE_FIRST[chainId]?.includes(address.toLowerCase())) return args;
  return { ...args, targetValidatorsCount: args['targetLimitMode'], targetLimitMode: args['targetValidatorsCount'] };
}

/**
 * Decode a raw log against the registry. Returns null when topic0 is unknown
 * or no registered layout for that topic0 decodes strictly.
 *
 * `address` and `chainId` say where the log came from. Keys under an emitter scope (`scope.ts`) decode only for
 * their listed contracts; without the two fields they never decode.
 */
export function decodeWatchedLog(log: { topics: readonly Hex[]; data: Hex; address?: string; chainId?: number }): DecodedEvent | null {
  const topic0 = log.topics[0];
  if (!topic0) return null;
  const candidates = EVENTS_BY_TOPIC0.get(topic0.toLowerCase() as Hex);
  if (!candidates || candidates.length === 0) return null;

  for (const candidate of candidates) {
    if (!emitterInScope(candidate.key, log.chainId, log.address, candidate.topic0)) continue;
    if (candidate.note) {
      const args = decodeNote(candidate.note, log);
      if (!args) continue;
      return { event: candidate, args, severity: severityOf(candidate, args), initAnchor: false };
    }
    try {
      const decoded = decodeEventLog({
        abi: [candidate.abi],
        topics: log.topics as [Hex, ...Hex[]],
        data: log.data,
        strict: true,
      });
      const normalized = fixArgOrder(candidate.key, normalizeArgs(decoded.args), log.chainId, log.address);
      const args = candidate.key === 'puh.upgrade_started' ? compactPuhProposal(normalized) : normalized;
      if (isOraclePriceFile(candidate.key, args)) return null;
      return { event: candidate, args, severity: severityOf(candidate, args), initAnchor: detectInitAnchor(candidate, args) };
    } catch {
      // Try the next layout (e.g. indexed vs non-indexed variants).
    }
  }
  return null;
}
