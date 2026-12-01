import { decodeAbiParameters, parseAbiItem, toFunctionSelector, type AbiFunction, type Hex } from 'viem';

/**
 * Moonwell TemporalGovernor helpers shared by the describers and the severity rule (2026-10-17, GAP-SCAN-2026-10-17
 * row 7, OPEN-THREADS item av).
 *
 * Moonwell governs its OP and Base deployments from its governor on Ethereum (0x8769…5838, the only trusted Wormhole
 * sender on both TemporalGovernors, read 2026-11-02; this said Moonbeam until then and so did our posts): a passed proposal is a Wormhole message (VAA) that
 * anyone may hand to the chain's TemporalGovernor. `queueProposal` stores it and logs
 * `QueuedTransaction(intendedRecipient, targets, values, calldatas)`; after `proposalDelay` seconds `executeProposal`
 * runs each call and logs `ExecutedTransaction(target, value, data)` once per call. The calls are the whole story,
 * so this module names them: `_setCollateralFactor(mVELO, 55%)` when the function and the market are known, the
 * selector and the target otherwise.
 *
 * Function signatures are those of the verified implementations behind the OP deployment (Sourcify exact match, read
 * 2026-10-17): Comptroller 0x8dfb…0ce2 (the Unitroller's comptrollerImplementation()), MErc20Delegate 0xa9ce…9dcc
 * (mVELO's implementation()), MultiRewardDistributor 0xFf07…e121, ChainlinkOracle 0x2f14…6dcf and TemporalGovernor
 * itself; plus the OpenZeppelin proxy / ownership / ERC-20 functions a proposal can call on anything.
 */

/**
 * `proposalDelay()` of each seeded TemporalGovernor, in seconds (an immutable; read on chain on 2026-10-17). The
 * queue event does not carry it: a queued call is executable from the queue's block time plus this.
 */
export const MOONWELL_PROPOSAL_DELAY: Readonly<Record<number, number>> = Object.freeze({
  10: 86_400,
  8453: 86_400,
});

type ParamStyle = 'percent' | 'bonus' | 'plain';

interface CallSpec {
  sig: string;
  /** Changes a risk parameter, a price source, the code, or who controls a contract: `critical` when executed. */
  risk: boolean;
  /** How the uint256 arguments read (mantissas are 1e18 = 100%). */
  style?: ParamStyle;
}

const CALLS: readonly CallSpec[] = [
  // Comptroller (risk parameters, markets, pause switches, roles)
  { sig: '_setCollateralFactor(address mToken, uint256 newCollateralFactorMantissa)', risk: true, style: 'percent' },
  { sig: '_setLiquidationIncentive(uint256 newLiquidationIncentiveMantissa)', risk: true, style: 'bonus' },
  { sig: '_setCloseFactor(uint256 newCloseFactorMantissa)', risk: true, style: 'percent' },
  { sig: '_setPriceOracle(address newOracle)', risk: true },
  { sig: '_supportMarket(address mToken)', risk: true },
  { sig: '_setMarketBorrowCaps(address[] mTokens, uint256[] newBorrowCaps)', risk: true },
  { sig: '_setMarketSupplyCaps(address[] mTokens, uint256[] newSupplyCaps)', risk: true },
  { sig: '_setMintPaused(address mToken, bool state)', risk: true },
  { sig: '_setBorrowPaused(address mToken, bool state)', risk: true },
  { sig: '_setTransferPaused(bool state)', risk: true },
  { sig: '_setSeizePaused(bool state)', risk: true },
  { sig: '_setPauseGuardian(address newPauseGuardian)', risk: true },
  { sig: '_setBorrowCapGuardian(address newBorrowCapGuardian)', risk: true },
  { sig: '_setSupplyCapGuardian(address newSupplyCapGuardian)', risk: true },
  { sig: '_setRewardDistributor(address newRewardDistributor)', risk: true },
  { sig: '_become(address unitroller)', risk: true },
  { sig: '_rescueFunds(address _tokenAddress, uint256 _amount)', risk: false, style: 'plain' },
  // MToken (MErc20Delegate)
  { sig: '_setReserveFactor(uint256 newReserveFactorMantissa)', risk: true, style: 'percent' },
  { sig: '_setInterestRateModel(address newInterestRateModel)', risk: true },
  { sig: '_setProtocolSeizeShare(uint256 newProtocolSeizeShareMantissa)', risk: true, style: 'percent' },
  { sig: '_setComptroller(address newComptroller)', risk: true },
  { sig: '_setPendingAdmin(address newPendingAdmin)', risk: true },
  { sig: '_acceptAdmin()', risk: true },
  { sig: '_setImplementation(address implementation_, bool allowResign, bytes becomeImplementationData)', risk: true },
  { sig: '_reduceReserves(uint256 reduceAmount)', risk: false, style: 'plain' },
  { sig: '_addReserves(uint256 addAmount)', risk: false, style: 'plain' },
  // MultiRewardDistributor (reward emissions: routine)
  { sig: '_addEmissionConfig(address _mToken, address _owner, address _emissionToken, uint256 _supplyEmissionPerSec, uint256 _borrowEmissionsPerSec, uint256 _endTime)', risk: false, style: 'plain' },
  { sig: '_updateSupplySpeed(address _mToken, address _emissionToken, uint256 _newSupplySpeed)', risk: false, style: 'plain' },
  { sig: '_updateBorrowSpeed(address _mToken, address _emissionToken, uint256 _newBorrowSpeed)', risk: false, style: 'plain' },
  { sig: '_updateEndTime(address _mToken, address _emissionToken, uint256 _newEndTime)', risk: false, style: 'plain' },
  { sig: '_updateOwner(address _mToken, address _emissionToken, address _newOwner)', risk: false },
  { sig: '_setEmissionCap(uint256 _newEmissionCap)', risk: false, style: 'plain' },
  { sig: '_pauseRewards()', risk: false },
  { sig: '_unpauseRewards()', risk: false },
  // ChainlinkOracle
  { sig: 'setFeed(string symbol, address feed)', risk: true },
  { sig: 'setDirectPrice(address asset, uint256 price)', risk: true, style: 'plain' },
  { sig: 'setUnderlyingPrice(address mToken, uint256 underlyingPriceMantissa)', risk: true, style: 'plain' },
  { sig: 'setAdmin(address newAdmin)', risk: true },
  // TemporalGovernor itself (who may send proposals, the guardian, the owner)
  { sig: 'setTrustedSenders((uint16 chainId, address addr)[] _trustedSenders)', risk: true },
  { sig: 'unSetTrustedSenders((uint16 chainId, address addr)[] _trustedSenders)', risk: true },
  { sig: 'changeGuardian(address newGuardian)', risk: true },
  { sig: 'revokeGuardian()', risk: true },
  // OpenZeppelin proxies, ProxyAdmin, Ownable, ERC-20
  { sig: 'upgrade(address proxy, address implementation)', risk: true },
  { sig: 'upgradeAndCall(address proxy, address implementation, bytes data)', risk: true },
  { sig: 'changeProxyAdmin(address proxy, address newAdmin)', risk: true },
  { sig: 'upgradeTo(address newImplementation)', risk: true },
  { sig: 'upgradeToAndCall(address newImplementation, bytes data)', risk: true },
  { sig: 'transferOwnership(address newOwner)', risk: true },
  { sig: 'acceptOwnership()', risk: true },
  { sig: 'approve(address spender, uint256 amount)', risk: false, style: 'plain' },
  { sig: 'transfer(address to, uint256 amount)', risk: false, style: 'plain' },
];

interface KnownCall extends CallSpec {
  abi: AbiFunction;
}

const BY_SELECTOR: ReadonlyMap<string, KnownCall> = new Map(
  CALLS.map((c) => {
    const abi = parseAbiItem(`function ${c.sig}`) as AbiFunction;
    return [toFunctionSelector(abi).toLowerCase(), { ...c, abi }] as const;
  }),
);

/**
 * Moonwell's contracts on the two seeded chains, by lowercase address, as named in Moonwell's own address files
 * (github.com/moonwell-fi/moonwell-contracts-v2 chains/10.json and chains/8453.json; the seed rows in
 * apps/poller/src/seed-lending.ts). Three addresses are the same contract name on both chains (xWELL, mweETH, the
 * pause guardian Safe). Checked against both files as fetched on 2026-10-17: every `MOONWELL_*` market there is
 * listed. A market missing here prints as a short address.
 *
 * 2026-10-27 (gap scan row 4): one address can be different contracts on the two chains. 0x3fCA…4deC is the Base
 * ChainlinkOracle ProxyAdmin and, on OP Mainnet, the new VELODROME / USD feed (MIP-X72 setFeed). Names are looked up
 * per chain when the chain is known; without it only names that agree on both chains are used.
 */
const OP_NAMES = [
      // Optimism
      ['0x17C9ba3fDa7EC71CcfD75f978Ef31E21927aFF3d', 'TemporalGovernor'],
      ['0xCa889f40aae37FFf165BccF69aeF1E82b5C511B9', 'Comptroller'],
      ['0xF9524bfa18C19C3E605FbfE8DFd05C6e967574Aa', 'MultiRewardDistributor'],
      ['0x2f1490bD6aD10C9CE42a2829afa13EAc0b746dcf', 'ChainlinkOracle'],
      ['0x8E08617b0d66359D73Aa11E11017834C29155525', 'mUSDC'],
      ['0xa3A53899EE8f9f6E963437C5B3f805FEc538BF84', 'mUSDT'],
      ['0x3FE782C2Fe7668C2F1Eb313ACf3022a31feaD6B2', 'mDAI'],
      ['0x6e6CA598A06E609c913551B729a228B023f06fDB', 'mWBTC'],
      ['0xb4104C02BBf4E9be85AAa41a62974E4e28D59A33', 'mWETH'],
      ['0xbb3b1aB66eFB43B10923b87460c0106643B83f9d', 'mwstETH'],
      ['0x95C84F369bd0251ca903052600A3C96838D78bA1', 'mcbETH'],
      ['0x4c2E35E3eC4A0C82849637BC04A4609Dbe53d321', 'mrETH'],
      ['0x866b838b97Ee43F2c818B3cb5Cc77A0dc22003Fc', 'mVELO'],
      ['0x9fc345a20541Bf8773988515c5950eD69aF01847', 'mOP'],
      ['0x181bA797ccF779D8aB339721ED6ee827E758668e', 'mwrsETH'],
      ['0xed37cD7872c6fe4020982d35104bE7919b8f8b33', 'mUSDT0'],
      ['0x966450Ee0757846963F17f7978a8A906e078EF4b', 'EcosystemReserve'],
      ['0x1D776f9dc5fb96a2B60862973d90418d684dEE1e', 'EcosystemReserveController'],
      ['0xfB26A4947A38cb53e2D083c6490060CCCE7438c5', 'stkWELL'],
      ['0x3C968481BE3ba1a99fed5f73dB2Ff51151037738', 'VoteCollection'],
      ['0x8568A675384d761f36eC269D695d6Ce4423cfaB1', 'MultiRewardDistributor ProxyAdmin'],
      ['0xf9564270C1a08b386E77397d38E90bde96f900e2', 'Cap Guardian'],
] as const;
const BOTH_NAMES = [
      ['0xb8051464C8c92209C92F3a4CD9C73746C4c3CFb3', 'mweETH'],
      ['0xA88594D404727625A9437C3f886C7643872296AE', 'xWELL'],
      ['0x5B710010586C1b728B047c3E42473c700eeA4026', 'Pause Guardian'],
] as const;
const BASE_NAMES = [
      // Base
      ['0x8b621804a7637b781e2BbD58e256a591F2dF7d51', 'TemporalGovernor'],
      ['0xfBb21d0380beE3312B33c4353c8936a0F13EF26C', 'Comptroller'],
      ['0xe9005b078701e2A0948D2EaC43010D35870Ad9d2', 'MultiRewardDistributor'],
      ['0xEC942bE8A8114bFD0396A5052c36027f2cA6a9d0', 'ChainlinkOracle'],
      ['0x73b06D8d18De422E269645eaCe15400DE7462417', 'mDAI'],
      ['0x703843C3379b52F9FF486c9f5892218d2a065cC8', 'mUSDbC'],
      ['0xEdc817A28E8B93B03976FBd4a3dDBc9f7D176c22', 'mUSDC'],
      ['0x628ff693426583D9a7FB391E54366292F509D457', 'mWETH'],
      ['0x3bf93770f2d4a794c3d9EBEfBAeBAE2a8f09A5E5', 'mcbETH'],
      ['0x627Fe393Bc6EdDA28e99AE648fD6fF362514304b', 'mwstETH'],
      ['0xCB1DaCd30638ae38F2B94eA64F066045B7D45f44', 'mrETH'],
      ['0x73902f619CEB9B31FD8EFecf435CbDf89E369Ba6', 'mAERO'],
      ['0xF877ACaFA28c19b96727966690b2f44d35aD5976', 'mcbBTC'],
      ['0xb682c840B5F4FC58B20769E691A6fa1305A501a2', 'mEURC'],
      ['0xfC41B49d064Ac646015b459C522820DB9472F4B5', 'mwrsETH'],
      ['0xdC7810B47eAAb250De623F0eE07764afa5F71ED1', 'mWELL'],
      ['0xb6419c6C2e60c4025D6D06eE4F913ce89425a357', 'mUSDS'],
      ['0x9A858ebfF1bEb0D3495BB0e2897c1528eD84A218', 'mTBTC'],
      ['0x10fF57877b79e9bd949B3815220eC87B9fc5D2ee', 'mLBTC'],
      ['0xdE8Df9d942D78edE3Ca06e60712582F79CFfFC64', 'mVIRTUAL'],
      ['0x6308204872BdB7432dF97b04B42443c714904F3E', 'mMORPHO'],
      ['0xb4fb8fed5b3AaA8434f0B19b1b623d977e07e86d', 'mcbXRP'],
      ['0x2F90Bb22eB3979f5FfAd31EA6C3F0792ca66dA32', 'mMAMO'],
      ['0xD64BCb70C613a6D1F4D7D57Ba64bb4a0767A9682', 'mVVV'],
      ['0x65A633E8E379F9358C389c75ff1D913a92ab95B8', 'EcosystemReserve'],
      ['0x938FD93CBc45eCC4Bb8f2d1A69F45e593EEed514', 'EcosystemReserveController'],
      ['0xe66E3A37C3274Ac24FE8590f7D84A2427194DC17', 'stkWELL'],
      ['0xe0278B32c627FF6fFbbe7de6A18Ade145603e949', 'VoteCollection'],
      ['0x8D7d2230A2d195F023588eDd13dBAd56dd69770F', 'MultiRewardDistributor ProxyAdmin'],
      ['0x3fCA08493283E79cbD1E733Ca3Cb8eC8C6074deC', 'ChainlinkOracle ProxyAdmin'],
] as const;

const nameMap = (...lists: ReadonlyArray<ReadonlyArray<readonly [string, string]>>): ReadonlyMap<string, string> =>
  new Map(lists.flat().map(([a, n]) => [a.toLowerCase(), n] as const));
const NAMES_BY_CHAIN: ReadonlyMap<number, ReadonlyMap<string, string>> = new Map([
  [10, nameMap(OP_NAMES, BOTH_NAMES)],
  [8453, nameMap(BASE_NAMES, BOTH_NAMES)],
]);
/**
 * Addresses known to be a different contract on the other chain (a Moonwell name on one, something else on the
 * other); without the chain they print as a short address.
 */
const CHAIN_SPECIFIC = new Set(['0x3fca08493283e79cbd1e733ca3cb8ec8c6074dec']);
/** Chain unknown: every name, except the chain-specific addresses above. */
const MOONWELL_NAMES: ReadonlyMap<string, string> = new Map(
  [...NAMES_BY_CHAIN.get(10)!, ...NAMES_BY_CHAIN.get(8453)!].filter(([a]) => !CHAIN_SPECIFIC.has(a)),
);

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const short = (a: string): string => `${a.slice(0, 6).toLowerCase()}…${a.slice(-4).toLowerCase()}`;

/** Moonwell's name for one of its contracts ("mVELO", "Comptroller") on `chainId` when given, or null. */
export function moonwellContractName(address: unknown, chainId?: number | null): string | null {
  if (typeof address !== 'string') return null;
  const map = (chainId !== undefined && chainId !== null ? NAMES_BY_CHAIN.get(chainId) : undefined) ?? MOONWELL_NAMES;
  return map.get(address.toLowerCase()) ?? null;
}

/** "mVELO" for a known Moonwell contract, else "0x866b…03fc". */
function nameOrShort(address: string, chainId?: number | null): string {
  return moonwellContractName(address, chainId) ?? short(address);
}

/** 1e18-scaled mantissa as a percentage: 550000000000000000 -> "55%", 1e15 -> "0.1%". */
function percent(raw: bigint): string {
  const bps100 = (raw * 10_000n) / 10n ** 16n; // hundredths of a percent
  const whole = bps100 / 10_000n;
  const frac = (bps100 % 10_000n).toString().padStart(4, '0').replace(/0+$/, '');
  return `${whole}${frac ? `.${frac}` : ''}%`;
}

function plainNumber(raw: bigint): string {
  return raw.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function renderValue(value: unknown, type: string, style: ParamStyle | undefined, chainId?: number | null): string {
  if (type === 'address' && typeof value === 'string' && ADDRESS_RE.test(value)) return nameOrShort(value, chainId);
  if (type === 'bool') return String(value);
  if (type === 'uint256' && typeof value === 'bigint') {
    if (style === 'percent') return percent(value);
    if (style === 'bonus') return value >= 10n ** 18n ? `${percent(value - 10n ** 18n)} bonus` : percent(value);
    return plainNumber(value);
  }
  if (type === 'address[]' && Array.isArray(value)) return value.map((v) => (typeof v === 'string' ? nameOrShort(v, chainId) : '?')).join(' / ');
  if (type === 'uint256[]' && Array.isArray(value)) return value.map((v) => (typeof v === 'bigint' ? plainNumber(v) : '?')).join(' / ');
  if (type === 'string' && typeof value === 'string') return value.length > 24 ? `${value.slice(0, 21)}…` : value;
  if (type === 'bytes') return typeof value === 'string' && value.length > 2 ? 'calldata' : 'no calldata';
  if (type.endsWith('[]') && Array.isArray(value)) return `${value.length} item${value.length === 1 ? '' : 's'}`;
  return String(value);
}

export interface MoonwellCall {
  /** The contract called. */
  target: string;
  /** Moonwell's name for the target, or null. */
  targetName: string | null;
  /** First four bytes of the calldata, lowercase; null when the calldata is shorter. */
  selector: string | null;
  /** The function's name when the selector is known. */
  fn: string | null;
  /** Rendered arguments, in order (market names, percentages); empty when the selector is unknown. */
  params: string[];
  /** True for a known risk / price / code / control call; false for a known routine one; null when unknown. */
  risk: boolean | null;
  /** ETH sent with the call, wei as a decimal string. */
  value: string;
  /** The chain the call ran on, when the caller knew it (names are per chain). */
  chainId?: number;
}

function asHex(v: unknown): Hex | null {
  return typeof v === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(v) ? (v as Hex) : null;
}

/** One call (target + calldata) read for people. Never throws. */
export function moonwellCall(target: unknown, data: unknown, value: unknown = '0', chainId?: number | null): MoonwellCall {
  const t = typeof target === 'string' && ADDRESS_RE.test(target) ? target.toLowerCase() : '';
  const hex = asHex(data);
  const selector = hex && hex.length >= 10 ? hex.slice(0, 10).toLowerCase() : null;
  const known = selector ? BY_SELECTOR.get(selector) : undefined;
  const chain = typeof chainId === 'number' ? { chainId } : {};
  const base = { target: t, targetName: t ? moonwellContractName(t, chainId) : null, selector, value: typeof value === 'string' || typeof value === 'number' ? String(value) : '0', ...chain };
  if (!known || !hex) return { ...base, fn: null, params: [], risk: null };
  let params: string[] = [];
  try {
    const decoded = decodeAbiParameters(known.abi.inputs, `0x${hex.slice(10)}` as Hex);
    params = known.abi.inputs.map((input, i) => renderValue(decoded[i], input.type, known.style, chainId));
  } catch {
    params = ['?'];
  }
  return { ...base, fn: known.abi.name, params, risk: known.risk };
}

/** The calls of a `QueuedTransaction` (args `targets` / `values` / `calldatas`), in order; [] for anything else. */
export function moonwellQueuedCalls(args: Readonly<Record<string, unknown>>, chainId?: number | null): MoonwellCall[] {
  const targets = Array.isArray(args.targets) ? args.targets : [];
  const calldatas = Array.isArray(args.calldatas) ? args.calldatas : [];
  const values = Array.isArray(args.values) ? args.values : [];
  return targets.map((t, i) => moonwellCall(t, calldatas[i], values[i] ?? '0', chainId));
}

/** `_setCollateralFactor(mVELO, 55%)`; `selector 0x12345678 on Comptroller` when the function is unknown. */
export function moonwellCallText(call: MoonwellCall): string {
  const where = call.target ? nameOrShort(call.target, call.chainId) : 'an unknown target';
  if (!call.fn) return call.selector ? `selector ${call.selector} on ${where}` : `plain transfer to ${where}`;
  return `${call.fn}(${call.params.join(', ')})`;
}

/**
 * The calls folded for a short post: runs of the same function on the same target become one line,
 * `_setCollateralFactor: mVELO 55%, mOP 60%, mwrsETH 30%`. A call with other than two parameters keeps its own line.
 */
export function moonwellCallLines(calls: readonly MoonwellCall[]): string[] {
  const lines: string[] = [];
  let i = 0;
  while (i < calls.length) {
    const c = calls[i] as MoonwellCall;
    if (c.fn && c.params.length === 2) {
      let j = i;
      const parts: string[] = [];
      while (j < calls.length && (calls[j] as MoonwellCall).fn === c.fn && (calls[j] as MoonwellCall).target === c.target && (calls[j] as MoonwellCall).params.length === 2) {
        const p = (calls[j] as MoonwellCall).params;
        parts.push(`${p[0]} ${p[1]}`);
        j += 1;
      }
      if (parts.length > 1) {
        lines.push(`${c.fn}: ${parts.join(', ')}`);
        i = j;
        continue;
      }
    }
    lines.push(moonwellCallText(c));
    i += 1;
  }
  return lines;
}

/** Unix seconds from which a queued proposal can execute, or null when the chain or the block time is unknown. */
export function moonwellExecutableAt(chainId: number | undefined, blockTime: Date | string | null | undefined): number | null {
  const delay = chainId === undefined ? undefined : MOONWELL_PROPOSAL_DELAY[chainId];
  if (delay === undefined || blockTime === null || blockTime === undefined) return null;
  const ms = blockTime instanceof Date ? blockTime.getTime() : Date.parse(blockTime);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) + delay : null;
}
