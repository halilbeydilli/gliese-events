/**
 * Aave V4 Hub helpers for readable posts (2026-10-26, queue item br).
 *
 * The Sentora launch (22 Oct) reached Telegram as "on hub asset 0. Draw cap: 90000000": the asset had no name and
 * the number no unit. From the verified Hub source (Sourcify, HubInstance; IHub.sol and Hub.sol):
 *  - `addCap` and `drawCap` are whole tokens, not scaled by decimals (the Hub checks `addCap * 10**decimals`);
 *  - `MAX_ALLOWED_SPOKE_CAP = type(uint40).max` means no cap;
 *  - `riskPremiumThreshold` is in bps and `type(uint24).max` means no threshold.
 */

const UINT40_MAX = 1_099_511_627_775n;
const UINT24_MAX = 16_777_215n;

function toBig(value: unknown): bigint | null {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number' && Number.isInteger(value)) return BigInt(value);
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) return BigInt(value.trim());
  return null;
}

/** 90000000 -> "90M", 33333333 -> "33.3M", 580 -> "580", 50000 -> "50,000". */
function compactWhole(n: bigint): string {
  const unit = (div: bigint, suffix: string): string => {
    const tenths = (n * 10n) / div;
    const whole = tenths / 10n;
    const frac = tenths % 10n;
    return `${whole.toLocaleString('en-US')}${frac === 0n ? '' : `.${frac}`}${suffix}`;
  };
  if (n >= 1_000_000_000n) return unit(1_000_000_000n, 'B');
  if (n >= 1_000_000n) return unit(1_000_000n, 'M');
  return n.toLocaleString('en-US');
}

/** A Hub add / draw cap: "90M", "0", "no cap" (uint40 max); the raw value when it is not a number. */
export function hubCapText(value: unknown): string {
  const n = toBig(value);
  if (n === null) return value === undefined || value === null ? 'none' : String(value);
  return n >= UINT40_MAX ? 'no cap' : compactWhole(n);
}

/** A Hub risk-premium threshold in bps: "no threshold" (uint24 max), else a percentage ("15%"). */
export function hubRiskPremiumText(value: unknown): string {
  const n = toBig(value);
  if (n === null) return value === undefined || value === null ? 'none' : String(value);
  if (n >= UINT24_MAX) return 'no threshold';
  const pct = Number(n) / 100;
  return `${Number.isInteger(pct) ? pct : pct.toFixed(2).replace(/0+$/, '')}%`;
}

/**
 * Asset symbols by Hub asset id, read on chain with `getAssetCount()` and `getAssetUnderlyingAndDecimals(id)` plus
 * the underlying's `symbol()` on 2026-10-26 (Ethereum block 26,276,901, Base 53,114,436, OP Mainnet 158,709,716;
 * public RPCs). The Sentora rows match our own `lending.hub_asset_added` rows. Assets listed after that come from
 * those rows at publish time (apps/publisher/src/hub-assets.ts); ids are never reused.
 */
export const AAVE_V4_HUB_ASSETS: Readonly<Record<string, readonly string[]>> = {
  // Aave V4 Sentora Hub
  '1:0xd138fcb0e8c52fdbb2ac4573fa4d8925cf11e9c2': ['RLUSD', 'PYUSD', 'OUSD', 'USDe', 'PRIME', 'mWIN', 'PST', 'kBTC'],
  // Aave V4 Hub: Core (Ethereum)
  '1:0xcca852bc40e560adc3b1cc58ca5b55638ce826c9': ['WETH', 'wstETH', 'weETH', 'rsETH', 'USDT', 'USDC', 'GHO', 'RLUSD', 'USDG', 'frxUSD', 'EURC', 'WBTC', 'cbBTC', 'LBTC', 'XAUt', 'AAVE', 'LINK'],
  // Aave V4 Hub: Global Dollar (Ethereum)
  '1:0x62d63197660c080236193ca60b70e49a08e90368': ['PT-USDG-24SEP2026', 'USDC', 'USDT', 'USDG', 'syrupUSDG', 'PAXG'],
  // Aave V4 Hub: Prime (Ethereum)
  '1:0x943827dca022d0f354a8a8c332da1e5eb9f9f931': ['WETH', 'WBTC', 'cbBTC', 'wstETH', 'USDC', 'USDT', 'GHO'],
  // Aave V4 Hub: Plus (Ethereum)
  '1:0x06002e9c4412cb7814a791ea3666d905871e536a': ['PT-sUSDE-7MAY2026', 'PT-USDe-7MAY2026', 'sUSDe', 'USDe', 'USDC', 'GHO', 'USDT'],
  // Aave V4 Hub: Equities (Base)
  '8453:0xa4d5947eb727a052bae69c593ffc84247ec9864e': ['AAPLc', 'AMZNc', 'GOOGLc', 'METAc', 'MSFTc', 'NVDAc', 'TSLAc', 'USDC'],
};

/** The asset's symbol on a known Hub, or null. */
export function aaveV4HubAssetSymbol(chainId: number | undefined, hub: unknown, assetId: unknown): string | null {
  if (chainId === undefined || typeof hub !== 'string') return null;
  const id = toBig(assetId);
  if (id === null) return null;
  const list = AAVE_V4_HUB_ASSETS[`${chainId}:${hub.toLowerCase()}`];
  return list && id < BigInt(list.length) ? (list[Number(id)] ?? null) : null;
}
