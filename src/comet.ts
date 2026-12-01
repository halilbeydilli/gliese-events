/**
 * Compound III Comet extended pause flags (compound-finance/comet CometExtAssetList, 2026-11-02). Each event carries
 * one flag, for the whole market or for one collateral (`assetIndex`, its position in the market's collateral list;
 * `getAssetInfo(i)` names the token; COMET_COLLATERALS below). Shared by the publisher, the notifier and the web describers.
 */
const FLAGS: ReadonlyArray<readonly [string, string]> = [
  ['baseSupplyPaused', 'base asset supply'],
  ['collateralSupplyPaused', 'collateral supply'],
  ['collateralTransferPaused', 'collateral transfers'],
  ['collateralWithdrawPaused', 'collateral withdrawals'],
  ['lendersTransferPaused', 'lender transfers'],
  ['lendersWithdrawPaused', 'lender withdrawals'],
  ['borrowersTransferPaused', 'borrower transfers'],
  ['borrowersWithdrawPaused', 'borrower withdrawals'],
  ['collateralAssetSupplyPaused', 'supply'],
  ['collateralAssetTransferPaused', 'transfers'],
  ['collateralAssetWithdrawPaused', 'withdrawals'],
];

/**
 * Collateral symbols of every Comet we track, by `assetIndex` (the `getAssetInfo(i)` position; the extension keeps its
 * pause bits as `1 << assetIndex`). Read on chain on 2026-11-03 with `numAssets()`, `getAssetInfo(i).asset` and the
 * token's `symbol()` (public RPCs, blocks in the comments). A Comet upgrade can append collaterals: an index past the
 * list falls back to "collateral asset #N". `node scripts/comet-collaterals.mjs` re-reads and lists differences.
 */
export const COMET_COLLATERALS: Readonly<Record<string, readonly string[]>> = {
  // Ethereum (block 26332656)
  '1:0xc3d688b66703497daa19211eedff47f25384cdc3': ['COMP', 'WBTC', 'WETH', 'UNI', 'LINK', 'wstETH', 'cbBTC', 'tBTC', 'weETH', 'deUSD', 'sdeUSD', 'rsETH', 'USDe'], // cUSDCv3
  '1:0x5d409e56d886231adaf00c8775665ad0f9897b56': ['WETH', 'USDe', 'cbBTC', 'tBTC', 'wstETH', 'sUSDS', 'weETH', 'SKY', 'deUSD', 'sdeUSD'], // cUSDSv3
  '1:0x3afdc9bca9213a35503b077a6072f3d0d5ab0840': ['COMP', 'WETH', 'WBTC', 'UNI', 'LINK', 'wstETH', 'cbBTC', 'tBTC', 'wUSDM', 'sFRAX', 'mETH', 'weETH', 'sdeUSD', 'deUSD', 'XAUt', 'USDe'], // cUSDTv3
  '1:0xe85dc543813b8c2cfeaac371517b925a166a9293': ['LBTC', 'pumpBTC', 'USDC', 'USDT'], // cWBTCv3
  '1:0xa17581a9e3356d9a858b789d68b4d866e593ae94': ['cbETH', 'wstETH', 'rETH', 'rsETH', 'weETH', 'osETH', 'WBTC', 'ezETH', 'cbBTC', 'rswETH', 'tBTC', 'ETHx', 'tETH', 'pufETH', 'wOETH', 'USDC', 'USDT'], // cWETHv3
  '1:0x3d0bb1ccab520a66e607822fc55bc921738fafe3': ['rsETH', 'ezETH', 'tETH', 'USDC', 'USDT', 'WETH', 'weETH'], // cwstETHv3
  // OP Mainnet (block 159045336)
  '10:0x2e44e174f7d53f0212823acc11c01a11d58c5bcb': ['OP', 'WETH', 'WBTC', 'wstETH', 'wUSDM'], // cUSDCv3
  '10:0x995e394b8b2437ac8ce61ee0bc610d617962b214': ['OP', 'WETH', 'WBTC', 'wstETH', 'wUSDM'], // cUSDTv3
  '10:0xe36a30d249f7761327fd973001a32010b521b6fd': ['wstETH', 'rETH', 'WBTC', 'USDT', 'USDC', 'ezETH', 'weETH', 'wrsETH'], // cWETHv3
  // Polygon (block 96655998)
  '137:0xf25212e676d1f7f89cd72ffee66158f541246445': ['WETH', 'WBTC', 'WPOL', 'MaticX', 'stMATIC'], // cUSDCv3
  '137:0xaeb318360f27748acb200ce616e389a6c9409a07': ['WPOL', 'WETH', 'MaticX', 'stMATIC', 'WBTC'], // cUSDTv3
  // Base (block 53450053)
  '8453:0x784efeb622244d2348d4f2522f8860b96fbece89': ['WETH', 'USDC', 'wstETH', 'cbBTC'], // cAEROv3
  '8453:0xb125e6687d4313864e53df431d5425969c15eb2f': ['cbETH', 'WETH', 'wstETH', 'cbBTC', 'tBTC'], // cUSDCv3
  '8453:0x2c776041ccfe903071af44aa147368a9c8eea518': ['sUSDS', 'cbBTC'], // cUSDSv3
  '8453:0x9c4ec768c28520b50860ea7a15bd7213a9ff58bf': ['cbETH', 'WETH'], // cUSDbCv3
  '8453:0x46e6b214b524310239732d51387075e0e70970bf': ['cbETH', 'ezETH', 'wstETH', 'USDC', 'weETH', 'wrsETH', 'cbBTC', 'wsuperOETHb'], // cWETHv3
  // Arbitrum (block 520803238)
  '42161:0xa5edbdd9646f8dff606d7448e414884c7d905dca': ['ARB', 'GMX', 'WETH', 'WBTC'], // cUSDCev3
  '42161:0x9c4ec768c28520b50860ea7a15bd7213a9ff58bf': ['ARB', 'GMX', 'WETH', 'WBTC', 'wstETH', 'ezETH', 'wUSDM', 'tETH', 'tBTC'], // cUSDCv3
  '42161:0xd98be00b5d27fc98112bde293e487f8d4ca57d07': ['ARB', 'WETH', 'wstETH', 'WBTC', 'GMX', 'tBTC', 'tETH'], // cUSDTv3
  '42161:0x6f7d514bbd4aff3bcd1140b7344b32f063dee486': ['weETH', 'rETH', 'wstETH', 'WBTC', 'rsETH', 'USD₮0', 'USDC', 'ezETH', 'tETH'], // cWETHv3
};

/** The collateral's symbol for a known Comet, else null. */
export function cometCollateralSymbol(chainId: number | undefined, comet: unknown, args: Record<string, unknown> | null | undefined): string | null {
  if (chainId === undefined || typeof comet !== 'string') return null;
  const i = cometAssetIndex(args);
  if (i === '?') return null;
  return COMET_COLLATERALS[`${chainId}:${comet.toLowerCase()}`]?.[Number(i)] ?? null;
}

/** "WBTC (collateral #3)" for a known Comet, else "collateral asset #3". */
export function cometCollateralName(chainId: number | undefined, comet: unknown, args: Record<string, unknown> | null | undefined): string {
  const symbol = cometCollateralSymbol(chainId, comet, args);
  return symbol ? `${symbol} (collateral #${cometAssetIndex(args)})` : `collateral asset #${cometAssetIndex(args)}`;
}

/** The same at the start of a sentence: the symbol keeps its case ("cbBTC"), only the fallback is capitalised. */
export function cometCollateralTitle(chainId: number | undefined, comet: unknown, args: Record<string, unknown> | null | undefined): string {
  const name = cometCollateralName(chainId, comet, args);
  return name.startsWith('collateral asset') ? `C${name.slice(1)}` : name;
}

const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : v === 'true' ? true : v === 'false' ? false : null);

/** The asset index as text ('?' when missing). */
export function cometAssetIndex(args: Record<string, unknown> | null | undefined): string {
  const v = args?.['assetIndex'];
  const n = typeof v === 'number' ? v : typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : NaN;
  return Number.isFinite(n) ? String(n) : '?';
}

/**
 * `{ paused, subject }` for an extended pause row ("collateral supply", "supply of WBTC (collateral #3)"), else null.
 * `chainId` and `comet` (the emitting market) name the collateral; without them it stays "collateral asset #3".
 */
export function cometExtendedPause(args: Record<string, unknown> | null | undefined, chainId?: number, comet?: unknown): { paused: boolean; subject: string } | null {
  if (!args) return null;
  for (const [field, what] of FLAGS) {
    const on = bool(args[field]);
    if (on === null) continue;
    return { paused: on, subject: field.startsWith('collateralAsset') ? `${what} of ${cometCollateralName(chainId, comet, args)}` : what };
  }
  return null;
}
