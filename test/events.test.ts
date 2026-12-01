import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { decodeEventLog, encodeAbiParameters, encodeEventTopics, encodeFunctionData, keccak256, parseAbi, toBytes, toEventSelector, toFunctionSelector, type AbiEvent, type Hex } from 'viem';
import {
  COMET_COLLATERALS,
  cometCollateralName,
  cometCollateralSymbol,
  cometCollateralTitle,
  cometExtendedPause,
  EVENTS,
  EVENTS_BY_TOPIC0,
  TOPIC0S,
  ACROSS_ADMIN_SELECTOR_NAMES,
  EMITTER_SCOPES,
  ORACLE_FILE_WHATS,
  acrossAdminCallName,
  decodeWatchedLog,
  isOraclePriceFile,
  lighterUpgradedTargets,
  MOONWELL_PROPOSAL_DELAY,
  moonwellCall,
  moonwellCallLines,
  moonwellCallText,
  moonwellContractName,
  moonwellExecutableAt,
  moonwellQueuedCalls,
  safenetValidatorChanges,
  emitterInScope,
  emitterScopeOf,
  severityRank,
  type WatchedEvent,
  zksyncUpgradeLabel,
} from '../src/index.js';

const ZERO = '0x0000000000000000000000000000000000000000' as const;
const ALICE = '0xAb5801a7D398351b8bE11C439e05C5B3259aeC9B' as const; // mixed-case on purpose
const BOB = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045' as const;

function byKey(key: string): WatchedEvent[] {
  return EVENTS.filter((e) => e.key === key);
}

function firstByKey(key: string): WatchedEvent {
  const ev = byKey(key)[0];
  if (!ev) throw new Error(`missing ${key}`);
  return ev;
}

/** Encode a log for a given ABI event: indexed params to topics, the rest to data. */
function encodeLog(abi: AbiEvent, args: Record<string, unknown>): { topics: Hex[]; data: Hex } {
  const topics = encodeEventTopics({ abi: [abi], eventName: abi.name, args } as never) as Hex[];
  const nonIndexed = abi.inputs.filter((i) => !i.indexed);
  const data =
    nonIndexed.length === 0
      ? ('0x' as Hex)
      : encodeAbiParameters(
          nonIndexed,
          nonIndexed.map((i) => args[i.name as string]),
        );
  return { topics, data };
}

describe('@gliese/events registry', () => {
  it('has the expected well-known selectors', () => {
    expect(firstByKey('proxy.upgraded').topic0).toBe(
      '0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b',
    );
    expect(firstByKey('ownable.transferred').topic0).toBe(
      '0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0',
    );
    expect(firstByKey('access.role_granted').topic0).toBe(
      '0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d',
    );
    expect(firstByKey('safe.changed_threshold').topic0).toBe(
      '0x610f7ff2b304ae8903c3de74c60c6ab1f7d6226b3f52c5161905bb5ad4039c93',
    );
  });

  /** Keys that deliberately span several topic0s (overloads with different param types), 2026-09-07. */
  const MULTI_SIGNATURE_KEYS = new Set([
    // Tether USDT AddedBlackList / RemovedBlackList next to Circle's Blacklisted (2026-10-30)
    'token.blacklisted',
    'token.unblacklisted',
    // EIP-2535 and the Venus Diamond's one-argument cut (2026-10-27)
    'diamond.cut',
    'auth.file',
    'vault.pending_revoked',
    'vault.params_set',
    // Morpho Vault V2 umbrellas (2026-09-22)
    'vault.fee_set',
    'vault.fee_recipient_set',
    'vault.cap_increased',
    'vault.cap_decreased',
    'vault.gate_set',
    'vault.metadata_set',
    // Coverage batch 1 (2026-09-22): pause dialects, cross-protocol lending keys, Aave umbrellas, Euler fee settings
    'pause.paused',
    'pause.unpaused',
    'pause.state_changed',
    'lending.price_oracle_set',
    'lending.interest_rate_model_set',
    'lending.emode_asset_changed',
    'lending.borrow_cap_changed',
    'lending.liquidation_grace_period_changed',
    'lending.flashloan_premium_updated',
    'lending.reserve_factor_changed',
    'lending.action_paused',
    'protocol.fee_config_set',
    // Coverage batch 2 (2026-09-23): SystemConfig + SuperchainConfig ConfigUpdate, Bridge + RollupAdmin
    // sequencer inbox, forced assertion created / confirmed
    'rollup.config_updated',
    'rollup.sequencer_inbox_set',
    'rollup.assertion_forced',
    // Venus Diamond Comptroller (2026-09-28): Aave / Compound layout + the Venus one under the same fact
    // (lending.action_paused and lending.borrow_cap_changed were already overloaded above)
    'lending.supply_cap_changed',
    'lending.collateral_factor_set',
    'lending.liquidation_incentive_set',
    // Governors (2026-09-29): the OZ / Bravo ProposalCreated plus Venus' ten-arg form with `proposalType` and
    // Aave Governance V3's four-arg form; ProposalQueued with an eta (OZ / Bravo) or the vote tallies (Aave V3)
    'governor.proposal_created',
    'governor.proposal_queued',
    'governor.proposal_executed',
    // Sky PAS BeamState (2026-10-05): the controller / rate limits pair of each fact
    'beam.cbeam_assigned',
    'beam.cbeam_unassigned',
    'beam.target_added',
    'beam.target_removed',
    'beam.init_config_added',
    'beam.init_config_removed',
    // Polygon PoS L1 proxies (2026-10-15): ProxyUpdated(_new, _old) restates an ERC-1967 Upgraded, scoped in scope.ts
    'proxy.upgraded',
  ]);

  it('entries sharing a key share a topic0 (except declared overload keys), and each (key, layout) is unique', () => {
    const topicByKey = new Map<string, Hex>();
    const seenLayouts = new Set<string>();
    for (const ev of EVENTS) {
      const prev = topicByKey.get(ev.key);
      if (prev && !MULTI_SIGNATURE_KEYS.has(ev.key)) expect(prev).toBe(ev.topic0);
      else if (!prev) topicByKey.set(ev.key, ev.topic0);

      // Overloads differ by type, not only by indexing, so include the types in the layout id; the
      // umbrella keys (2026-09-18) group differently named events that may share a type layout
      // (RevokePendingTimelock / RevokePendingGuardian, the three uint16 GovSet* params), so the
      // event name is part of the id too. Safe dual layouts still differ by indexing.
      const layout = `${ev.key}|${ev.abi.name}|${ev.abi.inputs.map((i) => `${i.type}${i.indexed ? 'i' : 'n'}`).join(',')}`;
      expect(seenLayouts.has(layout)).toBe(false);
      seenLayouts.add(layout);

      expect(ev.description.length).toBeGreaterThan(0);
      expect(ev.topic0).toMatch(/^0x[0-9a-f]{64}$/);
    }
    // A topic0 must never map to two keys.
    const keyByTopic = new Map<Hex, string>();
    for (const ev of EVENTS) {
      const prev = keyByTopic.get(ev.topic0);
      if (prev) expect(prev).toBe(ev.key);
      else keyByTopic.set(ev.topic0, ev.key);
    }
  });

  it('TOPIC0S has no duplicates and EVENTS_BY_TOPIC0 sizes add up', () => {
    expect(new Set(TOPIC0S).size).toBe(TOPIC0S.length);
    expect(TOPIC0S.length).toBe(EVENTS_BY_TOPIC0.size);
    let total = 0;
    for (const list of EVENTS_BY_TOPIC0.values()) total += list.length;
    expect(total).toBe(EVENTS.length);
    // Safe dual layouts are registered
    for (const key of [
      'safe.added_owner',
      'safe.removed_owner',
      'safe.enabled_module',
      'safe.disabled_module',
      'safe.changed_guard',
      'safe.changed_fallback_handler',
    ]) {
      expect(byKey(key).length).toBe(2);
    }
  });

  it('watches 503 unique topic0s under 420 keys (490 / 418 before the eleven Comet extended pause events and two collateral (de)activation keys; 472 / 400 before the eighteen ZKsync ProtocolUpgradeHandler and upgrade timer events; 460 / 388 before the twelve Venus fixed-rate vault events; 452 / 388 before the RLUSD, USD1/FDUSD, PYUSD and USDT0 freeze events; 449 / 387 before the Tether blacklist events; 447 / 385 before the Maple Upgraded / InstanceUpgraded; 445 / 383 before ControllerAdded / ControllerRemoved; 444 / 383 before the Venus one-argument DiamondCut; 440 / 379 before the four Swell AccessControlManager pause events; 409 / 348 before the four StarkWare Proxy, 23 Lido Dual Governance and four a.DI events; 394 / 333 before the four Safenet Staking, ten Curve LlamaLend Configurator and the GaugeController NewGauge events; 392 / 331 before the two Moonwell TemporalGovernor events; 385 / 324 before the six Lighter gatekeeper events and SSV OracleReplaced; 384 / 324 before Polygon PoS ProxyUpdated joined proxy.upgraded; 381 / 321 before the three Spark Executor events; 379 / 319 before the two ZKsync delay events; 376 / 316 before the three StarGuard events; 372 / 312 before the Sky Chief Lift and the three DSPause notes; 370 / 310 before the two Across keys; 367 / 310 before the Aragon Voting layouts; 365 / 308 before Safe ChangedModuleGuard and Sky RateLimitDataSet; 357 / 300 with the Lido exited-keys report, 356 / 299 with the Sky PAS BeamState family, 336 / 285 with the Lido operator keys, 330 / 279 with Aave Governance V3, 317 / 268 with the OZ Governor keys, 313 / 264 with the Venus governor keys, 305 / 257 with Easy Track + council + BaseCurrencySet, 284 / 236 with the Venus batch, 265 / 221 with Aave V4, 239 / 195 after batch 2, 194 / 153 after batch 1, 116 / 96 with Vault V2, 88 / 78 on 2026-09-18, 57 / 54 before the vault governance family)', () => {
    expect(TOPIC0S.length).toBe(503);
    expect(new Set(EVENTS.map((e) => e.key)).size).toBe(420);
    expect(new Set(EVENTS.map((e) => e.category)).size).toBe(9);
    // auth.file accounts for 3 extra topic0s, vault.pending_revoked for 3 and vault.params_set for 4.
    expect(byKey('auth.file').length).toBe(4);
    expect(new Set(byKey('auth.file').map((e) => e.topic0)).size).toBe(4);
    expect(new Set(byKey('vault.pending_revoked').map((e) => e.topic0)).size).toBe(4);
    expect(new Set(byKey('vault.params_set').map((e) => e.topic0)).size).toBe(5);
  });

  // ---- 2026-09-18: vault governance (Morpho MetaMorpho, Euler v2 EVault, Euler price router) ----

  it('registers the vault governance keys under parameters with the agreed severity and byte-exact topic0s', () => {
    // key: [severity, ...canonical signatures]; topic0 must equal keccak256 of each signature.
    const want: Record<string, [string, ...string[]]> = {
      'vault.curator_set': ['critical', 'SetCurator(address)'],
      'vault.guardian_set': ['critical', 'SetGuardian(address,address)'],
      'vault.guardian_submitted': ['high', 'SubmitGuardian(address)'],
      'vault.allocator_set': ['high', 'SetIsAllocator(address,bool)'],
      'vault.timelock_submitted': ['high', 'SubmitTimelock(uint256)'],
      'vault.timelock_set': ['high', 'SetTimelock(address,uint256)'],
      'vault.cap_submitted': ['high', 'SubmitCap(address,bytes32,uint256)'],
      'vault.cap_set': ['high', 'SetCap(address,bytes32,uint256)'],
      'vault.market_removal_submitted': ['high', 'SubmitMarketRemoval(address,bytes32)'],
      'vault.pending_revoked': [
        'info',
        'RevokePendingCap(address,bytes32)',
        'RevokePendingTimelock(address)',
        'RevokePendingGuardian(address)',
        'RevokePendingMarketRemoval(address,bytes32)',
      ],
      // + the two Vault V2 recipient / fee events since 2026-09-22 (same key, see the V2 test below)
      'vault.fee_recipient_set': ['info', 'SetFeeRecipient(address)', 'SetPerformanceFeeRecipient(address)', 'SetManagementFeeRecipient(address)'],
      'vault.skim_recipient_set': ['info', 'SetSkimRecipient(address)'],
      'vault.fee_set': ['info', 'SetFee(address,uint256)', 'SetPerformanceFee(uint256)', 'SetManagementFee(uint256)'],
      'vault.supply_queue_set': ['info', 'SetSupplyQueue(address,bytes32[])'],
      'vault.withdraw_queue_set': ['info', 'SetWithdrawQueue(address,bytes32[])'],
      'vault.governor_admin_set': ['critical', 'GovSetGovernorAdmin(address)'],
      'vault.hook_config_set': ['critical', 'GovSetHookConfig(address,uint32)'],
      'vault.caps_set': ['high', 'GovSetCaps(uint16,uint16)'],
      'vault.ltv_set': ['high', 'GovSetLTV(address,uint16,uint16,uint16,uint48,uint32)'],
      'vault.irm_set': ['high', 'GovSetInterestRateModel(address)'],
      'vault.params_set': [
        'info',
        'GovSetLiquidationCoolOffTime(uint16)',
        'GovSetMaxLiquidationDiscount(uint16)',
        'GovSetInterestFee(uint16)',
        'GovSetFeeReceiver(address)',
        'GovSetConfigFlags(uint32)',
      ],
      'oracle.router_config_set': ['critical', 'ConfigSet(address,address,address)'],
      'oracle.router_vault_set': ['high', 'ResolvedVaultSet(address,address)'],
      'oracle.router_fallback_set': ['high', 'FallbackOracleSet(address)'],
    };
    const seen = new Set<Hex>();
    for (const [key, [severity, ...signatures]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(signatures.length);
      for (const ev of entries) {
        expect(ev.category, key).toBe('parameters');
        expect(ev.severity, key).toBe(severity);
      }
      const topics = entries.map((e) => e.topic0).sort();
      expect(topics, key).toEqual(signatures.map((s) => keccak256(toBytes(s))).sort());
      for (const t of topics) {
        expect(seen.has(t), `${key} ${t}`).toBe(false);
        seen.add(t);
      }
    }
    expect(seen.size).toBe(35);
    // Spot checks against the on-chain selectors of live MetaMorpho / EVault deployments.
    expect(firstByKey('vault.curator_set').topic0).toBe('0xbd0a63c12948fbc9194a5839019f99c9d71db924e5c70018265bc778b8f1a506');
    expect(firstByKey('vault.cap_set').topic0).toBe('0xe86b6d3313d3098f4c5f689c935de8fde876a597c185def2cedab85efedac686');
    expect(firstByKey('vault.governor_admin_set').topic0).toBe('0x1c145a4cd16d4148579b0f2296884ac4aa47536e4ef10a32e1cdc0dc3dd20ea4');
    expect(firstByKey('vault.ltv_set').topic0).toBe('0xc69392046c26324e9eee913208811542aabcbde6a41ce9ee3b45473b18eb3c76');
    expect(firstByKey('oracle.router_config_set').topic0).toBe('0x4ac83f39568b63f952374c82351889b07aff4f7e261232a20ba5a2a6d82b9ce0');
  });

  // ---- 2026-09-22: Morpho Vault V2 (morpho-org/vault-v2 VaultV2 + VaultV2Factory) ----

  it('registers the Morpho Vault V2 keys under parameters with the agreed severity and byte-exact topic0s', () => {
    // Verified ABI of 0x244f46262d9ad408b746e74abdd010e9002fb7ee (UltraYield USDC Core) and of the
    // factory 0xa1d94f746defa1928926b84fb2596c06926c0405. key: [severity, ...canonical signatures].
    const want: Record<string, [string, ...string[]]> = {
      'vault.owner_set': ['critical', 'SetOwner(address)'],
      'vault.sentinel_set': ['critical', 'SetIsSentinel(address,bool)'],
      'vault.adapter_registry_set': ['critical', 'SetAdapterRegistry(address)'],
      'vault.adapter_added': ['high', 'AddAdapter(address)'],
      'vault.adapter_removed': ['high', 'RemoveAdapter(address)'],
      'vault.timelock_increased': ['info', 'IncreaseTimelock(bytes4,uint256)'],
      'vault.timelock_decreased': ['high', 'DecreaseTimelock(bytes4,uint256)'],
      'vault.action_submitted': ['high', 'Submit(bytes4,bytes,uint256)'],
      'vault.action_revoked': ['high', 'Revoke(address,bytes4,bytes)'],
      'vault.function_abdicated': ['high', 'Abdicate(bytes4)'],
      'vault.cap_increased': ['high', 'IncreaseAbsoluteCap(bytes32,bytes,uint256)', 'IncreaseRelativeCap(bytes32,bytes,uint256)'],
      'vault.cap_decreased': ['high', 'DecreaseAbsoluteCap(address,bytes32,bytes,uint256)', 'DecreaseRelativeCap(address,bytes32,bytes,uint256)'],
      'vault.gate_set': ['critical', 'SetReceiveSharesGate(address)', 'SetSendSharesGate(address)', 'SetReceiveAssetsGate(address)', 'SetSendAssetsGate(address)'],
      'vault.max_rate_set': ['info', 'SetMaxRate(uint256)'],
      'vault.penalty_set': ['info', 'SetForceDeallocatePenalty(address,uint256)'],
      'vault.liquidity_adapter_set': ['info', 'SetLiquidityAdapterAndData(address,address,bytes)'],
      'vault.metadata_set': ['info', 'SetName(string)', 'SetSymbol(string)'],
      'vault.created': ['info', 'CreateVaultV2(address,address,bytes32,address)'],
    };
    const seen = new Set<Hex>();
    for (const [key, [severity, ...signatures]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(signatures.length);
      for (const ev of entries) {
        expect(ev.category, key).toBe('parameters');
        expect(ev.severity, key).toBe(severity);
      }
      const topics = entries.map((e) => e.topic0).sort();
      expect(topics, key).toEqual(signatures.map((s) => keccak256(toBytes(s))).sort());
      for (const t of topics) {
        expect(seen.has(t), `${key} ${t}`).toBe(false);
        seen.add(t);
      }
    }
    expect(seen.size).toBe(24);
    // Shared signatures reuse the MetaMorpho keys instead of new ones: SetCurator(address) and
    // SetIsAllocator(address,bool) are byte-identical in both designs; the V2 fee events join the umbrellas.
    expect(EVENTS_BY_TOPIC0.get(keccak256(toBytes('SetCurator(address)')))?.map((e) => e.key)).toEqual(['vault.curator_set']);
    expect(EVENTS_BY_TOPIC0.get(keccak256(toBytes('SetIsAllocator(address,bool)')))?.map((e) => e.key)).toEqual(['vault.allocator_set']);
    expect(EVENTS_BY_TOPIC0.get(keccak256(toBytes('SetPerformanceFee(uint256)')))?.map((e) => e.key)).toEqual(['vault.fee_set']);
    expect(EVENTS_BY_TOPIC0.get(keccak256(toBytes('SetManagementFeeRecipient(address)')))?.map((e) => e.key)).toEqual(['vault.fee_recipient_set']);
    // Spot checks against topic0s seen in live logs of the two UltraYield Core vaults (blocks 24.93M+) and the factory.
    expect(firstByKey('vault.action_submitted').topic0).toBe('0x8b18afeb361b83b025999ed5b42f1d90c68aaa5a0fd49c015f04c3b8b81e80eb');
    expect(firstByKey('vault.adapter_added').topic0).toBe('0x8f125a24838c4c23e893904b255b5c672d43d4cb8af7e3d15841eaeabc1e68aa');
    expect(firstByKey('vault.sentinel_set').topic0).toBe('0x8da69db4003c01b5c7be66a7bb5953423222e5118b6af0aadf54e75feef5bc50');
    expect(firstByKey('vault.function_abdicated').topic0).toBe('0xa8480b135a28741e8c059528bf8f82de70278485fb86bfc816a183801f0a8570');
    expect(firstByKey('vault.created').topic0).toBe('0x341ce009267aa0d78cc12b34155e223904a51ed49d144beb6eb8be87813edb4e');
    expect(byKey('vault.cap_increased').map((e) => e.topic0).sort()).toEqual(
      ['0x7368d59ed82f6a538f6deef9baa54623fe3699ce07b19031f762f740c8c34b03', '0x2a343b9a1ceba40853d01c6adeea53f5c0e4b95b4eb870ed4af309a0ead7e399'].sort(),
    );
    // Decoding an umbrella member keeps the member's own arg names (the describers branch on them).
    const gate = EVENTS.find((e) => e.key === 'vault.gate_set' && e.abi.name === 'SetSendAssetsGate');
    expect(gate?.abi.inputs.map((i) => i.name)).toEqual(['newSendAssetsGate']);
  });

  // ---- 2026-09-22: coverage batch 1 (Aave V3 configuration, pause dialects, Compound V2 admin, Euler factory) ----

  it('registers coverage batch 1 with the agreed category / severity and byte-exact topic0s', () => {
    // key: [category, severity, ...canonical signatures]. Sources: aave-dao/aave-v3-origin (main + v3.3.0) and
    // aave/aave-v3-core 3.0.2 interfaces, circlefin/stablecoin-evm Pausable, lidofinance/core PausableUntil,
    // Layr-Labs IPausable, balancer-v3 IVaultEvents, compound comet CometMainInterface, compound-protocol
    // Unitroller / CTokenInterfaces / Comptroller, euler-vault-kit GenericFactory / ProtocolConfig,
    // ethereum-optimism op-contracts/v1.8.0 SuperchainConfig.
    const want: Record<string, [string, string, ...string[]]> = {
      'pause.paused': ['pause', 'high', 'Paused(address)', 'Pause()', 'Paused(uint256)', 'Paused(address,uint256)', 'Paused(string)'],
      'pause.unpaused': ['pause', 'info', 'Unpaused(address)', 'Unpause()', 'Resumed()', 'Unpaused(address,uint256)', 'Unpaused()'],
      'pause.state_changed': ['pause', 'high', 'VaultPausedStateChanged(bool)', 'PauseAction(bool,bool,bool,bool,bool)',
        // compound-finance/comet CometExtAssetList (2026-11-02)
        'BaseSupplyPauseAction(bool)', 'CollateralSupplyPauseAction(bool)', 'CollateralTransferPauseAction(bool)', 'CollateralWithdrawPauseAction(bool)',
        'LendersTransferPauseAction(bool)', 'LendersWithdrawPauseAction(bool)', 'BorrowersTransferPauseAction(bool)', 'BorrowersWithdrawPauseAction(bool)',
        'CollateralAssetSupplyPauseAction(uint24,bool)', 'CollateralAssetTransferPauseAction(uint24,bool)', 'CollateralAssetWithdrawPauseAction(uint24,bool)'],
      'lending.comet_collateral_deactivated': ['pause', 'high', 'CollateralDeactivated(uint24)'],
      'lending.comet_collateral_activated': ['pause', 'high', 'CollateralActivated(uint24)'],
      'lending.pool_updated': ['upgrade', 'critical', 'PoolUpdated(address,address)'],
      'lending.pool_configurator_updated': ['upgrade', 'critical', 'PoolConfiguratorUpdated(address,address)'],
      'lending.price_oracle_set': ['parameters', 'critical', 'PriceOracleUpdated(address,address)', 'NewPriceOracle(address,address)'],
      'lending.acl_manager_updated': ['access', 'critical', 'ACLManagerUpdated(address,address)'],
      'lending.acl_admin_updated': ['access', 'critical', 'ACLAdminUpdated(address,address)'],
      'lending.price_oracle_sentinel_updated': ['parameters', 'high', 'PriceOracleSentinelUpdated(address,address)'],
      'lending.pool_data_provider_updated': ['parameters', 'high', 'PoolDataProviderUpdated(address,address)'],
      'lending.provider_proxy_created': ['upgrade', 'critical', 'ProxyCreated(bytes32,address,address)'],
      'lending.provider_address_set': ['parameters', 'critical', 'AddressSet(bytes32,address,address)'],
      'lending.provider_proxy_upgraded': ['upgrade', 'critical', 'AddressSetAsProxy(bytes32,address,address,address)'],
      'lending.market_id_set': ['parameters', 'info', 'MarketIdSet(string,string)'],
      'oracle.asset_source_updated': ['parameters', 'critical', 'AssetSourceUpdated(address,address)'],
      'oracle.fallback_oracle_updated': ['parameters', 'critical', 'FallbackOracleUpdated(address)'],
      'lending.reserve_paused': ['pause', 'critical', 'ReservePaused(address,bool)'],
      'lending.reserve_frozen': ['parameters', 'critical', 'ReserveFrozen(address,bool)'],
      'lending.reserve_active': ['parameters', 'critical', 'ReserveActive(address,bool)'],
      'lending.reserve_dropped': ['parameters', 'critical', 'ReserveDropped(address)'],
      'lending.collateral_config_changed': ['parameters', 'high', 'CollateralConfigurationChanged(address,uint256,uint256,uint256)'],
      'lending.pending_ltv_changed': ['parameters', 'high', 'PendingLtvChanged(address,uint256)'],
      'lending.interest_rate_model_set': ['parameters', 'high', 'ReserveInterestRateStrategyChanged(address,address,address)', 'NewMarketInterestRateModel(address,address)'],
      'lending.interest_rate_data_changed': ['parameters', 'high', 'ReserveInterestRateDataChanged(address,address,bytes)'],
      'lending.liquidation_protocol_fee_changed': ['parameters', 'high', 'LiquidationProtocolFeeChanged(address,uint256,uint256)'],
      'lending.emode_category_added': ['parameters', 'high', 'EModeCategoryAdded(uint8,uint256,uint256,uint256,address,string)'],
      'lending.emode_asset_changed': ['parameters', 'high', 'EModeAssetCategoryChanged(address,uint8,uint8)', 'AssetCollateralInEModeChanged(address,uint8,bool)', 'AssetBorrowableInEModeChanged(address,uint8,bool)'],
      'lending.debt_ceiling_changed': ['parameters', 'high', 'DebtCeilingChanged(address,uint256,uint256)'],
      'lending.siloed_borrowing_changed': ['parameters', 'high', 'SiloedBorrowingChanged(address,bool,bool)'],
      'lending.borrowable_in_isolation_changed': ['parameters', 'high', 'BorrowableInIsolationChanged(address,bool)'],
      // NewSupplyCap joined on 2026-09-28 (Venus SetterFacet.sol), like NewBorrowCap on the next key.
      'lending.supply_cap_changed': ['parameters', 'high', 'SupplyCapChanged(address,uint256,uint256)', 'NewSupplyCap(address,uint256)'],
      'lending.borrow_cap_changed': ['parameters', 'high', 'BorrowCapChanged(address,uint256,uint256)', 'NewBorrowCap(address,uint256)'],
      'lending.reserve_flash_loaning': ['parameters', 'high', 'ReserveFlashLoaning(address,bool)'],
      'lending.reserve_borrowing': ['parameters', 'high', 'ReserveBorrowing(address,bool)'],
      'lending.reserve_stable_borrowing': ['parameters', 'high', 'ReserveStableRateBorrowing(address,bool)'],
      'lending.unbacked_mint_cap_changed': ['parameters', 'high', 'UnbackedMintCapChanged(address,uint256,uint256)'],
      'lending.liquidation_grace_period_changed': ['parameters', 'high', 'LiquidationGracePeriodChanged(address,uint40)', 'LiquidationGracePeriodDisabled(address)'],
      'lending.bridge_protocol_fee_updated': ['parameters', 'high', 'BridgeProtocolFeeUpdated(uint256,uint256)'],
      'lending.flashloan_premium_updated': ['parameters', 'high', 'FlashloanPremiumTotalUpdated(uint128,uint128)', 'FlashloanPremiumToProtocolUpdated(uint128,uint128)'],
      'lending.reserve_initialized': ['parameters', 'high', 'ReserveInitialized(address,address,address,address,address)'],
      'lending.atoken_upgraded': ['upgrade', 'high', 'ATokenUpgraded(address,address,address)'],
      'lending.stable_debt_token_upgraded': ['upgrade', 'high', 'StableDebtTokenUpgraded(address,address,address)'],
      'lending.variable_debt_token_upgraded': ['upgrade', 'high', 'VariableDebtTokenUpgraded(address,address,address)'],
      'lending.reserve_factor_changed': ['parameters', 'high', 'ReserveFactorChanged(address,uint256,uint256)', 'NewReserveFactor(uint256,uint256)'],
      'ownable.new_admin': ['ownership', 'critical', 'NewAdmin(address,address)'],
      'ownable.new_pending_admin': ['ownership', 'high', 'NewPendingAdmin(address,address)'],
      // The (uint96 poolId, address vToken, ...) forms and ActionPausedMarket joined on 2026-09-28 (Venus SetterFacet.sol).
      'lending.collateral_factor_set': ['parameters', 'high', 'NewCollateralFactor(address,uint256,uint256)', 'NewCollateralFactor(uint96,address,uint256,uint256)'],
      'lending.close_factor_set': ['parameters', 'high', 'NewCloseFactor(uint256,uint256)'],
      'lending.liquidation_incentive_set': ['parameters', 'high', 'NewLiquidationIncentive(uint256,uint256)', 'NewLiquidationIncentive(uint96,address,uint256,uint256)'],
      'lending.pause_guardian_set': ['access', 'critical', 'NewPauseGuardian(address,address)'],
      'lending.borrow_cap_guardian_set': ['access', 'high', 'NewBorrowCapGuardian(address,address)'],
      'lending.action_paused': ['pause', 'high', 'ActionPaused(string,bool)', 'ActionPaused(address,string,bool)', 'ActionPausedMarket(address,uint8,bool)'],
      // Two layouts (Compound data / Venus indexed) under one topic0 since 2026-09-28; the loop below counts topic0s, not layouts.
      'lending.market_listed': ['parameters', 'info', 'MarketListed(address)'],
      'lending.comptroller_set': ['parameters', 'critical', 'NewComptroller(address,address)'],
      'beacon.implementation_set': ['upgrade', 'critical', 'SetImplementation(address)'],
      'beacon.upgrade_admin_set': ['upgrade', 'critical', 'SetUpgradeAdmin(address)'],
      'ownable.admin_set': ['ownership', 'critical', 'SetAdmin(address)'],
      'protocol.fee_receiver_set': ['parameters', 'info', 'SetFeeReceiver(address)'],
      'protocol.fee_config_set': [
        'parameters',
        'info',
        'SetProtocolFeeShare(uint16,uint16)',
        'SetFeeConfigSetting(address,bool,address,uint16)',
        'SetInterestFeeRange(uint16,uint16)',
        'SetVaultInterestFeeRange(address,bool,uint16,uint16)',
      ],
    };
    const seen = new Set<Hex>();
    for (const [key, [category, severity, ...signatures]] of Object.entries(want)) {
      const entries = byKey(key);
      for (const ev of entries) {
        expect(ev.category, key).toBe(category);
        expect(ev.severity, key).toBe(severity);
      }
      // Distinct topic0s per key: lending.market_listed carries two layouts of one signature (2026-09-28).
      const topics = [...new Set(entries.map((e) => e.topic0))].sort();
      expect(topics.length, key).toBe(signatures.length);
      expect(topics, key).toEqual(signatures.map((s) => keccak256(toBytes(s))).sort());
      for (const t of topics) {
        expect(seen.has(t), `${key} ${t}`).toBe(false);
        seen.add(t);
      }
    }
    // 78 new topic0s + the 2 pre-existing OZ pause signatures + the 4 Venus layouts added to these keys on 2026-09-28.
    // + 13 Comet extended pause / collateral (de)activation signatures (2026-11-02)
    expect(seen.size).toBe(97);
    // The two-param Compound NewAdmin / NewPendingAdmin are distinct from the one-param Timelock events.
    expect(firstByKey('ownable.new_admin').topic0).not.toBe(firstByKey('timelock.new_admin').topic0);
    expect(firstByKey('ownable.new_pending_admin').topic0).not.toBe(firstByKey('timelock.new_pending_admin').topic0);
    // NewImplementation(address,address) stays on the delegator key, not duplicated.
    expect(EVENTS_BY_TOPIC0.get(keccak256(toBytes('NewImplementation(address,address)')))?.map((e) => e.key)).toEqual(['proxy.new_implementation']);
    // Spot checks against well-known selectors (Etherscan-visible on Aave V3 Ethereum core).
    expect(firstByKey('lending.reserve_frozen').topic0).toBe(keccak256(toBytes('ReserveFrozen(address,bool)')));
    expect(byKey('pause.paused').find((e) => e.abi.name === 'Pause')?.topic0).toBe('0x6985a02210a168e66602d3235cb6db0e70f92b3ba4d376a33c0f3d9434bff625');
    expect(firstByKey('ownable.new_admin').topic0).toBe('0xf9ffabca9c8276e99321725bcb43fb076a6c66a54b7f21c4e8146d8519b417dc');
    // Umbrella members keep their own arg names (the describers branch on them).
    expect(byKey('pause.paused').map((e) => e.abi.inputs.map((i) => i.name).join(',')).sort()).toEqual(['', 'account', 'account,newPausedStatus', 'duration', 'identifier'].sort());
    expect(byKey('lending.price_oracle_set').map((e) => e.abi.inputs[1]?.name).sort()).toEqual(['newAddress', 'newPriceOracle']);
  });

  it('decodes the non-OZ pause dialects under the shared keys and the Compound ActionPaused overloads', () => {
    const pause = byKey('pause.paused').find((e) => e.abi.name === 'Pause')!;
    const p = decodeWatchedLog({ topics: [pause.topic0], data: '0x' })!;
    expect(p.event.key).toBe('pause.paused');
    expect(p.args).toEqual({});
    expect(p.initAnchor).toBe(false);

    const lido = byKey('pause.paused').find((e) => e.abi.inputs[0]?.name === 'duration')!;
    const l = decodeWatchedLog(encodeLog(lido.abi, { duration: 2n ** 256n - 1n }))!;
    expect(l.event.key).toBe('pause.paused');
    expect(l.args).toEqual({ duration: (2n ** 256n - 1n).toString() });

    const eigen = byKey('pause.paused').find((e) => e.abi.inputs.length === 2)!;
    const e = decodeWatchedLog(encodeLog(eigen.abi, { account: ALICE, newPausedStatus: 3n }))!;
    expect(e.args).toEqual({ account: ALICE.toLowerCase(), newPausedStatus: '3' });

    const op = byKey('pause.paused').find((e) => e.abi.inputs[0]?.name === 'identifier')!;
    const o = decodeWatchedLog(encodeLog(op.abi, { identifier: 'Guardian' }))!;
    expect(o.args).toEqual({ identifier: 'Guardian' });

    const resumed = byKey('pause.unpaused').find((e) => e.abi.name === 'Resumed')!;
    expect(decodeWatchedLog({ topics: [resumed.topic0], data: '0x' })!.event.key).toBe('pause.unpaused');

    const perMarket = byKey('lending.action_paused').find((e) => e.abi.inputs.length === 3)!;
    const a = decodeWatchedLog(encodeLog(perMarket.abi, { cToken: BOB, action: 'Borrow', pauseState: true }))!;
    expect(a.event.key).toBe('lending.action_paused');
    expect(a.args).toEqual({ cToken: BOB.toLowerCase(), action: 'Borrow', pauseState: true });

    const frozen = firstByKey('lending.reserve_frozen');
    const f = decodeWatchedLog(encodeLog(frozen.abi, { asset: ALICE, frozen: true }))!;
    expect(f.event.severity).toBe('critical');
    expect(f.args).toEqual({ asset: ALICE.toLowerCase(), frozen: true });
    expect(f.initAnchor).toBe(false);

    const newAdmin = firstByKey('ownable.new_admin');
    const n = decodeWatchedLog(encodeLog(newAdmin.abi, { oldAdmin: ZERO, newAdmin: BOB }))!;
    expect(n.event.key).toBe('ownable.new_admin');
    expect(n.args).toEqual({ oldAdmin: ZERO, newAdmin: BOB.toLowerCase() });
    // A first admin assignment is not flagged here: the watcher's fresh-deployment layer covers it.
    expect(n.initAnchor).toBe(false);
  });

  // ---- 2026-09-23: coverage batch 2 (Lido / Aragon, OP Stack and Arbitrum roots of trust on L1) ----

  it('registers coverage batch 2 with the agreed category / severity and byte-exact topic0s', () => {
    // key: [category, severity, ...canonical signatures]. Sources: aragon/aragonOS IKernel + ACL, lidofinance/core
    // Pausable (0.4.24) + Lido.sol + sr/ISRBase.sol, optimism op-contracts/v1.8.0 SystemConfig / SuperchainConfig /
    // DisputeGameFactory / OptimismPortal2 (GameType uint32, Timestamp uint64 per LibUDT), nitro-contracts v3.1.0
    // IRollupAdmin / IBridge / ISequencerInbox (+ v2.1.0 IRollupAdmin OwnerFunctionCalled), upgrade-executor.
    const want: Record<string, [string, string, ...string[]]> = {
      'aragon.app_set': ['upgrade', 'critical', 'SetApp(bytes32,bytes32,address)'],
      'aragon.permission_set': ['access', 'high', 'SetPermission(address,address,bytes32,bool)'],
      'aragon.permission_params_set': ['access', 'high', 'SetPermissionParams(address,address,bytes32,bytes32)'],
      'aragon.permission_manager_changed': ['access', 'critical', 'ChangePermissionManager(address,bytes32,address)'],
      'staking.stopped': ['pause', 'critical', 'Stopped()'],
      'staking.staking_paused': ['pause', 'high', 'StakingPaused()'],
      'staking.staking_resumed': ['pause', 'info', 'StakingResumed()'],
      'staking.staking_limit_set': ['parameters', 'info', 'StakingLimitSet(uint256,uint256)'],
      'staking.staking_limit_removed': ['parameters', 'info', 'StakingLimitRemoved()'],
      'staking.locator_set': ['parameters', 'critical', 'LidoLocatorSet(address)'],
      'staking.max_external_ratio_set': ['parameters', 'info', 'MaxExternalRatioBPSet(uint256)'],
      'staking.module_status_set': ['pause', 'high', 'StakingModuleStatusSet(uint256,uint8,address)'],
      'staking.module_added': ['parameters', 'info', 'StakingModuleAdded(uint256,address,string,address)'],
      'rollup.config_updated': ['parameters', 'critical', 'ConfigUpdate(uint256,uint8,bytes)', 'ConfigUpdate(uint8,bytes)'],
      'rollup.game_implementation_set': ['upgrade', 'critical', 'ImplementationSet(address,uint32)'],
      'rollup.init_bond_updated': ['parameters', 'high', 'InitBondUpdated(uint32,uint256)'],
      'rollup.respected_game_type_set': ['parameters', 'critical', 'RespectedGameTypeSet(uint32,uint64)'],
      'rollup.dispute_game_blacklisted': ['parameters', 'high', 'DisputeGameBlacklisted(address)'],
      'rollup.owner_function_called': ['parameters', 'high', 'OwnerFunctionCalled(uint256)'],
      'rollup.inbox_toggled': ['parameters', 'critical', 'InboxToggle(address,bool)'],
      'rollup.outbox_toggled': ['parameters', 'critical', 'OutboxToggle(address,bool)'],
      'rollup.sequencer_inbox_set': ['parameters', 'critical', 'SequencerInboxUpdated(address)', 'SequencerInboxSet(address)'],
      'rollup.rollup_updated': ['upgrade', 'critical', 'RollupUpdated(address)'],
      'rollup.keyset_set': ['parameters', 'critical', 'SetValidKeyset(bytes32,bytes)'],
      'rollup.keyset_invalidated': ['parameters', 'critical', 'InvalidateKeyset(bytes32)'],
      'rollup.batch_poster_set': ['access', 'high', 'BatchPosterSet(address,bool)'],
      'rollup.sequencer_set': ['access', 'high', 'SequencerSet(address,bool)'],
      'rollup.batch_poster_manager_set': ['access', 'high', 'BatchPosterManagerSet(address)'],
      'rollup.upgrade_executed': ['upgrade', 'critical', 'UpgradeExecuted(address,uint256,bytes)'],
      'rollup.target_call_executed': ['upgrade', 'high', 'TargetCallExecuted(address,uint256,bytes)'],
      'rollup.wasm_module_root_set': ['upgrade', 'critical', 'WasmModuleRootSet(bytes32)'],
      'rollup.validators_set': ['access', 'critical', 'ValidatorsSet(address[],bool[])'],
      'rollup.validator_whitelist_disabled_set': ['access', 'critical', 'ValidatorWhitelistDisabledSet(bool)'],
      'rollup.fast_confirmer_set': ['access', 'critical', 'AnyTrustFastConfirmerSet(address)'],
      'rollup.confirm_period_set': ['parameters', 'critical', 'ConfirmPeriodBlocksSet(uint64)'],
      'rollup.base_stake_set': ['parameters', 'high', 'BaseStakeSet(uint256)'],
      'rollup.outbox_set': ['parameters', 'critical', 'OutboxSet(address)'],
      'rollup.inbox_set': ['parameters', 'critical', 'InboxSet(address)'],
      'rollup.delayed_inbox_set': ['parameters', 'critical', 'DelayedInboxSet(address,bool)'],
      'rollup.challenge_manager_set': ['upgrade', 'critical', 'ChallengeManagerSet(address)'],
      'rollup.assertion_forced': ['parameters', 'critical', 'AssertionForceCreated(bytes32)', 'AssertionForceConfirmed(bytes32)'],
      'rollup.stakers_force_refunded': ['parameters', 'high', 'StakersForceRefunded(address[])'],
    };
    const seen = new Set<Hex>();
    for (const [key, [category, severity, ...signatures]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(signatures.length);
      for (const ev of entries) {
        expect(ev.category, key).toBe(category);
        expect(ev.severity, key).toBe(severity);
      }
      const topics = entries.map((e) => e.topic0).sort();
      expect(topics, key).toEqual(signatures.map((s) => keccak256(toBytes(s))).sort());
      for (const t of topics) {
        expect(seen.has(t), `${key} ${t}`).toBe(false);
        seen.add(t);
      }
    }
    // 45 new topic0s under 42 keys.
    expect(seen.size).toBe(45);
    expect(Object.keys(want).length).toBe(42);
    // Resumed() stays the batch-1 pause.unpaused dialect (Lido Pausable and PausableUntil share the signature).
    expect(EVENTS_BY_TOPIC0.get(keccak256(toBytes('Resumed()')))?.map((e) => e.key)).toEqual(['pause.unpaused']);
    // Spot checks against well-known selectors: Aragon SetApp and OP SystemConfig ConfigUpdate as seen on Etherscan.
    expect(firstByKey('aragon.app_set').topic0).toBe(keccak256(toBytes('SetApp(bytes32,bytes32,address)')));
    expect(byKey('rollup.config_updated').find((e) => e.abi.inputs.length === 3)?.topic0).toBe('0x1d2b0bda21d56b8bd12d4f94ebacffdfb35f5e226f84b461103bb8beab6353be');
    // Umbrella members keep their own arg shapes (the describers branch on `version`).
    expect(byKey('rollup.config_updated').map((e) => e.abi.inputs.map((i) => i.name).join(',')).sort()).toEqual(['updateType,data', 'version,updateType,data']);
  });

  it('decodes SetApp, SetPermission, ConfigUpdate and ValidatorsSet with lowercased addresses and JSON-safe values', () => {
    const setApp = firstByKey('aragon.app_set');
    const ns = keccak256(toBytes('base'));
    const appId = '0x3ca7c3e38968823ccb4c78ea688df41356f182ae1d159e4ee608d30d68cef320' as Hex; // lido.aragonpm.eth
    const a = decodeWatchedLog(encodeLog(setApp.abi, { namespace: ns, appId, app: ALICE }))!;
    expect(a.event.key).toBe('aragon.app_set');
    expect(a.args).toEqual({ namespace: ns, appId, app: ALICE.toLowerCase() });
    expect(a.initAnchor).toBe(false);

    const perm = firstByKey('aragon.permission_set');
    const role = keccak256(toBytes('PAUSE_ROLE'));
    const p = decodeWatchedLog(encodeLog(perm.abi, { entity: BOB, app: ALICE, role, allowed: true }))!;
    expect(p.args).toEqual({ entity: BOB.toLowerCase(), app: ALICE.toLowerCase(), role, allowed: true });

    const sysCfg = byKey('rollup.config_updated').find((e) => e.abi.inputs.length === 3)!;
    const signerWord = `0x${'0'.repeat(24)}${ALICE.slice(2).toLowerCase()}` as Hex;
    const c = decodeWatchedLog(encodeLog(sysCfg.abi, { version: 0n, updateType: 3, data: signerWord }))!;
    expect(c.event.key).toBe('rollup.config_updated');
    expect(c.args).toEqual({ version: '0', updateType: 3, data: signerWord });
    const superCfg = byKey('rollup.config_updated').find((e) => e.abi.inputs.length === 2)!;
    const g = decodeWatchedLog(encodeLog(superCfg.abi, { updateType: 0, data: '0x' }))!;
    expect(g.args).toEqual({ updateType: 0, data: '0x' });

    const validators = firstByKey('rollup.validators_set');
    const v = decodeWatchedLog(encodeLog(validators.abi, { validators: [ALICE, BOB], enabled: [true, false] }))!;
    expect(v.args).toEqual({ validators: [ALICE.toLowerCase(), BOB.toLowerCase()], enabled: [true, false] });

    const stopped = firstByKey('staking.stopped');
    expect(decodeWatchedLog({ topics: [stopped.topic0], data: '0x' })!.event.severity).toBe('critical');
  });

  // ---- 2026-09-26: Aave V4 (Hub / Spoke / AaveOracle / rate strategy) and OpenZeppelin 5.x AccessManager ----

  it('registers Aave V4 and the OZ AccessManager with the agreed category / severity and byte-exact topic0s', () => {
    // key: [category, severity, canonical signature]. Sources: aave/aave-v4 main @ 40232a0 IHub.sol / IHubBase.sol
    // (structs) / ISpoke.sol / IAaveOracle.sol / IAssetInterestRateStrategy.sol, OZ 5.5.0 IAccessManaged.sol /
    // IAccessManager.sol. Tuples are the inline struct layouts; every topic0 below was matched against live logs of
    // the Ethereum Core Hub / Main Spoke and the Base Equities Hub / MAG7 Spoke on 2026-09-26 (UpdateDynamicReserveConfig
    // shares its layout with AddDynamicReserveConfig, which fired).
    const want: Record<string, [string, string, string]> = {
      'lending.hub_asset_added': ['parameters', 'high', 'AddAsset(uint256,address,uint8)'],
      'lending.hub_asset_config_updated': ['parameters', 'high', 'UpdateAssetConfig(uint256,(address,uint16,address,address))'],
      'lending.hub_spoke_added': ['parameters', 'high', 'AddSpoke(uint256,address)'],
      'lending.hub_spoke_config_updated': ['parameters', 'high', 'UpdateSpokeConfig(uint256,address,(uint40,uint40,uint24,bool,bool))'],
      'lending.hub_rate_data_changed': ['parameters', 'high', 'UpdateInterestRateData(address,uint256,uint256,uint256,uint256,uint256)'],
      'lending.spoke_liquidation_config_updated': ['parameters', 'high', 'UpdateLiquidationConfig((uint128,uint64,uint16))'],
      'lending.spoke_reserve_added': ['parameters', 'high', 'AddReserve(uint256,uint256,address)'],
      'lending.spoke_reserve_config_updated': ['parameters', 'critical', 'UpdateReserveConfig(uint256,(uint24,bool,bool,bool,bool))'],
      'lending.spoke_reserve_price_source_updated': ['parameters', 'critical', 'UpdateReservePriceSource(uint256,address)'],
      'lending.spoke_dynamic_config_added': ['parameters', 'high', 'AddDynamicReserveConfig(uint256,uint32,(uint16,uint32,uint16))'],
      'lending.spoke_dynamic_config_updated': ['parameters', 'high', 'UpdateDynamicReserveConfig(uint256,uint32,(uint16,uint32,uint16))'],
      'lending.spoke_position_manager_updated': ['access', 'high', 'UpdatePositionManager(address,bool)'],
      'oracle.reserve_source_updated': ['parameters', 'critical', 'UpdateReserveSource(uint256,address)'],
      'access.authority_updated': ['access', 'critical', 'AuthorityUpdated(address)'],
      'access.manager_role_granted': ['access', 'high', 'RoleGranted(uint64,address,uint32,uint48,bool)'],
      'access.manager_role_revoked': ['access', 'info', 'RoleRevoked(uint64,address)'],
      'access.manager_role_admin_changed': ['access', 'high', 'RoleAdminChanged(uint64,uint64)'],
      'access.manager_role_guardian_changed': ['access', 'high', 'RoleGuardianChanged(uint64,uint64)'],
      'access.manager_role_grant_delay_changed': ['access', 'high', 'RoleGrantDelayChanged(uint64,uint32,uint48)'],
      'pause.target_closed': ['pause', 'critical', 'TargetClosed(address,bool)'],
      'access.manager_target_function_role_updated': ['access', 'critical', 'TargetFunctionRoleUpdated(address,bytes4,uint64)'],
      'access.manager_target_admin_delay_updated': ['access', 'high', 'TargetAdminDelayUpdated(address,uint32,uint48)'],
      'access.manager_operation_scheduled': ['timelock', 'high', 'OperationScheduled(bytes32,uint32,uint48,address,address,bytes)'],
      'access.manager_operation_executed': ['timelock', 'info', 'OperationExecuted(bytes32,uint32)'],
      'access.manager_operation_canceled': ['timelock', 'info', 'OperationCanceled(bytes32,uint32)'],
      'access.manager_role_label': ['access', 'info', 'RoleLabel(uint64,string)'],
    };
    expect(Object.keys(want)).toHaveLength(26);
    for (const [key, [category, severity, signature]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
    }
    // Byte-exact spot checks against the topic0s counted in the live logs on 2026-09-26.
    expect(firstByKey('lending.hub_spoke_config_updated').topic0).toBe('0x90984699e37aaae5f79c2f33e480f273509662005a8ff82a17b325eb7072454e');
    expect(firstByKey('lending.hub_spoke_added').topic0).toBe('0x47acdb603dbca71028fbd9b37192e17a62e64fa160e2e607eef3853b792ea5ab');
    expect(firstByKey('lending.spoke_reserve_config_updated').topic0).toBe('0xe9495512a0eb05fe0cbdd52286bdeb54cb8e5a8d50e7e17d75f75903a98e2af8');
    expect(firstByKey('lending.spoke_reserve_price_source_updated').topic0).toBe('0x18a45d070f507b6387b78837652d7468e733927acc7f9a13d9cc308675735c08');
    expect(firstByKey('oracle.reserve_source_updated').topic0).toBe('0xb828dda2b9aa56f34e592f8a1c065bf11753e12bed944560d220d26367bb8140');
    expect(firstByKey('access.authority_updated').topic0).toBe('0x2f658b440c35314f52658ea8a740e05b284cdc84dc9ae01e891f21b8933e7cad');
    expect(firstByKey('access.manager_role_granted').topic0).toBe('0xf98448b987f1428e0e230e1f3c6e2ce15b5693eaf31827fbd0b1ec4b424ae7cf');
    expect(firstByKey('access.manager_target_function_role_updated').topic0).toBe('0x9ea6790c7dadfd01c9f8b9762b3682607af2c7e79e05a9f9fdf5580dde949151');
    expect(firstByKey('pause.target_closed').topic0).toBe('0x90d4e7bb7e5d933792b3562e1741306f8be94837e1348dacef9b6f1df56eb138');
    // The uint64 AccessManager RoleGranted / RoleAdminChanged must not collide with the bytes32 AccessControl ones.
    expect(firstByKey('access.manager_role_granted').topic0).not.toBe(firstByKey('access.role_granted').topic0);
    expect(firstByKey('access.manager_role_admin_changed').topic0).not.toBe(firstByKey('access.role_admin_changed').topic0);

    // Struct args decode to a named object (normalizeValue: uint256 / uint64 -> decimal string, uint <= 48 bits
    // -> number, addresses lowercased), so the phrasers can read `config.paused` / `config.drawCap`.
    const reserveCfg = firstByKey('lending.spoke_reserve_config_updated');
    const d = decodeWatchedLog(encodeLog(reserveCfg.abi, { reserveId: 3n, config: { collateralRisk: 500, paused: true, frozen: false, borrowable: true, receiveSharesEnabled: false } }))!;
    expect(d.event.severity).toBe('critical');
    expect(d.args).toEqual({ reserveId: '3', config: { collateralRisk: 500, paused: true, frozen: false, borrowable: true, receiveSharesEnabled: false } });
    const spokeCfg = firstByKey('lending.hub_spoke_config_updated');
    const s = decodeWatchedLog(encodeLog(spokeCfg.abi, { assetId: 1n, spoke: ALICE, config: { addCap: 1000, drawCap: 500, riskPremiumThreshold: 0, active: true, halted: false } }))!;
    expect(s.args).toEqual({ assetId: '1', spoke: ALICE.toLowerCase(), config: { addCap: 1000, drawCap: 500, riskPremiumThreshold: 0, active: true, halted: false } });
    const granted = firstByKey('access.manager_role_granted');
    const g = decodeWatchedLog(encodeLog(granted.abi, { roleId: 200n, account: BOB, delay: 0, since: 1_790_000_000, newMember: true }))!;
    expect(g.args).toEqual({ roleId: '200', account: BOB.toLowerCase(), delay: 0, since: 1_790_000_000, newMember: true });
  });

  // ---- 2026-09-28: Venus core-pool Comptroller (Diamond facets) and ResilientOracle ----

  it('registers the Venus Diamond Comptroller and ResilientOracle events with the agreed category / severity and byte-exact topic0s', () => {
    // key: [category, severity, canonical signature]. Sources: VenusProtocol/venus-protocol develop
    // contracts/Comptroller/Diamond/facets/SetterFacet.sol + MarketFacet.sol + ComptrollerInterface.sol (enum Action),
    // VenusProtocol/oracle develop contracts/ResilientOracle.sol. Contract-typed params are addresses, Action is uint8.
    const want: Record<string, [string, string, string]> = {
      'lending.protocol_paused': ['pause', 'critical', 'ActionProtocolPaused(bool)'],
      'lending.flash_loan_paused': ['pause', 'high', 'FlashLoanPauseChanged(bool,bool)'],
      'lending.liquidation_threshold_set': ['parameters', 'high', 'NewLiquidationThreshold(uint96,address,uint256,uint256)'],
      'lending.borrow_allowed_changed': ['parameters', 'high', 'BorrowAllowedUpdated(uint96,address,bool,bool)'],
      'lending.forced_liquidation_set': ['parameters', 'high', 'IsForcedLiquidationEnabledUpdated(address,bool)'],
      'lending.market_unlisted': ['parameters', 'high', 'MarketUnlisted(address)'],
      'lending.access_control_set': ['access', 'critical', 'NewAccessControl(address,address)'],
      'lending.comptroller_lens_set': ['upgrade', 'critical', 'NewComptrollerLens(address,address)'],
      'lending.treasury_guardian_set': ['access', 'high', 'NewTreasuryGuardian(address,address)'],
      'lending.liquidator_set': ['access', 'high', 'NewLiquidatorContract(address,address)'],
      'lending.deviation_oracle_set': ['parameters', 'critical', 'NewDeviationBoundedOracle(address,address)'],
      'oracle.token_config_set': ['parameters', 'critical', 'TokenConfigAdded(address,address,address,address)'],
      'oracle.role_oracle_set': ['parameters', 'critical', 'OracleSet(address,address,uint256)'],
      'oracle.role_oracle_enabled': ['parameters', 'high', 'OracleEnabled(address,uint256,bool)'],
      'oracle.caching_set': ['parameters', 'info', 'CachedEnabled(address,bool)'],
    };
    expect(Object.keys(want)).toHaveLength(15);
    for (const [key, [category, severity, signature]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
    }
    // The Venus layouts that joined existing keys re-derive from their canonical signatures.
    const venusLayout = (key: string, sig: string) => byKey(key).find((e) => e.topic0 === keccak256(toBytes(sig)));
    expect(venusLayout('lending.action_paused', 'ActionPausedMarket(address,uint8,bool)')?.abi.inputs.map((i) => i.name)).toEqual(['vToken', 'action', 'pauseState']);
    expect(venusLayout('lending.supply_cap_changed', 'NewSupplyCap(address,uint256)')?.abi.inputs.map((i) => i.name)).toEqual(['vToken', 'newSupplyCap']);
    expect(venusLayout('lending.collateral_factor_set', 'NewCollateralFactor(uint96,address,uint256,uint256)')?.abi.inputs[0]?.name).toBe('poolId');
    expect(venusLayout('lending.liquidation_incentive_set', 'NewLiquidationIncentive(uint96,address,uint256,uint256)')?.abi.inputs[1]?.name).toBe('vToken');
    expect(byKey('lending.market_listed').map((e) => e.abi.inputs[0]?.indexed ?? false).sort()).toEqual([false, true]);
    expect(new Set(byKey('lending.market_listed').map((e) => e.topic0)).size).toBe(1);
    // Byte-exact topic0s from the VIP-663 execution receipt on BNB (tx 0x0592453d…a426, block 124462424).
    expect(venusLayout('lending.action_paused', 'ActionPausedMarket(address,uint8,bool)')?.topic0).toBe('0x35007a986bcd36d2f73fc7f1b73762e12eadb4406dd163194950fd3b5a6a827d');
    expect(venusLayout('lending.supply_cap_changed', 'NewSupplyCap(address,uint256)')?.topic0).toBe('0x9e0ad9cee10bdf36b7fbd38910c0bdff0f275ace679b45b922381c2723d676f8');
    expect(venusLayout('lending.collateral_factor_set', 'NewCollateralFactor(uint96,address,uint256,uint256)')?.topic0).toBe('0x0d1a615379dc62cec7bc63b7e313a07ed659918f4ad3720b3af8041b305146f2');
    expect(firstByKey('oracle.token_config_set').topic0).toBe('0xa51ad01e2270c314a7b78f0c60fe66c723f2d06c121d63fcdce776e654878fc1');
    expect(firstByKey('oracle.caching_set').topic0).toBe('0xca250c5374abedcbf71c0e3eda7ff4cf940fa9e6561d8cd31d2bf480a140a93f');
    // Venus events that hash the same as Compound's stay on the Compound keys, not duplicated.
    for (const [sig, key] of [
      ['NewCloseFactor(uint256,uint256)', 'lending.close_factor_set'],
      ['NewPauseGuardian(address,address)', 'lending.pause_guardian_set'],
      ['NewPriceOracle(address,address)', 'lending.price_oracle_set'],
      ['NewBorrowCap(address,uint256)', 'lending.borrow_cap_changed'],
      ['MarketListed(address)', 'lending.market_listed'],
    ] as const) {
      expect(new Set(EVENTS_BY_TOPIC0.get(keccak256(toBytes(sig)))?.map((e) => e.key)), sig).toEqual(new Set([key]));
    }
  });

  it('round-trips ActionPausedMarket and NewSupplyCap and decodes the nine VIP-663 receipt logs', () => {
    const paused = byKey('lending.action_paused').find((e) => e.abi.name === 'ActionPausedMarket')!;
    const p = decodeWatchedLog(encodeLog(paused.abi, { vToken: BOB, action: 7, pauseState: true }))!;
    expect(p.event.key).toBe('lending.action_paused');
    expect(p.event.severity).toBe('high');
    expect(p.args).toEqual({ vToken: BOB.toLowerCase(), action: 7, pauseState: true });
    expect(p.initAnchor).toBe(false);

    const cap = byKey('lending.supply_cap_changed').find((e) => e.abi.name === 'NewSupplyCap')!;
    const c = decodeWatchedLog(encodeLog(cap.abi, { vToken: ALICE, newSupplyCap: 2_100_000n * 10n ** 18n }))!;
    expect(c.event.key).toBe('lending.supply_cap_changed');
    expect(c.args).toEqual({ vToken: ALICE.toLowerCase(), newSupplyCap: '2100000000000000000000000' });

    // Raw logs from eth_getTransactionReceipt(0x0592453d86d68a1b32a37c09a269ac69a9475a3de1edfb1ad3f6853d4706a426) on
    // bsc-dataseed.bnbchain.org (2026-09-28): the nine control logs the registry did not decode before this batch.
    const VTRX = '0xc5d3466aa484b040ee977073fcf337f2c00071c1';
    const VLISUSD = '0x689e0dab47ab16bcae87ec18491692bf621dc6ab';
    const THE = '0xf4c8e32eadec4bfe97e0f595add0f4450a863a11';
    const receiptLogs: { logIndex: number; topics: Hex[]; data: Hex; key: string; args: Record<string, unknown> }[] = [
      {
        logIndex: 133,
        topics: ['0xa51ad01e2270c314a7b78f0c60fe66c723f2d06c121d63fcdce776e654878fc1', '0x000000000000000000000000f4c8e32eadec4bfe97e0f595add0f4450a863a11', '0x0000000000000000000000001b2103441a0a108dad8848d8f5d790e4d402921f', '0x0000000000000000000000009e6928ec418948ceb9f1cd9872fd312b13d841d0'],
        data: '0x0000000000000000000000000000000000000000000000000000000000000000',
        key: 'oracle.token_config_set',
        args: { asset: THE, mainOracle: '0x1b2103441a0a108dad8848d8f5d790e4d402921f', pivotOracle: '0x9e6928ec418948ceb9f1cd9872fd312b13d841d0', fallbackOracle: ZERO },
      },
      {
        logIndex: 134,
        topics: ['0xca250c5374abedcbf71c0e3eda7ff4cf940fa9e6561d8cd31d2bf480a140a93f', '0x000000000000000000000000f4c8e32eadec4bfe97e0f595add0f4450a863a11', '0x0000000000000000000000000000000000000000000000000000000000000000'],
        data: '0x',
        key: 'oracle.caching_set',
        args: { asset: THE, enabled: false },
      },
      {
        logIndex: 136,
        topics: ['0x35007a986bcd36d2f73fc7f1b73762e12eadb4406dd163194950fd3b5a6a827d', '0x000000000000000000000000c5d3466aa484b040ee977073fcf337f2c00071c1', '0x0000000000000000000000000000000000000000000000000000000000000002'],
        data: '0x0000000000000000000000000000000000000000000000000000000000000001',
        key: 'lending.action_paused',
        args: { vToken: VTRX, action: 2, pauseState: true },
      },
      {
        logIndex: 137,
        topics: ['0x35007a986bcd36d2f73fc7f1b73762e12eadb4406dd163194950fd3b5a6a827d', '0x000000000000000000000000c5d3466aa484b040ee977073fcf337f2c00071c1', '0x0000000000000000000000000000000000000000000000000000000000000007'],
        data: '0x0000000000000000000000000000000000000000000000000000000000000001',
        key: 'lending.action_paused',
        args: { vToken: VTRX, action: 7, pauseState: true },
      },
      {
        logIndex: 139,
        topics: ['0x35007a986bcd36d2f73fc7f1b73762e12eadb4406dd163194950fd3b5a6a827d', '0x000000000000000000000000689e0dab47ab16bcae87ec18491692bf621dc6ab', '0x0000000000000000000000000000000000000000000000000000000000000000'],
        data: '0x0000000000000000000000000000000000000000000000000000000000000001',
        key: 'lending.action_paused',
        args: { vToken: VLISUSD, action: 0, pauseState: true },
      },
      {
        logIndex: 140,
        topics: ['0x35007a986bcd36d2f73fc7f1b73762e12eadb4406dd163194950fd3b5a6a827d', '0x000000000000000000000000689e0dab47ab16bcae87ec18491692bf621dc6ab', '0x0000000000000000000000000000000000000000000000000000000000000007'],
        data: '0x0000000000000000000000000000000000000000000000000000000000000001',
        key: 'lending.action_paused',
        args: { vToken: VLISUSD, action: 7, pauseState: true },
      },
      {
        logIndex: 142,
        topics: ['0x9e0ad9cee10bdf36b7fbd38910c0bdff0f275ace679b45b922381c2723d676f8', '0x000000000000000000000000c5d3466aa484b040ee977073fcf337f2c00071c1'],
        data: '0x0000000000000000000000000000000000000000000000000000000000000000',
        key: 'lending.supply_cap_changed',
        args: { vToken: VTRX, newSupplyCap: '0' },
      },
      {
        logIndex: 143,
        topics: ['0x9e0ad9cee10bdf36b7fbd38910c0bdff0f275ace679b45b922381c2723d676f8', '0x000000000000000000000000689e0dab47ab16bcae87ec18491692bf621dc6ab'],
        data: '0x0000000000000000000000000000000000000000000000000000000000000000',
        key: 'lending.supply_cap_changed',
        args: { vToken: VLISUSD, newSupplyCap: '0' },
      },
      {
        logIndex: 148,
        topics: ['0x0d1a615379dc62cec7bc63b7e313a07ed659918f4ad3720b3af8041b305146f2', '0x0000000000000000000000000000000000000000000000000000000000000000', '0x000000000000000000000000689e0dab47ab16bcae87ec18491692bf621dc6ab'],
        data: '0x00000000000000000000000000000000000000000000000006f05b59d3b200000000000000000000000000000000000000000000000000000000000000000000',
        key: 'lending.collateral_factor_set',
        args: { poolId: '0', vToken: VLISUSD, oldCollateralFactorMantissa: '500000000000000000', newCollateralFactorMantissa: '0' },
      },
    ];
    expect(receiptLogs).toHaveLength(9);
    for (const log of receiptLogs) {
      const d = decodeWatchedLog({ topics: log.topics, data: log.data });
      expect(d, `log ${log.logIndex}`).not.toBeNull();
      expect(d!.event.key, `log ${log.logIndex}`).toBe(log.key);
      expect(d!.args, `log ${log.logIndex}`).toEqual(log.args);
      expect(d!.initAnchor, `log ${log.logIndex}`).toBe(false);
    }
  });

  // ---- 2026-09-29: Lido Easy Track (gap scan 27 Sep row 5) ----

  it('registers the Lido Easy Track events with the agreed category / severity and byte-exact topic0s', () => {
    // key: [category, severity, canonical signature]. Sources: lidofinance/easy-track master
    // contracts/EasyTrack.sol, EVMScriptFactoriesRegistry.sol, MotionSettings.sol, EVMScriptExecutor.sol.
    const want: Record<string, [string, string, string]> = {
      'easytrack.factory_added': ['access', 'critical', 'EVMScriptFactoryAdded(address,bytes)'],
      'easytrack.factory_removed': ['access', 'high', 'EVMScriptFactoryRemoved(address)'],
      'easytrack.executor_changed': ['governance', 'critical', 'EVMScriptExecutorChanged(address)'],
      'easytrack.easy_track_changed': ['governance', 'critical', 'EasyTrackChanged(address,address)'],
      'easytrack.motion_created': ['governance', 'info', 'MotionCreated(uint256,address,address,bytes,bytes)'],
      'easytrack.motion_objected': ['governance', 'info', 'MotionObjected(uint256,address,uint256,uint256,uint256)'],
      'easytrack.motion_rejected': ['governance', 'info', 'MotionRejected(uint256)'],
      'easytrack.motion_canceled': ['governance', 'info', 'MotionCanceled(uint256)'],
      'easytrack.motion_enacted': ['governance', 'high', 'MotionEnacted(uint256)'],
      'easytrack.motion_duration_changed': ['parameters', 'high', 'MotionDurationChanged(uint256)'],
      'easytrack.motions_count_limit_changed': ['parameters', 'info', 'MotionsCountLimitChanged(uint256)'],
      'easytrack.objections_threshold_changed': ['parameters', 'high', 'ObjectionsThresholdChanged(uint256)'],
    };
    expect(Object.keys(want)).toHaveLength(12);
    for (const [key, [category, severity, signature]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
      // Every Easy Track topic0 is new to the registry (no collision with an existing key).
      expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), key).toEqual([key]);
    }
    // The source's leading underscores are kept, so describers read a._motionId / a._evmScriptFactory.
    expect(firstByKey('easytrack.motion_created').abi.inputs.map((i) => i.name)).toEqual(['_motionId', '_creator', '_evmScriptFactory', '_evmScriptCallData', '_evmScript']);
    expect(firstByKey('easytrack.factory_added').abi.inputs.map((i) => `${i.name}${i.indexed ? '*' : ''}`)).toEqual(['_evmScriptFactory*', '_permissions']);
  });

  // ---- 2026-10-01: Lido node operators + Polygon checkpoint reward (gap scan 1 Oct rows 2-3) ----

  it('registers the Lido node operator and Polygon checkpoint reward events with byte-exact topic0s', () => {
    // Topic0s checked against live logs: Lido NodeOperatorsRegistry 0x5503…28d5 and Polygon StakingInfo 0xa59C…512B.
    const want: Record<string, [string, string, string, string]> = {
      'staking.operator_active_set': ['access', 'high', 'NodeOperatorActiveSet(uint256,bool)', '0xecdf08e8'],
      'staking.operator_name_set': ['parameters', 'info', 'NodeOperatorNameSet(uint256,string)', '0xcb16868f'],
      'staking.operator_reward_address_set': ['parameters', 'high', 'NodeOperatorRewardAddressSet(uint256,address)', '0x9a522051'],
      'staking.operator_vetted_keys_changed': ['parameters', 'info', 'VettedSigningKeysCountChanged(uint256,uint256)', '0x947f955e'],
      'staking.operator_target_limit_set': ['parameters', 'high', 'TargetValidatorsCountChanged(uint256,uint256,uint256)', '0xf92eb109'],
      // 2026-10-05: the accounting oracle's exited-validator report (live logs of all four Lido modules).
      'staking.operator_exited_keys_changed': ['parameters', 'info', 'ExitedSigningKeysCountChanged(uint256,uint256)', '0x0f679606'],
      'staking.checkpoint_reward_updated': ['parameters', 'high', 'RewardUpdate(uint256,uint256)', '0xf67f33e8'],
    };
    for (const [key, [category, severity, signature, prefix]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
      expect(ev.topic0.startsWith(prefix), key).toBe(true);
      expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), key).toEqual([key]);
    }
    expect(firstByKey('staking.operator_target_limit_set').abi.inputs.map((i) => `${i.name}${i.indexed ? '*' : ''}`)).toEqual([
      'nodeOperatorId*',
      'targetValidatorsCount',
      'targetLimitMode',
    ]);
  });

  // ---- 2026-10-06: Safe v1.5.0 module guard, Sky ALM rate limits ----

  it('decodes the live ChangedModuleGuard and RateLimitDataSet layouts', () => {
    const guard = firstByKey('safe.changed_module_guard');
    expect(guard.topic0.startsWith('0xcd1966d6')).toBe(true);
    expect(guard.severity).toBe('critical');
    // Arbitrum tx 0x7f572caa…5095, one of 5,273 Safes migrated on 5 Oct.
    const g = decodeWatchedLog({ topics: [guard.topic0, '0x0000000000000000000000005ad172db5211d3a69243542496f81b47d7e97cc8'], data: '0x' })!;
    expect(g.event.key).toBe('safe.changed_module_guard');
    expect(g.args).toEqual({ moduleGuard: '0x5ad172db5211d3a69243542496f81b47d7e97cc8' });

    const rl = firstByKey('alm.rate_limit_set');
    expect(rl.topic0).toBe('0x356822943b80f809508a684c67d901d5c13b6a22161bf07d510e50a6cb727028');
    expect(rl.severity).toBe('info');
    const d = decodeWatchedLog(encodeLog(rl.abi, { key: `0x${'89'.repeat(32)}`, maxAmount: 25_000_000_000_000n, slope: 268_363_041n, lastAmount: 1n, lastUpdated: 1_791_190_979n }))!;
    expect(d.args).toEqual({ key: `0x${'89'.repeat(32)}`, maxAmount: '25000000000000', slope: '268363041', lastAmount: '1', lastUpdated: '1791190979' });
  });

  // ---- 2026-10-05: Sky Prime Agent (AdministeredAgent) roles ----

  it('registers the eight AdministeredAgent role events with byte-exact topic0s', () => {
    // Prefixes of the five that have fired, from live logs (Ethereum x9 agents, Arbitrum 0x0745…46C6).
    const want: Record<string, [string, string, string | null]> = {
      'agent.admin_added': ['critical', 'AdminAdded(address,address)', '0xbf3f493c'],
      'agent.admin_removed': ['high', 'AdminRemoved(address,address)', '0xdb9d5d31'],
      'agent.actor_added': ['high', 'ActorAdded(address,address)', '0xd8b8d405'],
      'agent.actor_removed': ['info', 'ActorRemoved(address,address)', '0x113fb10e'],
      'agent.grantor_added': ['high', 'GrantorAdded(address,address)', '0x9d4fdd69'],
      'agent.grantor_removed': ['info', 'GrantorRemoved(address,address)', '0x44318a44'],
      'agent.revoker_added': ['high', 'RevokerAdded(address,address)', '0x2b5f18af'],
      'agent.revoker_removed': ['high', 'RevokerRemoved(address,address)', '0xb6fe3ab1'],
    };
    for (const [key, [severity, signature, prefix]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe('access');
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
      if (prefix) expect(ev.topic0.startsWith(prefix), key).toBe(true);
      expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), key).toEqual([key]);
      expect(ev.abi.inputs.map((i) => `${i.name}${i.indexed ? '*' : ''}`), key).toEqual(['account*', 'caller*']);
    }
    const d = decodeWatchedLog(encodeLog(firstByKey('agent.actor_added').abi, { account: ALICE, caller: BOB }))!;
    expect(d.event.key).toBe('agent.actor_added');
    expect(d.args).toEqual({ account: ALICE.toLowerCase(), caller: BOB.toLowerCase() });
  });

  // ---- 2026-10-05: Sky PAS BeamState (gap scan 3 Oct row 9) ----

  it('registers the Sky PAS BeamState events with byte-exact topic0s and decodes both layouts of the paired keys', () => {
    // Prefixes from live logs: Ethereum BeamState 0x1A18…9E02 and Arbitrum BeamState 0x11CF…EEDa (the Del* / Unset* /
    // Stop / Start / *InitRateLimits ones have not fired yet and are checked against the verified source only).
    const want: Record<string, [string, string, Array<[string, string]>]> = {
      'beam.user_role_set': ['access', 'high', [['SetUserRole(address,uint8,bool)', '0x3cddaa24']]],
      'beam.role_action_set': ['access', 'high', [['SetRoleAction(uint8,bytes4,bool)', '0xb4e04dc5']]],
      'beam.cbeam_added': ['access', 'high', [['AddCBeam(address)', '0xb7fde01a']]],
      'beam.cbeam_removed': ['access', 'info', [['DelCBeam(address)', '0x26df186d']]],
      'beam.cbeam_assigned': ['access', 'high', [['SetCBeamForController(address,address)', '0xbd2fef67'], ['SetCBeamForRateLimits(address,address)', '0x9d6e9c59']]],
      'beam.cbeam_unassigned': ['access', 'info', [['UnsetCBeamForController(address,address)', '0x24cb0a8d'], ['UnsetCBeamForRateLimits(address,address)', '0x3bbb5a78']]],
      'beam.target_added': ['parameters', 'info', [['AddController(address)', '0xc187ac49'], ['AddRateLimits(address)', '0x2c4a5291']]],
      'beam.target_removed': ['parameters', 'info', [['DelController(address)', '0x29f603f8'], ['DelRateLimits(address)', '0x257960f7']]],
      'beam.hop_set': ['parameters', 'high', [['SetHop(address,uint256)', '0x8aae9c6d']]],
      'beam.max_change_set': ['parameters', 'high', [['SetMaxChange(address,uint256)', '0x4f5736b8']]],
      'beam.stopped': ['pause', 'high', [['Stop()', '0xbedf0f4a']]],
      'beam.started': ['pause', 'info', [['Start()', '0x1b55ba3a']]],
      'beam.init_config_added': ['parameters', 'info', [['AddInitRateLimits(bytes32,address,uint256,uint256)', '0x2f28a700'], ['AddInitControllerActions(bytes32,address)', '0xe0973066']]],
      'beam.init_config_removed': ['parameters', 'info', [['DelInitRateLimits(bytes32,address)', '0xc87982b5'], ['DelInitControllerActions(bytes32,address)', '0x04831633']]],
    };
    for (const [key, [category, severity, signatures]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(signatures.length);
      signatures.forEach(([signature, prefix], i) => {
        const ev = entries[i]!;
        expect(ev.category, key).toBe(category);
        expect(ev.severity, key).toBe(severity);
        expect(ev.topic0, signature).toBe(keccak256(toBytes(signature)));
        expect(ev.topic0.startsWith(prefix), signature).toBe(true);
        expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), signature).toEqual([key]);
      });
    }

    // The describers branch on which of `controller` / `rateLimits_` is present.
    const [forController, forRateLimits] = byKey('beam.cbeam_assigned');
    // 2026-10-07: beam.* decodes only for the BeamState contracts (scope.ts).
    const BEAM_STATE_ETH = '0x1A1879E66547F90bfF87D45A5b0335950E019E02';
    const from = <T extends object>(log: T) => ({ ...log, address: BEAM_STATE_ETH, chainId: 1 });
    const c = decodeWatchedLog(from(encodeLog(forController!.abi, { controller: ALICE, cBeam: BOB })))!;
    expect(c.event.key).toBe('beam.cbeam_assigned');
    expect(c.args).toEqual({ controller: ALICE.toLowerCase(), cBeam: BOB.toLowerCase() });
    const r = decodeWatchedLog(from(encodeLog(forRateLimits!.abi, { rateLimits_: ALICE, cBeam: BOB })))!;
    expect(r.args).toEqual({ rateLimits_: ALICE.toLowerCase(), cBeam: BOB.toLowerCase() });

    const role = decodeWatchedLog(from(encodeLog(firstByKey('beam.user_role_set').abi, { who: ALICE, role: 2, enabled: true })))!;
    expect(role.args).toEqual({ who: ALICE.toLowerCase(), role: 2, enabled: true });
    const action = decodeWatchedLog(from(encodeLog(firstByKey('beam.role_action_set').abi, { role: 1, sig: '0xf419993b', enabled: true })))!;
    expect(action.args).toEqual({ role: 1, sig: '0xf419993b', enabled: true });
    const hop = decodeWatchedLog(from(encodeLog(firstByKey('beam.hop_set').abi, { rateLimits_: '0x0000000000000000000000000000000000000000', value: 57600n })))!;
    expect(hop.args).toEqual({ rateLimits_: '0x0000000000000000000000000000000000000000', value: '57600' });
  });

  /**
   * 2026-10-07: event 12720040. A BNB token (0x33e7…66af, "Domino Effect Coin") emits a zero-argument `Start()` in a
   * swap; it was stored as `beam.started` and its page read "BeamState started again". A `Stop()` from any contract
   * would have been a `high` "BeamState stopped". Same lesson as OwnerUpdated: a signature is not a meaning.
   */
  /**
   * 2026-10-08: Curve ownership vote 1499 executed on 6 Oct (tx 0x08dc49f3…ead3) and left no row: neither call it
   * made logs anything, and the Voting app's own events were not in the registry. Layouts pinned to live logs:
   * Lido vote 205 (StartVote, 3 arguments), Curve votes 1501 and 102 (7 arguments), Curve vote 1499 (ExecuteVote).
   */
  it('decodes Aragon and Curve votes as governor proposals, and only for the listed Voting apps', () => {
    const LIDO_VOTING = '0x2e59A20f205bB85a89C53f1936454680651E618e';
    const CURVE_OWNERSHIP = '0xE478de485ad2fe566d49342Cbd03E49ed7DB3356';
    const exec = byKey('governor.proposal_executed').find((e) => e.abi.name === 'ExecuteVote')!;
    const [lidoStart, curveStart] = byKey('governor.proposal_created').filter((e) => e.abi.name === 'StartVote');
    expect(exec.topic0).toBe(keccak256(toBytes('ExecuteVote(uint256)')));
    expect(exec.topic0.startsWith('0xbf8e2b10')).toBe(true);
    expect(lidoStart!.topic0).toBe(keccak256(toBytes('StartVote(uint256,address,string)')));
    expect(curveStart!.topic0).toBe(keccak256(toBytes('StartVote(uint256,address,string,uint256,uint256,uint256,uint256)')));

    const executed = decodeWatchedLog({ ...encodeLog(exec.abi, { proposalId: 1499n }), address: CURVE_OWNERSHIP, chainId: 1 })!;
    expect(executed.event.key).toBe('governor.proposal_executed');
    expect(executed.args).toEqual({ proposalId: '1499' });
    const lido = decodeWatchedLog({ ...encodeLog(lidoStart!.abi, { proposalId: 206n, proposer: ALICE, description: 'Omnibus vote' }), address: LIDO_VOTING, chainId: 1 })!;
    expect(lido.event.key).toBe('governor.proposal_created');
    expect(lido.args).toEqual({ proposalId: '206', proposer: ALICE.toLowerCase(), description: 'Omnibus vote' });
    const curve = decodeWatchedLog({
      ...encodeLog(curveStart!.abi, { proposalId: 1501n, proposer: BOB, description: 'ipfs:Qm', minBalance: 1n, minTime: 2n, totalSupply: 3n, creatorVotingPower: 4n }),
      address: CURVE_OWNERSHIP,
      chainId: 1,
    })!;
    expect(curve.args).toMatchObject({ proposalId: '1501', proposer: BOB.toLowerCase(), creatorVotingPower: '4' });

    // Any other emitter, another chain, or no emitter at all: nothing.
    const raw = encodeLog(exec.abi, { proposalId: 7n });
    expect(decodeWatchedLog({ ...raw, address: ALICE, chainId: 1 })).toBeNull();
    expect(decodeWatchedLog({ ...raw, address: LIDO_VOTING, chainId: 56 })).toBeNull();
    expect(decodeWatchedLog(raw)).toBeNull();
    // The Governor layouts of the same keys stay open to every emitter.
    const oz = byKey('governor.proposal_executed').find((e) => e.abi.name === 'ProposalExecuted' && !e.abi.inputs[0]?.indexed)!;
    expect(decodeWatchedLog({ ...encodeLog(oz.abi, { proposalId: 611n }), address: ALICE, chainId: 10 })?.event.key).toBe('governor.proposal_executed');
    expect(decodeWatchedLog(encodeLog(oz.abi, { proposalId: 611n }))?.event.key).toBe('governor.proposal_executed');
    expect(emitterScopeOf('governor.proposal_executed')).toBeNull();
    expect(emitterScopeOf('governor.proposal_executed', exec.topic0)).not.toBeNull();
  });

  /**
   * 2026-10-09: on 8 Oct 17:28:23 UTC the Across HubPool owner (a 3-of-5 Safe) relayed
   * executeExternalCall(updateHeliosProgramVkey(0x00967736…5f1b)) to nine chains in one transaction, and the BNB
   * light client changed its key at 18:06:30. We had no row. Selectors and layouts below are the live ones.
   */
  it('decodes the Across admin relay and the light client key change, for the seeded contracts only', () => {
    const HUB = '0xc186fA914353c44b2E33eBE05f21846F1048bEda';
    const HELIOS_BNB = '0x19256DCEa4B63c56B3EFc8708cd62F595B2d1922';
    const relay = firstByKey('across.spoke_admin_call');
    const vkey = firstByKey('across.helios_vkey_updated');
    expect([relay.category, relay.severity, vkey.category, vkey.severity]).toEqual(['governance', 'high', 'upgrade', 'critical']);
    expect(relay.topic0).toBe(keccak256(toBytes('SpokePoolAdminFunctionTriggered(uint256,bytes)')));
    expect(vkey.topic0).toBe(keccak256(toBytes('HeliosProgramVkeyUpdated(bytes32,bytes32)')));
    expect(vkey.topic0.startsWith('0x5cf3ae67')).toBe(true);

    // The message relayed on 8 Oct: executeExternalCall(abi.encode(lightClient, updateHeliosProgramVkey(newKey))).
    const NEW = '0x009677367b726fbff9493b3cb72e5d6d218cf4e453f92b7ca1bfce64fe005f1b';
    const OLD = '0x0052e51b66660cd62ad4a2b38fe53f4c5a0dbfa4876a2ebc58bb1c0e4945af03';
    const inner = `0x397f3dd4${NEW.slice(2)}` as Hex;
    const payload = encodeAbiParameters([{ type: 'address' }, { type: 'bytes' }], [HELIOS_BNB, inner]);
    const message = `0x7659f9e0${encodeAbiParameters([{ type: 'bytes' }], [payload]).slice(2)}` as Hex;
    expect(ACROSS_ADMIN_SELECTOR_NAMES['0x7659f9e0']).toBe('executeExternalCall');
    expect(ACROSS_ADMIN_SELECTOR_NAMES['0x397f3dd4']).toBe('updateHeliosProgramVkey');
    expect(acrossAdminCallName(message)).toBe('executeExternalCall → updateHeliosProgramVkey');
    expect(acrossAdminCallName('0x3659cfe6' + '00'.repeat(32))).toBe('upgradeTo');
    expect(acrossAdminCallName('0x12345678')).toBe('selector 0x12345678');
    expect(acrossAdminCallName('0x7659f9e0deadbeef')).toBe('executeExternalCall');
    expect(acrossAdminCallName(undefined)).toBe('an admin function');

    const log = encodeLog(relay.abi, { chainId: 56n, message });
    expect(log.topics.length).toBe(2);
    const decoded = decodeWatchedLog({ ...log, address: HUB, chainId: 1 })!;
    expect(decoded.event.key).toBe('across.spoke_admin_call');
    expect(decoded.args).toEqual({ chainId: '56', message });
    const v = decodeWatchedLog({ ...encodeLog(vkey.abi, { oldHeliosProgramVkey: OLD, newHeliosProgramVkey: NEW }), address: HELIOS_BNB, chainId: 56 })!;
    expect(v.args).toEqual({ oldHeliosProgramVkey: OLD, newHeliosProgramVkey: NEW });
    // Another emitter, or the right emitter on the wrong chain: nothing.
    expect(decodeWatchedLog({ ...log, address: ALICE, chainId: 1 })).toBeNull();
    expect(decodeWatchedLog({ ...log, address: HUB, chainId: 56 })).toBeNull();
    expect(decodeWatchedLog(log)).toBeNull();
  });

  it('decodes the BeamState family only for the BeamState contracts', () => {
    const start = { topics: [firstByKey('beam.started').topic0], data: '0x' as Hex };
    const stop = { topics: [firstByKey('beam.stopped').topic0], data: '0x' as Hex };
    const TOKEN_BNB = BOB; // stands in for the token
    // The token on BNB, a stranger on Ethereum, the Ethereum BeamState address on another chain, and no emitter at all.
    expect(decodeWatchedLog({ ...start, address: TOKEN_BNB, chainId: 56 })).toBeNull();
    expect(decodeWatchedLog({ ...stop, address: ALICE, chainId: 1 })).toBeNull();
    expect(decodeWatchedLog({ ...stop, address: '0x1A1879E66547F90bfF87D45A5b0335950E019E02', chainId: 56 })).toBeNull();
    expect(decodeWatchedLog(stop)).toBeNull();
    // The two seeded BeamStates, in any letter case.
    expect(decodeWatchedLog({ ...stop, address: '0x1A1879E66547F90bfF87D45A5b0335950E019E02', chainId: 1 })?.event.key).toBe('beam.stopped');
    expect(decodeWatchedLog({ ...start, address: '0x11cfefea67b18de9046a6250555d438854ffeeda', chainId: 42161 })?.event.key).toBe('beam.started');

    // Every beam.*, across.*, chief.*, dspause.*, starguard.*, zksync.* and executor.* key is under a prefix scope and nothing else is.
    for (const e of EVENTS) expect(emitterScopeOf(e.key) !== null, e.key).toBe(['beam.', 'across.', 'chief.', 'dspause.', 'starguard.', 'zksync.', 'executor.', 'lighter.', 'ssv.', 'moonwell.', 'safenet.', 'llamalend.', 'curve.', 'starkware.', 'dualgov.', 'adi.', 'swell.', 'venus.vault.', 'venus.frv.', 'puh.', 'upgradetimer.'].some((p) => e.key.startsWith(p)));
    expect(emitterInScope('proxy.upgraded', undefined, undefined)).toBe(true);
    for (const scope of EMITTER_SCOPES) for (const list of Object.values(scope.emitters)) for (const a of list) expect(a, a).toMatch(/^0x[0-9a-f]{40}$/);
    // An ordinary key is untouched by the emitter: pause.paused still decodes from anywhere.
    expect(decodeWatchedLog({ topics: [firstByKey('pause.paused').topic0], data: `0x${'0'.repeat(24)}${ALICE.slice(2)}` as Hex, address: ALICE, chainId: 56 })?.event.key).toBe('pause.paused');
  });

  // 2026-10-10: the Sky executive spell 0x4bdD…297A became the hat on 9 Oct 19:02:11 UTC and was scheduled in
  // the pause 36 seconds later; neither step was recorded. Shapes from the two live logs (tx 0x70c5b584…ff66,
  // tx 0x83e45403…6a61): Lift has 2 topics and no data; the pause's record is an anonymous DSNote with
  // topics [selector padded, caller, usr, tag] and data = abi.encode(wad, msg.data).
  describe('Sky governance: the chief hat and the DSPause notes', () => {
    const CHIEF = '0x929d9A1435662357F54AdcF64DcEE4d6b867a6f9';
    const PAUSE = '0xbE286431454714F511008713973d3B053A2d38f3';
    const SPELL = '0x4bdD1Cc8540E4c43ee210a6ff0EE96ad0Bba297A';
    const ACTION = '0x4877f950f187a62f7d36d290fb5f8e91cceee965';
    const TAG = '0x77f21abfb7496bceaf2a893da119c1fd0bf206159d54ed4cf81b59a6a45be6a1' as Hex;
    const ETA = 1791745367n; // 2026-10-11 19:02:47 UTC
    const word = (a: string) => `0x${'0'.repeat(24)}${a.slice(2).toLowerCase()}` as Hex;
    const note = (fn: 'plot' | 'exec' | 'drop') => {
      const abi = parseAbi([`function ${fn}(address usr, bytes32 tag, bytes fax, uint256 eta)`]);
      const calldata = encodeFunctionData({ abi, functionName: fn, args: [ACTION, TAG, '0x61461954', ETA] } as never);
      return {
        topics: [`${toFunctionSelector(abi[0])}${'0'.repeat(56)}` as Hex, word(SPELL), word(ACTION), TAG],
        data: encodeAbiParameters([{ type: 'uint256' }, { type: 'bytes' }], [0n, calldata]),
      };
    };

    it('Lift on the chief is chief.hat_lifted with the new hat; the same log from anywhere else is nothing', () => {
      const lift = { topics: ['0x2b07094bdf192088dc9d18c2c3a2b11b7f1df5d6f3460343964c059221e3f048' as Hex, word(SPELL)], data: '0x' as Hex };
      const d = decodeWatchedLog({ ...lift, address: CHIEF, chainId: 1 })!;
      expect(d.event).toMatchObject({ key: 'chief.hat_lifted', severity: 'info', category: 'governance' });
      expect(d.args).toEqual({ hat: SPELL.toLowerCase() });
      expect(decodeWatchedLog({ ...lift, address: ALICE, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ ...lift, address: CHIEF, chainId: 56 })).toBeNull();
      expect(decodeWatchedLog(lift)).toBeNull();
    });

    it('a plot note on the pause is dspause.plot with the spell, its action and the ETA', () => {
      const log = note('plot');
      // The live log starts the same way: wad 0, offset 0x40, 196 bytes of calldata, the plot selector.
      expect(log.topics[0]).toBe('0x46d2fbbb00000000000000000000000000000000000000000000000000000000');
      expect(log.data.slice(0, 2 + 64 * 3 + 8)).toBe(`0x${'0'.repeat(64)}${'0'.repeat(62)}40${'0'.repeat(62)}c446d2fbbb`);
      const d = decodeWatchedLog({ ...log, address: PAUSE, chainId: 1 })!;
      expect(d.event).toMatchObject({ key: 'dspause.plot', severity: 'high', category: 'timelock' });
      expect(d.args).toEqual({ caller: SPELL.toLowerCase(), usr: ACTION, tag: TAG, fax: '4 bytes', eta: ETA.toString(), value: '0' });
      expect(d.initAnchor).toBe(false);
    });

    it('exec and drop decode the same way under their own keys', () => {
      expect(decodeWatchedLog({ ...note('exec'), address: PAUSE, chainId: 1 })?.event).toMatchObject({ key: 'dspause.exec', severity: 'info' });
      expect(decodeWatchedLog({ ...note('drop'), address: PAUSE, chainId: 1 })?.event).toMatchObject({ key: 'dspause.drop', severity: 'high' });
    });

    // 2026-10-11: the StarGuard between the core spell and a star's SubProxy. Live Spark logs of 28 Sep: Plot in
    // block 26,076,917 (payload 0xde40…3e6b, tag and deadline in data), Exec in block 26,076,924 (no data).
    it('Plot / Exec / Drop decode for the three StarGuards only', () => {
      const SPARK_GUARD = '0x6605aa120fe8b656482903E7757BaBF56947E45E';
      const PAYLOAD = '0xde40689816da168b0a56f8f22cbd7ffcfa403e6b';
      const plot = {
        topics: ['0x0f870ae93c797c0a219447673e1027ae91aaa67bc1ad8f3951235edfc925f5be' as Hex, word(PAYLOAD)],
        data: '0xf5148b6a9fccbde7f225f4f098c28a112c065205a6bc321418154d41aa384bda000000000000000000000000000000000000000000000000000000006ac3c53b' as Hex,
      };
      const d = decodeWatchedLog({ ...plot, address: SPARK_GUARD, chainId: 1 })!;
      expect(d.event).toMatchObject({ key: 'starguard.plot', severity: 'high', category: 'timelock' });
      expect(d.args).toEqual({ addr: PAYLOAD, tag: '0xf5148b6a9fccbde7f225f4f098c28a112c065205a6bc321418154d41aa384bda', deadline: String(0x6ac3c53b) });
      const exec = { topics: ['0xd074dc2801f2a4136a42e9fae80ca2c91228872a7a4996e6b47e10879559c0bf' as Hex, word(PAYLOAD)], data: '0x' as Hex };
      expect(decodeWatchedLog({ ...exec, address: SPARK_GUARD, chainId: 1 })?.event).toMatchObject({ key: 'starguard.exec', severity: 'info' });
      const drop = { topics: ['0xdbc628f334a9c7bf46419d864ca89e17415703fa12263f2284d94cc9b75b659e' as Hex, word(PAYLOAD)], data: '0x' as Hex };
      expect(decodeWatchedLog({ ...drop, address: '0xfc51CAa049E8894bEcFfB68c61095C3F3Ec8a880', chainId: 1 })?.event).toMatchObject({ key: 'starguard.drop', severity: 'high' });
      // Any other contract that happens to emit Exec(address) or Plot(...) is nothing.
      expect(decodeWatchedLog({ ...exec, address: ALICE, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ ...plot, address: SPARK_GUARD, chainId: 8453 })).toBeNull();
      expect(decodeWatchedLog(plot)).toBeNull();
    });

    // 2026-10-12: ZKsync ValidatorTimelock. Live log of 7 Oct 16:49:59 UTC, tx 0x91c65b4e…3c97: the Era chain
    // (diamond proxy 0x3240…0324) went to 86,400 seconds.
    it('NewChainExecutionDelay / NewExecutionDelay decode for the two seeded ValidatorTimelocks only', () => {
      const VT = '0x2e5110cF18678Ec99818bFAa849B8C881744b776';
      const ERA = '0x32400084c286cf3e17e7b677ea9583e60a000324';
      const chainDelay = {
        topics: ['0xf2e68734e4a7db2d07d7ee2b5f5fb4f02c3aa5da6c0b5d0a3ed60e9e9d9b3d36' as Hex, word(ERA)],
        data: '0x0000000000000000000000000000000000000000000000000000000000015180' as Hex,
      };
      chainDelay.topics[0] = firstByKey('zksync.chain_execution_delay_set').topic0 as Hex;
      expect(chainDelay.topics[0].startsWith('0xf2e68734e4a7db2d')).toBe(true);
      const d = decodeWatchedLog({ ...chainDelay, address: VT, chainId: 1 })!;
      expect(d.event).toMatchObject({ key: 'zksync.chain_execution_delay_set', severity: 'high', category: 'timelock' });
      expect(d.args).toEqual({ _chainAddress: ERA, _newExecutionDelay: '86400' });
      const def = { topics: [firstByKey('zksync.execution_delay_set').topic0 as Hex], data: '0x0000000000000000000000000000000000000000000000000000000000002a30' as Hex };
      expect(def.topics[0]!.startsWith('0xd32d6d626bb9c707')).toBe(true);
      expect(decodeWatchedLog({ ...def, address: '0x8c0Bfc04AdA21fd496c55B8C50331f904306F564', chainId: 1 })?.args).toEqual({ _newExecutionDelay: '10800' });
      // The same names from any other contract, or on another chain, are nothing.
      expect(decodeWatchedLog({ ...chainDelay, address: ALICE, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ ...def, address: VT, chainId: 324 })).toBeNull();
      expect(decodeWatchedLog(def)).toBeNull();
    });

    // 2026-10-13: the Spark Executor on Arbitrum. The two live logs of set 8 on 12 Oct, topics and data as the node
    // returns them: ActionsSetQueued in tx 0x35eaa1da…52b5 (block 514,136,470, 14:15:06 UTC) and ActionsSetExecuted
    // in tx 0x19f7159d…aeba (block 514,136,494, log 27).
    it('ActionsSetQueued / Executed / Canceled decode for the seeded Spark Executor only', () => {
      const EXECUTOR = '0x65d946e533748A998B1f0E430803e39A6388f7a1';
      const SET_8 = '0x0000000000000000000000000000000000000000000000000000000000000008' as Hex;
      const queued = {
        topics: ['0x0325966a4aa089b42f4766ec96f599405102bb309e065f24874aff59082dbc8b' as Hex, SET_8],
        data: '0x00000000000000000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000014000000000000000000000000000000000000000000000000000000000000001c00000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000006acceb6a0000000000000000000000000000000000000000000000000000000000000001000000000000000000000000b037c43b433964a2017cd689f535beb6b053147300000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000009657865637574652829000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001' as Hex,
      };
      expect(firstByKey('executor.actions_queued').topic0).toBe(queued.topics[0]);
      const q = decodeWatchedLog({ ...queued, address: EXECUTOR, chainId: 42161 })!;
      expect(q.event).toMatchObject({ key: 'executor.actions_queued', severity: 'high', category: 'timelock' });
      expect(q.args).toEqual({
        id: '8',
        targets: ['0xb037c43b433964a2017cd689f535beb6b0531473'],
        values: ['0'],
        signatures: ['execute()'],
        calldatas: ['0x'],
        withDelegatecalls: [true],
        executionTime: '1791814506', // 2026-10-12 14:15:06 UTC: the block's own time, delay() is 0
      });
      expect(q.initAnchor).toBe(false);

      const executed = {
        topics: ['0xf5efc4bb09a12b6c9561a7e7ab02938a72a4351316b473d574fdaaa89c43eb9a' as Hex, SET_8, '0x0000000000000000000000000009152c4da5b0a03d0c2de2cffd352df10ce108' as Hex],
        data: '0x0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000' as Hex,
      };
      const x = decodeWatchedLog({ ...executed, address: EXECUTOR, chainId: 42161 })!;
      expect(x.event).toMatchObject({ key: 'executor.actions_executed', severity: 'info', category: 'timelock' });
      expect(x.args).toEqual({ id: '8', initiatorExecution: '0x0009152c4da5b0a03d0c2de2cffd352df10ce108', returnedData: ['0x'] });

      // Never emitted by this contract so far: the layout is the verified source's (one indexed id, no data).
      const canceled = { topics: [firstByKey('executor.actions_canceled').topic0 as Hex, SET_8], data: '0x' as Hex };
      expect(canceled.topics[0]).toBe('0x0743c673685efcbf3db8591d9e1d98336bc844fe4f4599e6f7efb6d71c025634');
      const c = decodeWatchedLog({ ...canceled, address: EXECUTOR.toLowerCase(), chainId: 42161 })!;
      expect(c.event).toMatchObject({ key: 'executor.actions_canceled', severity: 'high', category: 'timelock' });
      expect(c.args).toEqual({ id: '8' });

      // The same events from Aave's own bridge executor on Arbitrum, from the Executor's address on another chain,
      // or from nowhere, are nothing: only a deployment whose source and logs were read is listed.
      expect(decodeWatchedLog({ ...queued, address: '0x7d9103572bE58FfE99dc390E8246f02dcAe6f611', chainId: 42161 })).toBeNull();
      expect(decodeWatchedLog({ ...executed, address: ALICE, chainId: 42161 })).toBeNull();
      expect(decodeWatchedLog({ ...executed, address: EXECUTOR, chainId: 8453 })).toBeNull();
      expect(decodeWatchedLog({ ...canceled, address: EXECUTOR, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog(queued)).toBeNull();
      expect(emitterInScope('executor.actions_executed', 42161, EXECUTOR)).toBe(true);
      expect(emitterInScope('executor.actions_executed', 42161, ALICE)).toBe(false);
    });

    // 2026-10-16: the Lighter UpgradeGatekeeper. The four transactions of the verifier upgrade of 11 Oct, topics and
    // data as the node returns them: NoticePeriodStart in tx 0xcd70c01f…2e7b (block 26,169,461, 13:19:11 UTC, log
    // 512), NoticePeriodChange(0) in tx 0x5990e9cb…6fda (26,169,535, 13:33:59, log 547, sent through the security
    // council Safe), and PreparationStart / NoticePeriodChange(1814400) / UpgradeComplete in tx 0x4d19276f…b624
    // (26,169,600, 13:46:59, logs 437-439). NewUpgradable and UpgradeCancel are from January 2025 (deployment tx
    // 0x22849619…34b9 log 28; tx 0x54a631ec…72f5 log 164).
    it('the six UpgradeGatekeeper events decode for the seeded Lighter gatekeeper only', () => {
      const GK = '0x94da8A995D0D82Ef0fE7E509C6D76c22603B6f67';
      const VERIFIER_IMPL = '0xe586511973e02b5a3bb9e4290adc4f406aa8f463';
      const V74 = '0x000000000000000000000000000000000000000000000000000000000000004a' as Hex;
      const V75 = '0x000000000000000000000000000000000000000000000000000000000000004b' as Hex;
      const targetsWord = `0000000000000000000000000000000000000000000000000000000000000003${'0'.repeat(64)}000000000000000000000000e586511973e02b5a3bb9e4290adc4f406aa8f463${'0'.repeat(64)}`;
      const start = {
        topics: ['0xabce748366d7d01473824f1bee75dc176759f56b88f00253e4a10d7528ca806f' as Hex, V74],
        data: `0x${'0'.repeat(62)}40${'0'.repeat(64)}${targetsWord}` as Hex,
      };
      const cut = { topics: ['0xf2b18f8abbd8a0d0c1fb8245146eedf5304887b12f6395b548ca238e054a1483' as Hex], data: `0x${'0'.repeat(64)}` as Hex };
      const prep = { topics: ['0xd2b7d4a4a2b38481e36a9b8198af8b427261011fd199b7a1b7cb8f437aa25acd' as Hex, V74], data: '0x' as Hex };
      const reset = { topics: cut.topics, data: '0x00000000000000000000000000000000000000000000000000000000001baf80' as Hex };
      const done = {
        topics: ['0x48bc8be43b04d57da4f0d65c05db98278a94d9e90b7348d5d2705cc78c9a9d2e' as Hex, V75],
        data: `0x${'0'.repeat(62)}20${targetsWord}` as Hex,
      };
      const added = {
        topics: ['0xecfd8b4d8bfc0590001d923f6db32faaad4c3d96097734fe5950f43980dabfc4' as Hex, `0x${'0'.repeat(64)}` as Hex, '0x000000000000000000000000ac3ce44b6ff4e402858c99d5699ff63131572baa' as Hex],
        data: '0x' as Hex,
      };
      const cancel = { topics: ['0x55cd34119fd31f1a8cc60aad1098023b450274eef2294e3e1b6dd452d58ce6fd' as Hex, `0x${'0'.repeat(63)}1` as Hex], data: '0x' as Hex };
      expect(firstByKey('lighter.upgrade_started').topic0).toBe(start.topics[0]);
      expect(firstByKey('lighter.notice_period_changed').topic0).toBe(cut.topics[0]);
      expect(firstByKey('lighter.upgrade_preparation_started').topic0).toBe(prep.topics[0]);
      expect(firstByKey('lighter.upgrade_completed').topic0).toBe(done.topics[0]);
      expect(firstByKey('lighter.upgradeable_added').topic0).toBe(added.topics[0]);
      expect(firstByKey('lighter.upgrade_canceled').topic0).toBe(cancel.topics[0]);

      const at = (log: { topics: Hex[]; data: Hex }) => decodeWatchedLog({ ...log, address: GK, chainId: 1 })!;
      const s = at(start);
      expect(s.event).toMatchObject({ key: 'lighter.upgrade_started', severity: 'high', category: 'upgrade' });
      // `noticePeriod` is getNoticePeriod(), a pure 0 in the source: it is not the wait.
      expect(s.args).toEqual({ versionId: '74', newTargets: [ZERO, VERIFIER_IMPL, ZERO], noticePeriod: '0' });
      expect(s.severity).toBe('high');
      // The council's cut is high; the reset to 3 weeks that every finish and cancel emits is info.
      expect(at(cut)).toMatchObject({ event: { key: 'lighter.notice_period_changed' }, args: { newNoticePeriod: '0' }, severity: 'high' });
      expect(at(reset)).toMatchObject({ args: { newNoticePeriod: '1814400' }, severity: 'info' });
      expect(at(prep)).toMatchObject({ event: { key: 'lighter.upgrade_preparation_started', category: 'upgrade' }, args: { versionId: '74' }, severity: 'info' });
      const d = at(done);
      expect(d.event).toMatchObject({ key: 'lighter.upgrade_completed', severity: 'critical', category: 'upgrade' });
      expect(d.args).toEqual({ versionId: '75', newTargets: [ZERO, VERIFIER_IMPL, ZERO] });
      expect(d.severity).toBe('critical');
      expect(lighterUpgradedTargets(d.args.newTargets)).toEqual([{ index: 1, name: 'Verifier', target: VERIFIER_IMPL }]);
      expect(at(added)).toMatchObject({ event: { key: 'lighter.upgradeable_added' }, args: { versionId: '0', upgradeable: '0xac3ce44b6ff4e402858c99d5699ff63131572baa' }, severity: 'high' });
      expect(at(cancel)).toMatchObject({ event: { key: 'lighter.upgrade_canceled' }, args: { versionId: '1' }, severity: 'high' });

      // zkSync Lite's gatekeeper (and any fork) emits the same topics: only the seeded one counts, on Ethereum only.
      expect(decodeWatchedLog({ ...done, address: '0x38A43F4330f24fe920F943409709fc9A6084C939', chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ ...cut, address: GK, chainId: 8453 })).toBeNull();
      expect(decodeWatchedLog(start)).toBeNull();
    });

    it('lighterUpgradedTargets names the managed proxies and skips zero targets and junk', () => {
      const A = '0x1111111111111111111111111111111111111111';
      expect(lighterUpgradedTargets([A, ZERO, A, A])).toEqual([
        { index: 0, name: 'Governance', target: A },
        { index: 2, name: 'ZkLighter rollup contract', target: A },
        { index: 3, name: 'managed contract #3', target: A },
      ]);
      expect(lighterUpgradedTargets(undefined)).toEqual([]);
      expect(lighterUpgradedTargets(['0x12', 7, null])).toEqual([]);
    });

    // 2026-10-16: SSV Network. The live log of 11 Oct 11:59:59 UTC, tx 0x121432c5…46c5 (block 26,169,066, log 378):
    // the DAO multisig replaced oracle 4.
    it('OracleReplaced decodes for the seeded SSVNetwork only', () => {
      const SSV = '0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1';
      const log = {
        topics: [
          '0x6113130a2400e4e0980410314b8d41a250e526ca56d039ffd91278aeac44c468' as Hex,
          '0x0000000000000000000000000000000000000000000000000000000000000004' as Hex,
          '0x0000000000000000000000003a98ee5f80268ed91f8a5880d93468b76a9f3bb4' as Hex,
          '0x00000000000000000000000016a503c901615e6e21aa78cfcaff11822fc2b617' as Hex,
        ],
        data: '0x' as Hex,
      };
      expect(firstByKey('ssv.oracle_replaced').topic0).toBe(log.topics[0]);
      const d = decodeWatchedLog({ ...log, address: SSV, chainId: 1 })!;
      expect(d.event).toMatchObject({ key: 'ssv.oracle_replaced', severity: 'high', category: 'access' });
      expect(d.args).toEqual({ oracleId: 4, oldOracle: '0x3a98ee5f80268ed91f8a5880d93468b76a9f3bb4', newOracle: '0x16a503c901615e6e21aa78cfcaff11822fc2b617' });
      expect(decodeWatchedLog({ ...log, address: ALICE, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ ...log, address: SSV, chainId: 56 })).toBeNull();
      expect(decodeWatchedLog(log)).toBeNull();
    });

    // 2026-10-17: the Moonwell TemporalGovernor on OP. QueuedTransaction of 16 Oct 18:20:21 UTC, tx 0xbf3cd6f2…a62a
    // (block 158,288,022, log 219): five `_setCollateralFactor` calls on the Comptroller. The data below is re-encoded
    // from the decoded values and is byte-identical to the node's (2,690 hex characters, checked on 2026-10-17).
    describe('Moonwell TemporalGovernor', () => {
      const OP_GOV = '0x17C9ba3fDa7EC71CcfD75f978Ef31E21927aFF3d';
      const BASE_GOV = '0x8b621804a7637b781e2BbD58e256a591F2dF7d51';
      const COMPTROLLER = '0xCa889f40aae37FFf165BccF69aeF1E82b5C511B9';
      const cf = (m: Hex, v: bigint) => encodeFunctionData({ abi: parseAbi(['function _setCollateralFactor(address,uint256)']), args: [m, v] });
      const calldatas = [
        cf('0x866b838b97Ee43F2c818B3cb5Cc77A0dc22003Fc', 550000000000000000n),
        cf('0x9fc345a20541Bf8773988515c5950eD69aF01847', 600000000000000000n),
        cf('0x181bA797ccF779D8aB339721ED6ee827E758668e', 300000000000000000n),
        cf('0x95C84F369bd0251ca903052600A3C96838D78bA1', 0n),
        cf('0x6e6CA598A06E609c913551B729a228B023f06fDB', 0n),
      ];
      const queued = {
        topics: ['0xc486294e67e6b98e19d854bb8a606f314e248d45e842a98b09a51be7b13ce2a5' as Hex],
        data: encodeAbiParameters(
          [{ type: 'address' }, { type: 'address[]' }, { type: 'uint256[]' }, { type: 'bytes[]' }],
          [OP_GOV, [COMPTROLLER, COMPTROLLER, COMPTROLLER, COMPTROLLER, COMPTROLLER], [0n, 0n, 0n, 0n, 0n], calldatas],
        ),
      };
      const executed = (data: Hex, target: Hex = COMPTROLLER) => ({
        topics: ['0xaf022f6b53b11c364e2dfc0aea08eb9416c94f2661451ea82ead8831385617a6' as Hex],
        data: encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }, { type: 'bytes' }], [target, 0n, data]),
      });

      it('QueuedTransaction and ExecutedTransaction decode for the two seeded governors only', () => {
        expect(firstByKey('moonwell.transaction_queued').topic0).toBe(queued.topics[0]);
        expect(firstByKey('moonwell.transaction_executed').topic0).toBe(executed('0x').topics[0]);
        expect(queued.data.length).toBe(2690);
        const q = decodeWatchedLog({ ...queued, address: OP_GOV, chainId: 10 })!;
        expect(q.event).toMatchObject({ key: 'moonwell.transaction_queued', severity: 'high', category: 'timelock' });
        expect(q.severity).toBe('high');
        expect(q.args.intendedRecipient).toBe(OP_GOV.toLowerCase());
        expect(q.args.targets).toEqual(Array(5).fill(COMPTROLLER.toLowerCase()));
        expect(q.args.values).toEqual(['0', '0', '0', '0', '0']);
        expect((q.args.calldatas as string[])[0]).toBe(calldatas[0]);
        // The same log from Base's governor decodes; from anywhere else, or another chain, it does not.
        expect(decodeWatchedLog({ ...queued, address: BASE_GOV, chainId: 8453 })?.event.key).toBe('moonwell.transaction_queued');
        expect(decodeWatchedLog({ ...queued, address: OP_GOV, chainId: 8453 })).toBeNull();
        expect(decodeWatchedLog({ ...queued, address: ALICE, chainId: 10 })).toBeNull();
        expect(decodeWatchedLog(queued)).toBeNull();
      });

      it('names each queued call, folds runs for posts, and dates the execution', () => {
        const q = decodeWatchedLog({ ...queued, address: OP_GOV, chainId: 10 })!;
        const calls = moonwellQueuedCalls(q.args);
        expect(calls.map(moonwellCallText)).toEqual([
          '_setCollateralFactor(mVELO, 55%)',
          '_setCollateralFactor(mOP, 60%)',
          '_setCollateralFactor(mwrsETH, 30%)',
          '_setCollateralFactor(mcbETH, 0%)',
          '_setCollateralFactor(mWBTC, 0%)',
        ]);
        expect(calls.every((c) => c.risk === true && c.targetName === 'Comptroller')).toBe(true);
        expect(moonwellCallLines(calls)).toEqual(['_setCollateralFactor: mVELO 55%, mOP 60%, mwrsETH 30%, mcbETH 0%, mWBTC 0%']);
        // Queued 16 Oct 18:20:21 UTC + proposalDelay 86,400 = 17 Oct 18:20:21 UTC.
        expect(moonwellExecutableAt(10, '2026-10-16T18:20:21Z')).toBe(Date.parse('2026-10-17T18:20:21Z') / 1000);
        expect(moonwellExecutableAt(1, '2026-10-16T18:20:21Z')).toBeNull();
        expect(moonwellExecutableAt(10, null)).toBeNull();
        expect(MOONWELL_PROPOSAL_DELAY).toEqual({ 10: 86_400, 8453: 86_400 });
      });

      it('an executed risk call is critical, a routine one info, an unknown selector high', () => {
        const risk = decodeWatchedLog({ ...executed(calldatas[0] as Hex), address: OP_GOV, chainId: 10 })!;
        expect(risk.event).toMatchObject({ key: 'moonwell.transaction_executed', severity: 'critical' });
        expect(risk.args).toEqual({ target: COMPTROLLER.toLowerCase(), value: '0', data: calldatas[0] });
        expect(risk.severity).toBe('critical');
        expect(moonwellCallText(moonwellCall(risk.args.target, risk.args.data))).toBe('_setCollateralFactor(mVELO, 55%)');
        const speed = encodeFunctionData({ abi: parseAbi(['function _updateSupplySpeed(address,address,uint256)']), args: ['0x866b838b97Ee43F2c818B3cb5Cc77A0dc22003Fc', '0x4200000000000000000000000000000000000042', 1000n] });
        const routine = decodeWatchedLog({ ...executed(speed, '0xF9524bfa18C19C3E605FbfE8DFd05C6e967574Aa'), address: OP_GOV, chainId: 10 })!;
        expect(routine.severity).toBe('info');
        expect(moonwellCallText(moonwellCall(routine.args.target, routine.args.data))).toBe('_updateSupplySpeed(mVELO, 0x4200…0042, 1,000)');
        const unknown = decodeWatchedLog({ ...executed('0xdeadbeef00000000'), address: OP_GOV, chainId: 10 })!;
        expect(unknown.severity).toBe('high');
        expect(moonwellCallText(moonwellCall(unknown.args.target, unknown.args.data))).toBe('selector 0xdeadbeef on Comptroller');
      });

      it('reads other parameter styles and junk without throwing', () => {
        const li = encodeFunctionData({ abi: parseAbi(['function _setLiquidationIncentive(uint256)']), args: [1_100_000_000_000_000_000n] });
        expect(moonwellCallText(moonwellCall(COMPTROLLER, li))).toBe('_setLiquidationIncentive(10% bonus)');
        const caps = encodeFunctionData({ abi: parseAbi(['function _setMarketBorrowCaps(address[],uint256[])']), args: [['0x866b838b97Ee43F2c818B3cb5Cc77A0dc22003Fc', ALICE], [5_000_000n, 0n]] });
        expect(moonwellCallText(moonwellCall(COMPTROLLER, caps))).toBe('_setMarketBorrowCaps(mVELO / 0xab58…ec9b, 5,000,000 / 0)');
        expect(moonwellCallText(moonwellCall(COMPTROLLER, '0x'))).toBe('plain transfer to Comptroller');
        expect(moonwellCallText(moonwellCall(42, 'nope'))).toBe('plain transfer to an unknown target');
        expect(moonwellQueuedCalls({})).toEqual([]);
        expect(moonwellContractName('0x866B838B97EE43F2C818B3CB5CC77A0DC22003FC')).toBe('mVELO');
      });
    });

    // 2026-10-17: Safenet Staking 0x115e…8509, live logs as the node returns them. ValidatorsProposed of 16 Oct 08:32:35
    // UTC (tx 0xc62b4a43…b773, block 26,203,919, log 301): remove 0xd899…305b and 0xfb2a…0b2c, executable 23 Oct
    // 08:32:35. ValidatorUpdated from the March execution (tx 0xde198e0d…108f, block 24,741,826, log 13).
    describe('Safenet Staking', () => {
      const STAKING = '0x115e78f160e1e3ef163b05c84562fa16fa338509';
      const proposed = {
        topics: ['0x82dc26666e37bc8aa620f219c6e9195fc4fb733c70a0b53839911092b7de97d4' as Hex, '0x6a25b4ab37e63ca83c67b1551c9546938a12fad9f87da6117bc25478cccc8264' as Hex],
        data: ('0x' +
          '0000000000000000000000000000000000000000000000000000000000000060' +
          '00000000000000000000000000000000000000000000000000000000000000c0' +
          '000000000000000000000000000000000000000000000000000000006adb1ba3' +
          '0000000000000000000000000000000000000000000000000000000000000002' +
          '000000000000000000000000d8997c2a94052c4fb79b53b3e255c1f07c99305b' +
          '000000000000000000000000fb2ad9007f2d62a973f71af206242ee4bd790b2c' +
          '0000000000000000000000000000000000000000000000000000000000000002' +
          '0000000000000000000000000000000000000000000000000000000000000000' +
          '0000000000000000000000000000000000000000000000000000000000000000') as Hex,
      };
      const updated = {
        topics: ['0x763b63b30e91c843bb39e4379603697003d3b7c1f192619cd782fa33bdc44396' as Hex, '0x0000000000000000000000003d58a5475c1336b0a755c3abd298ceb9b7bb9cde' as Hex],
        data: '0x0000000000000000000000000000000000000000000000000000000000000001' as Hex,
      };
      const delayChanged = {
        topics: ['0x675b321b815964c5762534007d46e2c87681ec7cca84b6fc979e979470ca522c' as Hex],
        data: '0x0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002a300' as Hex,
      };

      it('the validator and withdraw-delay events decode for the Staking contract only', () => {
        expect(firstByKey('safenet.validators_proposed').topic0).toBe(proposed.topics[0]);
        expect(firstByKey('safenet.validator_updated').topic0).toBe(updated.topics[0]);
        expect(firstByKey('safenet.withdraw_delay_changed').topic0).toBe(delayChanged.topics[0]);
        const p = decodeWatchedLog({ ...proposed, address: STAKING, chainId: 1 })!;
        expect(p.event).toMatchObject({ key: 'safenet.validators_proposed', severity: 'high', category: 'access' });
        expect(p.args).toEqual({
          validatorsHash: '0x6a25b4ab37e63ca83c67b1551c9546938a12fad9f87da6117bc25478cccc8264',
          validator: ['0xd8997c2a94052c4fb79b53b3e255c1f07c99305b', '0xfb2ad9007f2d62a973f71af206242ee4bd790b2c'],
          isRegistration: [false, false],
          executableAt: '1792744355',
        });
        expect(new Date(1792744355 * 1000).toISOString()).toBe('2026-10-23T08:32:35.000Z');
        expect(safenetValidatorChanges(p.args)).toEqual({ added: [], removed: ['0xd8997c2a94052c4fb79b53b3e255c1f07c99305b', '0xfb2ad9007f2d62a973f71af206242ee4bd790b2c'] });
        expect(decodeWatchedLog({ ...updated, address: STAKING, chainId: 1 })).toMatchObject({
          event: { key: 'safenet.validator_updated', severity: 'high' },
          args: { validator: '0x3d58a5475c1336b0a755c3abd298ceb9b7bb9cde', isRegistered: true },
        });
        expect(decodeWatchedLog({ ...delayChanged, address: STAKING, chainId: 1 })).toMatchObject({ event: { key: 'safenet.withdraw_delay_changed', severity: 'info' }, args: { oldDelay: '0', newDelay: '172800' } });
        expect(decodeWatchedLog({ ...proposed, address: ALICE, chainId: 1 })).toBeNull();
        expect(decodeWatchedLog({ ...updated, address: STAKING, chainId: 42161 })).toBeNull();
        expect(decodeWatchedLog(proposed)).toBeNull();
        // Mismatched arrays and junk are left out, not guessed.
        expect(safenetValidatorChanges({ validator: [ALICE], isRegistration: [] })).toEqual({ added: [], removed: [] });
        expect(safenetValidatorChanges({ validator: [ALICE, 'x'], isRegistration: ['true', true] })).toEqual({ added: [ALICE.toLowerCase()], removed: [] });
      });
    });

    // 2026-10-19: the Starknet core upgrade of 14 Oct 11:07:35 UTC (tx 0x69e217f1…5ee14, block 26,190,337), logs 1376
    // and 1377 as the node returns them: the Security Council added 0x7335…5c99 and activated it in one transaction.
    describe('StarkWare Proxy (Starknet L1)', () => {
      const CORE = '0xc662c410C0ECf747543f5bA90660f6ABeBD9C8c4';
      const NEW_IMPL = '0x73352c6228ec1dcf737973db9822bb8e8a465c99';
      const added = {
        topics: ['0x723a7080d63c133cf338e44e00705cc1b7b2bde7e88d6218a8d62710a329ce1b' as Hex, '0x00000000000000000000000073352c6228ec1dcf737973db9822bb8e8a465c99' as Hex],
        data: ('0x' + '40'.padStart(64, '0') + '0'.repeat(64) + '20'.padStart(64, '0') + '0'.repeat(64)) as Hex,
      };
      const upgraded = {
        topics: ['0xff14288d542bc1c1d15a652cb52af735f065c0c9d70b48e454a203c260733544' as Hex, '0x00000000000000000000000073352c6228ec1dcf737973db9822bb8e8a465c99' as Hex],
        data: ('0x' + '20'.padStart(64, '0') + '20'.padStart(64, '0') + '0'.repeat(64)) as Hex,
      };

      it('decodes the add and the activation for the Starknet core only', () => {
        expect(firstByKey('starkware.implementation_added').topic0).toBe(added.topics[0]);
        expect(firstByKey('starkware.implementation_upgraded').topic0).toBe(upgraded.topics[0]);
        expect(decodeWatchedLog({ ...added, address: CORE, chainId: 1 })).toMatchObject({
          event: { key: 'starkware.implementation_added', category: 'upgrade', severity: 'high' },
          args: { implementation: NEW_IMPL, initializer: `0x${'0'.repeat(64)}`, finalize: false },
        });
        expect(decodeWatchedLog({ ...upgraded, address: CORE, chainId: 1 })).toMatchObject({
          event: { key: 'starkware.implementation_upgraded', category: 'upgrade', severity: 'critical' },
          args: { implementation: NEW_IMPL },
        });
        // A StarkEx proxy (dYdX v3 perpetual) emits the same topics: not ours to name.
        expect(decodeWatchedLog({ ...upgraded, address: '0xD54f502e184B6B739d7D27a6410a67dc462D69c8', chainId: 1 })).toBeNull();
        expect(decodeWatchedLog({ ...upgraded, address: CORE, chainId: 10 })).toBeNull();
        expect(decodeWatchedLog(upgraded)).toBeNull();
      });

      it('scopes all four keys to the twelve seeded Starknet proxies', () => {
        for (const k of ['starkware.implementation_added', 'starkware.implementation_upgraded', 'starkware.implementation_removed', 'starkware.implementation_finalized']) {
          expect(emitterScopeOf(k)?.emitters[1]?.length, k).toBe(12);
          expect(emitterInScope(k, 1, '0xae0Ee0A63A2cE6BaeEFFE56e7714FB4EFE48D419')).toBe(true);
        }
      });
    });

    // 2026-10-19: Lido Dual Governance, live logs. Proposal 14 submitted (tx 0xcb2cc180…e76c, block 26,025,675: timelock
    // log 11, DualGovernance log 12) and scheduled (tx 0xad6431e0…b216, log 356); emergency mode at launch (tx
    // 0x08648c94…3b8d, log 243); DualGovernance taking over (tx 0x39223f9e…a5a, block 23,348,727).
    describe('Lido Dual Governance', () => {
      const TIMELOCK = '0xCE0425301C85c5Ea2A0873A2dEe44d78E02D2316';
      const DG = '0xC1db28B3301331277e307FDCfF8DE28242A4486E';
      const ADMIN_EXECUTOR = '0x23e0b465633ff5178808f4a75186e2f2f9537021';
      const VOTING = '0x2e59a20f205bb85a89c53f1936454680651e618e';
      const fixture = JSON.parse(readFileSync(new URL('./fixtures/lido-dg-proposal-14-submitted.json', import.meta.url), 'utf8')) as {
        timelockProposalSubmitted: { topics: Hex[]; data: Hex };
        dualGovernanceProposalSubmitted: { topics: Hex[]; data: Hex };
      };
      const id = (n: number) => `0x${n.toString(16).padStart(64, '0')}` as Hex;
      const word = (a: string) => `0x${a.slice(2).toLowerCase().padStart(64, '0')}` as Hex;

      it('decodes the timelock submission with its calls and the DualGovernance one with its description', () => {
        const t = decodeWatchedLog({ ...fixture.timelockProposalSubmitted, address: TIMELOCK, chainId: 1 })!;
        expect(t.event).toMatchObject({ key: 'dualgov.timelock_proposal_submitted', category: 'governance', severity: 'high' });
        expect(t.args).toMatchObject({ id: '14', executor: ADMIN_EXECUTOR });
        const calls = t.args.calls as { target: string; value: string; payload: string }[];
        expect(calls.length).toBeGreaterThan(0);
        for (const c of calls) {
          expect(c.target).toMatch(/^0x[0-9a-f]{40}$/);
          expect(c.value).toMatch(/^\d+$/);
          expect(c.payload).toMatch(/^0x[0-9a-f]*$/);
        }
        const d = decodeWatchedLog({ ...fixture.dualGovernanceProposalSubmitted, address: DG, chainId: 1 })!;
        expect(d.event).toMatchObject({ key: 'dualgov.proposal_submitted', severity: 'info' });
        expect(d.args).toMatchObject({ proposerAccount: VOTING, proposalId: '14' });
        expect(String(d.args.metadata)).toMatch(/^Adopt the Execution Delegation Framework \(LIP-37\)/);
        expect(decodeWatchedLog({ ...fixture.timelockProposalSubmitted, address: ALICE, chainId: 1 })).toBeNull();
      });

      it('decodes scheduling, emergency mode, the governance handover and the cancellation', () => {
        expect(decodeWatchedLog({ topics: ['0x8b9c2cfee0d20895490bae51f33d88197032bb221b15e360155508136257569a', id(14)], data: '0x', address: TIMELOCK, chainId: 1 })).toMatchObject({ event: { key: 'dualgov.proposal_scheduled', severity: 'info' }, args: { id: '14' } });
        expect(decodeWatchedLog({ topics: ['0x9e91804b7b70a36dcecd9afc85507eb02441c485502f58d0e68589aa50b8226a'], data: '0x', address: TIMELOCK, chainId: 1 })).toMatchObject({ event: { key: 'dualgov.emergency_mode_activated', severity: 'critical' } });
        expect(decodeWatchedLog({ topics: ['0xc73be659241aade67e9a059bcf21494955018b213dbd1179054ccf928b13f3b6'], data: word(DG), address: TIMELOCK, chainId: 1 })).toMatchObject({ event: { key: 'dualgov.governance_set', category: 'ownership', severity: 'critical' }, args: { newGovernance: DG.toLowerCase() } });
        expect(decodeWatchedLog({ topics: ['0x3e1ea97f283ced0e88dc14cb33eca5f94bf01dc4e237248f7c30c52eb1f06935'], data: id(4), address: TIMELOCK, chainId: 1 })).toMatchObject({ event: { key: 'dualgov.proposals_cancelled', severity: 'high' }, args: { proposalId: '4' } });
        expect(decodeWatchedLog({ topics: ['0x21049d33ee462b7341fa44cb6501c90d00147f57e0f9751fe7a296f775ec8aaa', word(VOTING), word(ADMIN_EXECUTOR)], data: '0x', address: DG, chainId: 1 })).toMatchObject({ event: { key: 'dualgov.proposer_registered', severity: 'critical' }, args: { proposerAccount: VOTING, executor: ADMIN_EXECUTOR } });
        // The timelock's ProposalExecuted(uint256 indexed id) is the governor's shared key, as before.
        expect(decodeWatchedLog({ topics: ['0x712ae1383f79ac853f8d882153778e0260ef8f03b504e2866e0593e04d2b291f', id(4)], data: '0x', address: TIMELOCK, chainId: 1 })?.event.key).toBe('governor.proposal_executed');
        expect(decodeWatchedLog({ topics: ['0xc73be659241aade67e9a059bcf21494955018b213dbd1179054ccf928b13f3b6'], data: word(DG), address: ALICE, chainId: 1 })).toBeNull();
      });

      it('decodes a state change into veto signalling with the from / to states', () => {
        const ev = firstByKey('dualgov.state_changed');
        expect(ev.topic0).toBe('0x401dce14c21c941ca1145ce389c76a4a7d71cc53a8540017152baf3eb237f309');
        const context = { state: 2, enteredAt: 1792744355, vetoSignallingActivatedAt: 1792744355, signallingEscrow: '0x165813A31446a98c84E20Dda8C101BB3C8228e1c', rageQuitRound: 0, vetoSignallingReactivationTime: 0, normalOrVetoCooldownExitedAt: 1754648507, rageQuitEscrow: ZERO, configProvider: '0xa1692Af6FDfdD1030E4E9c4Bc429986FA64CB5EF' };
        const log = encodeLog(ev.abi, { from: 1, to: 2, context });
        const d = decodeWatchedLog({ ...log, address: DG, chainId: 1 })!;
        expect(d.event).toMatchObject({ key: 'dualgov.state_changed', severity: 'high' });
        expect(d.args).toMatchObject({ from: 1, to: 2 });
        expect((d.args.context as Record<string, unknown>).signallingEscrow).toBe('0x165813a31446a98c84e20dda8c101bb3c8228e1c');
      });
    });

    // 2026-10-19: a.DI CrossChainController. SenderUpdated and BridgeAdapterUpdated from Lido's Ethereum controller
    // (tx 0xd2852343…048a log 358: the deployer approved; tx 0x5af36801…14d5 log 266: the CCIP adapter to BNB).
    describe('a.DI CrossChainController', () => {
      const LIDO_ETH = '0x93559892D3C7F66DE4570132d68b69BD3c369A7C';
      const LIDO_BNB = '0x40C4464fCa8caCd550C33B39d674fC257966022F';
      const AAVE_POLYGON = '0xF6B99959F0b5e79E1CC7062E12aF632CEb18eF0d';
      const sender = {
        topics: ['0x626c27c1d088fd70034e681d579a5efd004c3d47a56d3ee07ad256ac73014333' as Hex, '0x000000000000000000000000184d39300f2fa4419d04998e9c58cb5de586d879' as Hex, '0x0000000000000000000000000000000000000000000000000000000000000001' as Hex],
        data: '0x' as Hex,
      };
      const adapter = {
        topics: [
          '0x2152376b51b154ef9693e64efbda43bd7ecd04ccb98df7f6caf781078eca308d' as Hex,
          '0x0000000000000000000000000000000000000000000000000000000000000038' as Hex,
          '0x00000000000000000000000029d4fa5fcc282ba2788a281860770c166f597d5d' as Hex,
          '0x0000000000000000000000000000000000000000000000000000000000000001' as Hex,
        ],
        data: '0x00000000000000000000000015ad245133568c2498c7da0cf2204a03b0e9b98a' as Hex,
      };

      it('decodes sender and forwarding-adapter changes on the seeded controllers only', () => {
        expect(decodeWatchedLog({ ...sender, address: LIDO_ETH, chainId: 1 })).toMatchObject({ event: { key: 'adi.sender_updated', category: 'access', severity: 'critical' }, args: { sender: '0x184d39300f2fa4419d04998e9c58cb5de586d879', isApproved: true } });
        expect(decodeWatchedLog({ ...adapter, address: LIDO_ETH, chainId: 1 })).toMatchObject({
          event: { key: 'adi.sender_adapter_updated', severity: 'high' },
          args: { destinationChainId: '56', bridgeAdapter: '0x29d4fa5fcc282ba2788a281860770c166f597d5d', destinationBridgeAdapter: '0x15ad245133568c2498c7da0cf2204a03b0e9b98a', allowed: true },
        });
        expect(decodeWatchedLog({ ...sender, address: LIDO_ETH, chainId: 56 })).toBeNull();
        expect(decodeWatchedLog({ ...sender, address: ALICE, chainId: 1 })).toBeNull();
      });

      it('decodes a confirmation threshold change and a receiver adapter removal (the BNB 2-of-4 proposal)', () => {
        const conf = encodeLog(firstByKey('adi.confirmations_updated').abi, { newConfirmations: 2, chainId: 1n });
        expect(decodeWatchedLog({ ...conf, address: LIDO_BNB, chainId: 56 })).toMatchObject({ event: { key: 'adi.confirmations_updated', severity: 'critical' }, args: { newConfirmations: 2, chainId: '1' } });
        const recv = encodeLog(firstByKey('adi.receiver_adapter_updated').abi, { bridgeAdapter: BOB, allowed: false, chainId: 1n });
        expect(decodeWatchedLog({ ...recv, address: AAVE_POLYGON, chainId: 137 })).toMatchObject({ event: { key: 'adi.receiver_adapter_updated', severity: 'critical' }, args: { bridgeAdapter: BOB.toLowerCase(), allowed: false, chainId: '1' } });
        expect(decodeWatchedLog({ ...recv, address: AAVE_POLYGON, chainId: 1 })).toBeNull();
      });

      it("Lido's BNB CrossChainExecutor joins the executor scope", () => {
        const canceled = encodeLog(firstByKey('executor.actions_canceled').abi, { id: 0n });
        expect(decodeWatchedLog({ ...canceled, address: '0x8E5175D17f74d1D512de59b2f5d5A5d8177A123d', chainId: 56 })?.event.key).toBe('executor.actions_canceled');
        expect(decodeWatchedLog({ ...canceled, address: ALICE, chainId: 56 })).toBeNull();
      });
    });

    // 2026-10-23 (GAP-SCAN-2026-10-22 row 1): Swell's pauser Safe paused the bot methods on both AccessControlManagers
    // on 22 Oct 04:35:47 UTC, tx 0xfe9990d487de0d6ff627718afba105af30e029a45f6ecfdc5ed84a8f4e91383f (block 26,245,801,
    // logs 357 swETH / 358 rswETH), and core methods + withdrawals on 23 Oct 06:04:47, tx 0x4269cab2…dcdc (block
    // 26,253,414). Topics and data as the node returned them (rpc.flashbots.net eth_getLogs, read 2026-10-23).
    describe('Swell AccessControlManager', () => {
      const SWETH_ACM = '0x625087d72c762254a72CB22cC2ECa40da6b95EAC';
      const RSWETH_ACM = '0x796592b2092F7E150C48643dA19Dd2F28be3333F';
      const TRUE = '0x0000000000000000000000000000000000000000000000000000000000000001' as Hex;
      const FALSE = '0x0000000000000000000000000000000000000000000000000000000000000000' as Hex;
      const bot = { topics: ['0x73aa8db6bd5d14ba1e932da852630cc992c72b32400a50224189657e48118449' as Hex], data: TRUE };
      const core = { topics: ['0xb6fedfc319d58f9c9ceb507ccbccfb001bdd80ed112a793baf7929bdd199dea9' as Hex], data: TRUE };
      const withdrawals = { topics: ['0xf58d2d1bfb990a10767ee866347abba793211460674ab22d76c90b7979f744b5' as Hex], data: TRUE };

      it('decodes the 22 Oct bot-method pause and the 23 Oct deposit / withdrawal pauses on the two managers only', () => {
        expect(firstByKey('swell.bot_methods_paused').topic0).toBe(bot.topics[0]);
        expect(firstByKey('swell.core_methods_paused').topic0).toBe(core.topics[0]);
        expect(firstByKey('swell.withdrawals_paused').topic0).toBe(withdrawals.topics[0]);
        expect(firstByKey('swell.operator_methods_paused').topic0).toBe(keccak256(toBytes('OperatorMethodsPause(bool)')));
        expect(decodeWatchedLog({ ...bot, address: SWETH_ACM, chainId: 1 })).toMatchObject({ event: { key: 'swell.bot_methods_paused', category: 'pause' }, severity: 'high', args: { newPausedStatus: true } });
        expect(decodeWatchedLog({ ...bot, address: RSWETH_ACM.toLowerCase(), chainId: 1 })?.event.key).toBe('swell.bot_methods_paused');
        expect(decodeWatchedLog({ ...core, address: SWETH_ACM, chainId: 1 })).toMatchObject({ event: { key: 'swell.core_methods_paused' }, severity: 'high' });
        expect(decodeWatchedLog({ ...withdrawals, address: RSWETH_ACM, chainId: 1 })).toMatchObject({ event: { key: 'swell.withdrawals_paused' }, severity: 'critical' });
        // An unpause is info, whatever the group.
        expect(decodeWatchedLog({ ...withdrawals, data: FALSE, address: RSWETH_ACM, chainId: 1 })).toMatchObject({ severity: 'info', args: { newPausedStatus: false } });
        expect(decodeWatchedLog({ ...bot, data: FALSE, address: SWETH_ACM, chainId: 1 })?.severity).toBe('info');
        // Anyone else's BotMethodsPause, or the same address on another chain, decodes to nothing.
        expect(decodeWatchedLog({ ...bot, address: ALICE, chainId: 1 })).toBeNull();
        expect(decodeWatchedLog({ ...bot, address: SWETH_ACM, chainId: 42161 })).toBeNull();
        expect(decodeWatchedLog(bot)).toBeNull();
      });
    });

    // 2026-10-17: Curve LlamaLend V2 Configurator 0x6065…49bc and the GaugeController, live logs. Configurator tx
    // 0xc3fb275e…f061 (block 26,197,989): SetBorrowCap log 359, SetAdminPercentage log 362, SetCallback log 368;
    // SetBorrowingDiscounts from tx 0xd3926d08…fa09 (block 25,740,852, log 527); NewGauge from tx 0x84736501…5528
    // (block 26,198,453, log 250).
    describe('Curve LlamaLend Configurator and GaugeController', () => {
      const CONFIGURATOR = '0x6065858d0ef0aa240dfdf6f1a0b2ae34b41f49bc';
      const GAUGE_CONTROLLER = '0x2F50D538606Fa9EDD2B11E2446BEb18C9D5846bB';
      const MARKET = '0x0000000000000000000000004922995d8cbf9e1f368b2ee521bd2fa2f49eadb1' as Hex;
      const cap = { topics: ['0x0879cd1ef1acba5022c1c251eafa09ccd0a942eda44d60aa9b01ce699e22b13c' as Hex, MARKET], data: '0x000000000000000000000000000000000000000000027b46536c66c8e3000000' as Hex };
      const admin = { topics: ['0xd828b64ecc1ea4265fc099705a9675bd58718a57e329359351140fe3d893a214' as Hex, MARKET], data: '0x000000000000000000000000000000000000000000000000016345785d8a0000' as Hex };
      const callback = { topics: ['0x06ee0bf45e02cc3f11c7e1f8069c3f17007d96015fbf333fabeaf858fb183747' as Hex, MARKET], data: '0x00000000000000000000000080d4bc5bf87a4456dbe85deaa57aadd6289a9e3d' as Hex };
      const discounts = {
        topics: ['0x41c7d45a19661fee891dc38e855d4943e3d4ba7fc69a514b5295a1e93c07ed5e' as Hex, '0x000000000000000000000000fd85e847cdd2549f213e276e4b57b0690169f043' as Hex],
        data: '0x00000000000000000000000000000000000000000000000000aa87bee5380000000000000000000000000000000000000000000000000000006379da05b60000' as Hex,
      };
      const gauge = {
        topics: ['0xfd55b3191f9c9dd92f4f134dd700e7d76f6a0c836a08687023d6d38f03ebd877' as Hex],
        data: '0x0000000000000000000000001270787da38849fc5f3148357f3b8f6e69ab385800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000' as Hex,
      };

      it('the Configurator events decode for that Configurator only, with their severities', () => {
        const at = (log: { topics: Hex[]; data: Hex }) => decodeWatchedLog({ ...log, address: CONFIGURATOR, chainId: 1 });
        expect(at(cap)).toMatchObject({ event: { key: 'llamalend.borrow_cap_set', severity: 'high', category: 'parameters' }, args: { controller: '0x4922995d8cbf9e1f368b2ee521bd2fa2f49eadb1', borrow_cap: '3000000000000000000000000' } });
        expect(at(admin)).toMatchObject({ event: { key: 'llamalend.admin_percentage_set', severity: 'info' }, args: { admin_percentage: '100000000000000000' } });
        expect(at(callback)).toMatchObject({ event: { key: 'llamalend.callback_set', severity: 'high' }, args: { callback: '0x80d4bc5bf87a4456dbe85deaa57aadd6289a9e3d' } });
        expect(at(discounts)).toMatchObject({ event: { key: 'llamalend.borrowing_discounts_set' }, args: { loan_discount: '48000000000000000', liquidation_discount: '28000000000000000' } });
        expect(firstByKey('llamalend.price_oracle_set').severity).toBe('critical');
        expect(firstByKey('llamalend.default_admin_set')).toMatchObject({ severity: 'critical', category: 'ownership' });
        // Every llamalend.* topic0 is the source's (computed from the declarations; SetView's `view` renamed, same topic0).
        expect(firstByKey('llamalend.view_set').topic0).toBe(keccak256(toBytes('SetView(address,address)')));
        expect(firstByKey('llamalend.custom_admin_set').topic0).toBe('0xc7b90df029134d78074b6585c9007716ace7fe782c7a867515abbceff3b012f2');
        expect(firstByKey('llamalend.default_admin_set').topic0).toBe('0x4b24a49344d6ed20e4cbb2d0b451c1dc31be1bf13c6cb19fa1aabbe20fa3b94f');
        for (const log of [cap, admin, callback, discounts]) {
          expect(decodeWatchedLog({ ...log, address: ALICE, chainId: 1 })).toBeNull();
          expect(decodeWatchedLog({ ...log, address: CONFIGURATOR, chainId: 42161 })).toBeNull();
        }
      });

      it('NewGauge decodes for the Curve GaugeController only', () => {
        const d = decodeWatchedLog({ ...gauge, address: GAUGE_CONTROLLER, chainId: 1 })!;
        expect(d.event).toMatchObject({ key: 'curve.gauge_added', severity: 'info', category: 'governance' });
        expect(d.args).toEqual({ addr: '0x1270787da38849fc5f3148357f3b8f6e69ab3858', gauge_type: '0', weight: '0' });
        expect(decodeWatchedLog({ ...gauge, address: ALICE, chainId: 1 })).toBeNull();
      });
    });

    it('a note with the same selector from any other contract, or a malformed one, is not stored', () => {
      const log = note('plot');
      expect(decodeWatchedLog({ ...log, address: ALICE, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ ...log, address: PAUSE, chainId: 42161 })).toBeNull();
      expect(decodeWatchedLog(log)).toBeNull();
      // Three topics, or data that is not (uint256, bytes) holding a plot call.
      expect(decodeWatchedLog({ topics: log.topics.slice(0, 3), data: log.data, address: PAUSE, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ topics: log.topics, data: '0x' as Hex, address: PAUSE, chainId: 1 })).toBeNull();
      expect(decodeWatchedLog({ topics: log.topics, data: note('exec').data, address: PAUSE, chainId: 1 })).toBeNull();
    });
  });

  it('round-trips EVMScriptFactoryAdded (permissions bytes) and MotionCreated with lowercased addresses', () => {
    const added = firstByKey('easytrack.factory_added');
    // permissions = target address ++ selector, as the registry stores them (24 bytes per entry).
    const permissions = `${BOB.toLowerCase()}a1b2c3d4` as Hex;
    const a = decodeWatchedLog(encodeLog(added.abi, { _evmScriptFactory: ALICE, _permissions: permissions }))!;
    expect(a.event.key).toBe('easytrack.factory_added');
    expect(a.event.severity).toBe('critical');
    expect(a.args).toEqual({ _evmScriptFactory: ALICE.toLowerCase(), _permissions: permissions });
    expect(a.initAnchor).toBe(false);

    const created = firstByKey('easytrack.motion_created');
    const c = decodeWatchedLog(encodeLog(created.abi, { _motionId: 342n, _creator: BOB, _evmScriptFactory: ALICE, _evmScriptCallData: '0x1234', _evmScript: '0x00000001' }))!;
    expect(c.event.key).toBe('easytrack.motion_created');
    expect(c.args).toEqual({ _motionId: '342', _creator: BOB.toLowerCase(), _evmScriptFactory: ALICE.toLowerCase(), _evmScriptCallData: '0x1234', _evmScript: '0x00000001' });

    const enacted = firstByKey('easytrack.motion_enacted');
    const e = decodeWatchedLog(encodeLog(enacted.abi, { _motionId: 342n }))!;
    expect(e.event.severity).toBe('high');
    expect(e.args).toEqual({ _motionId: '342' });
  });

  // ---- 2026-09-29: Arbitrum SecurityCouncilManager (gap scan 27 Sep row 7) ----

  it('registers the Arbitrum Security Council manager events with the agreed category / severity and byte-exact topic0s', () => {
    // Sources: ArbitrumFoundation/governance main src/security-council-mgmt/SecurityCouncilManager.sol,
    // Common.sol (enum Cohort { FIRST, SECOND } -> uint8 in the canonical signature).
    const want: Record<string, [string, string, string]> = {
      'council.cohort_replaced': ['multisig', 'critical', 'CohortReplaced(address[],uint8)'],
      'council.member_added': ['multisig', 'high', 'MemberAdded(address,uint8)'],
      'council.member_removed': ['multisig', 'critical', 'MemberRemoved(address,uint8)'],
      'council.member_replaced': ['multisig', 'critical', 'MemberReplaced(address,address,uint8)'],
      'council.member_rotated': ['multisig', 'high', 'MemberRotated(address,address,uint8)'],
      'council.security_council_added': ['access', 'critical', 'SecurityCouncilAdded(address,address,uint256)'],
      'council.security_council_removed': ['access', 'critical', 'SecurityCouncilRemoved(address,address,uint256)'],
      'council.route_builder_set': ['parameters', 'critical', 'UpgradeExecRouteBuilderSet(address)'],
    };
    expect(Object.keys(want)).toHaveLength(8);
    for (const [key, [category, severity, signature]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
      expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), key).toEqual([key]);
    }
    // cohort is indexed on add / remove / replaceCohort and in data on replace / rotate, as in the source.
    expect(firstByKey('council.member_added').abi.inputs.find((i) => i.name === 'cohort')?.indexed).toBe(true);
    expect(firstByKey('council.member_rotated').abi.inputs.find((i) => i.name === 'cohort')?.indexed ?? false).toBe(false);
  });

  it('decodes the real MemberRotated logs of the manager proxy on Arbitrum One (tx 0xa0d5…c700, block 232403691)', () => {
    // arb1.arbitrum.io/rpc eth_getLogs on 0xD509…eDFC, 2026-09-29: three MemberRotated logs in one tx
    // (logIndex 12 / 14 / 16) and one more at block 264457864 (tx 0x071a…b11e). First of the three:
    const topic0 = '0xd472135fb76619bc8ce55016956e8ebc668347e5010fddcfdc76c13e23353c8c';
    expect(firstByKey('council.member_rotated').topic0).toBe(topic0);
    const d = decodeWatchedLog({
      topics: [topic0, '0x000000000000000000000000a0683d725420e2f75415806352cd9c3fe10fa960', '0x0000000000000000000000005a09a94ee8198d3c474d723337aa58023810022c'],
      data: '0x0000000000000000000000000000000000000000000000000000000000000001',
    })!;
    expect(d.event.key).toBe('council.member_rotated');
    expect(d.event.severity).toBe('high');
    expect(d.args).toEqual({ replacedAddress: '0xa0683d725420e2f75415806352cd9c3fe10fa960', newAddress: '0x5a09a94ee8198d3c474d723337aa58023810022c', cohort: 1 });
    expect(d.initAnchor).toBe(false);
    // CohortReplaced carries the whole cohort in data with the cohort index in topics.
    const replaced = firstByKey('council.cohort_replaced');
    const r = decodeWatchedLog(encodeLog(replaced.abi, { newCohort: [ALICE, BOB], cohort: 0 }))!;
    expect(r.args).toEqual({ newCohort: [ALICE.toLowerCase(), BOB.toLowerCase()], cohort: 0 });
  });

  // ---- 2026-09-29: AaveOracle, the real AssetSourceUpdated log (gap scan 27 Sep row 6) ----

  it('decodes the real AssetSourceUpdated log that moved WETH to the SVR feed on the Aave V3 Core oracle, and registers BaseCurrencySet', () => {
    // mainnet.gateway.tenderly.co eth_getLogs on AaveOracle 0x5458…a0C2 (Ethereum), 2026-09-29: block 22803459
    // (0x15bf403, 2025-06-28), tx 0x1da81a2a7a62f302b91971029480306ec569c16a901c405d5a858d5acba12248, logIndex 106;
    // asset = WETH, source = 0x5424…215e, the Chainlink SVR feed governance.aave.com/t/25689 talks about.
    const topic0 = '0x22c5b7b2d8561d39f7f210b6b326a1aa69f15311163082308ac4877db6339dc1';
    expect(firstByKey('oracle.asset_source_updated').topic0).toBe(topic0);
    const d = decodeWatchedLog({
      topics: [topic0, '0x000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2', '0x0000000000000000000000005424384b256154046e9667ddfaaa5e550145215e'],
      data: '0x',
    })!;
    expect(d.event.key).toBe('oracle.asset_source_updated');
    expect(d.event.severity).toBe('critical');
    expect(d.args).toEqual({ asset: '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2', source: '0x5424384b256154046e9667ddfaaa5e550145215e' });
    expect(d.initAnchor).toBe(false);
    // BaseCurrencySet (constructor-only): info, both IAaveOracle params, no collision.
    const base = firstByKey('oracle.base_currency_set');
    expect(base.category).toBe('parameters');
    expect(base.severity).toBe('info');
    expect(base.topic0).toBe(keccak256(toBytes('BaseCurrencySet(address,uint256)')));
    expect(EVENTS_BY_TOPIC0.get(base.topic0)?.map((e) => e.key)).toEqual(['oracle.base_currency_set']);
    const b = decodeWatchedLog(encodeLog(base.abi, { baseCurrency: ZERO, baseCurrencyUnit: 100_000_000n }))!;
    expect(b.args).toEqual({ baseCurrency: ZERO, baseCurrencyUnit: '100000000' });
    expect(firstByKey('oracle.fallback_oracle_updated').topic0).toBe(keccak256(toBytes('FallbackOracleUpdated(address)')));
  });

  // ---- 2026-09-29: Venus GovernorBravo typed ProposalCreated + settings (gap scan 29 Sep row 1) ----

  it('registers the Venus GovernorBravo layout of ProposalCreated and the Bravo / OZ settings keys with byte-exact topic0s', () => {
    // Sources: VenusProtocol/governance-contracts develop contracts/Governance/GovernorBravoInterfaces.sol
    // (GovernorBravoEvents, `uint` = uint256); OpenZeppelin governance/extensions/GovernorSettings.sol for the
    // three shared setters (same canonical signature, same topic0, one entry).
    const created = byKey('governor.proposal_created');
    expect(created).toHaveLength(5); // OZ / Bravo, Venus, Aave Governance V3 (tested below), Aragon and Curve StartVote
    const oz = created.find((e) => e.abi.inputs.length === 9)!;
    const venus = created.find((e) => e.abi.inputs.length === 10)!;
    expect(oz.topic0).toBe(keccak256(toBytes('ProposalCreated(uint256,address,address[],uint256[],string[],bytes[],uint256,uint256,string)')));
    expect(venus.topic0).toBe(keccak256(toBytes('ProposalCreated(uint256,address,address[],uint256[],string[],bytes[],uint256,uint256,string,uint8)')));
    // The topic0 the gap scan read off VIP-664's receipt.
    expect(venus.topic0).toBe('0xc8df7ff219f3c0358e14500814d8b62b443a4bebf3a596baa60b9295b1cf1bde');
    expect(venus.abi.inputs.map((i) => i.name)).toEqual(['id', 'proposer', 'targets', 'values', 'signatures', 'calldatas', 'startBlock', 'endBlock', 'description', 'proposalType']);
    expect(venus.abi.inputs.every((i) => !i.indexed)).toBe(true);
    expect(venus.severity).toBe('info');

    const want: Record<string, [string, string, string]> = {
      'governor.voting_delay_set': ['governance', 'high', 'VotingDelaySet(uint256,uint256)'],
      'governor.voting_period_set': ['governance', 'high', 'VotingPeriodSet(uint256,uint256)'],
      'governor.proposal_threshold_set': ['governance', 'high', 'ProposalThresholdSet(uint256,uint256)'],
      'governor.guardian_set': ['access', 'critical', 'NewGuardian(address,address)'],
      'governor.proposal_max_operations_updated': ['governance', 'info', 'ProposalMaxOperationsUpdated(uint256,uint256)'],
      'governor.validation_params_set': ['governance', 'high', 'SetValidationParams(uint256,uint256,uint256,uint256,uint256,uint256,uint256,uint256)'],
      'governor.proposal_configs_set': ['governance', 'high', 'SetProposalConfigs(uint256,uint256,uint256)'],
    };
    expect(Object.keys(want)).toHaveLength(7);
    for (const [key, [category, severity, signature]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
      expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), key).toEqual([key]);
    }
    // Venus' ProposalQueued / Executed / Canceled and NewAdmin / NewPendingAdmin restate existing entries.
    expect(firstByKey('governor.proposal_queued').topic0).toBe(keccak256(toBytes('ProposalQueued(uint256,uint256)')));
    expect(firstByKey('governor.proposal_executed').topic0).toBe(keccak256(toBytes('ProposalExecuted(uint256)')));
    expect(firstByKey('governor.proposal_canceled').topic0).toBe(keccak256(toBytes('ProposalCanceled(uint256)')));
    expect(firstByKey('ownable.new_admin').topic0).toBe(keccak256(toBytes('NewAdmin(address,address)')));
  });

  it('decodes the real VIP-664 ProposalCreated log on the Venus governor (BNB block 124657988) byte-exactly', () => {
    // bsc-dataseed.bnbchain.org eth_getTransactionReceipt of api.venus.io's createdTxHash for proposal 664,
    // read 2026-09-29: tx 0x0a5506be6a303b9558b72e3ac854bbfd413a55468946eabb379e77dfcfe35648, logIndex 173 on
    // 0x2d56…c75a. 15,712 data bytes, so the log lives in a fixture file.
    const fixture = JSON.parse(readFileSync(new URL('./fixtures/venus-vip-664-proposal-created.json', import.meta.url), 'utf8')) as {
      address: string;
      blockNumber: number;
      logIndex: number;
      topics: Hex[];
      data: Hex;
    };
    expect(fixture.address).toBe('0x2d56dc077072b53571b8252008c60e945108c75a');
    expect(fixture.blockNumber).toBe(124657988);
    expect(fixture.topics).toEqual(['0xc8df7ff219f3c0358e14500814d8b62b443a4bebf3a596baa60b9295b1cf1bde']);
    expect((fixture.data.length - 2) / 2).toBe(15712);

    const d = decodeWatchedLog({ topics: fixture.topics, data: fixture.data })!;
    expect(d).not.toBeNull();
    expect(d.event.key).toBe('governor.proposal_created');
    expect(d.event.abi.inputs).toHaveLength(10);
    expect(d.initAnchor).toBe(false);
    const a = d.args as Record<string, unknown>;
    expect(a['id']).toBe('664');
    expect(a['proposer']).toBe('0x34221485302f6f2029660a000908b5fcabb9bc6e');
    expect(a['startBlock']).toBe('124657989');
    expect(a['endBlock']).toBe('124850373');
    expect(a['proposalType']).toBe(0); // NORMAL
    const targets = a['targets'] as string[];
    const signatures = a['signatures'] as string[];
    const values = a['values'] as string[];
    const calldatas = a['calldatas'] as string[];
    expect(targets).toHaveLength(32);
    expect(values).toHaveLength(32);
    expect(signatures).toHaveLength(32);
    expect(calldatas).toHaveLength(32);
    expect(values.every((v) => v === '0')).toBe(true);
    expect(targets[0]).toBe('0xf322942f644a996a617bd29c16bd7d231d9f35e9'); // VTreasury
    expect(signatures[0]).toBe('withdrawTreasuryBEP20(address,uint256,address)');
    expect(signatures[25]).toBe('createPool(string)');
    expect(signatures[27]).toBe('setCollateralFactor(uint96,address,uint256,uint256)');
    expect(targets.slice(25).every((t) => t === '0xfd36e2c2a6789db23113685031d7f16329158384')).toBe(true); // Comptroller
    expect((calldatas[26]!.length - 2) / 2).toBe(256);
    expect(JSON.parse(a['description'] as string).title).toBe('VIP-664 [BNB Chain] ETH E-Mode, Treasury Hub migration and U FRV cap');

    // Byte-exact: re-encoding the raw viem decode reproduces the 15,712 data bytes.
    const raw = decodeEventLog({ abi: [d.event.abi], topics: fixture.topics as [Hex, ...Hex[]], data: fixture.data });
    const reencoded = encodeAbiParameters(
      d.event.abi.inputs,
      d.event.abi.inputs.map((i) => (raw.args as Record<string, unknown>)[i.name as string]),
    );
    expect(reencoded).toBe(fixture.data);
  });

  // ---- 2026-09-29: OpenZeppelin Governor extensions (gap scan 29 Sep row 2) ----

  it('registers the OZ Governor late-quorum, quorum-fraction and timelock keys and decodes the real Compound 610 ProposalExtended log', () => {
    // Sources: OpenZeppelin/openzeppelin-contracts master governance/extensions/GovernorPreventLateQuorum.sol,
    // GovernorVotesQuorumFraction.sol, GovernorTimelockControl.sol.
    const want: Record<string, [string, string, string]> = {
      'governor.proposal_extended': ['governance', 'info', 'ProposalExtended(uint256,uint64)'],
      'governor.late_quorum_extension_set': ['governance', 'high', 'LateQuorumVoteExtensionSet(uint64,uint64)'],
      'governor.quorum_numerator_updated': ['governance', 'high', 'QuorumNumeratorUpdated(uint256,uint256)'],
      'governor.timelock_changed': ['governance', 'critical', 'TimelockChange(address,address)'],
    };
    for (const [key, [category, severity, signature]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
      expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), key).toEqual([key]);
    }
    expect(firstByKey('governor.proposal_extended').abi.inputs.map((i) => [i.name, i.indexed ?? false])).toEqual([['proposalId', true], ['extendedDeadline', false]]);

    // mainnet.gateway.tenderly.co eth_getLogs on Compound Governor 0x309a…c8c0, block 26076170 (0x18de40a), read
    // 2026-09-29: tx 0x6070555c5ec8f4671043ed0ba06c7ae1b41fb67f26a284a9f777c69ee82f98a6, logIndex 393, right after
    // the VoteCast (logIndex 392) that pushed proposal 610 over quorum. data 0x18e1c4a = block 26,090,570.
    const topic0 = '0x541f725fb9f7c98a30cc9c0ff32fbb14358cd7159c847a3aa20a2bdc442ba511';
    expect(firstByKey('governor.proposal_extended').topic0).toBe(topic0);
    const d = decodeWatchedLog({
      topics: [topic0, '0x0000000000000000000000000000000000000000000000000000000000000262'],
      data: '0x00000000000000000000000000000000000000000000000000000000018e1c4a',
    })!;
    expect(d.event.key).toBe('governor.proposal_extended');
    expect(d.args).toEqual({ proposalId: '610', extendedDeadline: '26090570' });
    expect(d.initAnchor).toBe(false);
    const tl = decodeWatchedLog(encodeLog(firstByKey('governor.timelock_changed').abi, { oldTimelock: ALICE, newTimelock: BOB }))!;
    expect(tl.args).toEqual({ oldTimelock: ALICE.toLowerCase(), newTimelock: BOB.toLowerCase() });
  });

  // ---- 2026-09-29: Aave Governance V3 core + PayloadsController (gap scan 29 Sep row 3) ----

  it('registers the Aave Governance V3 core and PayloadsController keys with byte-exact topic0s and the shared governor layouts', () => {
    // Sources: bgd-labs/aave-governance-v3 main src/interfaces/IGovernanceCore.sol,
    // src/contracts/payloads/interfaces/IPayloadsControllerCore.sol, PayloadsControllerUtils.sol (AccessControl = uint8),
    // aave-delivery-infrastructure old-oz/interfaces/IWithGuardian.sol.
    const want: Record<string, [string, string, string]> = {
      'governor.voting_activated': ['governance', 'info', 'VotingActivated(uint256,bytes32,uint24)'],
      'governor.proposal_failed': ['governance', 'info', 'ProposalFailed(uint256,uint128,uint128)'],
      'governor.voting_config_updated': ['governance', 'critical', 'VotingConfigUpdated(uint8,uint24,uint24,uint256,uint256,uint256)'],
      'governor.power_strategy_updated': ['governance', 'critical', 'PowerStrategyUpdated(address)'],
      'governor.voting_portal_updated': ['governance', 'critical', 'VotingPortalUpdated(address,bool)'],
      'ownable.guardian_updated': ['ownership', 'critical', 'GuardianUpdated(address,address)'],
      'payloads.created': ['governance', 'info', 'PayloadCreated(uint40,address,(address,bool,uint8,uint256,string,bytes)[],uint8)'],
      'payloads.queued': ['timelock', 'high', 'PayloadQueued(uint40)'],
      'payloads.executed': ['timelock', 'info', 'PayloadExecuted(uint40)'],
      'payloads.cancelled': ['timelock', 'info', 'PayloadCancelled(uint40)'],
      'payloads.executor_set': ['access', 'critical', 'ExecutorSet(uint8,address,uint40)'],
    };
    expect(Object.keys(want)).toHaveLength(11);
    for (const [key, [category, severity, signature]] of Object.entries(want)) {
      const entries = byKey(key);
      expect(entries.length, key).toBe(1);
      const ev = entries[0]!;
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(keccak256(toBytes(signature)));
      expect(EVENTS_BY_TOPIC0.get(ev.topic0)?.map((e) => e.key), key).toEqual([key]);
    }
    // The Aave layouts under the shared governor keys.
    const layout = (key: string, sig: string) => byKey(key).find((e) => e.topic0 === keccak256(toBytes(sig)));
    expect(byKey('governor.proposal_created')).toHaveLength(5);
    expect(layout('governor.proposal_created', 'ProposalCreated(uint256,address,uint8,bytes32)')?.abi.inputs.map((i) => [i.name, i.indexed ?? false])).toEqual([
      ['proposalId', true],
      ['creator', true],
      ['accessLevel', true],
      ['ipfsHash', false],
    ]);
    expect(layout('governor.proposal_queued', 'ProposalQueued(uint256,uint128,uint128)')?.abi.inputs.map((i) => i.name)).toEqual(['proposalId', 'votesFor', 'votesAgainst']);
    expect(new Set(byKey('governor.proposal_queued').map((e) => e.topic0)).size).toBe(2);
    // ProposalExecuted / ProposalCanceled: same topic0, the Aave layout indexes the id. (ExecuteVote is the Aragon layout.)
    for (const key of ['governor.proposal_executed', 'governor.proposal_canceled']) {
      const own = byKey(key).filter((e) => e.abi.name !== 'ExecuteVote');
      expect(new Set(own.map((e) => e.topic0)).size, key).toBe(1);
      expect(own.map((e) => e.abi.inputs[0]?.indexed ?? false).sort(), key).toEqual([false, true]);
    }
  });

  it('decodes the real AIP #523 ProposalCreated / VotingActivated and the PayloadCreated 471 (Ethereum) and 117 (Base) logs', () => {
    // mainnet.gateway.tenderly.co eth_getLogs on the Governance V3 core 0x9AEE…2BC7 filtered on proposalId 523, read
    // 2026-09-29: ProposalCreated at block 26053649 (tx 0x4fa7ab586a9ed9ea61fb7073b848d8b41579c8e09cebc736f35b51f491b5b548,
    // logIndex 676, 2026-09-25 03:43:59 UTC), VotingActivated at block 26060812 (tx 0xc4173bb0…fb18, logIndex 142).
    const CORE_CREATED = '0xcc914becfa276bbc067049bf8db2d34ebbdc1bafa851e4d4936aaed376c08dbe';
    const ID_523 = '0x000000000000000000000000000000000000000000000000000000000000020b';
    const created = decodeWatchedLog({
      topics: [CORE_CREATED, ID_523, '0x00000000000000000000000066a28531e6f390a8cd44ab0c57a0f1aeb7e673ff', '0x0000000000000000000000000000000000000000000000000000000000000001'],
      data: '0x73786bbdbef87459ae40c07e2c165b70288955e1c4252801b61a07adff533795',
    })!;
    expect(created.event.key).toBe('governor.proposal_created');
    expect(created.event.abi.inputs).toHaveLength(4);
    expect(created.args).toEqual({
      proposalId: '523',
      creator: '0x66a28531e6f390a8cd44ab0c57a0f1aeb7e673ff',
      accessLevel: 1,
      ipfsHash: '0x73786bbdbef87459ae40c07e2c165b70288955e1c4252801b61a07adff533795',
    });
    expect(created.initAnchor).toBe(false);

    const activated = decodeWatchedLog({
      topics: ['0x45f1db29750f423920a6edede3a80ea19ceb9de3eabc072078eb539ca348dca0', ID_523, '0xda1ae758e3949c1512d8af326d3dcaa1826601baa2ea0736591012e8d7c0c09a'],
      data: '0x000000000000000000000000000000000000000000000000000000000003f480',
    })!;
    expect(activated.event.key).toBe('governor.voting_activated');
    expect(activated.args).toEqual({ proposalId: '523', snapshotBlockHash: '0xda1ae758e3949c1512d8af326d3dcaa1826601baa2ea0736591012e8d7c0c09a', votingDuration: 259200 });

    // PayloadCreated 471 on the Ethereum PayloadsController 0xdAba…AEc5 (tenderly, block 26048266, tx
    // 0x9fec8a69a94cebfa90dd854dfcef812d81dd3446ed94a93eaa18c30ffcb1705c, logIndex 654) and 117 on the Base one
    // 0x2DC2…ab01 (mainnet.base.org, block 51737615, tx 0x20826e59a2479af73e8555ace2a2556fb5df26f6953828fc4ea5c89407d5662c,
    // logIndex 625): one delegatecall `execute()` each, on 0xE145…ED46 (Ethereum) and 0xb4Fd…e997 (Base).
    const PAYLOAD_CREATED = '0x1e4588da4731f84a598f061ee45829a6450aa00aa28962657b6835641afbbac5';
    const CREATOR = '0x000000000000000000000000430c5b2daad87227f15412ab15f04c7371808f71';
    const LEVEL_1 = '0x0000000000000000000000000000000000000000000000000000000000000001';
    const actionsData = (target: string): Hex =>
      `0x${[
        '0000000000000000000000000000000000000000000000000000000000000020',
        '0000000000000000000000000000000000000000000000000000000000000001',
        '0000000000000000000000000000000000000000000000000000000000000020',
        `000000000000000000000000${target}`,
        '0000000000000000000000000000000000000000000000000000000000000001',
        '0000000000000000000000000000000000000000000000000000000000000001',
        '0000000000000000000000000000000000000000000000000000000000000000',
        '00000000000000000000000000000000000000000000000000000000000000c0',
        '0000000000000000000000000000000000000000000000000000000000000100',
        '0000000000000000000000000000000000000000000000000000000000000009',
        '6578656375746528290000000000000000000000000000000000000000000000',
        '0000000000000000000000000000000000000000000000000000000000000000',
      ].join('')}`;
    const ethData = actionsData('e145229000287bbb0f0d28eb4677172aff8ced46');
    expect((ethData.length - 2) / 2).toBe(384);
    const p471 = decodeWatchedLog({
      topics: [PAYLOAD_CREATED, '0x00000000000000000000000000000000000000000000000000000000000001d7', CREATOR, LEVEL_1],
      data: ethData,
    })!;
    expect(p471.event.key).toBe('payloads.created');
    expect(p471.event.severity).toBe('info');
    expect(p471.args).toEqual({
      payloadId: 471,
      creator: '0x430c5b2daad87227f15412ab15f04c7371808f71',
      maximumAccessLevelRequired: 1,
      actions: [{ target: '0xe145229000287bbb0f0d28eb4677172aff8ced46', withDelegateCall: true, accessLevel: 1, value: '0', signature: 'execute()', callData: '0x' }],
    });
    const p117 = decodeWatchedLog({
      topics: [PAYLOAD_CREATED, '0x0000000000000000000000000000000000000000000000000000000000000075', CREATOR, LEVEL_1],
      data: actionsData('b4fd1d9a8cf9b5cd0552604f6251ed352152e997'),
    })!;
    expect(p117.args['payloadId']).toBe(117);
    expect((p117.args['actions'] as Array<Record<string, unknown>>)[0]?.['target']).toBe('0xb4fd1d9a8cf9b5cd0552604f6251ed352152e997');
    // Byte-exact: the two data blobs re-encode from the decoded actions.
    const abi = firstByKey('payloads.created').abi;
    const raw = decodeEventLog({ abi: [abi], topics: [PAYLOAD_CREATED, '0x00000000000000000000000000000000000000000000000000000000000001d7', CREATOR, LEVEL_1], data: ethData });
    const nonIndexed = abi.inputs.filter((i) => !i.indexed);
    expect(encodeAbiParameters(nonIndexed, nonIndexed.map((i) => (raw.args as Record<string, unknown>)[i.name as string]))).toBe(ethData);

    // The rest of the family round-trips through encodeLog.
    const queued = decodeWatchedLog(encodeLog(firstByKey('payloads.queued').abi, { payloadId: 471 }))!;
    expect(queued.args).toEqual({ payloadId: 471 });
    const exec = decodeWatchedLog(encodeLog(firstByKey('payloads.executor_set').abi, { accessLevel: 1, executor: ALICE, delay: 86400 }))!;
    expect(exec.args).toEqual({ accessLevel: 1, executor: ALICE.toLowerCase(), delay: 86400 });
    const aaveQueued = byKey('governor.proposal_queued').find((e) => e.abi.inputs.length === 3)!;
    const q = decodeWatchedLog(encodeLog(aaveQueued.abi, { proposalId: 523n, votesFor: 561138n * 10n ** 18n, votesAgainst: 0n }))!;
    expect(q.event.key).toBe('governor.proposal_queued');
    expect(q.args).toEqual({ proposalId: '523', votesFor: '561138000000000000000000', votesAgainst: '0' });
    // Indexed ProposalExecuted (Aave) and the non-indexed OZ one both decode under the same key.
    const aaveExec = byKey('governor.proposal_executed').find((e) => e.abi.inputs[0]?.indexed)!;
    expect(decodeWatchedLog(encodeLog(aaveExec.abi, { proposalId: 523n }))!.args).toEqual({ proposalId: '523' });
    const ozExec = byKey('governor.proposal_executed').find((e) => !e.abi.inputs[0]?.indexed)!;
    expect(decodeWatchedLog(encodeLog(ozExec.abi, { proposalId: 608n }))!.args).toEqual({ proposalId: '608' });
    const guardian = decodeWatchedLog(encodeLog(firstByKey('ownable.guardian_updated').abi, { oldGuardian: ALICE, newGuardian: BOB }))!;
    expect(guardian.args).toEqual({ oldGuardian: ALICE.toLowerCase(), newGuardian: BOB.toLowerCase() });
  });

  it('registers the Maker auth, Chainlink aggregator and Curve ownership keys with the agreed category/severity', () => {
    // key: [category, severity, topic0 = keccak256 of the canonical signature]
    const want: Record<string, [string, string, Hex]> = {
      'auth.rely': ['access', 'critical', '0xdd0e34038ac38b2a1ce960229778ac48a8719bc900b6c4f8d0475c6e8b385a60'],
      'auth.deny': ['access', 'high', '0x184450df2e323acec0ed3b5c7531b81f9b4cdef7914dfd4c0a4317416bb5251b'],
      'ownable.transfer_requested': ['ownership', 'high', '0xed8889f560326eb138920d842192f0eb3dd22b4f139c87a2c57538e05bae1278'],
      'ownable.commit_ownership': ['ownership', 'high', '0x2f56810a6bf40af059b96d3aea4db54081f378029a518390491093a7b67032e9'],
      'ownable.apply_ownership': ['ownership', 'critical', '0xebee2d5739011062cb4f14113f3b36bf0ffe3da5c0568f64189d1012a1189105'],
      'oracle.aggregator_proposed': ['parameters', 'high', '0xc0f151710f03d713b71d9970cee0d5b11ddc9a7552abaa3f6ee818010f21600d'],
      'oracle.aggregator_confirmed': ['parameters', 'critical', '0x33745f67a407dcb785417f9c123dd3641479a102674b6e35c1f10975625b90e9'],
    };
    for (const [key, [category, severity, topic0]] of Object.entries(want)) {
      const ev = firstByKey(key);
      expect(ev.category, key).toBe(category);
      expect(ev.severity, key).toBe(severity);
      expect(ev.topic0, key).toBe(topic0);
      expect(byKey(key).length, key).toBe(1);
    }
    const file = byKey('auth.file');
    expect(file.every((e) => e.category === 'parameters' && e.severity === 'info')).toBe(true);
    expect(file.map((e) => e.topic0).sort()).toEqual(
      [
        '0xe986e40cc8c151830d4f61050f4fb2e4add8567caad2d5f5496f9158e91fe4c7', // File(bytes32,uint256)
        '0x8fef588b5fc1afbf5b2f06c1a435d513f208da2e6704c3d8f0e0ec91167066ba', // File(bytes32,address)
        '0x851aa1caf4888170ad8875449d18f0f512fd6deb2a6571ea1a41fb9f95acbcd1', // File(bytes32,bytes32,uint256)
        '0x4ff2caaa972a7c6629ea01fae9c93d73cc307d13ea4c369f9bbbb7f9b7e9461d', // File(bytes32,bytes32,address)
      ].sort(),
    );
    // Curve's NewAdmin(address indexed admin) has the same topic0 as the Compound Timelock entry:
    // one registry entry, generic phrasing.
    expect(firstByKey('timelock.new_admin').topic0).toBe('0x71614071b88dee5e0b2ae578a9dd7b2ebbe9ae832ba419dc0242cd065a290b6c');
    expect(byKey('timelock.new_admin').length).toBe(1);
  });

  it('registers the Compound delegator events with non-indexed params and the right severity', () => {
    const impl = firstByKey('proxy.new_implementation');
    expect(impl.topic0).toBe('0xd604de94d45953f9138079ec1b82d533cb2160c906d1076d1f7ed54befbca97a');
    expect(impl.category).toBe('upgrade');
    expect(impl.severity).toBe('critical');
    expect(impl.abi.inputs.map((i) => i.indexed ?? false)).toEqual([false, false]);
    expect(byKey('proxy.new_implementation').length).toBe(1);

    const pending = firstByKey('proxy.new_pending_implementation');
    expect(pending.topic0).toBe('0xe945ccee5d701fc83f9b8aa8ca94ea4219ec1fcbd4f4cab4f0ea57c5c3e1d815');
    expect(pending.category).toBe('upgrade');
    expect(pending.severity).toBe('high');
    expect(pending.abi.inputs.map((i) => i.indexed ?? false)).toEqual([false, false]);
  });

  it('severityRank orders critical > high > info', () => {
    expect(severityRank('critical')).toBe(3);
    expect(severityRank('high')).toBe(2);
    expect(severityRank('info')).toBe(1);
  });
});

describe('decodeWatchedLog', () => {
  it('decodes Upgraded with a lowercased implementation address', () => {
    const ev = firstByKey('proxy.upgraded');
    const decoded = decodeWatchedLog(encodeLog(ev.abi, { implementation: ALICE }));
    expect(decoded).not.toBeNull();
    expect(decoded!.event.key).toBe('proxy.upgraded');
    expect(decoded!.event.severity).toBe('critical');
    expect(decoded!.args).toEqual({ implementation: ALICE.toLowerCase() });
    expect(decoded!.initAnchor).toBe(false);
  });

  it('flags OwnershipTransferred from the zero address as init, others not', () => {
    const ev = firstByKey('ownable.transferred');
    const init = decodeWatchedLog(encodeLog(ev.abi, { previousOwner: ZERO, newOwner: ALICE }));
    expect(init!.event.key).toBe('ownable.transferred');
    expect(init!.args).toEqual({ previousOwner: ZERO, newOwner: ALICE.toLowerCase() });
    expect(init!.initAnchor).toBe(true);

    const real = decodeWatchedLog(encodeLog(ev.abi, { previousOwner: ALICE, newOwner: BOB }));
    expect(real!.initAnchor).toBe(false);
    expect(real!.args).toEqual({ previousOwner: ALICE.toLowerCase(), newOwner: BOB.toLowerCase() });
  });

  it('decodes ChangedThreshold with bigint -> decimal string', () => {
    const ev = firstByKey('safe.changed_threshold');
    const decoded = decodeWatchedLog(encodeLog(ev.abi, { threshold: 3n }));
    expect(decoded!.event.key).toBe('safe.changed_threshold');
    expect(decoded!.args).toEqual({ threshold: '3' });
    expect(typeof decoded!.args['threshold']).toBe('string');
    expect(decoded!.initAnchor).toBe(false);
  });

  it('decodes both AddedOwner layouts (non-indexed v1.3 and indexed v1.4.1)', () => {
    const layouts = byKey('safe.added_owner');
    expect(layouts.length).toBe(2);
    const nonIndexed = layouts.find((l) => !l.abi.inputs[0]?.indexed)!;
    const indexed = layouts.find((l) => l.abi.inputs[0]?.indexed)!;

    const logA = encodeLog(nonIndexed.abi, { owner: ALICE });
    expect(logA.topics.length).toBe(1);
    expect(logA.data).not.toBe('0x');
    const a = decodeWatchedLog(logA);
    expect(a!.event.key).toBe('safe.added_owner');
    expect(a!.event.abi.inputs[0]?.indexed).toBeFalsy();
    expect(a!.args).toEqual({ owner: ALICE.toLowerCase() });

    const logB = encodeLog(indexed.abi, { owner: ALICE });
    expect(logB.topics.length).toBe(2);
    expect(logB.data).toBe('0x');
    const b = decodeWatchedLog(logB);
    expect(b!.event.key).toBe('safe.added_owner');
    expect(b!.event.abi.inputs[0]?.indexed).toBe(true);
    expect(b!.args).toEqual({ owner: ALICE.toLowerCase() });
  });

  it('flags Initialized(version == 1) as init and SafeSetup always', () => {
    const v4 = firstByKey('proxy.initialized');
    expect(decodeWatchedLog(encodeLog(v4.abi, { version: 1 }))!.initAnchor).toBe(true);
    expect(decodeWatchedLog(encodeLog(v4.abi, { version: 2 }))!.initAnchor).toBe(false);

    const v5 = firstByKey('proxy.initialized_v5');
    const d5 = decodeWatchedLog(encodeLog(v5.abi, { version: 1n }))!;
    expect(d5.event.key).toBe('proxy.initialized_v5');
    expect(d5.args).toEqual({ version: '1' });
    expect(d5.initAnchor).toBe(true);

    const setup = firstByKey('safe.setup');
    const s = decodeWatchedLog(
      encodeLog(setup.abi, {
        initiator: ALICE,
        owners: [ALICE, BOB],
        threshold: 2n,
        initializer: ZERO,
        fallbackHandler: BOB,
      }),
    )!;
    expect(s.event.key).toBe('safe.setup');
    expect(s.initAnchor).toBe(true);
    expect(s.args).toEqual({
      initiator: ALICE.toLowerCase(),
      owners: [ALICE.toLowerCase(), BOB.toLowerCase()],
      threshold: '2',
      initializer: ZERO,
      fallbackHandler: BOB.toLowerCase(),
    });
  });

  it('decodes NewImplementation from data and flags the first assignment (old = 0x0) as init', () => {
    const ev = firstByKey('proxy.new_implementation');
    const first = encodeLog(ev.abi, { oldImplementation: ZERO, newImplementation: ALICE });
    expect(first.topics.length).toBe(1); // nothing indexed: both addresses live in data
    expect(first.data.length).toBe(2 + 64 * 2);
    const init = decodeWatchedLog(first)!;
    expect(init.event.key).toBe('proxy.new_implementation');
    expect(init.event.severity).toBe('critical');
    expect(init.args).toEqual({ oldImplementation: ZERO, newImplementation: ALICE.toLowerCase() });
    expect(init.initAnchor).toBe(true);

    const real = decodeWatchedLog(encodeLog(ev.abi, { oldImplementation: ALICE, newImplementation: BOB }))!;
    expect(real.args).toEqual({ oldImplementation: ALICE.toLowerCase(), newImplementation: BOB.toLowerCase() });
    expect(real.initAnchor).toBe(false);
  });

  it('decodes NewPendingImplementation as high and never as init', () => {
    const ev = firstByKey('proxy.new_pending_implementation');
    const d = decodeWatchedLog(encodeLog(ev.abi, { oldPendingImplementation: ZERO, newPendingImplementation: BOB }))!;
    expect(d.event.key).toBe('proxy.new_pending_implementation');
    expect(d.event.severity).toBe('high');
    expect(d.args).toEqual({ oldPendingImplementation: ZERO, newPendingImplementation: BOB.toLowerCase() });
    expect(d.initAnchor).toBe(false);
  });

  // ---- 2026-09-07: Maker auth, Chainlink aggregator proxy, Curve ownership -------------------

  it('decodes Rely / Deny with the ward in topics and never flags them as init by itself', () => {
    const rely = firstByKey('auth.rely');
    const logR = encodeLog(rely.abi, { usr: ALICE });
    expect(logR.topics.length).toBe(2);
    expect(logR.data).toBe('0x');
    const r = decodeWatchedLog(logR)!;
    expect(r.event.key).toBe('auth.rely');
    expect(r.event.severity).toBe('critical');
    expect(r.args).toEqual({ usr: ALICE.toLowerCase() });
    // The deploying tx's Rely(msg.sender) is flagged by the watcher layers, not by the decoder.
    expect(r.initAnchor).toBe(false);

    const deny = firstByKey('auth.deny');
    const d = decodeWatchedLog(encodeLog(deny.abi, { usr: BOB }))!;
    expect(d.event.key).toBe('auth.deny');
    expect(d.event.severity).toBe('high');
    expect(d.args).toEqual({ usr: BOB.toLowerCase() });
    expect(d.initAnchor).toBe(false);
  });

  it('decodes all four File overloads under the single auth.file key, keeping bytes32 names raw', () => {
    const layouts = byKey('auth.file');
    const LINE = '0x6c696e6500000000000000000000000000000000000000000000000000000000' as const; // "line"
    const ETH_A = '0x4554482d41000000000000000000000000000000000000000000000000000000' as const; // "ETH-A"
    const VOW = '0x766f770000000000000000000000000000000000000000000000000000000000' as const; // "vow"
    const pick = (n: number, last: string) => layouts.find((l) => l.abi.inputs.length === n && l.abi.inputs[n - 1]?.type === last)!;

    const g = decodeWatchedLog(encodeLog(pick(2, 'uint256').abi, { what: LINE, data: 1_000_000n * 10n ** 45n }))!;
    expect(g.event.key).toBe('auth.file');
    expect(g.event.category).toBe('parameters');
    expect(g.args).toEqual({ what: LINE, data: (1_000_000n * 10n ** 45n).toString() });
    expect(g.initAnchor).toBe(false);

    const ga = decodeWatchedLog(encodeLog(pick(2, 'address').abi, { what: VOW, data: ALICE }))!;
    expect(ga.event.key).toBe('auth.file');
    expect(ga.args).toEqual({ what: VOW, data: ALICE.toLowerCase() });

    const i = decodeWatchedLog(encodeLog(pick(3, 'uint256').abi, { ilk: ETH_A, what: LINE, data: 5n }))!;
    expect(i.event.key).toBe('auth.file');
    expect(i.args).toEqual({ ilk: ETH_A, what: LINE, data: '5' });

    const ia = decodeWatchedLog(encodeLog(pick(3, 'address').abi, { ilk: ETH_A, what: VOW, data: BOB }))!;
    expect(ia.event.key).toBe('auth.file');
    expect(ia.args).toEqual({ ilk: ETH_A, what: VOW, data: BOB.toLowerCase() });
    // The two-param and three-param overloads have different topic counts, so they cannot be confused.
    expect(encodeLog(pick(2, 'uint256').abi, { what: LINE, data: 1n }).topics.length).toBe(2);
    expect(encodeLog(pick(3, 'uint256').abi, { ilk: ETH_A, what: LINE, data: 1n }).topics.length).toBe(3);

    // 2026-10-07: `spot` and `spotExpiry` are an oracle's price write (a keeper's poke on two Arbitrum engines filed them
    // every one to five minutes and made up a quarter of a morning's "real control changes"). Not stored, in any overload.
    const ascii = (t: string) => `0x${[...t].map((ch) => ch.charCodeAt(0).toString(16).padStart(2, '0')).join('').padEnd(64, '0')}` as Hex;
    expect(decodeWatchedLog(encodeLog(pick(3, 'uint256').abi, { ilk: ascii('RAIN-A'), what: ascii('spot'), data: 5n }))).toBeNull();
    expect(decodeWatchedLog(encodeLog(pick(3, 'uint256').abi, { ilk: ascii('RAIN-A'), what: ascii('spotExpiry'), data: 1_791_300_000n }))).toBeNull();
    expect(decodeWatchedLog(encodeLog(pick(2, 'uint256').abi, { what: ascii('spot'), data: 5n }))).toBeNull();
    // Parameters with nearby names are still control changes.
    for (const what of ['spotter', 'line', 'dust', 'duty', 'mat', 'pip']) {
      expect(decodeWatchedLog(encodeLog(pick(3, 'uint256').abi, { ilk: ETH_A, what: ascii(what), data: 5n }))?.event.key, what).toBe('auth.file');
    }
    expect(isOraclePriceFile('auth.file', { what: ascii('spot') })).toBe(true);
    expect(isOraclePriceFile('auth.rely', { what: ascii('spot') })).toBe(false);
    expect([...ORACLE_FILE_WHATS].sort()).toEqual(['spot', 'spotExpiry']);
  });

  it('decodes the Chainlink aggregator proxy pair and OwnershipTransferRequested', () => {
    const proposed = firstByKey('oracle.aggregator_proposed');
    const p = decodeWatchedLog(encodeLog(proposed.abi, { current: ALICE, proposed: BOB }))!;
    expect(p.event.key).toBe('oracle.aggregator_proposed');
    expect(p.event.severity).toBe('high');
    expect(p.args).toEqual({ current: ALICE.toLowerCase(), proposed: BOB.toLowerCase() });
    expect(p.initAnchor).toBe(false);

    const confirmed = firstByKey('oracle.aggregator_confirmed');
    const c = decodeWatchedLog(encodeLog(confirmed.abi, { previous: ALICE, latest: BOB }))!;
    expect(c.event.key).toBe('oracle.aggregator_confirmed');
    expect(c.event.severity).toBe('critical');
    expect(c.args).toEqual({ previous: ALICE.toLowerCase(), latest: BOB.toLowerCase() });
    expect(c.initAnchor).toBe(false);

    const requested = firstByKey('ownable.transfer_requested');
    const r = decodeWatchedLog(encodeLog(requested.abi, { from: ALICE, to: BOB }))!;
    expect(r.event.key).toBe('ownable.transfer_requested');
    expect(r.event.category).toBe('ownership');
    expect(r.args).toEqual({ from: ALICE.toLowerCase(), to: BOB.toLowerCase() });
  });

  it('decodes Curve CommitOwnership / ApplyOwnership from data (non-indexed admin)', () => {
    const commit = firstByKey('ownable.commit_ownership');
    const logC = encodeLog(commit.abi, { admin: ALICE });
    expect(logC.topics.length).toBe(1);
    expect(logC.data.length).toBe(2 + 64);
    const c = decodeWatchedLog(logC)!;
    expect(c.event.key).toBe('ownable.commit_ownership');
    expect(c.event.severity).toBe('high');
    expect(c.args).toEqual({ admin: ALICE.toLowerCase() });

    const apply = firstByKey('ownable.apply_ownership');
    const a = decodeWatchedLog(encodeLog(apply.abi, { admin: BOB }))!;
    expect(a.event.key).toBe('ownable.apply_ownership');
    expect(a.event.severity).toBe('critical');
    expect(a.args).toEqual({ admin: BOB.toLowerCase() });
    expect(a.initAnchor).toBe(false);

    // Curve NewAdmin(address indexed admin) decodes through the shared Compound entry.
    const newAdmin = firstByKey('timelock.new_admin');
    const n = decodeWatchedLog(encodeLog(newAdmin.abi, { newAdmin: BOB }))!;
    expect(n.event.key).toBe('timelock.new_admin');
    expect(n.args).toEqual({ newAdmin: BOB.toLowerCase() });
  });

  // ---- 2026-09-18: vault governance ----------------------------------------------------------

  it('decodes MetaMorpho SetCap (bytes32 market id in topics) and the RevokePending* umbrella key', () => {
    const MARKET = '0xb323495f7e4148be5643a4ea4a8221eef163e4bccfdedc2a6f4696baacbc86cc' as const;
    const cap = firstByKey('vault.cap_set');
    const log = encodeLog(cap.abi, { caller: ALICE, id: MARKET, cap: 1_000_000n * 10n ** 6n });
    expect(log.topics.length).toBe(3);
    const d = decodeWatchedLog(log)!;
    expect(d.event.key).toBe('vault.cap_set');
    expect(d.event.severity).toBe('high');
    expect(d.args).toEqual({ caller: ALICE.toLowerCase(), id: MARKET, cap: (1_000_000n * 10n ** 6n).toString() });
    expect(d.initAnchor).toBe(false);

    const revokes = byKey('vault.pending_revoked');
    const withId = revokes.find((e) => e.abi.name === 'RevokePendingCap')!;
    const noId = revokes.find((e) => e.abi.name === 'RevokePendingTimelock')!;
    const r1 = decodeWatchedLog(encodeLog(withId.abi, { caller: BOB, id: MARKET }))!;
    expect(r1.event.key).toBe('vault.pending_revoked');
    expect(r1.event.abi.name).toBe('RevokePendingCap');
    expect(r1.args).toEqual({ caller: BOB.toLowerCase(), id: MARKET });
    const r2 = decodeWatchedLog(encodeLog(noId.abi, { caller: BOB }))!;
    expect(r2.event.key).toBe('vault.pending_revoked');
    expect(r2.event.abi.name).toBe('RevokePendingTimelock');
    expect(r2.args).toEqual({ caller: BOB.toLowerCase() });
  });

  it('decodes Euler GovSetLTV (1e4 ratios in data) and GovSetGovernorAdmin, never as init', () => {
    const ltv = firstByKey('vault.ltv_set');
    const d = decodeWatchedLog(
      encodeLog(ltv.abi, { collateral: ALICE, borrowLTV: 8300, liquidationLTV: 8600, initialLiquidationLTV: 8600, targetTimestamp: 1_800_000_000n, rampDuration: 0 }),
    )!;
    expect(d.event.key).toBe('vault.ltv_set');
    expect(d.event.category).toBe('parameters');
    expect(d.args).toEqual({
      collateral: ALICE.toLowerCase(),
      borrowLTV: 8300,
      liquidationLTV: 8600,
      initialLiquidationLTV: 8600,
      targetTimestamp: 1_800_000_000, // uint48 decodes to a JS number (viem), only wider ints become strings
      rampDuration: 0,
    });
    expect(d.initAnchor).toBe(false);

    const gov = firstByKey('vault.governor_admin_set');
    const g = decodeWatchedLog(encodeLog(gov.abi, { newGovernorAdmin: ZERO }))!;
    expect(g.event.key).toBe('vault.governor_admin_set');
    expect(g.event.severity).toBe('critical');
    expect(g.args).toEqual({ newGovernorAdmin: ZERO });
    // Renouncing the governor (0x0) is the opposite of setup noise: it must stay a real event.
    expect(g.initAnchor).toBe(false);
  });

  it('returns null for unknown topic0 and for undecodable data', () => {
    expect(
      decodeWatchedLog({
        topics: ['0x' + 'ab'.repeat(32)] as Hex[],
        data: '0x',
      }),
    ).toBeNull();
    expect(decodeWatchedLog({ topics: [], data: '0x' })).toBeNull();
    // Right topic0 but data too short for any layout
    const ev = firstByKey('safe.changed_threshold');
    expect(decodeWatchedLog({ topics: [ev.topic0], data: '0x' })).toBeNull();
  });
});

describe('FiatToken non-indexed layouts (2026-10-02)', () => {
  it('decodes the real cbBTC OwnershipTransferred of 1 Oct 23:41 UTC (block 26,100,820, topics.length 1)', () => {
    const OT = keccak256(toBytes('OwnershipTransferred(address,address)'));
    const d = decodeWatchedLog({
      topics: [OT],
      data: '0x000000000000000000000000ce56d20689d836ec7a728ceb94a15746696c16e6000000000000000000000000bbc9b6001cf0a4fccffab7bdda1ab16cafb9db4f',
    })!;
    expect(d.event.key).toBe('ownable.transferred');
    expect(String(d.args.previousOwner).toLowerCase()).toBe('0xce56d20689d836ec7a728ceb94a15746696c16e6');
    expect(String(d.args.newOwner).toLowerCase()).toBe('0xbbc9b6001cf0a4fccffab7bdda1ab16cafb9db4f');
  });

  it('decodes the ZeppelinOS non-indexed Upgraded(address) and keeps the ERC-1967 indexed one', () => {
    const UP = keccak256(toBytes('Upgraded(address)'));
    const impl = '0x' + '00'.repeat(12) + '43506849d7c04f9138d1a2050bbf3a0c054402dd';
    const nonIndexed = decodeWatchedLog({ topics: [UP], data: impl as Hex })!;
    expect(nonIndexed.event.key).toBe('proxy.upgraded');
    expect(String(nonIndexed.args.implementation).toLowerCase()).toBe('0x43506849d7c04f9138d1a2050bbf3a0c054402dd');
    const indexed = decodeWatchedLog({ topics: [UP, impl as Hex], data: '0x' })!;
    expect(indexed.event.key).toBe('proxy.upgraded');
    expect(byKey('proxy.upgraded').length).toBe(3); // + Polygon PoS ProxyUpdated (2026-10-15)
    expect(byKey('ownable.transferred').length).toBe(2);

    // 2026-10-06: OwnerUpdated(address,address) is NOT an ownership transfer by signature alone. MassMoney's
    // SmartAccountOwnerResolver emits it as (massSmartAccount, owner); 12 of 13 rows in 18 hours were that.
    const ownerUpdated = decodeWatchedLog({
      topics: [
        '0x8292fce18fa69edf4db7b94ea2e58241df0ae57f97e0a6c9b29067028bf92d76',
        '0x000000000000000000000000edd8713fb585e3a7ca0bc14b94e309a7685bcd45',
        '0x00000000000000000000000024f8f0e9f3e12d78fb3a07d4f557658021700024',
      ],
      data: '0x',
    });
    expect(ownerUpdated).toBeNull();
    expect(EVENTS_BY_TOPIC0.has(keccak256(toBytes('OwnerChanged(address,address)')))).toBe(false);
  });
});

// 2026-10-15: the Polygon PoS StakeManagerProxy was upgraded on 13 Oct 2026 through the Polygon Timelock and the post said
// only "Timelock scheduled an operation". The real log: Ethereum tx 0x53ddccd0…b65, block 26,182,820, log index 236.
describe('Polygon PoS ProxyUpdated (2026-10-15)', () => {
  const STAKE_MANAGER_PROXY = '0x5e3ef299fddf15eaa0432e6e66473ace8c13d908';
  const log = {
    topics: [
      '0xd32d24edea94f55e932d9a008afc425a8561462d1b1f57bc6e508e9a6b9509e1',
      '0x000000000000000000000000428d1067b33b2bca826cf66344dbecbd5aa6506e',
      '0x0000000000000000000000003ad88467e40399dc6ae10427f8b0842348d9076c',
    ] as Hex[],
    data: '0x' as Hex,
  };

  it('has the topic0 of the receipt', () => {
    expect(keccak256(toBytes('ProxyUpdated(address,address)'))).toBe(log.topics[0]);
    expect(EVENTS_BY_TOPIC0.get(log.topics[0]!)?.map((e) => e.key)).toEqual(['proxy.upgraded']);
  });

  it('decodes the real StakeManagerProxy log as proxy.upgraded with the new and the old implementation', () => {
    const d = decodeWatchedLog({ ...log, address: '0x5e3EF299fDDf15eAa0432E6e66473ace8c13D908', chainId: 1 })!;
    expect(d.event.key).toBe('proxy.upgraded');
    expect(d.event.category).toBe('upgrade');
    expect(d.severity).toBe('critical');
    expect(d.args).toEqual({ _new: '0x428d1067b33b2bca826cf66344dbecbd5aa6506e', _old: '0x3ad88467e40399dc6ae10427f8b0842348d9076c' });
    expect(d.initAnchor).toBe(false);
  });

  it('decodes only for the verified Polygon PoS proxies', () => {
    expect(decodeWatchedLog({ ...log, address: ALICE, chainId: 1 })).toBeNull();
    expect(decodeWatchedLog({ ...log, address: STAKE_MANAGER_PROXY, chainId: 137 })).toBeNull();
    expect(decodeWatchedLog(log)).toBeNull();
    expect(emitterInScope('proxy.upgraded', 1, ALICE, log.topics[0])).toBe(false);
    // The ERC-1967 layouts of the same key stay open to every emitter.
    expect(emitterInScope('proxy.upgraded', 1, ALICE, firstByKey('proxy.upgraded').topic0)).toBe(true);
    const scope = emitterScopeOf('proxy.upgraded', log.topics[0])!;
    expect(scope.emitters[1]).toHaveLength(8);
    for (const a of scope.emitters[1]!) expect(decodeWatchedLog({ ...log, address: a, chainId: 1 })?.event.key, a).toBe('proxy.upgraded');
  });
});

describe('Moonwell names per chain (2026-10-27, gap scan row 4)', () => {
  const FEED = '0x3fCA08493283E79cbD1E733Ca3Cb8eC8C6074deC';
  it('0x3fCA…4deC is the ChainlinkOracle ProxyAdmin on Base only; on OP Mainnet it is a feed (short address)', () => {
    expect(moonwellContractName(FEED, 8453)).toBe('ChainlinkOracle ProxyAdmin');
    expect(moonwellContractName(FEED, 10)).toBeNull();
    expect(moonwellContractName(FEED)).toBeNull();
    // Names that agree on both chains still resolve without the chain.
    expect(moonwellContractName('0x5B710010586C1b728B047c3E42473c700eeA4026')).toBe('Pause Guardian');
    expect(moonwellContractName('0x5B710010586C1b728B047c3E42473c700eeA4026', 10)).toBe('Pause Guardian');
    expect(moonwellContractName('0x866b838b97Ee43F2c818B3cb5Cc77A0dc22003Fc', 10)).toBe('mVELO');
  });

  it('a setFeed call on OP Mainnet names the feed by address, not by the Base ProxyAdmin', () => {
    const data = encodeFunctionData({ abi: parseAbi(['function setFeed(string symbol, address feed)']), args: ['VELO', FEED] });
    const op = moonwellCallText(moonwellCall('0x2f1490bD6aD10C9CE42a2829afa13EAc0b746dcf', data, '0', 10));
    expect(op).toBe('setFeed(VELO, 0x3fca…4dec)');
  });
});

describe('Venus fixed-rate vault events (2026-11-01)', () => {
  it('decode VIP-674 logs 136 and 138 only from the controller and the FRV source', () => {
    const pad = (a: string) => `0x${'0'.repeat(24)}${a.slice(2).toLowerCase()}` as Hex;
    const created = { topics: ['0x5d9c31ffa0fecffd7cf379989a3c7af252f0335e0d2a1320b55245912c781f53', pad('0x19209BfF412472c203892Edf0C9F0320498d9bD7'), pad('0x490dc69d47061cdb6be9aff67e93fe454d62be72')] as Hex[], data: '0x' as Hex };
    const added = { topics: ['0xee63d5d44f58f70611ced9cd1a33959b421819575be6678e8cf04e0b6117323b', pad('0x19209BfF412472c203892Edf0C9F0320498d9bD7'), pad('0x1824caA965Ac05ae5C9C2819e045337e2cF5657c')] as Hex[], data: '0x' as Hex };
    expect(decodeWatchedLog({ ...created, address: '0x6D9e91cB766259af42619c14c994E694E57e6E85', chainId: 56 })?.event.key).toBe('venus.vault.created');
    expect(decodeWatchedLog({ ...added, address: '0x30908eddB9E94add7AC9944a0adda66d80B89143', chainId: 56 })?.event.key).toBe('venus.frv.resource_added');
    expect(decodeWatchedLog({ ...created, address: '0x30908eddB9E94add7AC9944a0adda66d80B89143', chainId: 56 })).toBeNull();
    expect(decodeWatchedLog({ ...created, address: '0x6D9e91cB766259af42619c14c994E694E57e6E85', chainId: 1 })).toBeNull();
  });
});

describe('ZKsync ProtocolUpgradeHandler events (2026-11-02)', () => {
  const PUH = '0xE30Dca3047B37dc7d88849dE4A4Dc07937ad5Ab3';
  const STAGE1 = '0xa22a67fa0ea12868c8e244dba6cdc254fb6d694216422568854f1204db8b0bd8' as Hex;
  const started = parseAbi(['event UpgradeStarted(bytes32 indexed _id, ((address target, uint256 value, bytes data)[] calls, address executor, bytes32 salt) _proposal)']);
  const T1 = '0xDd5CB8B9037357B4cD37391A073798f8aaB61076';
  const T2 = '0xC2a36181fB524a6bEfE639aFEd37A67e77d62cf1';

  it('stores UpgradeStarted with the call count and distinct targets, not the calldata', () => {
    const calls = [
      { target: T1, value: 0n, data: '0xac700e63' as Hex },
      { target: T2, value: 0n, data: ('0x99a88ec4' + '00'.repeat(64)) as Hex },
      { target: T2, value: 0n, data: '0x9623609d' as Hex },
    ];
    const topics = encodeEventTopics({ abi: started, eventName: 'UpgradeStarted', args: { _id: STAGE1 } }) as Hex[];
    const data = encodeAbiParameters(started[0].inputs.slice(1), [{ calls, executor: '0x0000000000000000000000000000000000000000', salt: `0x${'0'.repeat(64)}` }]);
    const d = decodeWatchedLog({ topics, data, address: PUH, chainId: 1 });
    expect(d?.event.key).toBe('puh.upgrade_started');
    expect(d?.args).toMatchObject({ _id: STAGE1, callCount: 3, targets: [T1.toLowerCase(), T2.toLowerCase()] });
    expect(d?.args).not.toHaveProperty('_proposal');
    expect(zksyncUpgradeLabel(STAGE1)).toBe('ZIP-18 (v31) stage 1 of 2');
  });

  it('decodes UpgradeExecuted (0xf6224a99) only from the handler', () => {
    const log = { topics: [toEventSelector('UpgradeExecuted(bytes32)'), STAGE1] as Hex[], data: '0x' as Hex };
    expect(log.topics[0]!.slice(0, 10)).toBe('0xf6224a99');
    expect(decodeWatchedLog({ ...log, address: PUH, chainId: 1 })?.event.key).toBe('puh.upgrade_executed');
    expect(decodeWatchedLog({ ...log, address: '0x8dAD44564EB2c1E6470Ae4eb8E23C3c21e0cdCC3', chainId: 1 })).toBeNull();
  });
});

describe('Compound III Comet extended pauses (2026-11-02)', () => {
  const COMET_ARB_USDC = '0x9c4ec768c28520b50860ea7a15bd7213a9ff58bf';

  it('decodes the 30 Oct Arbitrum CollateralSupplyPauseAction logs (tx 0x4502…12ea0 true, 0x3c60…9adf false)', () => {
    const topics = ['0x713af2e2b27554ab144cbe5eb22fff2f702d1ed7168cefd83a7ca6f8be1369ec'] as Hex[];
    const on = decodeWatchedLog({ topics, data: `0x${'0'.repeat(63)}1` as Hex, address: COMET_ARB_USDC, chainId: 42161 });
    expect(on).toMatchObject({ event: { key: 'pause.state_changed', severity: 'high' }, args: { collateralSupplyPaused: true } });
    const off = decodeWatchedLog({ topics, data: `0x${'0'.repeat(64)}` as Hex, address: COMET_ARB_USDC, chainId: 42161 });
    expect(off?.args).toEqual({ collateralSupplyPaused: false });
  });

  it('decodes per-collateral pauses and deactivation with the asset index', () => {
    const asset = decodeWatchedLog({
      topics: [toEventSelector('CollateralAssetSupplyPauseAction(uint24,bool)')] as Hex[],
      data: `0x${'0'.repeat(63)}3${'0'.repeat(63)}1` as Hex,
      address: COMET_ARB_USDC,
      chainId: 42161,
    });
    expect(asset?.args).toEqual({ assetIndex: 3, collateralAssetSupplyPaused: true });
    const off = decodeWatchedLog({ topics: [toEventSelector('CollateralDeactivated(uint24)')] as Hex[], data: `0x${'0'.repeat(63)}2` as Hex, address: COMET_ARB_USDC, chainId: 42161 });
    expect(off).toMatchObject({ event: { key: 'lending.comet_collateral_deactivated', severity: 'high' }, args: { assetIndex: 2 } });
  });

  it('names collaterals of the 20 tracked Comets by index (dv, read on chain 2026-11-03)', () => {
    const keys = Object.keys(COMET_COLLATERALS);
    expect(keys).toHaveLength(20);
    for (const k of keys) {
      expect(k).toMatch(/^(1|10|137|8453|42161):0x[0-9a-f]{40}$/);
      expect(COMET_COLLATERALS[k]!.length).toBeGreaterThan(0);
      expect(COMET_COLLATERALS[k]!.length).toBeLessThanOrEqual(24); // the extension's pause flags are uint24
    }
    // The same address is a different market on Base (cUSDbCv3) and Arbitrum (cUSDCv3)
    expect(cometCollateralSymbol(8453, COMET_ARB_USDC, { assetIndex: 1 })).toBe('WETH');
    expect(cometCollateralSymbol(42161, COMET_ARB_USDC.toUpperCase().replace('0X', '0x'), { assetIndex: 1 })).toBe('GMX');
    expect(cometCollateralName(42161, COMET_ARB_USDC, { assetIndex: '8' })).toBe('tBTC (collateral #8)');
    expect(cometCollateralName(42161, COMET_ARB_USDC, { assetIndex: 9 })).toBe('collateral asset #9');
    expect(cometCollateralName(1, COMET_ARB_USDC, { assetIndex: 0 })).toBe('collateral asset #0');
    expect(cometCollateralName(undefined, undefined, {})).toBe('collateral asset #?');
    expect(cometCollateralTitle(42161, COMET_ARB_USDC, { assetIndex: 9 })).toBe('Collateral asset #9');
    expect(cometCollateralTitle(8453, '0xb125e6687d4313864e53df431d5425969c15eb2f', { assetIndex: 0 })).toBe('cbETH (collateral #0)');
    expect(cometExtendedPause({ assetIndex: 0, collateralAssetSupplyPaused: true }, 42161, COMET_ARB_USDC)).toEqual({ paused: true, subject: 'supply of ARB (collateral #0)' });
  });
});
