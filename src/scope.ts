import { keccak256, toHex, type Hex } from 'viem';

/**
 * Emitter scopes (2026-10-07): event keys that are only stored when the log comes from a listed contract.
 *
 * A signature is not a meaning. `Start()` and `Stop()` are Sky BeamState's kill switch, and they are also what an
 * unrelated BNB token emits inside a swap: event 12720040 was stored as "BeamState started again" on a memecoin,
 * and a `Stop()` from any contract would have been a `high` "BeamState stopped". The chain-wide emitter check made
 * before the `beam.*` keys went in covered four of our six chains; a check like that is a snapshot, and anybody can
 * deploy a contract tomorrow that emits the same topic. Keys whose description names one specific contract family
 * are therefore tied to that family's addresses here, and a log from anywhere else decodes to nothing.
 *
 * A scope covers every key under a `prefix`, or (2026-10-08) individual event `signatures` that were added as extra
 * layouts of a shared key: the Aragon Voting events decode as `governor.proposal_created` / `_executed`, and only
 * for the Voting apps listed here, while the OpenZeppelin and Bravo layouts of the same keys stay open to anyone.
 *
 * Adding a deployment on another chain means adding its address below (and seeding it): not recording a new
 * BeamState for a day is better than recording a stranger's `Stop()` as Sky's.
 */
export interface EmitterScope {
  /** Every event key with this prefix is scoped. */
  prefix?: string;
  /** Canonical event signatures (`Name(type,type)`) that are scoped whatever key they decode to. */
  signatures?: readonly string[];
  /** chain id -> lowercase addresses allowed to emit those keys. */
  emitters: Readonly<Record<number, readonly string[]>>;
}

export const EMITTER_SCOPES: readonly EmitterScope[] = [
  {
    // ZKsync ProtocolUpgradeHandler (2026-11-02, seed coverage row): UpgradeExecuted / Unfreeze / ... are generic names.
    prefix: 'puh.',
    emitters: { 1: ['0xe30dca3047b37dc7d88849de4a4dc07937ad5ab3'] },
  },
  {
    // ZKsync GovernanceUpgradeTimers (2026-11-02): the ZKsync OS one (batch 13) and the Era one (batch 14).
    prefix: 'upgradetimer.',
    emitters: { 1: ['0xef9c343ea2241748028e8258890f50f0644bcd42', '0x8dad44564eb2c1e6470ae4eb8e23c3c21e0cdcc3'] },
  },
  {
    // Venus InstitutionalVaultController (2026-11-01, seed batch 12): generic names (VaultCreated, OracleUpdated, ...).
    prefix: 'venus.vault.',
    emitters: { 56: ['0x6d9e91cb766259af42619c14c994e694e57e6e85'] },
  },
  {
    // Venus U Liquidity Hub FRV source (2026-11-01, seed batch 12; BeaconProxy, beacon 0x8a5e…7f1d).
    prefix: 'venus.frv.',
    emitters: { 56: ['0x30908eddb9e94add7ac9944a0adda66d80b89143'] },
  },
  {
    // Sky PAS BeamState (seed-lending.ts): Configurator.beamState() on each chain, verified 2026-10-03 / 2026-10-05.
    prefix: 'beam.',
    emitters: {
      1: ['0x1a1879e66547f90bff87d45a5b0335950e019e02'],
      42161: ['0x11cfefea67b18de9046a6250555d438854ffeeda'],
    },
  },
  {
    // Aragon Voting and Curve's fork of it. Layouts read from live logs on 2026-10-08: Lido vote 205 (StartVote, 3
    // arguments), Curve ownership vote 1501 and parameter vote 102 (StartVote, 7 arguments), Curve ownership vote 1499
    // (ExecuteVote, tx 0x08dc49f3…ead3). Lido DAO Voting, Curve Ownership Voting, Curve Parameter Voting.
    signatures: ['StartVote(uint256,address,string)', 'StartVote(uint256,address,string,uint256,uint256,uint256,uint256)', 'ExecuteVote(uint256)'],
    emitters: {
      1: ['0x2e59a20f205bb85a89c53f1936454680651e618e', '0xe478de485ad2fe566d49342cbd03e49ed7db3356', '0xbcff8b0b9419b9a88c44546519b1e909cf330399'],
    },
  },
  {
    // Polygon PoS L1 proxies (2026-10-15): `ProxyUpdated(_new, _old)` decodes as `proxy.upgraded` only for these. Each
    // has the event in its Sourcify full-match ABI (read 2026-10-15) and emits (new implementation, old one):
    // Polygon `Proxy` (DepositManagerProxy, GovernanceProxy, RootChainProxy, WithdrawManagerProxy), matic
    // `UpgradableProxy` (StakeManagerProxy) and pos-portal `UpgradableProxy` (ERC20PredicateProxy,
    // EtherPredicateProxy, RootChainManagerProxy). The StakeManagerProxy upgrade of 13 Oct (tx 0x53ddccd0…b65) was the
    // case. Registry and StakingInfo are seeded too but are not proxies and do not declare it.
    signatures: ['ProxyUpdated(address,address)'],
    emitters: {
      1: [
        '0x5e3ef299fddf15eaa0432e6e66473ace8c13d908', // StakeManagerProxy
        '0x401f6c983ea34274ec46f84d70b31c151321188b', // DepositManagerProxy
        '0x6e7a5820bad6ceba8ef5ea69c0c92ebbdac9ce48', // GovernanceProxy
        '0x86e4dc95c7fbdbf52e33d563bbdb00823894c287', // RootChainProxy
        '0x2a88696e0ffa76baa1338f2c74497cc013495922', // WithdrawManagerProxy
        '0xa0c68c638235ee32657e8f720a23cec1bfc77c77', // RootChainManagerProxy
        '0x40ec5b33f54e0e8a33a975908c5ba1c14e5bbbdf', // ERC20PredicateProxy
        '0x8484ef722627bf18ca5ae6bcf031c23e6e922b30', // EtherPredicateProxy
      ],
    },
  },
  {
    // Sky Chief (2026-10-10): `Lift(address)` is a short, generic signature; only the chief that DSPause names as
    // its authority counts (pause.authority() read on 2026-10-10; verified source "Chief").
    prefix: 'chief.',
    emitters: {
      1: ['0x929d9a1435662357f54adcf64dcee4d6b867a6f9'],
    },
  },
  {
    // ZKsync ValidatorTimelock (2026-10-12): the current one (CTM.validatorTimelockPostV29()) and the previous one,
    // both rows of the coverage seed. `NewExecutionDelay` is a name any timelock-like contract may use.
    prefix: 'zksync.',
    emitters: {
      1: ['0x2e5110cf18678ec99818bfaa849b8c881744b776', '0x8c0bfc04ada21fd496c55b8c50331f904306f564'],
    },
  },
  {
    // Sky StarGuards (2026-10-11): Spark, Grove and Osero. `Plot`, `Exec` and `Drop` are names any contract may use.
    // Each has wards(MCD_PAUSE_PROXY) = 1 and maxDelay() 604,800 (read on 2026-10-11).
    prefix: 'starguard.',
    emitters: {
      1: ['0x6605aa120fe8b656482903e7757babf56947e45e', '0xfc51caa049e8894becffb68c61095c3f3ec8a880', '0xbfa2d1da838e55a74c61699e164cdff8cf0cf0e2'],
    },
  },
  {
    // Spark Executor (2026-10-13): Aave's ArbitrumBridgeExecutor declares the same ActionsSet events, and a fork
    // of either would too. Only the seeded Executor on Arbitrum, whose verified source and live logs were read
    // (delay() 0, gracePeriod() 604,800, actionsSetCount() 9 on 2026-10-13).
    // 2026-10-19: Lido's CrossChainExecutor on BNB (docs.lido.fi "a.DI governance forwarding"; verified source
    // "CrossChainExecutor", src/Lido/contracts/CrossChainExecutor.sol, the three ActionsSet signatures identical to the
    // Spark Executor's; getDelay() 0, getGracePeriod() 86,400, getGuardian() 0x0). It has never queued a set
    // (getActionsSetCount() 0 at block 128,542,543), so no live log of its own was available to check.
    prefix: 'executor.',
    emitters: {
      42161: ['0x65d946e533748a998b1f0e430803e39a6388f7a1'],
      56: ['0x8e5175d17f74d1d512de59b2f5d5a5d8177a123d'],
    },
  },
  {
    // StarkWare Proxy (2026-10-19): the same Proxy contract runs every StarkEx deployment (dYdX v3, Immutable X,
    // Sorare ...), so its upgrade events are only stored for the twelve Starknet L1 proxies we seed (seed-coverage.ts,
    // "Starknet"), each verified on Sourcify as "Proxy" with these events in its ABI (read 2026-10-19).
    prefix: 'starkware.',
    emitters: {
      1: [
        '0xc662c410c0ecf747543f5ba90660f6abebd9c8c4', // Starknet core contract
        '0x47312450b3ac8b5b8e247a6bb6d523e7605bdb60', // SHARP verifier (GpsStatementVerifier proxy)
        '0x0c5ae94f8939182f2d06097025324d1e537d5b60', // StarkGate Manager
        '0x1268cc171c54f2000402dff20e93e60df4c96812', // StarkGate Registry
        '0xf5b6ee2caeb6769659f6c091d209dfdcaf3f69eb', // StarkGate multi-token bridge
        '0xae0ee0a63a2ce6baeeffe56e7714fb4efe48d419', // StarkGate ETH bridge
        '0xf6080d9fbeebcd44d89affbfd42f098cbff92816', // StarkGate USDC bridge
        '0xbb3400f107804dfb482565ff1ec8d8ae66747605', // StarkGate USDT bridge
        '0x283751a21eafbfcd52297820d27c1f1963d9b5b4', // StarkGate WBTC bridge
        '0xce5485cfb26914c5dce00b9baf0580364dafc7a4', // StarkGate STRK bridge
        '0xbf67f59d2988a46fbff7ed79a621778a3cd3985b', // StarkGate wstETH bridge
        '0xca14057f85f2662257fd2637fdec558626bce554', // StarkGate DAI bridge
      ],
    },
  },
  {
    // Lido Dual Governance (2026-10-19): `GovernanceSet`, `ProposalScheduled`, `ProposalSubmitted` ... are names any
    // governance contract may use. Only the EmergencyProtectedTimelock, DualGovernance and the TimelockedGovernance
    // (emergency governance) listed on docs.lido.fi "Dual Governance", each verified on Sourcify (read 2026-10-19).
    prefix: 'dualgov.',
    emitters: {
      1: ['0xce0425301c85c5ea2a0873a2dee44d78e02d2316', '0xc1db28b3301331277e307fdcff8de28242a4486e', '0x553337946f2fab8911774b20025fa776b76a7cce'],
    },
  },
  {
    // a.DI CrossChainController (2026-10-19): Aave's on our six chains (bgd-labs/aave-address-book
    // GovernanceV3<Chain>.CROSS_CHAIN_CONTROLLER) and Lido's own pair on Ethereum and BNB (docs.lido.fi "a.DI
    // governance forwarding"). Forks of a.DI exist elsewhere; only these, each with code and a verified implementation.
    prefix: 'adi.',
    emitters: {
      1: ['0xed42a7d8559a463722ca4bed50e0cc05a386b0e1', '0x93559892d3c7f66de4570132d68b69bd3c369a7c'],
      42161: ['0xcbfb78a3eeaa611b826e37c80e4126c8787d29f0'],
      8453: ['0x529467c76f234f2bd359d7ecf7c660a2846b04e2'],
      10: ['0x48a9fe90bce5eed790f3f4ce192d1c0b351fd4ca'],
      137: ['0xf6b99959f0b5e79e1cc7062e12af632ceb18ef0d'],
      56: ['0x9d33ee6543c9b2c8c183b8fb58fb089266cffa19', '0x40c4464fca8cacd550c33b39d674fc257966022f'],
    },
  },
  {
    // Lighter UpgradeGatekeeper (2026-10-16): the zkSync Lite gatekeeper's event names, which other forks share. Only
    // the gatekeeper that is the ERC-1967 admin and getMaster() of the ZkLighter proxy 0x3B4D…5ca7 (verified source
    // "UpgradeGatekeeper", zkLighterProxy() = that proxy, read on 2026-10-16). Seeded in seed-coverage.ts.
    prefix: 'lighter.',
    emitters: {
      1: ['0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67'],
    },
  },
  {
    // SSV Network (2026-10-16): `OracleReplaced(uint32,address,address)` is a generic name. Only the SSVNetwork proxy
    // (owner() = the SSV DAO multisig, implementation verified on Sourcify, read on 2026-10-16). Seeded.
    prefix: 'ssv.',
    emitters: {
      1: ['0xdd9bc35ae942ef0cfa76930954a156b3ff30a4e1'],
    },
  },
  {
    // Moonwell TemporalGovernor (2026-10-17): `QueuedTransaction` / `ExecutedTransaction` are names any timelock-like
    // contract may use. Only the two seeded governors (seed-lending.ts, Moonwell's chains/10.json and 8453.json;
    // verified source "TemporalGovernor" on Sourcify, proposalDelay() 86,400 on both, read on 2026-10-17).
    prefix: 'moonwell.',
    emitters: {
      10: ['0x17c9ba3fda7ec71ccfd75f978ef31e21927aff3d'],
      8453: ['0x8b621804a7637b781e2bbd58e256a591f2df7d51'],
    },
  },
  {
    // Safenet Staking (2026-10-17): `ValidatorsProposed` / `ValidatorUpdated` / withdraw-delay names any staking
    // contract may use. Only Safenet's Staking contract on Ethereum (verified source "Staking", owner() read on
    // 2026-10-17). Seeded in seed-coverage.ts batch 7.
    prefix: 'safenet.',
    emitters: {
      1: ['0x115e78f160e1e3ef163b05c84562fa16fa338509'],
    },
  },
  {
    // Curve LlamaLend V2 Configurator (2026-10-17): `SetBorrowCap`, `SetCallback`, `SetPriceOracle` ... are generic
    // names. Only the Configurator (verified source "Configurator", read on 2026-10-17). Seeded in batch 7.
    prefix: 'llamalend.',
    emitters: {
      1: ['0x6065858d0ef0aa240dfdf6f1a0b2ae34b41f49bc'],
    },
  },
  {
    // Curve GaugeController (2026-10-17): `NewGauge(address,int128,uint256)` is the name every gauge-controller fork
    // uses. Only Curve's (veCRV's GaugeController, a curated row since the September seed).
    prefix: 'curve.',
    emitters: {
      1: ['0x2f50d538606fa9edd2b11e2446beb18c9d5846bb'],
    },
  },
  {
    // Swell AccessControlManagers (2026-10-23): `BotMethodsPause(bool)` / `CoreMethodsPause(bool)` / ... are generic
    // names. Only the two managers the tokens name: swETH.AccessControlManager() and rswETH.AccessControlManager() (read
    // on 2026-10-23; implementations verified "AccessControlManager" on Sourcify). Seeded in seed-coverage.ts batch 9.
    prefix: 'swell.',
    emitters: {
      1: ['0x625087d72c762254a72cb22cc2eca40da6b95eac', '0x796592b2092f7e150c48643da19dd2f28be3333f'],
    },
  },
  {
    // DSPause notes (2026-10-10): the "topic0" is a function selector, shared by every DSNote contract with a
    // function of that signature. Only MCD_PAUSE on Ethereum (delay() 172,800, proxy() = MCD_PAUSE_PROXY).
    prefix: 'dspause.',
    emitters: {
      1: ['0xbe286431454714f511008713973d3b053a2d38f3'],
    },
  },
  {
    // Across (2026-10-09): the HubPool on Ethereum and the SP1Helios light client of the BNB Universal SpokePool
    // (`helios()` of 0x4e8E…d505). Light clients on chains we do not watch are not listed.
    prefix: 'across.',
    emitters: {
      1: ['0xc186fa914353c44b2e33ebe05f21846f1048beda'],
      56: ['0x19256dcea4b63c56b3efc8708cd62f595b2d1922'],
    },
  },
];

const SCOPE_BY_TOPIC0: ReadonlyMap<string, EmitterScope> = new Map(
  EMITTER_SCOPES.flatMap((scope) => (scope.signatures ?? []).map((sig) => [keccak256(toHex(sig)).toLowerCase(), scope] as const)),
);

/** The scope a key (or, for scoped layouts of a shared key, a topic0) falls under; null for everything else. */
export function emitterScopeOf(eventKey: string, topic0?: Hex | string): EmitterScope | null {
  const byPrefix = EMITTER_SCOPES.find((s) => s.prefix !== undefined && eventKey.startsWith(s.prefix));
  if (byPrefix) return byPrefix;
  return topic0 ? SCOPE_BY_TOPIC0.get(topic0.toLowerCase()) ?? null : null;
}

/**
 * True for unscoped events. For a scoped one: true only when the emitter is known and listed for that chain, so a
 * caller that does not say where the log came from never gets a scoped event.
 */
export function emitterInScope(eventKey: string, chainId: number | undefined, address: string | undefined, topic0?: Hex | string): boolean {
  const scope = emitterScopeOf(eventKey, topic0);
  if (!scope) return true;
  if (chainId === undefined || !address) return false;
  return (scope.emitters[chainId] ?? []).includes(address.toLowerCase());
}
