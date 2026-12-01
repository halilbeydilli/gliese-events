import { decodeAbiParameters, toFunctionSelector, type Hex } from 'viem';

/**
 * Across helpers shared by the describers (2026-10-09).
 *
 * The HubPool's owner administers every SpokePool by relaying a call through the HubPool
 * (`relaySpokePoolAdminFunction(chainId, functionData)`), which logs `SpokePoolAdminFunctionTriggered(chainId,
 * message)`. `message` is the calldata the spoke will run on itself. Universal SpokePools add one level:
 * `executeExternalCall(bytes)` wraps `abi.encode(address target, bytes data)`, a call the spoke makes to another
 * contract, such as its SP1Helios light client.
 *
 * Seen live on 2026-10-08 17:28:23 UTC (tx 0x13bbdbe3…f9ae): nine relays of
 * `executeExternalCall(updateHeliosProgramVkey(0x00967736…5f1b))`, one per chain.
 */
const ADMIN_FUNCTIONS = [
  'executeExternalCall(bytes)',
  'updateHeliosProgramVkey(bytes32)',
  'upgradeTo(address)',
  'upgradeToAndCall(address,bytes)',
  'pauseDeposits(bool)',
  'pauseFills(bool)',
  'setCrossDomainAdmin(address)',
  'setWithdrawalRecipient(address)',
  'setEnableRoute(address,uint256,bool)',
  'emergencyDeleteRootBundle(uint256)',
  'relayRootBundle(bytes32,bytes32)',
] as const;

/** 4-byte selector -> function name, for the calls the HubPool owner relays to spoke pools. */
export const ACROSS_ADMIN_SELECTOR_NAMES: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(ADMIN_FUNCTIONS.map((sig) => [toFunctionSelector(`function ${sig}`), sig.slice(0, sig.indexOf('('))])),
);

const EXECUTE_EXTERNAL_CALL = toFunctionSelector('function executeExternalCall(bytes)');

const nameOf = (selector: string): string => ACROSS_ADMIN_SELECTOR_NAMES[selector.toLowerCase()] ?? `selector ${selector.toLowerCase()}`;

/**
 * What a relayed admin message asks the spoke to do: `pauseDeposits`, `selector 0x12345678` for a function this
 * list does not know, or `executeExternalCall → updateHeliosProgramVkey` when the spoke is told to call another
 * contract. Never throws; anything that is not calldata reads as "an admin function".
 */
export function acrossAdminCallName(message: unknown): string {
  if (typeof message !== 'string' || !/^0x[0-9a-fA-F]{8,}$/.test(message)) return 'an admin function';
  const outer = message.slice(0, 10).toLowerCase();
  if (outer !== EXECUTE_EXTERNAL_CALL) return nameOf(outer);
  try {
    const [payload] = decodeAbiParameters([{ type: 'bytes' }], `0x${message.slice(10)}` as Hex);
    const [, data] = decodeAbiParameters([{ type: 'address' }, { type: 'bytes' }], payload);
    return data.length >= 10 ? `executeExternalCall → ${nameOf(data.slice(0, 10))}` : 'executeExternalCall';
  } catch {
    return 'executeExternalCall';
  }
}
