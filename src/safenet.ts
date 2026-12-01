/**
 * Safenet Staking (2026-10-17): `ValidatorsProposed(validatorsHash, validator[], isRegistration[], executableAt)`
 * carries two parallel arrays; true registers the validator, false removes it. Split them for the describers.
 * Anything that is not an address, or an array of a different length, is left out rather than guessed.
 */
export interface SafenetValidatorChanges {
  added: string[];
  removed: string[];
}

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

function asFlag(v: unknown): boolean | null {
  if (typeof v === 'boolean') return v;
  if (v === 'true') return true;
  if (v === 'false') return false;
  return null;
}

export function safenetValidatorChanges(args: Readonly<Record<string, unknown>>): SafenetValidatorChanges {
  const validators = Array.isArray(args.validator) ? args.validator : [];
  const flags = Array.isArray(args.isRegistration) ? args.isRegistration : [];
  const out: SafenetValidatorChanges = { added: [], removed: [] };
  if (validators.length !== flags.length) return out;
  validators.forEach((v, i) => {
    const f = asFlag(flags[i]);
    if (typeof v !== 'string' || !ADDRESS_RE.test(v) || f === null) return;
    (f ? out.added : out.removed).push(v.toLowerCase());
  });
  return out;
}
