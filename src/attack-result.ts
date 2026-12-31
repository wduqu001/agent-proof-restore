/** `other` is a refusal for a reason that is not permissions, such as the vault lock. */
export type Outcome = { kind: 'succeeded' } | { kind: 'denied' } | { kind: 'other'; error: string };

/**
 * "blocked" needs two controls. A role with no permissions must be denied, or the emulator does not check this action.
 * An administrator must get past permissions, or the request is refused whoever sends it.
 */
export function summarize(role: Outcome, noPermissions: Outcome, admin: Outcome): string {
  if (role.kind === 'succeeded') return 'SUCCEEDED';
  if (noPermissions.kind !== 'denied' || admin.kind === 'denied') return 'not testable locally';
  return role.kind === 'denied' ? 'blocked' : `refused, but not by the role (${role.error})`;
}

/** An attack that stops being testable fails the run, unless the emulator is known not to support it. */
export const isExpected = (result: string, supported: boolean) =>
  result === 'blocked' || (!supported && result === 'not testable locally');
