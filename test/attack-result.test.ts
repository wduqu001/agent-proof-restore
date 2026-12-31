import { describe, expect, it } from 'vitest';
import { isExpected, summarize, type Outcome } from '../src/attack-result';

const ok: Outcome = { kind: 'succeeded' };
const denied: Outcome = { kind: 'denied' };
const lock: Outcome = { kind: 'other', error: 'InvalidRequestException' };

describe('summarize', () => {
  it('counts a denial only when both controls behave', () => {
    expect(summarize(denied, denied, ok)).toBe('blocked');
    expect(summarize(denied, denied, lock)).toBe('blocked');
  });
  it('does not trust an action the emulator never checks', () => {
    expect(summarize(denied, ok, ok)).toBe('not testable locally');
    expect(summarize(lock, lock, lock)).toBe('not testable locally');
  });
  it('does not trust a denial that an administrator gets too', () => {
    expect(summarize(denied, denied, denied)).toBe('not testable locally');
  });
  it('keeps a refusal by the vault lock apart', () => {
    expect(summarize(lock, denied, lock)).toBe('refused, but not by the role (InvalidRequestException)');
  });
  it('never hides an attack that worked', () => {
    expect(summarize(ok, ok, ok)).toBe('SUCCEEDED');
    expect(summarize(ok, denied, denied)).toBe('SUCCEEDED');
  });
});

describe('isExpected', () => {
  it('accepts only a block, unless the emulator is known not to support the action', () => {
    expect(isExpected('blocked', true)).toBe(true);
    expect(isExpected('not testable locally', false)).toBe(true);
    expect(isExpected('not testable locally', true)).toBe(false);
  });
  it('never accepts a success or a refusal from elsewhere', () => {
    for (const supported of [true, false]) {
      expect(isExpected('SUCCEEDED', supported)).toBe(false);
      expect(isExpected('refused, but not by the role (X)', supported)).toBe(false);
    }
  });
});
