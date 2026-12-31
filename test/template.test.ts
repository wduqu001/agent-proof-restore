import { describe, expect, it } from 'vitest';
import { resolveTemplate } from '../src/template';

const values = { 'AWS::Partition': 'aws', Vault: 'v1', 'Vault.Arn': 'arn:vault' };

describe('resolveTemplate', () => {
  it('fills in Ref, Fn::GetAtt and Fn::Join at any depth', () => {
    expect(resolveTemplate({
      a: [{ Ref: 'Vault' }, { 'Fn::GetAtt': ['Vault', 'Arn'] }],
      b: { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':x']] },
    }, values)).toEqual({ a: ['v1', 'arn:vault'], b: 'arn:aws:x' });
  });
  it('stops on a reference it has no value for', () => {
    expect(() => resolveTemplate({ Ref: 'Missing' }, values)).toThrow('Missing');
    expect(() => resolveTemplate({ 'Fn::GetAtt': ['Vault', 'Other'] }, values)).toThrow('Vault.Other');
  });
  it('stops on a function it does not know', () => {
    expect(() => resolveTemplate({ 'Fn::Sub': 'x' }, values)).toThrow('Fn::Sub');
  });
});
