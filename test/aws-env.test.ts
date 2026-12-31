import { describe, expect, it } from 'vitest';
import { assertAccount, localEnv, parsePersonalConfig, personalEnv, requireMode } from '../src/aws-env';

const accountA = '1'.repeat(12);
const accountB = '2'.repeat(12);
const inherited = {
  PATH: '/bin', HOME: '/home/me', AWS_PROFILE: 'work', AWS_ACCESS_KEY_ID: 'real', AWS_SECRET_ACCESS_KEY: 'real',
  AWS_SESSION_TOKEN: 'real', AWS_ENDPOINT_URL_BACKUP: 'https://elsewhere.example', AWS_IGNORE_CONFIGURED_ENDPOINT_URLS: 'true',
  AWS_CONTAINER_CREDENTIALS_FULL_URI: 'http://elsewhere.example', CDK_DEFAULT_ACCOUNT: accountB, AGENT_PRINCIPAL_ARN: 'inherited',
};
const config = {
  accountId: accountA, profile: 'personal', region: 'us-east-1', configFile: '/safe/aws-config',
  agentPrincipalArn: `arn:aws:iam::${accountA}:role/me`,
};

describe('localEnv', () => {
  const env = localEnv(inherited);
  it('drops every inherited AWS setting and keeps the rest', () => {
    expect(JSON.stringify(env)).not.toMatch(/real|work|elsewhere|inherited/);
    expect(env).not.toHaveProperty('CDK_DEFAULT_ACCOUNT');
    expect(env.PATH).toBe('/bin');
  });
  it('uses fake keys, empty files and the emulator on this machine', () => {
    expect(env).toMatchObject({
      APR_MODE: 'local', AWS_ACCESS_KEY_ID: 'fake-local-only', AWS_CONFIG_FILE: '/dev/null',
      AWS_SHARED_CREDENTIALS_FILE: '/dev/null', AWS_EC2_METADATA_DISABLED: 'true', CDK_DISABLE_CLI_TELEMETRY: 'true',
    });
    expect(new URL(env.AWS_ENDPOINT_URL!).hostname).toBe('127.0.0.1');
  });
});

describe('personalEnv', () => {
  it('names one profile from one file and nothing inherited', () => {
    const env = personalEnv(inherited, config);
    expect(JSON.stringify(env)).not.toMatch(/real|work|elsewhere|inherited/);
    expect(env).toMatchObject({
      APR_MODE: 'personal', AWS_PROFILE: 'personal', AWS_CONFIG_FILE: '/safe/aws-config', AWS_SHARED_CREDENTIALS_FILE: '/dev/null',
      AGENT_PRINCIPAL_ARN: config.agentPrincipalArn,
    });
    expect(env).not.toHaveProperty('AWS_ENDPOINT_URL');
  });
});

describe('parsePersonalConfig', () => {
  const parse = (change: object) => parsePersonalConfig(JSON.stringify({ ...config, ...change }), '/home/me');
  it('accepts a complete file', () => expect(parse({})).toEqual(config));
  it('refuses the shared AWS folder, however it is written', () => {
    for (const configFile of ['/home/me/.aws/config', '/home/me/x/../.aws/config', '/home/me/.aws/other']) {
      expect(() => parse({ configFile })).toThrow('.aws');
    }
  });
  it('refuses a relative or home-shortcut path', () => {
    for (const configFile of ['aws-config', '~/.aws/config']) expect(() => parse({ configFile })).toThrow('absolute');
  });
  it('names the missing field', () => expect(() => parse({ profile: '' })).toThrow('profile'));
  it('refuses a malformed account ID', () => expect(() => parse({ accountId: '123' })).toThrow('accountId'));
});

describe('assertAccount', () => {
  it('passes only on the expected account', () => {
    expect(() => assertAccount(accountA, accountA)).not.toThrow();
    expect(() => assertAccount(accountA, accountB)).toThrow('not the personal account');
    expect(() => assertAccount(accountA, undefined)).toThrow('not the personal account');
  });
  it('does not print either account ID', () => {
    try { assertAccount(accountA, accountB); } catch (e) { expect((e as Error).message).not.toMatch(/\d{12}/); }
  });
});

describe('requireMode', () => {
  it('stops a command that did not come through a wrapper', () => {
    expect(() => requireMode({}, 'local', 'personal')).toThrow('npm run');
    expect(() => requireMode({ APR_MODE: 'local' }, 'personal')).toThrow('npm run');
    expect(() => requireMode({ APR_MODE: 'personal' }, 'personal')).not.toThrow();
  });
});
