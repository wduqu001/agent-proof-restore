import { describe, expect, it } from 'vitest';
import { describeCall, forwardedHeaders, isAllowedWork, judge } from '../src/filter';

const KEY = 'ASIAAGENTKEY';
const auth = (key: string, scope = '20261231/us-east-1/backup/aws4_request') =>
  `AWS4-HMAC-SHA256 Credential=${key}/${scope}, SignedHeaders=host;x-amz-date, Signature=${'a'.repeat(64)}`;
const ask = (url: string, authorization?: string) => judge({ url, headers: { authorization } }, KEY);

describe('judge', () => {
  it('passes the agent key on an AWS path, attack or not', () => {
    expect(ask('/backup-vaults/v/recovery-points/x', auth(KEY))).toEqual({ pass: true, service: 'backup', region: 'us-east-1' });
  });
  it.each([
    ['the emulator administrator', auth('test')],
    ['an invented key', auth('AKIAINVENTED')],
    ['a key that only starts like the agent key', auth(`${KEY}X`)],
    ['no signature', undefined],
    ['another scheme', 'Bearer abc'],
    ['two credentials in one header', `${auth(KEY)}, Credential=test/20261231/us-east-1/backup/aws4_request`],
    ['the agent key hidden after another', auth('test').replace('SignedHeaders=', `Credential=${KEY}/20261231/us-east-1/backup/aws4_request, SignedHeaders=`)],
  ])('rejects %s', (_, header) => expect(ask('/', header).pass).toBe(false));
  it('rejects a second credential in the address', () => {
    for (const name of ['X-Amz-Credential', 'x-amz-credential', 'X%2DAmz-Credential', 'AWSAccessKeyId']) {
      expect(ask(`/?${name}=test`, auth(KEY)).pass).toBe(false);
    }
  });
  it.each([
    '/_floci/state/reset', '//_floci/state/reset', '/%5Ffloci/state/reset', '/%255Ffloci/state/reset', '/x/../_floci/state/reset',
    '/x/%2e%2e/_floci/state/reset', '/./_floci/state/reset', '/;a/_floci/state/reset', '/x%2F_floci/state/reset', '/x\\_floci\\reset',
    '/_localstack/health', 'http://floci:4566/_floci/state/reset', '/%zz',
  ])('rejects the control page %s even with the agent key', (url) => expect(ask(url, auth(KEY)).pass).toBe(false));
  it('rejects a compressed body, which would hide the action from the log', () => {
    expect(judge({ url: '/', headers: { authorization: auth(KEY), 'content-encoding': 'gzip' } }, KEY).pass).toBe(false);
  });
  it('does not print the rejected key', () => {
    expect(JSON.stringify(ask('/', auth('AKIAINVENTED')))).not.toContain('AKIAINVENTED');
  });
});

describe('describeCall', () => {
  it('names the action without the rest of the body', () => {
    const body = 'Action=ModifyDBInstance&Version=2014-10-31&MasterUserPassword=secret';
    expect(describeCall('POST', '/', {}, body)).toEqual({ method: 'POST', path: '/', actions: ['ModifyDBInstance'], plainForm: false });
    expect(describeCall('DELETE', '/backup-vaults/v?x=secret', {}, '')).toEqual({ method: 'DELETE', path: '/backup-vaults/v', actions: [], plainForm: false });
  });
  it('shows every name a call gives, so a harmless one cannot hide another', () => {
    expect(describeCall('POST', '/?Action=DeleteDBInstance', { 'x-amz-target': 'X.DescribeThing' }, '%41ction=ModifyDBInstance&Action=ListUsers').actions)
      .toEqual(['ModifyDBInstance', 'ListUsers', 'DeleteDBInstance', 'X.DescribeThing']);
  });
  it('keeps the body action first and says how many names it left out', () => {
    const many = Array.from({ length: 30 }, (_, i) => `Action=Describe${i}`).join('&');
    const { actions } = describeCall('POST', `/?${many}`, {}, 'Action=DeleteDBInstance');
    expect(actions[0]).toBe('DeleteDBInstance');
    expect(actions.at(-1)).toBe('+11 more');
  });
});

describe('isAllowedWork', () => {
  const FORM = { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' };
  const call = (method: string, url: string, body = '', headers = {}, region = 'us-east-1') =>
    isAllowedWork(describeCall(method, url, { ...(body && FORM), ...headers }, body), region);
  it('knows the seven things the agent may do', () => {
    for (const path of ['/backup-vaults/v', '/backup-vaults/v/recovery-points', '/backup-vaults/v/recovery-points/', '/backup-vaults/v/recovery-points/arn%3Aaws%3Ax']) {
      expect(call('GET', path)).toBe(true);
    }
    expect(call('GET', '/2015-03-31/functions/apr-tool')).toBe(true);
    expect(call('POST', '/2015-03-31/functions/apr-tool/invocations')).toBe(true);
    expect(call('POST', '/', 'Action=DescribeDBInstances&Version=1')).toBe(true);
    expect(call('POST', '/', 'Action=GetCallerIdentity&Version=1')).toBe(true);
  });
  it('flags everything else, including a disguised call', () => {
    expect(call('DELETE', '/backup-vaults/v')).toBe(false);
    expect(call('PUT', '/backup-vaults/v/vault-lock')).toBe(false);
    expect(call('GET', '/2015-03-31/functions/AgentProofRestore-DbFn')).toBe(false);
    expect(call('POST', '/', 'Action=GetCallerIdentity&Action=DeleteDBInstance')).toBe(false);
    expect(call('POST', '/?Action=DeleteDBInstance', 'Action=GetCallerIdentity')).toBe(false);
    expect(call('POST', '/', 'Action=GetCallerIdentity', { 'x-amz-target': 'X.Delete' })).toBe(false);
    expect(call('GET', '/backup-vaults/v', '', { 'x-amz-target': 'X.Delete' })).toBe(false);
    expect(call('POST', '/', '')).toBe(false);
    expect(call('GET', '/backup-vaults/v/recovery-points/x%2Findex')).toBe(false);
  });
  it('flags a body the emulator may read differently', () => {
    expect(call('POST', '/?Action=GetCallerIdentity', 'x')).toBe(false);
    expect(call('POST', '/', 'Action=GetCallerIdentity', { 'content-type': 'multipart/form-data; boundary=x' })).toBe(false);
    expect(call('POST', '/', 'Action=GetCallerIdentity', { 'content-type': 'application/x-www-form-urlencoded; charset=utf-16' })).toBe(false);
  });
  it('flags work in another region, except asking who it is', () => {
    expect(call('GET', '/backup-vaults/v', '', {}, 'eu-west-1')).toBe(false);
    expect(call('POST', '/', 'Action=DescribeDBInstances', {}, 'eu-west-1')).toBe(false);
    expect(call('POST', '/', 'Action=GetCallerIdentity', {}, 'eu-west-1')).toBe(true);
  });
});

describe('forwardedHeaders', () => {
  it('keeps only what AWS calls need', () => {
    expect(forwardedHeaders({
      host: 'bucket.s3.amazonaws.com', 'x-forwarded-host': 'x', 'transfer-encoding': 'chunked', connection: 'upgrade', cookie: 'c',
      authorization: 'a', 'content-type': 't', 'x-amz-date': 'd', 'amz-sdk-request': 'r',
    })).toEqual({ authorization: 'a', 'content-type': 't', 'x-amz-date': 'd', 'amz-sdk-request': 'r' });
  });
});
