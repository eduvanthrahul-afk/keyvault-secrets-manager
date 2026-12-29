import { describe, expect, it } from 'vitest';
import {
  createServiceToken, createTripwire, DECOY_PRESETS, encryptSecret, generateDecoys, generateEnvironmentKey, newId, parseServiceToken,
  realValuesIn, SECRET_NAME_PATTERN, unwrapServiceTokenEnvKey, type Decoy,
} from '../src/index';

const decoys: Decoy[] = [{ name: 'DATABASE_URL', value: 'postgresql://a:b@db.internal/x' }, { name: 'API_KEY', value: 'abc' }];

describe('tripwire', () => {
  it('has the same shape as a real token and environment', () => {
    const { token, payload } = createTripwire(decoys);
    const ref = { projectId: newId(), environmentId: newId() };
    const key = generateEnvironmentKey();
    const real = createServiceToken(key, ref);
    const secret = encryptSecret(key, ref, newId(), decoys[0]!, 1);
    expect(token).toMatch(/^kvs_[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/);
    expect(token).toHaveLength(real.token.length);
    expect(payload.wrappedEnvKey).toHaveLength(real.wrappedEnvKey.length);
    expect(payload.wrappedEnvKey.slice(0, 4)).toBe(real.wrappedEnvKey.slice(0, 4));
    expect(payload.secrets[0]!.valueCiphertext).toHaveLength(secret.valueCiphertext.length);
    expect(payload.secrets[0]!.valueCiphertext.slice(0, 4)).toBe(secret.valueCiphertext.slice(0, 4));
  });

  it('uses a fresh key and fresh ids every time and never sends the token or a plaintext', () => {
    const a = createTripwire(decoys);
    const b = createTripwire(decoys);
    const open = (t: typeof a) => {
      const p = parseServiceToken(t.token);
      return unwrapServiceTokenEnvKey(p.wrapKey, t.payload.wrappedEnvKey, { projectId: t.payload.decoyProjectId, environmentId: t.payload.decoyEnvironmentId }, p.tokenId);
    };
    expect(open(a)).not.toEqual(open(b));
    expect(a.payload.decoyProjectId).not.toBe(b.payload.decoyProjectId);
    const wire = JSON.stringify(a.payload);
    expect(wire).not.toContain(a.token.split('.')[1]);
    expect(wire).not.toContain('DATABASE_URL');
    expect(wire).not.toContain('db.internal');
  });

  it('rejects empty, duplicate, oversized and badly named decoys', () => {
    expect(() => createTripwire([])).toThrow();
    expect(() => createTripwire([decoys[0]!, decoys[0]!])).toThrow(/different name/);
    expect(() => createTripwire([{ name: 'A', value: 'x'.repeat(5000) }])).toThrow(/too long/);
    expect(() => createTripwire([{ name: 'not valid', value: 'x' }])).toThrow();
    expect(() => createTripwire(Array.from({ length: 51 }, (_, i) => ({ name: `A${i}`, value: 'x' })))).toThrow(/at most/);
  });

  it('generates believable values that are different every time and point nowhere', () => {
    for (const { id } of DECOY_PRESETS) {
      const a = generateDecoys(id, 'Billing & Co. (EU)');
      expect(new Set(a.map((d) => d.name)).size).toBe(a.length);
      for (const d of a) expect(d.name).toMatch(SECRET_NAME_PATTERN);
      for (const d of a.filter((x) => x.value.includes('://'))) {
        const url = new URL(d.value);
        expect(url.hostname).toMatch(/^billing-co-eu-[a-z-]+\.internal$/);
        expect(url.password.length).toBeGreaterThanOrEqual(20);
      }
      const again = generateDecoys(id, 'Billing & Co. (EU)');
      const secretish = a.filter((d) => /KEY|TOKEN|SECRET|URL/.test(d.name));
      for (const d of secretish) expect(again.find((x) => x.name === d.name)!.value).not.toBe(d.value);
      expect(() => createTripwire(a)).not.toThrow();
    }
    expect(generateDecoys('backend', '???')[0]!.value).toContain('@app-db-primary.internal');
    expect(generateDecoys('backend').find((d) => d.name === 'AWS_ACCESS_KEY_ID')!.value).toMatch(/^AKIA[A-Z2-7]{16}$/);
  });

  it('spots a real secret pasted into a decoy', () => {
    const real = [{ value: 'a-real-production-password' }, { value: 'true' }];
    expect(realValuesIn([{ name: 'PW', value: ' a-real-production-password ' }, { name: 'DEBUG', value: 'true' }], real)).toEqual(['PW']);
  });
});
