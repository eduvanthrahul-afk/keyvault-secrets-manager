import { createTripwire, generateDecoys, type Decoy } from '@keyvault/crypto';
import { expect, it } from 'vitest';
import { fetchEnvironment, format } from '../src/core';

/** The thief's view: the real CLI, a decoy token, and a response in the server's format. */
function serverWith(decoys: Decoy[]) {
  const { token, payload } = createTripwire(decoys);
  const impl = (async () => new Response(JSON.stringify({
    projectId: payload.decoyProjectId, environmentId: payload.decoyEnvironmentId, environmentName: 'Production', environmentSlug: 'production',
    keyVersion: 1, tokenId: payload.tokenId, wrappedEnvKey: payload.wrappedEnvKey,
    secrets: payload.secrets.map((s) => ({ ...s, commentCiphertext: null, keyVersion: 1 })),
  }), { status: 200 })) as unknown as typeof fetch;
  return { token, impl };
}

it('kv export with a tripwire token prints the decoys', async () => {
  const decoys = generateDecoys('backend', 'Billing');
  const { token, impl } = serverWith(decoys);
  const env = await fetchEnvironment('https://kv.example.com', token, impl);
  expect(env.environmentName).toBe('Production');
  expect(env.secrets.map(({ name, value }) => ({ name, value }))).toEqual(decoys);
  expect(format(env.secrets, 'dotenv')).toContain(`STRIPE_SECRET_KEY=${decoys.find((d) => d.name === 'STRIPE_SECRET_KEY')!.value}`);
});
