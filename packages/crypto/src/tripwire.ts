// Tripwires: decoy access tokens. A tripwire is built with the same functions as a real environment and
// token, so the CLI decrypts it like any other. Its key, ids and values are generated here and exist
// nowhere else: this module takes no environment key as input, so it cannot wrap a real one.

import { CryptoError, wipe } from './encoding';
import { randomBytes } from './primitives';
import { createServiceToken, encryptSecret, generateEnvironmentKey, newId, type SecretPlaintext } from './vault';

export const MAX_DECOY_SECRETS = 50;
export const MAX_DECOY_VALUE_LENGTH = 4096;

export interface Decoy { name: string; value: string }

export interface TripwirePayload {
  tokenId: string;
  verifier: string;
  wrappedEnvKey: string;
  decoyProjectId: string;
  decoyEnvironmentId: string;
  secrets: { id: string; nameCiphertext: string; valueCiphertext: string; version: number }[];
}

/** Encrypts the decoys under a fresh throwaway key and wraps that key in a new token. */
export function createTripwire(decoys: Decoy[]): { token: string; payload: TripwirePayload } {
  if (decoys.length === 0) throw new CryptoError('Add at least one decoy secret');
  if (decoys.length > MAX_DECOY_SECRETS) throw new CryptoError(`Use at most ${MAX_DECOY_SECRETS} decoy secrets`);
  if (new Set(decoys.map((d) => d.name)).size !== decoys.length) throw new CryptoError('Each decoy secret needs a different name');
  // Random ids, not the real project's: a colleague who finds the token sees one for a project they
  // are not in, instead of an environment that does not exist in their own.
  const ref = { projectId: newId(), environmentId: newId() };
  const key = generateEnvironmentKey();
  try {
    const st = createServiceToken(key, ref);
    const secrets = decoys.map((d) => {
      if (d.value.length > MAX_DECOY_VALUE_LENGTH) throw new CryptoError(`The value of ${d.name} is too long`);
      const id = newId();
      // A few secrets look edited since they were added, as in any environment that has been used for a while.
      const version = int(3) === 0 ? 2 + int(3) : 1;
      const c = encryptSecret(key, ref, id, { name: d.name, value: d.value }, version);
      return { id, nameCiphertext: c.nameCiphertext, valueCiphertext: c.valueCiphertext, version };
    });
    return {
      token: st.token,
      payload: {
        tokenId: st.tokenId, verifier: st.verifier, wrappedEnvKey: st.wrappedEnvKey,
        decoyProjectId: ref.projectId, decoyEnvironmentId: ref.environmentId, secrets,
      },
    };
  } finally {
    wipe(key);
  }
}

// ------------------------------------------------------------ decoy values
// Right shape, random content: nothing here is or was a credential. Hosts use .internal, which is reserved
// for private networks and never resolves publicly, so a thief's attempts reach nobody.

export type DecoyPreset = 'backend' | 'cloud' | 'data';

export const DECOY_PRESETS: { id: DecoyPreset; label: string }[] = [
  { id: 'backend', label: 'Web backend' },
  { id: 'cloud', label: 'Cloud and deploy' },
  { id: 'data', label: 'Data and analytics' },
];

const DIGITS = '0123456789';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = LOWER.toUpperCase();
const ALNUM = DIGITS + LOWER + UPPER;
const HEX = DIGITS + 'abcdef';

/** Uniform integer in [0, n) for n <= 256; bytes that would bias the result are rejected. */
function int(n: number): number {
  const limit = 256 - (256 % n);
  for (;;) {
    const b = randomBytes(1)[0]!;
    if (b < limit) return b % n;
  }
}

function chars(alphabet: string, length: number): string {
  let out = '';
  for (let i = 0; i < length; i++) out += alphabet[int(alphabet.length)]!;
  return out;
}

/** `project` only flavours database names and hosts, so the decoys fit the place they are planted in. */
export function generateDecoys(preset: DecoyPreset, project = 'app'): Decoy[] {
  const app = project.toLowerCase().replace(/[^a-z0-9]+/g, '_').slice(0, 24).replace(/^_+|_+$/g, '') || 'app';
  const host = app.replace(/_/g, '-');
  const pw = () => chars(ALNUM, 20 + int(8));
  const postgres = (user: string, server: string, db: string) => `postgresql://${user}:${pw()}@${server}.internal:5432/${db}?sslmode=require`;
  const aws = (): Decoy[] => [
    { name: 'AWS_ACCESS_KEY_ID', value: 'AKIA' + chars(UPPER + '234567', 16) },
    { name: 'AWS_SECRET_ACCESS_KEY', value: chars(ALNUM + '+/', 40) },
  ];
  switch (preset) {
    case 'backend':
      return [
        { name: 'DATABASE_URL', value: postgres(`${app}_app`, `${host}-db-primary`, `${app}_production`) },
        { name: 'REDIS_URL', value: `rediss://default:${pw()}@${host}-cache.internal:6380/0` },
        { name: 'STRIPE_SECRET_KEY', value: 'sk_live_51' + chars(ALNUM, 97) },
        { name: 'STRIPE_WEBHOOK_SECRET', value: 'whsec_' + chars(ALNUM, 32) },
        ...aws(),
        { name: 'S3_BUCKET', value: `${host}-prod-uploads-${chars(HEX, 6)}` },
        { name: 'SENDGRID_API_KEY', value: `SG.${chars(ALNUM + '-_', 22)}.${chars(ALNUM + '-_', 43)}` },
        { name: 'SESSION_SECRET', value: chars(HEX, 64) },
      ];
    case 'cloud':
      return [
        ...aws(),
        { name: 'AWS_REGION', value: ['eu-west-1', 'us-east-1', 'eu-central-1', 'us-west-2'][int(4)]! },
        { name: 'DOCKERHUB_USERNAME', value: `${host}-deploy` },
        { name: 'DOCKERHUB_TOKEN', value: 'dckr_pat_' + chars(ALNUM + '-_', 27) },
        { name: 'NPM_TOKEN', value: 'npm_' + chars(ALNUM, 36) },
        { name: 'CLOUDFLARE_API_TOKEN', value: chars(ALNUM + '-_', 40) },
        { name: 'DEPLOY_HOST', value: `${host}-deploy.internal` },
      ];
    case 'data':
      return [
        { name: 'WAREHOUSE_URL', value: postgres('analytics_ro', `${host}-warehouse`, 'warehouse') },
        { name: 'REPLICA_DATABASE_URL', value: postgres(`${app}_readonly`, `${host}-db-replica`, `${app}_production`) },
        ...aws(),
        { name: 'EXPORT_BUCKET', value: `${host}-customer-exports-${chars(HEX, 6)}` },
        { name: 'METABASE_SECRET_KEY', value: chars(HEX, 64) },
        { name: 'SEGMENT_WRITE_KEY', value: chars(ALNUM, 32) },
      ];
  }
}

/** Names of decoys whose value equals one of the given real secrets. Short values match by accident, so they are skipped. */
export function realValuesIn(decoys: Decoy[], real: Pick<SecretPlaintext, 'value'>[]): string[] {
  const values = new Set(real.map((r) => r.value.trim()).filter((v) => v.length >= 12));
  return decoys.filter((d) => values.has(d.value.trim())).map((d) => d.name);
}
