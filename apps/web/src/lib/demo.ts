// The landing page demo. Same package, same functions the app uses: nothing here knows the outcome of
// an attack in advance, it hands a changed record to decryptSecret and reports what came back.

import { b64, decryptSecret, encryptSecret, generateEnvironmentKey, newId, sha256, toHex, utf8, type SecretCiphertext } from '@keyvault/crypto';

export interface DemoRecord extends SecretCiphertext { environment: 'production' | 'staging'; id: string; version: number }
export type Attack = 'none' | 'flip' | 'move' | 'relabel';
export interface Outcome { attack: Attack; record: DemoRecord; opened: { name: string; value: string } | null; error: string | null; ms: number }

/** The value this secret had before the visitor's, so there is a real old version to replay. */
export const OLD_VALUE = 'the-value-you-replaced';

const key = generateEnvironmentKey();
const projectId = newId();
const environments = { production: newId(), staging: newId() };
const id = newId();

const seal = (name: string, value: string, version: number): DemoRecord => ({
  environment: 'production', id, version, ...encryptSecret(key, { projectId, environmentId: environments.production }, id, { name, value }, version),
});

/** What the server stores for this secret: version 2, with version 1 kept as history. */
export function store(name: string, value: string): { current: DemoRecord; previous: DemoRecord } {
  return { previous: seal(name, OLD_VALUE, 1), current: seal(name, value, 2) };
}

/** Opens a record as the browser would, with the right key, believing whatever labels it carries. */
function open(attack: Attack, record: DemoRecord): Outcome {
  const started = performance.now();
  try {
    const opened = decryptSecret(key, { projectId, environmentId: environments[record.environment] }, record.id, record);
    return { attack, record, opened, error: null, ms: performance.now() - started };
  } catch (e) {
    return { attack, record, opened: null, error: (e as Error).message, ms: performance.now() - started };
  }
}

export function attempt(attack: Attack, { current, previous }: { current: DemoRecord; previous: DemoRecord }): Outcome {
  switch (attack) {
    case 'none': return open(attack, current);
    case 'flip': {
      const prefix = current.valueCiphertext.slice(0, 4); // "kv2."
      const bytes = b64.decode(current.valueCiphertext.slice(4));
      const at = 24 + Math.floor(Math.random() * (bytes.length - 24)); // anywhere after the 24-byte nonce
      bytes[at]! ^= 1 << Math.floor(Math.random() * 8);
      return open(attack, { ...current, valueCiphertext: prefix + b64.encode(bytes) });
    }
    case 'move': return open(attack, { ...current, environment: 'staging' });
    case 'relabel': return open(attack, { ...previous, version: current.version });
  }
}

export const digestOf = (r: DemoRecord) => sha256(utf8(JSON.stringify(r)));

/** Everything needed to repeat the demo outside this page. */
export const proof = (record: DemoRecord) => ({ projectId, environmentIds: environments, key: toHex(key), record });
