// Remembers, per browser, the newest version of every secret and environment key this user has seen.
// Ciphertext is bound to its version, so a server can only roll a secret back by presenting an old
// version number, and this is where that shows. Holds ids and counters only, never names or values.

import type { SecretView } from './api';

interface Seen { key: number; secrets: Record<string, number> }

const storageKey = (userId: string, envId: string) => `kv-seen:${userId}:${envId}`;

function read(userId: string, envId: string): Seen {
  try {
    const s = JSON.parse(localStorage.getItem(storageKey(userId, envId)) ?? '') as Seen;
    if (typeof s.key === 'number' && s.secrets) return s;
  } catch { /* first visit, or storage unavailable */ }
  return { key: 0, secrets: {} };
}

export const isOldKey = (userId: string, envId: string, keyVersion: number) => keyVersion < read(userId, envId).key;

export function isOldSecret(userId: string, envId: string) {
  const { secrets } = read(userId, envId);
  return (s: SecretView) => s.version < (secrets[s.id] ?? 0);
}

/** Call only with a key version and secrets that decrypted successfully. */
export function remember(userId: string, envId: string, keyVersion: number, verified: SecretView[]) {
  const seen = read(userId, envId);
  let changed = keyVersion > seen.key;
  seen.key = Math.max(seen.key, keyVersion);
  for (const s of verified) {
    if (s.version > (seen.secrets[s.id] ?? 0)) { seen.secrets[s.id] = s.version; changed = true; }
  }
  if (!changed) return;
  try { localStorage.setItem(storageKey(userId, envId), JSON.stringify(seen)); } catch { /* private mode or full */ }
}

/** For after a legitimate database restore: accept what the server has now as the new baseline. */
export function forget(userId: string, envId: string) {
  try { localStorage.removeItem(storageKey(userId, envId)); } catch { /* ignore */ }
}
