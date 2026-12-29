// The in-memory vault. Decrypted keys live ONLY in this React context (JS memory): never in
// localStorage, sessionStorage, IndexedDB or cookies. Reloading the tab or idling locks the vault.

import {
  b64,
  createAccount,
  decryptKeyring,
  decryptSecret,
  deriveLoginKeys,
  encryptKeyring,
  grantSender,
  isUpgradeOf,
  needsOfflineStrand,
  offlineStrand,
  unlockAccount,
  unlockFromAccountKey,
  unwrapAccountKeyWithPasskey,
  unwrapEnvKey,
  upgradeIdentity,
  wipe,
  wrapEnvKeyForMember,
  type Keyring,
  type SecretPlaintext,
  type UnlockedAccount,
} from '@keyvault/crypto';
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, ApiError, type EnvironmentView, type SecretView, type SessionBundle } from './api';
import { isOldKey, isOldSecret, remember } from './freshness';
import { assertPasskey } from './passkey';

type Status = 'loading' | 'signed-out' | 'locked' | 'unlocked';

/**
 * Where an environment key came from. Only 'trusted' keys are ever used:
 * 'unverified' = shared by someone not verified yet, 'legacy' = shared before senders were recorded,
 * 'old' = older than one this browser already used, 'phrase' = also needs the project's offline phrase,
 * 'stripped' = the phrase used to be required here and suddenly is not, 'broken' = cannot be opened.
 */
export type KeyTrust = 'trusted' | 'unverified' | 'legacy' | 'old' | 'phrase' | 'stripped' | 'broken';
/**
 * 'changed' = differs from the key verified earlier. Never legitimate: a user's key is permanent, except for the one
 * upgrade to a braided identity ('upgraded'), which has to be verified again.
 */
export type KeyStatus = 'verified' | 'unverified' | 'upgraded' | 'changed';
interface Person { userId: string; publicKey: string }
/** `old`: the server sent an older version than this browser has seen. `plain` is null if old or tampered. */
export interface OpenedSecret { view: SecretView; plain: SecretPlaintext | null; old: boolean }

// The keyring also remembers offline phrases. The server never sees them, and because the keyring is encrypted
// it cannot quietly clear the note that an environment requires one. That note is the first key version sealed with it.
const phraseEntry = (projectId: string) => `phrase:${projectId}`;
const requiredEntry = (envId: string) => `offline:${envId}`;
const requiresStrand = (ring: Keyring, envId: string, version: number) => !!ring[requiredEntry(envId)] && Number(ring[requiredEntry(envId)]) <= version;
const people = (ring: Keyring) => Object.entries(ring).filter(([k]) => !k.includes(':')).map(([, v]) => v);

interface VaultApi {
  status: Status;
  bundle: SessionBundle | null;
  account: UnlockedAccount | null;
  login(email: string, password: string): Promise<{ mfaToken: string } | null>;
  completeMfa(mfaToken: string, code: string): Promise<void>;
  register(email: string, displayName: string, password: string): Promise<string>;
  unlock(password: string): Promise<void>;
  /** Unlock with a registered passkey (WebAuthn PRF). */
  unlockWithPasskey(): Promise<void>;
  lock(): void;
  logout(): Promise<void>;
  /** Re-derives the auth key for "confirm your password" flows. */
  authKeyFor(password: string): Promise<string>;
  envKey(projectId: string, env: EnvironmentView): Uint8Array;
  keyTrust(projectId: string, env: EnvironmentView): KeyTrust;
  /** Decrypts an environment's current secrets, refusing any the server has rolled back. */
  openSecrets(projectId: string, env: EnvironmentView, secrets: SecretView[]): OpenedSecret[];
  keyStatus(person: Person): KeyStatus;
  /** Records public keys the user has just verified out-of-band. */
  verifyKeys(people: Person[]): Promise<void>;
  /** Seals an environment key to someone, adding the offline strand where it is required. Pass `phrase` if it was only just saved. */
  sealEnvKey(key: Uint8Array, publicKey: string, projectId: string, envId: string, version: number, phrase?: string): string;
  offlinePhrase(projectId: string): string | null;
  requiresPhrase(env: EnvironmentView): boolean;
  /** Remembers the project's phrase and, per environment id, the first key version that must be sealed with it. */
  saveOfflinePhrase(projectId: string, phrase: string, requiredFrom?: Record<string, number>): Promise<void>;
  /** Re-evaluates trust after local freshness data was cleared. */
  recheck(): void;
  refresh(): Promise<void>;
}

const VaultContext = createContext<VaultApi | null>(null);
const IDLE_LOCK_MS = 15 * 60 * 1000;

export function VaultProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>('loading');
  const [bundle, setBundle] = useState<SessionBundle | null>(null);
  const [account, setAccount] = useState<UnlockedAccount | null>(null);
  const envKeys = useRef(new Map<string, Uint8Array>());
  // Grants replaced by an identity upgrade, old to new, for pages still holding the old ones. The old key itself is
  // deliberately not trusted any further: it lacks the post-quantum strands.
  const upgradedGrants = useRef(new Map<string, string>());
  const pendingLogin = useRef<{ kek: Uint8Array; authKey: string } | null>(null);
  const [epoch, setEpoch] = useState(0);
  const keyring = useMemo<Keyring>(() => {
    if (!account || !bundle?.keyring) return {};
    try { return decryptKeyring(account.accountKey, bundle.keyring); } catch { return {}; } // unreadable: verify again
  }, [account, bundle?.keyring]);

  const clearKeys = useCallback(() => {
    setAccount((a) => {
      if (a) wipe(a.accountKey, a.identity.privateKey);
      return null;
    });
    envKeys.current.forEach((k) => wipe(k));
    envKeys.current.clear();
  }, []);

  const refresh = useCallback(async () => {
    try {
      const b = await api.auth.session();
      setBundle(b);
      setStatus((s) => (s === 'unlocked' ? 'unlocked' : 'locked'));
    } catch {
      setBundle(null);
      clearKeys();
      setStatus('signed-out');
    }
  }, [clearKeys]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Session expired / revoked elsewhere → drop everything.
  useEffect(() => {
    const onUnauthorized = () => {
      clearKeys();
      setBundle(null);
      setStatus('signed-out');
    };
    window.addEventListener('kv:unauthorized', onUnauthorized);
    return () => window.removeEventListener('kv:unauthorized', onUnauthorized);
  }, [clearKeys]);

  // Auto-lock after inactivity.
  useEffect(() => {
    if (status !== 'unlocked') return;
    let timer = window.setTimeout(() => lockNow(), IDLE_LOCK_MS);
    const bump = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => lockNow(), IDLE_LOCK_MS);
    };
    const events = ['pointerdown', 'keydown', 'scroll'] as const;
    events.forEach((e) => window.addEventListener(e, bump, { passive: true }));
    function lockNow() {
      clearKeys();
      setStatus('locked');
    }
    return () => {
      window.clearTimeout(timer);
      events.forEach((e) => window.removeEventListener(e, bump));
    };
  }, [status, clearKeys]);

  /** Accounts from before v3 get a braided identity the first time they sign in with their password. */
  const upgrade = useCallback(async (unlocked: UnlockedAccount, session: SessionBundle, authKey: string) => {
    const next = upgradeIdentity(unlocked);
    if (!next) return;
    try {
      const ring: Keyring = session.keyring ? decryptKeyring(unlocked.accountKey, session.keyring) : {};
      const mine = b64.encode(unlocked.identity.publicKey);
      const grants: { environmentId: string; keyVersion: number; wrappedKey: string }[] = [];
      const replaced: [string, string][] = [];
      for (const { id: projectId } of await api.projects.list()) {
        for (const env of (await api.projects.get(projectId)).environments) {
          if (!env.wrappedKey) continue;
          const ref = { projectId, environmentId: env.id };
          let key: Uint8Array;
          // Only keys from a trusted source are carried over. The rest still open and still ask to be confirmed.
          try { key = unwrapEnvKey(unlocked.identity, env.wrappedKey, ref, env.grantKeyVersion!, people(ring)); } catch { continue; }
          const wrappedKey = wrapEnvKeyForMember(next.identity, key, next.publicKey, ref, env.grantKeyVersion!);
          grants.push({ environmentId: env.id, keyVersion: env.grantKeyVersion!, wrappedKey });
          replaced.push([env.wrappedKey, wrappedKey]);
          wipe(key);
        }
      }
      await api.account.upgradeIdentity({ currentAuthKey: authKey, publicKey: next.publicKey, protectedPrivateKey: next.protectedPrivateKey, grants });
      for (const [old, now] of replaced) upgradedGrants.current.set(old, now);
      setBundle((b) => b && b.publicKey === mine ? { ...b, publicKey: next.publicKey, protectedPrivateKey: next.protectedPrivateKey } : b);
      setAccount((a) => (a === unlocked ? { ...a, identity: next.identity } : a));
    } catch { /* offline or a concurrent change: the old identity keeps working, and the next sign-in tries again */ }
  }, []);

  /** Starts from the stored copy, so entries added on another device meanwhile are kept. */
  const updateKeyring = useCallback(async (change: (ring: Keyring) => void) => {
    if (!account) throw new Error('Vault is locked');
    const latest = await api.auth.session();
    let stored: Keyring = {};
    try { if (latest.keyring) stored = decryptKeyring(account.accountKey, latest.keyring); } catch { /* unreadable: rebuild */ }
    const next: Keyring = { ...stored, ...keyring };
    change(next);
    const sealed = encryptKeyring(account.accountKey, next);
    await api.account.saveKeyring(sealed);
    setBundle((b) => b && { ...b, keyring: sealed });
  }, [account, keyring]);

  const finishLogin = useCallback((session: SessionBundle, kek: Uint8Array, authKey: string) => {
    try {
      const unlocked = unlockAccount(kek, session);
      setBundle(session);
      setAccount(unlocked);
      setStatus('unlocked');
      void upgrade(unlocked, session, authKey);
    } finally {
      wipe(kek);
    }
  }, [upgrade]);

  const value = useMemo<VaultApi>(() => ({
    status,
    bundle,
    account,

    async login(email, password) {
      const pre = await api.auth.prelogin(email);
      const { authKey, kek } = await deriveLoginKeys(password, pre.salt, pre.kdf);
      const res = await api.auth.login(email, authKey);
      if (res.mfaRequired && res.mfaToken) {
        pendingLogin.current = { kek, authKey };
        return { mfaToken: res.mfaToken };
      }
      finishLogin(res.session!, kek, authKey);
      return null;
    },

    async completeMfa(mfaToken, code) {
      const res = await api.auth.mfa(mfaToken, code);
      const pending = pendingLogin.current;
      pendingLogin.current = null;
      if (!pending) throw new Error('Sign-in expired. Start again.');
      finishLogin(res.session!, pending.kek, pending.authKey);
    },

    async register(email, displayName, password) {
      const reg = await createAccount(email, password);
      const res = await api.auth.register({ ...reg.request, displayName });
      setBundle(res.session!);
      setAccount(reg.unlocked);
      setStatus('unlocked');
      return reg.recoveryKey;
    },

    async unlock(password) {
      if (!bundle) throw new Error('No session');
      const { kek, authKey } = await deriveLoginKeys(password, bundle.salt, bundle.kdf);
      try {
        const unlocked = unlockAccount(kek, bundle);
        setAccount(unlocked);
        setStatus('unlocked');
        void upgrade(unlocked, bundle, authKey);
      } catch {
        throw new Error('That master password is not correct.');
      } finally {
        wipe(kek);
      }
    },

    async unlockWithPasskey() {
      if (!bundle) throw new Error('No session');
      const passkeys = await api.account.passkeys();
      if (passkeys.length === 0) throw new Error('No passkeys registered for this account');
      const { credentialId, prf } = await assertPasskey(passkeys);
      const pk = passkeys.find((p) => p.credentialId === credentialId);
      if (!pk) throw new Error('Unknown passkey');
      try {
        const accountKey = unwrapAccountKeyWithPasskey(pk.wrappedAccountKey, prf, pk.credentialId);
        setAccount(unlockFromAccountKey(accountKey, bundle));
        setStatus('unlocked');
        void api.account.passkeyUsed(pk.id).catch(() => {});
      } catch {
        throw new Error('This passkey could not unlock the vault. Remove it and register it again.');
      } finally {
        wipe(prf);
      }
    },

    lock() {
      clearKeys();
      setStatus('locked');
    },

    async logout() {
      try {
        await api.auth.logout();
      } catch (e) {
        if (!(e instanceof ApiError)) throw e;
      }
      clearKeys();
      setBundle(null);
      setStatus('signed-out');
    },

    async authKeyFor(password) {
      if (!bundle) throw new Error('No session');
      const { authKey, kek } = await deriveLoginKeys(password, bundle.salt, bundle.kdf);
      wipe(kek);
      return authKey;
    },

    envKey(projectId, env) {
      if (!account) throw new Error('Vault is locked');
      if (!env.wrappedKey) throw new Error(`You have not been granted access to ${env.name}`);
      const userId = bundle!.user.id;
      const version = env.grantKeyVersion!;
      if (isOldKey(userId, env.id, version)) throw new Error(`The server sent an older key for ${env.name}`);
      const cacheKey = `${env.id}:${version}`;
      let key = envKeys.current.get(cacheKey);
      if (!key) {
        const wrapped = upgradedGrants.current.get(env.wrappedKey) ?? env.wrappedKey;
        const phrase = keyring[phraseEntry(projectId)];
        const strand = phrase && (requiresStrand(keyring, env.id, version) || needsOfflineStrand(wrapped)) ? offlineStrand(phrase, projectId) : undefined;
        key = unwrapEnvKey(account.identity, wrapped, { projectId, environmentId: env.id }, version, people(keyring), strand);
        envKeys.current.set(cacheKey, key);
        remember(userId, env.id, version, []);
      }
      return key;
    },

    keyTrust(projectId, env) {
      try {
        const wrapped = upgradedGrants.current.get(env.wrappedKey!) ?? env.wrappedKey!;
        const sender = grantSender(wrapped);
        if (isOldKey(bundle!.user.id, env.id, env.grantKeyVersion!)) return 'old';
        if (!sender) return 'legacy';
        if (sender !== b64.encode(account!.identity.publicKey) && !people(keyring).includes(sender)) return 'unverified';
        const sealedWithPhrase = needsOfflineStrand(wrapped);
        if (requiresStrand(keyring, env.id, env.grantKeyVersion!) && !sealedWithPhrase) return 'stripped';
        if (sealedWithPhrase && !keyring[phraseEntry(projectId)]) return 'phrase';
        this.envKey(projectId, env);
        return 'trusted';
      } catch {
        return 'broken';
      }
    },

    openSecrets(projectId, env, secrets) {
      const key = this.envKey(projectId, env);
      const userId = bundle!.user.id;
      const rolledBack = isOldSecret(userId, env.id);
      const opened = secrets.map((view): OpenedSecret => {
        if (rolledBack(view)) return { view, plain: null, old: true };
        try {
          return { view, plain: decryptSecret(key, { projectId, environmentId: env.id }, view.id, view), old: false };
        } catch {
          return { view, plain: null, old: false };
        }
      });
      remember(userId, env.id, env.grantKeyVersion!, opened.filter((o) => o.plain).map((o) => o.view));
      return opened;
    },

    keyStatus({ userId, publicKey }) {
      const known = keyring[userId];
      return !known ? 'unverified' : known === publicKey ? 'verified' : isUpgradeOf(known, publicKey) ? 'upgraded' : 'changed';
    },

    async verifyKeys(checked) {
      await updateKeyring((ring) => {
        for (const p of checked) {
          const known = ring[p.userId];
          if (known && known !== p.publicKey && !isUpgradeOf(known, p.publicKey)) throw new Error('This key is different from the one you verified before');
          ring[p.userId] = p.publicKey;
        }
      });
    },

    sealEnvKey(key, publicKey, projectId, envId, version, justSaved) {
      const phrase = justSaved ?? keyring[phraseEntry(projectId)];
      const strand = phrase && (justSaved || requiresStrand(keyring, envId, version)) ? offlineStrand(phrase, projectId) : undefined;
      return wrapEnvKeyForMember(account!.identity, key, publicKey, { projectId, environmentId: envId }, version, strand);
    },

    offlinePhrase: (projectId) => keyring[phraseEntry(projectId)] ?? null,
    requiresPhrase: (env) => requiresStrand(keyring, env.id, env.keyVersion),

    async saveOfflinePhrase(projectId, phrase, requiredFrom = {}) {
      wipe(offlineStrand(phrase, projectId)); // throws on a typo
      await updateKeyring((ring) => {
        const known = ring[phraseEntry(projectId)];
        if (known && known !== phrase) throw new Error('This project already has a different offline phrase');
        ring[phraseEntry(projectId)] = phrase;
        for (const [id, version] of Object.entries(requiredFrom)) ring[requiredEntry(id)] ??= String(version);
      });
    },

    recheck: () => setEpoch((n) => n + 1),

    refresh,
  }), [status, bundle, account, keyring, epoch, finishLogin, upgrade, updateKeyring, clearKeys, refresh]);

  return <VaultContext.Provider value={value}>{children}</VaultContext.Provider>;
}

export function useVault(): VaultApi {
  const v = useContext(VaultContext);
  if (!v) throw new Error('useVault outside VaultProvider');
  return v;
}
