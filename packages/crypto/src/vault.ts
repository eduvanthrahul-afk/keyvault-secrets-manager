// Project / environment key hierarchy:
//
//   Environment Key (random 256-bit, one per environment)
//     ├─ sealed to each member's X25519 public key   → member access is cryptographic,
//     │                                                not just a server-side ACL
//     ├─ wrapped by a service-token key               → CI/CD access without a password
//     ├─ encrypts secret name / value / comment       → AAD binds project+env+secret+field
//     └─ HKDF "blind-index" → HMAC(name)              → server enforces unique names blindly

import { CryptoError, fromB64u, fromUtf8, toB64u, utf8, wipe } from './encoding';
import {
  context,
  decrypt,
  deriveSubkey,
  encrypt,
  generateKey,
  hmacSha256,
  openSealed,
  openSealedFrom,
  randomBytes,
  sealedSender,
  sealFrom,
  sha256,
  type X25519KeyPair,
} from './primitives';

export interface EnvRef {
  projectId: string;
  environmentId: string;
}

export const SECRET_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export const MAX_SECRET_VALUE_BYTES = 64 * 1024;

export const generateEnvironmentKey = generateKey;

const legacyEnvKeyAad = (ref: EnvRef) => context('env-key', ref.projectId, ref.environmentId);
// The key version is bound too, so a grant for a retired key cannot be replayed as the current one.
const envKeyAad = (ref: EnvRef, keyVersion: number) => context('env-key-v2', ref.projectId, ref.environmentId, versionPart(keyVersion));

function versionPart(v: number): string {
  if (!Number.isSafeInteger(v) || v < 1) throw new CryptoError('Invalid version number');
  return String(v);
}

/**
 * Share an environment key with a member (or yourself). `sender` is your own identity: the recipient
 * can verify that the key came from you and was not planted by the server.
 */
export function wrapEnvKeyForMember(sender: X25519KeyPair, envKey: Uint8Array, memberPublicKeyB64: string, ref: EnvRef, keyVersion: number, strand?: Uint8Array): string {
  return sealFrom(sender, fromB64u(memberPublicKeyB64), envKey, envKeyAad(ref, keyVersion), strand);
}

/** Who a wrapped key claims to come from (base64url public key), or null for the old unauthenticated format. */
export function grantSender(wrapped: string): string | null {
  const s = sealedSender(wrapped);
  return s && toB64u(s);
}

export class UntrustedGrantError extends CryptoError {}

/** Opens a grant made by you or by one of `trustedSenders` (public keys you verified). Refuses everything else. */
export function unwrapEnvKey(identity: X25519KeyPair, wrapped: string, ref: EnvRef, keyVersion: number, trustedSenders: Iterable<string> = [], strand?: Uint8Array): Uint8Array {
  const sender = grantSender(wrapped);
  if (!sender || (sender !== toB64u(identity.publicKey) && ![...trustedSenders].includes(sender))) {
    throw new UntrustedGrantError('This environment key was not shared by someone you have verified');
  }
  return unwrapUnverifiedEnvKey(identity, wrapped, ref, keyVersion, strand);
}

/**
 * Opens a grant WITHOUT checking who made it, including the old anonymous format. Only for the flow
 * where the user explicitly confirms the source; re-wrap the result for yourself afterwards.
 */
export function unwrapUnverifiedEnvKey(identity: X25519KeyPair, wrapped: string, ref: EnvRef, keyVersion: number, strand?: Uint8Array): Uint8Array {
  if (strand && !grantSender(wrapped)) throw new CryptoError('This key was shared without the offline phrase this project requires');
  const key = grantSender(wrapped)
    ? openSealedFrom(identity, wrapped, envKeyAad(ref, keyVersion), strand)
    : openSealed(identity, wrapped, legacyEnvKeyAad(ref));
  if (key.length !== 32) throw new CryptoError('Unexpected environment key length');
  return key;
}

// ------------------------------------------------------------- verified keys
// Public keys the user has verified out-of-band, by user id. Encrypted under the account key so the
// server can store it but not add to it. Withholding it only makes the client ask again.

export type Keyring = Record<string, string>;
const KEYRING_AAD = context('keyring');

export function encryptKeyring(accountKey: Uint8Array, keyring: Keyring): string {
  return encrypt(accountKey, utf8(JSON.stringify(keyring)), KEYRING_AAD);
}

export function decryptKeyring(accountKey: Uint8Array, ciphertext: string): Keyring {
  return JSON.parse(fromUtf8(decrypt(accountKey, ciphertext, KEYRING_AAD))) as Keyring;
}

export interface SecretPlaintext {
  name: string;
  value: string;
  comment?: string;
}

export interface SecretCiphertext {
  nameCiphertext: string;
  valueCiphertext: string;
  commentCiphertext: string | null;
  nameIndex: string;
}

// kv1 secrets are bound to project, environment, secret and field. kv2 adds the version, so an old
// value cannot be relabelled as a newer version.
const V2 = 'kv2.';
const legacyFieldAad = (ref: EnvRef, secretId: string, field: string) =>
  context('secret', ref.projectId, ref.environmentId, secretId, field);
const fieldAad = (ref: EnvRef, secretId: string, field: string, version: number) =>
  context('secret-v2', ref.projectId, ref.environmentId, secretId, field, versionPart(version));

export function blindIndex(envKey: Uint8Array, name: string): string {
  const k = deriveSubkey(envKey, 'blind-index');
  const out = toB64u(hmacSha256(k, utf8(name)));
  wipe(k);
  return out;
}

export function validateSecret(s: SecretPlaintext): void {
  if (!SECRET_NAME_PATTERN.test(s.name)) {
    throw new CryptoError('Secret names must look like environment variables: letters, digits, underscore');
  }
  if (utf8(s.value).length > MAX_SECRET_VALUE_BYTES) throw new CryptoError('Secret value exceeds 64 KiB');
}

/** `version` is the version this write will become: 1 for a new secret, current + 1 for a change. */
export function encryptSecret(envKey: Uint8Array, ref: EnvRef, secretId: string, s: SecretPlaintext, version: number): SecretCiphertext {
  validateSecret(s);
  const enc = (field: string, text: string) => encrypt(envKey, utf8(text), fieldAad(ref, secretId, field, version), V2);
  return {
    nameCiphertext: enc('name', s.name),
    valueCiphertext: enc('value', s.value),
    commentCiphertext: s.comment ? enc('comment', s.comment) : null,
    nameIndex: blindIndex(envKey, s.name),
  };
}

export function decryptSecret(
  envKey: Uint8Array,
  ref: EnvRef,
  secretId: string,
  c: Pick<SecretCiphertext, 'nameCiphertext' | 'valueCiphertext' | 'commentCiphertext'> & { version: number },
): SecretPlaintext {
  // One format per secret: a server must not mix an old kv1 value with a current kv2 name.
  const v2 = c.nameCiphertext.startsWith(V2);
  const dec = (field: string, ct: string) => fromUtf8(v2
    ? decrypt(envKey, ct, fieldAad(ref, secretId, field, c.version), V2)
    : decrypt(envKey, ct, legacyFieldAad(ref, secretId, field)));
  return {
    name: dec('name', c.nameCiphertext),
    value: dec('value', c.valueCiphertext),
    comment: c.commentCiphertext ? dec('comment', c.commentCiphertext) : '',
  };
}

/** RFC 4122 v4 UUID; secret ids are client-generated so they can be bound into the AAD. */
export function newId(): string {
  const b = randomBytes(16);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

// ------------------------------------------------------------ service tokens
//
// Token format:  kvs_<tokenId>.<secret>   (tokenId: 16 random bytes, secret: 32 random bytes)
//   authSecret = HKDF(secret, "st-auth")  → sent on each request; server stores SHA-256(authSecret)
//   wrapKey    = HKDF(secret, "st-wrap")  → unwraps the env key; never sent anywhere
// The server can authenticate the token but cannot decrypt anything with what it sees.

const TOKEN_PREFIX = 'kvs_';
const tokenAad = (ref: EnvRef, tokenId: string) => context('service-token', ref.projectId, ref.environmentId, tokenId);

export function createServiceToken(envKey: Uint8Array, ref: EnvRef) {
  const tokenId = toB64u(randomBytes(16));
  const secret = randomBytes(32);
  const authSecret = deriveSubkey(secret, 'st-auth');
  const wrapKey = deriveSubkey(secret, 'st-wrap');
  const result = {
    token: `${TOKEN_PREFIX}${tokenId}.${toB64u(secret)}`,
    tokenId,
    verifier: toB64u(sha256(authSecret)),
    wrappedEnvKey: encrypt(wrapKey, envKey, tokenAad(ref, tokenId)),
  };
  wipe(secret, authSecret, wrapKey);
  return result;
}

export function parseServiceToken(token: string): { tokenId: string; authSecret: string; wrapKey: Uint8Array } {
  const m = /^kvs_([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(token.trim());
  if (!m) throw new CryptoError('Malformed service token');
  const secret = fromB64u(m[2]!);
  const out = {
    tokenId: m[1]!,
    authSecret: toB64u(deriveSubkey(secret, 'st-auth')),
    wrapKey: deriveSubkey(secret, 'st-wrap'),
  };
  wipe(secret);
  return out;
}

export function unwrapServiceTokenEnvKey(wrapKey: Uint8Array, wrappedEnvKey: string, ref: EnvRef, tokenId: string): Uint8Array {
  return decrypt(wrapKey, wrappedEnvKey, tokenAad(ref, tokenId));
}

// ----------------------------------------------------------- one-time sends
// The decryption key lives only in the URL fragment (#...), which browsers never send to servers.

const SEND_AAD = context('send');

export function createSend(plaintext: string): { ciphertext: string; key: string } {
  if (utf8(plaintext).length > MAX_SECRET_VALUE_BYTES) throw new CryptoError('Payload exceeds 64 KiB');
  const key = generateKey();
  const out = { ciphertext: encrypt(key, utf8(plaintext), SEND_AAD), key: toB64u(key) };
  wipe(key);
  return out;
}

export function openSend(ciphertext: string, keyB64: string): string {
  return fromUtf8(decrypt(fromB64u(keyB64), ciphertext, SEND_AAD));
}

/** Parse a .env file into name/value pairs (supports quotes, multi-line values, comments, `export` prefix). */
export function parseDotenv(text: string): SecretPlaintext[] {
  const out: SecretPlaintext[] = [];
  const src = text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const line = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*/;
  let pos = 0;
  while (pos < src.length) {
    const nl = src.indexOf('\n', pos);
    const end = nl === -1 ? src.length : nl;
    const m = line.exec(src.slice(pos, end));
    if (!m) { pos = end + 1; continue; }
    const start = pos + m[0].length;
    const quoted = readQuoted(src, start);
    if (quoted) {
      out.push({ name: m[1]!, value: quoted.value });
      pos = quoted.next;
    } else {
      out.push({ name: m[1]!, value: src.slice(src.indexOf('=', pos) + 1, end).replace(/\s+#.*$/, '').trim() });
      pos = end + 1;
    }
  }
  return out;
}

/**
 * Reads a quoted value that may span lines. Returns null unless the closing quote is followed only by
 * whitespace or a comment, so a stray quote stays part of its own line and never swallows the next ones.
 */
function readQuoted(src: string, start: number): { value: string; next: number } | null {
  const q = src[start];
  if (q !== '"' && q !== "'") return null;
  let i = start + 1;
  while (i < src.length && src[i] !== q) i += q === '"' && src[i] === '\\' ? 2 : 1;
  if (i >= src.length) return null;
  const nl = src.indexOf('\n', i);
  const end = nl === -1 ? src.length : nl;
  if (!/^\s*(#.*)?$/.test(src.slice(i + 1, end))) return null;
  const raw = src.slice(start + 1, i);
  // Unknown escapes keep their backslash, so "C:\Users" survives.
  const value = q === "'" ? raw : raw.replace(/\\([nr"\\])/g, (_, c: string) => (c === 'n' ? '\n' : c === 'r' ? '\r' : c));
  return { value, next: end + 1 };
}

export function toDotenv(secrets: SecretPlaintext[]): string {
  return secrets.map((s) => `${s.name}=${quoteDotenv(s.value)}`).join('\n') + '\n';
}

function quoteDotenv(v: string): string {
  if (v !== '' && !/[\s#"'\\]/.test(v)) return v;
  // Single quotes are literal in every dotenv reader, so prefer them when there is something to escape.
  if (/["\\]/.test(v) && !/['\r\n]/.test(v)) return `'${v}'`;
  return `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r')}"`;
}
