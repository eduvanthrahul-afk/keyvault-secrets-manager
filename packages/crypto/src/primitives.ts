// Low-level primitives. Every ciphertext is bound to a context string through
// AEAD associated data, so the server cannot move a ciphertext from one slot to
// another (for example swap a PROD secret into DEV) without decryption failing.

import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes as nobleRandom } from '@noble/hashes/utils.js';
import { braidOpen, braidPublicKey, BRAID_PREFIX, braidSeal, braidSender, generateBraidPrivateKey, isBraidPrivateKey, isBraidPublicKey } from './braid';
import { concat, CryptoError, fromB64u, toB64u, utf8 } from './encoding';

export const KEY_BYTES = 32;
const NONCE_BYTES = 24;
const ENVELOPE_PREFIX = 'kv1.';
const SEALED_PREFIX = 'kv1s.';
const AUTH_SEALED_PREFIX = 'kv2s.';

export const randomBytes = (n: number): Uint8Array => nobleRandom(n);
export const generateKey = (): Uint8Array => randomBytes(KEY_BYTES);

/** Domain-separated context used as AEAD associated data and as HKDF info. */
export function context(...parts: string[]): Uint8Array {
  for (const p of parts) {
    if (p.includes('|')) throw new CryptoError('Context parts must not contain "|"');
  }
  return utf8(['kv', 'v1', ...parts].join('|'));
}

export function deriveSubkey(ikm: Uint8Array, label: string, length = KEY_BYTES): Uint8Array {
  return hkdf(sha256, ikm, undefined, context('hkdf', label), length);
}

export function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha256, key, data);
}

export { sha256 };

function assertKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.length !== KEY_BYTES) {
    throw new CryptoError('Key must be 32 bytes');
  }
}

/** XChaCha20-Poly1305 with a random 192-bit nonce (safe to generate randomly at any volume). */
export function encrypt(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, prefix = ENVELOPE_PREFIX): string {
  assertKey(key);
  const nonce = randomBytes(NONCE_BYTES);
  const ct = xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
  return prefix + toB64u(concat(nonce, ct));
}

export function decrypt(key: Uint8Array, envelope: string, aad: Uint8Array, prefix = ENVELOPE_PREFIX): Uint8Array {
  assertKey(key);
  if (!envelope.startsWith(prefix)) throw new CryptoError('Unsupported ciphertext version');
  const raw = fromB64u(envelope.slice(prefix.length));
  if (raw.length < NONCE_BYTES + 16) throw new CryptoError('Ciphertext too short');
  try {
    return xchacha20poly1305(key, raw.subarray(0, NONCE_BYTES), aad).decrypt(raw.subarray(NONCE_BYTES));
  } catch {
    throw new CryptoError('Decryption failed: wrong key, tampered data, or wrong context');
  }
}

/** An identity. New ones are braided (see braid.ts); accounts made before v3 hold a bare 32-byte X25519 key until upgraded. */
export interface X25519KeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

export function generateKeyPair(): X25519KeyPair {
  const privateKey = generateBraidPrivateKey();
  return { privateKey, publicKey: braidPublicKey(privateKey) };
}

export function publicKeyFromPrivate(privateKey: Uint8Array): Uint8Array {
  return isBraidPrivateKey(privateKey) ? braidPublicKey(privateKey) : x25519.getPublicKey(privateKey);
}

function ephemeralX25519(): X25519KeyPair {
  const privateKey = x25519.utils.randomSecretKey();
  return { privateKey, publicKey: x25519.getPublicKey(privateKey) };
}

/** Pre-v3 formats only know the X25519 part, which an upgraded identity keeps. */
const classic = (k: X25519KeyPair): X25519KeyPair => ({ privateKey: k.privateKey.subarray(0, 32), publicKey: k.publicKey.subarray(0, 32) });

/**
 * Anonymous sealed box (ECIES-style, similar in spirit to HPKE base mode):
 * ephemeral X25519 -> HKDF(shared, eph_pk || recipient_pk) -> XChaCha20-Poly1305.
 */
export function seal(recipientPublicKey: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): string {
  const eph = ephemeralX25519();
  recipientPublicKey = recipientPublicKey.subarray(0, 32);
  const key = sealKey(x25519.getSharedSecret(eph.privateKey, recipientPublicKey), eph.publicKey, recipientPublicKey);
  const nonce = randomBytes(NONCE_BYTES);
  const ct = xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
  eph.privateKey.fill(0);
  key.fill(0);
  return SEALED_PREFIX + toB64u(concat(eph.publicKey, nonce, ct));
}

export function openSealed(recipient: X25519KeyPair, sealed: string, aad: Uint8Array): Uint8Array {
  recipient = classic(recipient);
  if (!sealed.startsWith(SEALED_PREFIX)) throw new CryptoError('Unsupported sealed-box version');
  const raw = fromB64u(sealed.slice(SEALED_PREFIX.length));
  if (raw.length < 32 + NONCE_BYTES + 16) throw new CryptoError('Sealed box too short');
  const ephPub = raw.subarray(0, 32);
  const nonce = raw.subarray(32, 32 + NONCE_BYTES);
  let shared: Uint8Array;
  try {
    shared = x25519.getSharedSecret(recipient.privateKey, ephPub);
  } catch {
    throw new CryptoError('Invalid ephemeral public key');
  }
  const key = sealKey(shared, ephPub, recipient.publicKey);
  try {
    return xchacha20poly1305(key, nonce, aad).decrypt(raw.subarray(32 + NONCE_BYTES));
  } catch {
    throw new CryptoError('Could not open sealed key: not addressed to you, or tampered');
  } finally {
    key.fill(0);
  }
}

function sealKey(shared: Uint8Array, ephPub: Uint8Array, recipientPub: Uint8Array): Uint8Array {
  const key = hkdf(sha256, shared, concat(ephPub, recipientPub), context('sealed-box'), KEY_BYTES);
  shared.fill(0);
  return key;
}

/**
 * Sender-authenticated sealed box (same idea as HPKE auth mode). The key mixes an ephemeral DH with a
 * static sender-recipient DH, so only the holder of the sender's private key (or the recipient) can
 * produce one. Anyone who knows a public key can make an anonymous sealed box, including the server.
 *   kv2s. = sender_pk(32) || eph_pk(32) || nonce(24) || ciphertext
 */
export function sealFrom(sender: X25519KeyPair, recipientPublicKey: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, strand?: Uint8Array): string {
  if (isBraidPrivateKey(sender.privateKey) && isBraidPublicKey(recipientPublicKey)) return braidSeal(sender, recipientPublicKey, plaintext, aad, strand);
  // Someone has not upgraded yet. Never drop a strand silently.
  if (strand) throw new CryptoError('Both people need an upgraded identity to use an offline phrase');
  if (recipientPublicKey.length !== 32 && !isBraidPublicKey(recipientPublicKey)) throw new CryptoError('Unexpected public key length');
  sender = classic(sender);
  recipientPublicKey = recipientPublicKey.subarray(0, 32);
  const eph = ephemeralX25519();
  const key = authSealKey(
    x25519.getSharedSecret(eph.privateKey, recipientPublicKey),
    x25519.getSharedSecret(sender.privateKey, recipientPublicKey),
    eph.publicKey, recipientPublicKey, sender.publicKey,
  );
  const nonce = randomBytes(NONCE_BYTES);
  const ct = xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
  eph.privateKey.fill(0);
  key.fill(0);
  return AUTH_SEALED_PREFIX + toB64u(concat(sender.publicKey, eph.publicKey, nonce, ct));
}

/** The public key a sealed box claims to come from (proved only by opening it), or null for anonymous boxes. */
export function sealedSender(sealed: string): Uint8Array | null {
  if (sealed.startsWith(BRAID_PREFIX)) return braidSender(sealed);
  if (!sealed.startsWith(AUTH_SEALED_PREFIX)) return null;
  const raw = fromB64u(sealed.slice(AUTH_SEALED_PREFIX.length));
  if (raw.length < 64 + NONCE_BYTES + 16) throw new CryptoError('Sealed box too short');
  return raw.slice(0, 32);
}

/** Opens a sender-authenticated box. Success proves `sealedSender(sealed)` made it; the caller decides whether to trust them. */
export function openSealedFrom(recipient: X25519KeyPair, sealed: string, aad: Uint8Array, strand?: Uint8Array): Uint8Array {
  if (sealed.startsWith(BRAID_PREFIX)) return braidOpen(recipient, sealed, aad, strand);
  if (strand) throw new CryptoError('This key was shared without the offline phrase this project requires');
  recipient = classic(recipient);
  const sender = sealedSender(sealed);
  if (!sender) throw new CryptoError('Sealed box does not identify its sender');
  const raw = fromB64u(sealed.slice(AUTH_SEALED_PREFIX.length));
  const ephPub = raw.subarray(32, 64);
  let key: Uint8Array;
  try {
    key = authSealKey(
      x25519.getSharedSecret(recipient.privateKey, ephPub),
      x25519.getSharedSecret(recipient.privateKey, sender),
      ephPub, recipient.publicKey, sender,
    );
  } catch {
    throw new CryptoError('Invalid public key in sealed box');
  }
  try {
    return xchacha20poly1305(key, raw.subarray(64, 64 + NONCE_BYTES), aad).decrypt(raw.subarray(64 + NONCE_BYTES));
  } catch {
    throw new CryptoError('Could not open sealed key: not addressed to you, forged, or tampered');
  } finally {
    key.fill(0);
  }
}

function authSealKey(ephShared: Uint8Array, staticShared: Uint8Array, ephPub: Uint8Array, recipientPub: Uint8Array, senderPub: Uint8Array): Uint8Array {
  const ikm = concat(ephShared, staticShared);
  const key = hkdf(sha256, ikm, concat(ephPub, recipientPub, senderPub), context('sealed-box-auth'), KEY_BYTES);
  ephShared.fill(0);
  staticShared.fill(0);
  ikm.fill(0);
  return key;
}

/** Human-comparable fingerprint of a public key, for out-of-band identity verification. */
export function fingerprint(publicKey: Uint8Array): string {
  const digest = sha256(concat(utf8('kv-fingerprint-v1'), publicKey)).subarray(0, 16);
  const groups: string[] = [];
  for (let i = 0; i < digest.length; i += 2) {
    groups.push(((digest[i]! << 8) | digest[i + 1]!).toString().padStart(5, '0'));
  }
  return groups.join(' ');
}

/** Constant-time comparison for byte arrays. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export const b64 = { encode: toB64u, decode: fromB64u };
