// Braid: how one person hands a key to another in KeyVault.
//
// Sharing is the only place KeyVault needs public-key cryptography, so it is the only place where someone
// could record data today and open it with a quantum computer later. A braided seal has two strands, and
// reading it means breaking both:
//
//   1. X25519          elliptic curves    long studied, but broken by a large quantum computer
//   2. ML-KEM-768      module lattices    made to resist quantum computers, but young
//
// They are combined by X-Wing (draft-connolly-cfrg-xwing-kem), a published recipe with a security proof and
// test vectors, not by a scheme of our own. KeyVault adds two things on top, in the way HPKE (RFC 9180) does in
// its auth and PSK modes: an X25519 exchange with the sender's long-term key, which proves who sealed it, and
// optionally a 128-bit phrase that people pass on in person.
//
// There is deliberately no post-quantum signature. Recording a seal today does not help anyone fake a sender
// later: forging takes a quantum computer while the seal is being used. That can be added when it matters.

import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { concat, CryptoError, fromBase32, fromB64u, toB64u, toBase32, utf8, wipe } from './encoding';

export const BRAID_PREFIX = 'kv3s.';

const ID = 32;
const KEM_PUB = 1216;
const KEM_SEED = 32;
const KEM_CT = 1120;
const NONCE = 24;
const TAG = 16;

/** x25519 identity key || x-wing key. Fingerprints and identicons hash all of it. */
export const BRAID_PUBLIC_BYTES = ID + KEM_PUB;
export const BRAID_PRIVATE_BYTES = ID + KEM_SEED;
const HEADER = 1 + BRAID_PUBLIC_BYTES + KEM_CT;

const FLAG_OFFLINE = 1;
const LABEL = utf8('kv|v3|braid');
const NO_STRAND = new Uint8Array(32);

export const isBraidPublicKey = (k: Uint8Array): boolean => k.length === BRAID_PUBLIC_BYTES;
export const isBraidPrivateKey = (k: Uint8Array): boolean => k.length === BRAID_PRIVATE_BYTES;

export class OfflineStrandError extends CryptoError {}

const split = (k: Uint8Array) => ({ id: k.subarray(0, ID), kem: k.subarray(ID) });

/** `x25519Private` keeps an existing identity's curve key when it is upgraded, so older grants still open. */
export function generateBraidPrivateKey(x25519Private: Uint8Array = x25519.utils.randomSecretKey()): Uint8Array {
  if (x25519Private.length !== ID) throw new CryptoError('Unexpected private key length');
  // Fresh randomness: deriving the second key from the first would let a break of X25519 expose both.
  return concat(x25519Private, randomBytes(KEM_SEED));
}

export function braidPublicKey(privateKey: Uint8Array): Uint8Array {
  if (!isBraidPrivateKey(privateKey)) throw new CryptoError('Unexpected private key length');
  const p = split(privateKey);
  return concat(x25519.getPublicKey(p.id), xwing.getPublicKey(p.kem));
}

interface KeyPair { privateKey: Uint8Array; publicKey: Uint8Array }

/** Length-prefixed, so no two different inputs hash the same. */
function transcript(header: Uint8Array, recipientPub: Uint8Array, aad: Uint8Array): Uint8Array {
  const h = sha256.create().update(LABEL);
  for (const part of [header, recipientPub, aad]) {
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, part.length);
    h.update(len).update(part);
  }
  return h.digest();
}

function sealKey(kemShared: Uint8Array, senderShared: Uint8Array, strand: Uint8Array | undefined, bind: Uint8Array): Uint8Array {
  const ikm = concat(kemShared, senderShared, strand ?? NO_STRAND);
  const key = hkdf(sha256, ikm, bind, LABEL, 32);
  wipe(ikm, kemShared, senderShared);
  return key;
}

function checkStrand(strand?: Uint8Array): void {
  if (strand && strand.length !== 32) throw new CryptoError('Unexpected offline strand length');
}

/** kv3s. = flags(1) || sender_pk(1248) || x-wing ciphertext(1120) || nonce(24) || XChaCha20-Poly1305 */
export function braidSeal(sender: KeyPair, recipientPub: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, strand?: Uint8Array): string {
  if (!isBraidPublicKey(recipientPub) || !isBraidPublicKey(sender.publicKey)) throw new CryptoError('Unexpected public key length');
  checkStrand(strand);
  const to = split(recipientPub);
  const kem = xwing.encapsulate(to.kem);
  const header = concat(Uint8Array.of(strand ? FLAG_OFFLINE : 0), sender.publicKey, kem.cipherText);
  const bind = transcript(header, recipientPub, aad);
  const key = sealKey(kem.sharedSecret, x25519.getSharedSecret(split(sender.privateKey).id, to.id), strand, bind);
  const nonce = randomBytes(NONCE);
  const ct = xchacha20poly1305(key, nonce, bind).encrypt(plaintext);
  wipe(key);
  return BRAID_PREFIX + toB64u(concat(header, nonce, ct));
}

function parse(sealed: string): Uint8Array {
  if (!sealed.startsWith(BRAID_PREFIX)) throw new CryptoError('Unsupported sealed-box version');
  const raw = fromB64u(sealed.slice(BRAID_PREFIX.length));
  if (raw.length < HEADER + NONCE + TAG) throw new CryptoError('Sealed box too short');
  if (raw[0]! > FLAG_OFFLINE) throw new CryptoError('Unknown sealed-box flags');
  return raw;
}

/** The identity a seal claims to come from. Only opening it proves the claim. */
export const braidSender = (sealed: string): Uint8Array => parse(sealed).slice(1, 1 + BRAID_PUBLIC_BYTES);
export const needsOfflineStrand = (sealed: string): boolean => sealed.startsWith(BRAID_PREFIX) && parse(sealed)[0] === FLAG_OFFLINE;

/**
 * Passing `strand` makes it mandatory: a seal without one is refused. Otherwise a server that had broken
 * the public-key strands could simply leave the offline one out.
 */
export function braidOpen(recipient: KeyPair, sealed: string, aad: Uint8Array, strand?: Uint8Array): Uint8Array {
  if (!isBraidPrivateKey(recipient.privateKey)) throw new CryptoError('This seal needs an upgraded identity');
  checkStrand(strand);
  const raw = parse(sealed);
  if (strand && raw[0] !== FLAG_OFFLINE) throw new OfflineStrandError('This key was shared without the offline phrase this project requires');
  if (!strand && raw[0] === FLAG_OFFLINE) throw new OfflineStrandError('This key also needs the project\'s offline phrase');
  const header = raw.subarray(0, HEADER);
  const from = split(header.subarray(1, 1 + BRAID_PUBLIC_BYTES));
  const me = split(recipient.privateKey);
  const bind = transcript(header, recipient.publicKey, aad);
  let key: Uint8Array | undefined;
  try {
    // A ciphertext for someone else decapsulates to an unrelated secret, so the AEAD fails.
    key = sealKey(xwing.decapsulate(header.subarray(HEADER - KEM_CT), me.kem), x25519.getSharedSecret(me.id, from.id), strand, bind);
    return xchacha20poly1305(key, raw.subarray(HEADER, HEADER + NONCE), bind).decrypt(raw.subarray(HEADER + NONCE));
  } catch {
    throw new CryptoError(strand
      ? 'Could not open sealed key: wrong offline phrase, not addressed to you, forged, or tampered'
      : 'Could not open sealed key: not addressed to you, forged, or tampered');
  } finally {
    wipe(key);
  }
}

// ---------------------------------------------------------- offline phrase
// 128 random bits that members pass on in person or by phone and never through the server. Grover's
// algorithm at best halves the exponent, and it only matters once every public-key strand has fallen.

const PHRASE_BYTES = 16;
const PHRASE_PREFIX = 'KVO-';

const phraseCheck = (raw: Uint8Array) => sha256(concat(utf8('kv|v3|offline-phrase'), raw)).subarray(0, 2);

export function createOfflinePhrase(): string {
  const raw = randomBytes(PHRASE_BYTES);
  const text = toBase32(concat(raw, phraseCheck(raw)));
  wipe(raw);
  return PHRASE_PREFIX + (text.match(/.{1,5}/g) ?? []).join('-');
}

/** The strand for one project. Typos are caught by the checksum before anything is decrypted. */
export function offlineStrand(phrase: string, projectId: string): Uint8Array {
  const bytes = fromBase32(phrase.trim().toUpperCase().replace(/^KVO-?/, ''));
  const raw = bytes.subarray(0, PHRASE_BYTES);
  const check = phraseCheck(raw);
  if (bytes.length !== PHRASE_BYTES + 2 || bytes[PHRASE_BYTES] !== check[0] || bytes[PHRASE_BYTES + 1] !== check[1]) {
    throw new CryptoError('That offline phrase has a typo');
  }
  const strand = hkdf(sha256, raw, utf8(projectId), utf8('kv|v3|offline-strand'), 32);
  wipe(bytes);
  return strand;
}
