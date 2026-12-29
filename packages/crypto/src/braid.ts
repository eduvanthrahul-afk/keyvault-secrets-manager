// Braid: how one person hands a key to another in KeyVault.
//
// Sharing is the only place KeyVault needs public-key cryptography, so it is the only place a quantum
// computer (or a mathematical breakthrough) could reach recorded data. A braided seal is made of strands
// that rest on unrelated foundations, all mixed into ONE key:
//
//   1. X25519, ephemeral + static     elliptic curves                broken by a large quantum computer
//   2. ML-KEM-1024 (FIPS 203)         module lattices                not known to be, but young
//   3. offline strand (optional)      no public-key maths at all     a 128-bit phrase people pass on in person
//
// Reading a recorded seal means breaking EVERY strand in it. Forging one means breaking both the static
// X25519 exchange and an SLH-DSA signature (FIPS 205), which rests on SHA-256 alone and not on lattices.
//
// No primitive here is home-made. The only thing KeyVault adds is the composition: a KDF over all shared
// secrets, salted with a hash of the whole transcript, so no strand can be swapped, stripped or reused.

import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { concat, CryptoError, fromBase32, fromB64u, toB64u, toBase32, utf8, wipe } from './encoding';

export const BRAID_PREFIX = 'kv3s.';

const X = 32;
const KEM_PUB = 1568;
const KEM_SEED = 64;
const KEM_CT = 1568;
const SIG_PUB = 32;
const SIG_SEED = 48;
const SIG = 17088;
const NONCE = 24;
const TAG = 16;

/** x25519 || ml-kem-1024 || slh-dsa. Fingerprints and identicons hash all of it. */
export const BRAID_PUBLIC_BYTES = X + KEM_PUB + SIG_PUB;
/** Independent randomness per strand: deriving one from another would let a break of X25519 expose them all. */
export const BRAID_PRIVATE_BYTES = X + KEM_SEED + SIG_SEED;
const HEADER = 1 + BRAID_PUBLIC_BYTES + X + KEM_CT;

const FLAG_OFFLINE = 1;
const LABEL = utf8('kv|v3|braid');
const NO_STRAND = new Uint8Array(32);

export const isBraidPublicKey = (k: Uint8Array): boolean => k.length === BRAID_PUBLIC_BYTES;
export const isBraidPrivateKey = (k: Uint8Array): boolean => k.length === BRAID_PRIVATE_BYTES;

export class OfflineStrandError extends CryptoError {}

const splitPublic = (k: Uint8Array) => ({ x: k.subarray(0, X), kem: k.subarray(X, X + KEM_PUB), sig: k.subarray(X + KEM_PUB) });
const splitPrivate = (k: Uint8Array) => ({ x: k.subarray(0, X), kem: k.subarray(X, X + KEM_SEED), sig: k.subarray(X + KEM_SEED) });

/** `x25519Private` keeps an existing identity's curve key when it is upgraded, so older grants still open. */
export function generateBraidPrivateKey(x25519Private: Uint8Array = x25519.utils.randomSecretKey()): Uint8Array {
  if (x25519Private.length !== X) throw new CryptoError('Unexpected private key length');
  return concat(x25519Private, randomBytes(KEM_SEED + SIG_SEED));
}

export function braidPublicKey(privateKey: Uint8Array): Uint8Array {
  if (!isBraidPrivateKey(privateKey)) throw new CryptoError('Unexpected private key length');
  const p = splitPrivate(privateKey);
  const kem = ml_kem1024.keygen(p.kem);
  const sig = slh_dsa_sha2_128f.keygen(p.sig);
  const out = concat(x25519.getPublicKey(p.x), kem.publicKey, sig.publicKey);
  wipe(kem.secretKey, sig.secretKey);
  return out;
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

function braidKey(ephShared: Uint8Array, staticShared: Uint8Array, kemShared: Uint8Array, strand: Uint8Array | undefined, bind: Uint8Array): Uint8Array {
  const ikm = concat(ephShared, staticShared, kemShared, strand ?? NO_STRAND);
  const key = hkdf(sha256, ikm, bind, LABEL, 32);
  wipe(ikm, ephShared, staticShared, kemShared);
  return key;
}

const signedMessage = (bind: Uint8Array, plaintext: Uint8Array) => concat(utf8('kv|v3|braid-signature'), bind, sha256(plaintext));

function checkStrand(strand?: Uint8Array): void {
  if (strand && strand.length !== 32) throw new CryptoError('Unexpected offline strand length');
}

/**
 *   kv3s. = flags(1) || sender_pk || eph_pk(32) || kem_ct(1568) || nonce(24) || XChaCha20-Poly1305(signature || plaintext)
 * The signature sits inside the encryption, so a stored seal is not public proof of who shared what.
 */
export function braidSeal(sender: KeyPair, recipientPub: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, strand?: Uint8Array): string {
  if (!isBraidPublicKey(recipientPub) || !isBraidPublicKey(sender.publicKey)) throw new CryptoError('Unexpected public key length');
  checkStrand(strand);
  const to = splitPublic(recipientPub);
  const me = splitPrivate(sender.privateKey);
  const ephPriv = x25519.utils.randomSecretKey();
  const kem = ml_kem1024.encapsulate(to.kem);
  const header = concat(Uint8Array.of(strand ? FLAG_OFFLINE : 0), sender.publicKey, x25519.getPublicKey(ephPriv), kem.cipherText);
  const bind = transcript(header, recipientPub, aad);
  const key = braidKey(x25519.getSharedSecret(ephPriv, to.x), x25519.getSharedSecret(me.x, to.x), kem.sharedSecret, strand, bind);
  const signer = slh_dsa_sha2_128f.keygen(me.sig);
  const body = concat(slh_dsa_sha2_128f.sign(signedMessage(bind, plaintext), signer.secretKey), plaintext);
  const nonce = randomBytes(NONCE);
  const ct = xchacha20poly1305(key, nonce, bind).encrypt(body);
  wipe(ephPriv, key, body, signer.secretKey);
  return BRAID_PREFIX + toB64u(concat(header, nonce, ct));
}

function parse(sealed: string): Uint8Array {
  if (!sealed.startsWith(BRAID_PREFIX)) throw new CryptoError('Unsupported sealed-box version');
  const raw = fromB64u(sealed.slice(BRAID_PREFIX.length));
  if (raw.length < HEADER + NONCE + SIG + TAG) throw new CryptoError('Sealed box too short');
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
  const senderPub = header.subarray(1, 1 + BRAID_PUBLIC_BYTES);
  const from = splitPublic(senderPub);
  const me = splitPrivate(recipient.privateKey);
  const bind = transcript(header, recipient.publicKey, aad);
  const kemKeys = ml_kem1024.keygen(me.kem);
  let key: Uint8Array | undefined;
  let body: Uint8Array | undefined;
  try {
    key = braidKey(
      x25519.getSharedSecret(me.x, header.subarray(1 + BRAID_PUBLIC_BYTES, 1 + BRAID_PUBLIC_BYTES + X)),
      x25519.getSharedSecret(me.x, from.x),
      ml_kem1024.decapsulate(header.subarray(HEADER - KEM_CT), kemKeys.secretKey), // wrong key: random secret, so the AEAD fails
      strand, bind,
    );
    body = xchacha20poly1305(key, raw.subarray(HEADER, HEADER + NONCE), bind).decrypt(raw.subarray(HEADER + NONCE));
    const plaintext = body.slice(SIG);
    if (!slh_dsa_sha2_128f.verify(body.subarray(0, SIG), signedMessage(bind, plaintext), from.sig)) {
      wipe(plaintext);
      throw new CryptoError('bad signature');
    }
    return plaintext;
  } catch {
    throw new CryptoError(strand
      ? 'Could not open sealed key: wrong offline phrase, not addressed to you, forged, or tampered'
      : 'Could not open sealed key: not addressed to you, forged, or tampered');
  } finally {
    wipe(kemKeys.secretKey, key, body);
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
