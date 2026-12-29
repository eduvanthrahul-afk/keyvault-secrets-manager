import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';
import {
  b64, BRAID_PRIVATE_BYTES, BRAID_PUBLIC_BYTES, braidOpen, braidPublicKey, braidSeal, braidSender, context, createOfflinePhrase,
  generateBraidPrivateKey, generateKey, generateKeyPair, isUpgradeOf, needsOfflineStrand, newId, offlineStrand, openSealedFrom, sealFrom,
  unlockFromAccountKey, unwrapEnvKey, upgradeIdentity, wrapEnvKeyForMember,
} from '../src';

const AAD = context('test', 'braid');
const alice = generateKeyPair();
const bob = generateKeyPair();
const eve = generateKeyPair();
const secret = generateKey();
const PREFIX = 5;
const mutate = (sealed: string, at: number) => {
  const raw = b64.decode(sealed.slice(PREFIX));
  raw[at < 0 ? raw.length + at : at]! ^= 1;
  return sealed.slice(0, PREFIX) + b64.encode(raw);
};
/** An identity that has `who`'s public key but an attacker's private parts, except the strands in `broken`. */
const forge = (who: typeof alice, broken: 'x25519' | 'signature') => {
  const privateKey = eve.privateKey.slice();
  if (broken === 'x25519') privateKey.set(who.privateKey.subarray(0, 32), 0);
  else privateKey.set(who.privateKey.subarray(96), 96);
  return { privateKey, publicKey: who.publicKey };
};

describe('braided seals', () => {
  const sealed = braidSeal(alice, bob.publicKey, secret, AAD);

  it('round-trips, names the sender and has the documented sizes', () => {
    expect(alice.privateKey.length).toBe(BRAID_PRIVATE_BYTES);
    expect(alice.publicKey.length).toBe(BRAID_PUBLIC_BYTES);
    expect(braidOpen(bob, sealed, AAD)).toEqual(secret);
    expect(braidSender(sealed)).toEqual(alice.publicKey);
    expect(sealed.length).toBeLessThan(32_000);
  });

  it('refuses the wrong recipient, the wrong context and a flipped bit anywhere', () => {
    expect(() => braidOpen(eve, sealed, AAD)).toThrow(/not addressed to you/);
    expect(() => braidOpen(bob, sealed, context('test', 'other'))).toThrow(/tampered/);
    const kemAt = 1 + BRAID_PUBLIC_BYTES + 32;
    // sender curve / kem / signature key, ephemeral key, kem ciphertext, nonce, signature, tag
    for (const at of [1, 40, BRAID_PUBLIC_BYTES, kemAt - 1, kemAt, kemAt + 1568, kemAt + 1600, -1]) {
      expect(() => braidOpen(bob, mutate(sealed, at), AAD), `byte ${at}`).toThrow();
    }
  });

  it('breaking X25519 alone does not open a recorded seal', () => {
    // A quantum attacker recovers every X25519 private key from the public ones.
    const attacker = { privateKey: eve.privateKey.slice(), publicKey: bob.publicKey };
    attacker.privateKey.set(bob.privateKey.subarray(0, 32), 0);
    expect(() => braidOpen(attacker, sealed, AAD)).toThrow();
  });

  it('breaking ML-KEM alone does not open a recorded seal', () => {
    const attacker = { privateKey: eve.privateKey.slice(), publicKey: bob.publicKey };
    attacker.privateKey.set(bob.privateKey.subarray(32, 96), 32);
    expect(() => braidOpen(attacker, sealed, AAD)).toThrow();
  });

  it('impersonating a sender takes both the X25519 key and the hash-based signature key', () => {
    for (const broken of ['x25519', 'signature'] as const) {
      expect(() => braidOpen(bob, braidSeal(forge(alice, broken), bob.publicKey, secret, AAD), AAD), broken).toThrow(/forged/);
    }
  });

  it('strands come from independent randomness and match the standard algorithms', () => {
    const p = alice.privateKey;
    expect(alice.publicKey.subarray(0, 32)).toEqual(x25519.getPublicKey(p.subarray(0, 32)));
    expect(alice.publicKey.subarray(32, 1600)).toEqual(ml_kem1024.keygen(p.slice(32, 96)).publicKey);
    expect(alice.publicKey.subarray(1600)).toEqual(slh_dsa_sha2_128f.keygen(p.slice(96)).publicKey);
    const a = generateBraidPrivateKey(p.slice(0, 32));
    expect(a.subarray(32)).not.toEqual(p.subarray(32));
  });
});

describe('offline strand', () => {
  const project = newId();
  const phrase = createOfflinePhrase();
  const strand = offlineStrand(phrase, project);
  const sealed = braidSeal(alice, bob.publicKey, secret, AAD, strand);

  it('is needed even by someone holding every private key', () => {
    expect(needsOfflineStrand(sealed)).toBe(true);
    expect(braidOpen(bob, sealed, AAD, strand)).toEqual(secret);
    expect(() => braidOpen(bob, sealed, AAD)).toThrow(/offline phrase/);
    expect(() => braidOpen(bob, sealed, AAD, offlineStrand(createOfflinePhrase(), project))).toThrow(/wrong offline phrase/);
    expect(() => braidOpen(bob, sealed, AAD, offlineStrand(phrase, newId()))).toThrow();
  });

  it('cannot be stripped: neither by clearing the flag nor by sealing without it', () => {
    expect(() => braidOpen(bob, mutate(sealed, 0), AAD)).toThrow();
    expect(() => braidOpen(bob, braidSeal(alice, bob.publicKey, secret, AAD), AAD, strand)).toThrow(/without the offline phrase/);
  });

  it('accepts sloppy typing and catches typos', () => {
    expect(offlineStrand(` ${phrase.toLowerCase()} `, project)).toEqual(strand);
    const wrong = phrase.slice(0, 6) + (phrase[6] === 'A' ? 'B' : 'A') + phrase.slice(7);
    expect(() => offlineStrand(wrong, project)).toThrow(/typo/);
    expect(() => offlineStrand('', project)).toThrow();
  });
});

describe('identities from before v3', () => {
  const oldPrivate = x25519.utils.randomSecretKey();
  const old = { privateKey: oldPrivate, publicKey: x25519.getPublicKey(oldPrivate) };
  const upgradedPrivate = generateBraidPrivateKey(oldPrivate);
  const upgraded = { privateKey: upgradedPrivate, publicKey: braidPublicKey(upgradedPrivate) };

  it('still exchange keys with everyone, and old grants open after the upgrade', () => {
    const toOld = sealFrom(alice, old.publicKey, secret, AAD);
    expect(toOld.startsWith('kv2s.')).toBe(true);
    expect(openSealedFrom(old, toOld, AAD)).toEqual(secret);
    expect(openSealedFrom(upgraded, toOld, AAD)).toEqual(secret);
    expect(sealFrom(alice, upgraded.publicKey, secret, AAD).startsWith('kv3s.')).toBe(true);
  });

  it('upgrade once, in place, and unlock again', () => {
    const accountKey = generateKey();
    const up = upgradeIdentity({ accountKey, identity: old })!;
    expect(isUpgradeOf(b64.encode(old.publicKey), up.publicKey)).toBe(true);
    expect(isUpgradeOf(b64.encode(eve.publicKey.slice(0, 32)), up.publicKey)).toBe(false);
    expect(isUpgradeOf(b64.encode(alice.publicKey), up.publicKey)).toBe(false);
    const again = unlockFromAccountKey(accountKey, up);
    expect(again.identity).toEqual(up.identity);
    expect(upgradeIdentity(again)).toBeNull();
  });

  it('never drop an offline strand silently', () => {
    const strand = offlineStrand(createOfflinePhrase(), newId());
    expect(() => sealFrom(alice, old.publicKey, secret, AAD, strand)).toThrow(/upgraded/);
    expect(() => openSealedFrom(upgraded, sealFrom(alice, old.publicKey, secret, AAD), AAD, strand)).toThrow(/offline phrase/);
  });

  it('a verified braided sender does not vouch for a classic grant', () => {
    const ref = { projectId: newId(), environmentId: newId() };
    const trusted = [b64.encode(alice.publicKey)];
    const downgraded = wrapEnvKeyForMember({ privateKey: alice.privateKey.slice(0, 32), publicKey: alice.publicKey.slice(0, 32) }, secret, b64.encode(bob.publicKey), ref, 1);
    expect(() => unwrapEnvKey(bob, downgraded, ref, 1, trusted)).toThrow(/verified/);
    expect(unwrapEnvKey(bob, wrapEnvKeyForMember(alice, secret, b64.encode(bob.publicKey), ref, 1), ref, 1, trusted)).toEqual(secret);
  });
});
