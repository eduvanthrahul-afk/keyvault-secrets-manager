import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';
import {
  b64, BRAID_PRIVATE_BYTES, BRAID_PUBLIC_BYTES, braidOpen, braidPublicKey, braidSeal, braidSender, concat, context, createOfflinePhrase,
  generateBraidPrivateKey, generateKey, generateKeyPair, isUpgradeOf, needsOfflineStrand, newId, offlineStrand, openSealedFrom, sealFrom,
  unlockFromAccountKey, unwrapEnvKey, upgradeIdentity, utf8, wrapEnvKeyForMember,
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
describe('braided seals', () => {
  const sealed = braidSeal(alice, bob.publicKey, secret, AAD);

  it('round-trips, names the sender and has the documented sizes', () => {
    expect(alice.privateKey.length).toBe(BRAID_PRIVATE_BYTES);
    expect(alice.publicKey.length).toBe(BRAID_PUBLIC_BYTES);
    expect(braidOpen(bob, sealed, AAD)).toEqual(secret);
    expect(braidSender(sealed)).toEqual(alice.publicKey);
    expect(sealed.length).toBeLessThan(3_500);
  });

  it('refuses the wrong recipient, the wrong context and a flipped bit anywhere', () => {
    expect(() => braidOpen(eve, sealed, AAD)).toThrow(/not addressed to you/);
    expect(() => braidOpen(bob, sealed, context('test', 'other'))).toThrow(/tampered/);
    const kemAt = 1 + BRAID_PUBLIC_BYTES;
    // sender identity / kem key, ml-kem and x25519 ciphertext, nonce, encrypted key, tag
    for (const at of [1, 40, BRAID_PUBLIC_BYTES, kemAt, kemAt + 1088, kemAt + 1119, kemAt + 1120, kemAt + 1144, -1]) {
      expect(() => braidOpen(bob, mutate(sealed, at), AAD), `byte ${at}`).toThrow();
    }
  });

  // X-Wing expands its seed into an ML-KEM seed (64 bytes) and an X25519 key (32 bytes). These two tests hand
  // an attacker one of the halves and redo the opening by hand, up to the shared secret that is still missing.
  const seed = shake256(bob.privateKey.subarray(32), { dkLen: 96 });
  const ct = b64.decode(sealed.slice(PREFIX)).slice(1 + BRAID_PUBLIC_BYTES, 1 + BRAID_PUBLIC_BYTES + 1120);

  it('takes both the ML-KEM and the X25519 key to recover the X-Wing secret', () => {
    const kemPub = bob.publicKey.slice(32);
    const kem = ml_kem768.keygen(seed.slice(0, 64));
    expect(kemPub.slice(0, 1184)).toEqual(kem.publicKey);
    expect(kemPub.slice(1184)).toEqual(x25519.getPublicKey(seed.slice(64)));
    const label = utf8('\\.//^\\');
    const combine = (pq: Uint8Array, curve: Uint8Array) => sha3_256(concat(pq, curve, ct.slice(1088), kemPub.slice(1184), label));
    const pq = ml_kem768.decapsulate(ct.slice(0, 1088), kem.secretKey);
    const curve = x25519.getSharedSecret(seed.slice(64), ct.slice(1088));
    const real = ml_kem768_x25519.decapsulate(ct, bob.privateKey.slice(32));
    expect(combine(pq, curve)).toEqual(real);
    expect(combine(ml_kem768.decapsulate(ct.slice(0, 1088), ml_kem768.keygen().secretKey), curve)).not.toEqual(real); // X25519 broken
    expect(combine(pq, x25519.getSharedSecret(eve.privateKey.slice(0, 32), ct.slice(1088)))).not.toEqual(real); // ML-KEM broken
  });

  it('the X25519 identity key alone does not open a recorded seal', () => {
    const attacker = { privateKey: concat(bob.privateKey.slice(0, 32), eve.privateKey.slice(32)), publicKey: bob.publicKey };
    expect(() => braidOpen(attacker, sealed, AAD)).toThrow();
  });

  it('nobody can seal in the name of someone else without their identity key', () => {
    const forged = braidSeal({ privateKey: eve.privateKey, publicKey: alice.publicKey }, bob.publicKey, secret, AAD);
    expect(() => braidOpen(bob, forged, AAD)).toThrow(/forged/);
    // Not even with their X-Wing key: that one only opens things.
    const half = concat(eve.privateKey.slice(0, 32), alice.privateKey.slice(32));
    expect(() => braidOpen(bob, braidSeal({ privateKey: half, publicKey: alice.publicKey }, bob.publicKey, secret, AAD), AAD)).toThrow(/forged/);
  });

  it('the two private keys come from independent randomness', () => {
    const a = generateBraidPrivateKey(alice.privateKey.slice(0, 32));
    expect(a.subarray(0, 32)).toEqual(alice.privateKey.subarray(0, 32));
    expect(a.subarray(32)).not.toEqual(alice.privateKey.subarray(32));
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
