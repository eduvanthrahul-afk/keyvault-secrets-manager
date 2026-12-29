import { beforeAll, describe, expect, it } from 'vitest';
import {
  answerHelpRequest,
  b64,
  BRAID_PREFIX,
  canBeGuardian,
  combineReplies,
  combineShares,
  createGuardianSet,
  createHelpRequest,
  formatGuardianCode,
  formatRecoveryKey,
  generateKeyPair,
  gfInv,
  gfMul,
  newId,
  openGuardianShare,
  openReply,
  parseGuardianCode,
  publicKeyFromPrivate,
  randomBytes,
  sealFrom,
  context,
  utf8,
  recoveryKeyBytes,
  replyProgress,
  splitSecret,
  toHex,
  type HeldShare,
  type HelpRequest,
  type Reply,
} from '../src/index';

const unhex = (s: string) => Uint8Array.from(s.match(/../g)!, (h) => parseInt(h, 16));

// Second implementation of the field, with exp/log tables, so the tests do not check the code against itself.
const EXP: number[] = [];
const LOG: number[] = [];
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = x;
  LOG[x] = i;
  x ^= x << 1;
  if (x & 0x100) x ^= 0x11b;
}
const refMul = (a: number, b: number) => (a && b ? EXP[(LOG[a]! + LOG[b]!) % 255]! : 0);
const refDiv = (a: number, b: number) => (a ? EXP[(LOG[a]! - LOG[b]! + 255) % 255]! : 0);
/** Value at `at` of the polynomial through `points`. */
const interpolate = (points: [number, number][], at: number) =>
  points.reduce((sum, [xi, yi]) => sum ^ points.reduce((t, [xj]) => (xj === xi ? t : refMul(t, refDiv(at ^ xj, xi ^ xj))), yi), 0);

describe('Shamir secret sharing', () => {
  it('multiplies and inverts like the AES field', () => {
    expect(gfMul(0x57, 0x83)).toBe(0xc1); // FIPS 197, section 4.2
    expect(gfMul(0x57, 0x13)).toBe(0xfe);
    for (let a = 0; a < 256; a++) {
      for (let b = 0; b < 256; b++) if (gfMul(a, b) !== refMul(a, b)) throw new Error(`${a} * ${b}`);
      if (a) expect(gfMul(a, gfInv(a))).toBe(1);
    }
  });

  it('combines shares computed by another implementation', () => {
    const secret = '2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b';
    const shares = [
      { x: 1, y: unhex('f2ddbe75ca99e0862bf14d62e7d615fe3dd8b40670e8ab9041ec78971d32f848') },
      { x: 2, y: unhex('6aeee7b2c6351e37e93a7381fcdd1f7b4f5b2fd2e46878d2a235859b7ae7016f') },
      { x: 5, y: unhex('fd371b2e96256d4d0bba300c56b3962b4bb4da462be80c551864efc0132cf968') },
      { x: 8, y: unhex('3774efdb37e33f95767bbb5fa7360fe7433ce7ae74325d656f3ffbd3c539cb20') },
    ];
    for (const pick of [[0, 1, 2], [3, 1, 0], [2, 3, 1], [0, 2, 3]]) {
      expect(toHex(combineShares(pick.map((i) => shares[i]!), 3))).toBe(secret);
    }
  });

  it('round-trips every size, and any threshold shares are enough', () => {
    for (let n = 2; n <= 8; n++) {
      for (let t = 2; t <= n; t++) {
        const secret = randomBytes(32);
        const shares = splitSecret(secret, t, n);
        expect(shares.map((s) => s.x)).toEqual(Array.from({ length: n }, (_, i) => i + 1));
        expect(combineShares(shares.slice(0, t), t)).toEqual(secret);
        expect(combineShares(shares.slice(-t).reverse(), t)).toEqual(secret);
      }
    }
  });

  it('one share too few is consistent with every possible secret', () => {
    const shares = splitSecret(randomBytes(32), 3, 5);
    const known = [shares[0]!, shares[3]!];
    const other = randomBytes(32); // any secret the attacker likes
    // There is a third share that makes the two known ones produce `other`, so they rule nothing out.
    const y = other.map((s, b) => interpolate([[0, s], [known[0]!.x, known[0]!.y[b]!], [known[1]!.x, known[1]!.y[b]!]], 5));
    expect(combineShares([...known, { x: 5, y }], 3)).toEqual(other);
    // For one byte, the 256 candidate secrets map to 256 different third shares: a perfect bijection.
    const seen = new Set(Array.from({ length: 256 }, (_, s) => interpolate([[0, s], [1, known[0]!.y[0]!], [4, known[1]!.y[0]!]], 5)));
    expect(seen.size).toBe(256);
  });

  it('a single share looks uniformly random for a fixed secret', () => {
    const counts = new Array<number>(256).fill(0);
    for (let i = 0; i < 1500; i++) for (const v of splitSecret(new Uint8Array(32), 2, 2)[1]!.y) counts[v]!++;
    const expected = (1500 * 32) / 256;
    const chi2 = counts.reduce((s, c) => s + (c - expected) ** 2 / expected, 0);
    expect(chi2).toBeLessThan(400); // 255 degrees of freedom; p is about 1e-8
    expect(chi2).toBeGreaterThan(140);
  });

  it('rejects bad parameters and shares', () => {
    const s = randomBytes(32);
    for (const [t, n] of [[1, 3], [4, 3], [2, 9], [2, 1], [0, 0], [2.5, 3], [NaN, 3]] as const) expect(() => splitSecret(s, t, n)).toThrow();
    expect(() => splitSecret(randomBytes(31), 2, 3)).toThrow();
    const [a, b, c] = splitSecret(s, 2, 3) as [{ x: number; y: Uint8Array }, { x: number; y: Uint8Array }, { x: number; y: Uint8Array }];
    expect(() => combineShares([a], 2)).toThrow(/Exactly 2/);
    expect(() => combineShares([a, b, c], 2)).toThrow(/Exactly 2/);
    expect(() => combineShares([a, a], 2)).toThrow(/twice/);
    for (const x of [0, 9, -1, 1.5, 257]) expect(() => combineShares([a, { x, y: b.y }], 2)).toThrow(/share number/);
    expect(() => combineShares([a, { x: 2, y: b.y.subarray(1) }], 2)).toThrow(/32 bytes/);
    // Too low a threshold gives a wrong secret, never the right one.
    const three = splitSecret(s, 3, 3);
    expect(combineShares(three.slice(0, 2), 2)).not.toEqual(s);
  });
});

describe('guardians', () => {
  const person = (name: string) => {
    const identity = generateKeyPair();
    return { id: newId(), email: `${name}|x@example.com`, displayName: name, identity, publicKey: b64.encode(identity.publicKey) };
  };
  const ada = person('Ada');
  const mallory = person('Mallory');
  const team = [person('Bob'), person('Carol'), person('Dan')];
  const raw = randomBytes(32);
  const recoveryKey = formatRecoveryKey(raw);
  const setFor = (owner: typeof ada, key = recoveryKey, threshold = 2) =>
    createGuardianSet(owner, team.map((g) => ({ userId: g.id, publicKey: g.publicKey })), threshold, key);
  const set = setFor(ada);
  const ref = (i: number, s = set, owner = ada) =>
    ({ setId: s.setId, ownerId: owner.id, guardianId: team[i]!.id, index: s.shares[i]!.index, threshold: s.threshold, total: s.shares.length });
  const open = (i: number, s = set, owner = ada) => openGuardianShare(team[i]!.identity, s.shares[i]!.sealedShare, ref(i, s, owner));
  const answer = (i: number, held: HeldShare, reqs: { id: string; publicKey: string }[], code: string) =>
    answerHelpRequest(team[i]!, held, 'verified', reqs, code);

  // Argon2id at full strength: make one request and reuse it.
  let request: HelpRequest;
  let replies: Reply[];
  let sealed: string[];
  beforeAll(async () => {
    request = await createHelpRequest(' ADA|x@example.com ');
    sealed = [];
    for (const i of [0, 1, 2]) sealed.push((await answer(i, open(i), [request], request.code))!.sealedReply);
    replies = sealed.map((s) => openReply(request, s));
  }, 60_000);

  it('any two of three guardians recover the key, one does not', () => {
    for (const pair of [[0, 1], [0, 2], [2, 1]]) {
      const r = combineReplies(pair.map((i) => replies[i]!));
      expect(r).toEqual({ recoveryKey, ownerPublicKey: ada.publicKey, ownerVerified: true });
    }
    expect(recoveryKeyBytes(recoveryKey)).toEqual(raw);
    expect(combineReplies([replies[0]!])).toBeNull();
    expect(combineReplies([replies[0]!, replies[0]!])).toBeNull(); // the same guardian twice
    expect(replyProgress(replies.slice(0, 1))).toEqual({ have: 1, need: 2 });
    expect(replies.map((r) => r.guardian)).toEqual(['Bob', 'Carol', 'Dan']);
  });

  it('shares open only for their guardian, in their own slot', () => {
    const box = set.shares[0]!.sealedShare;
    expect(open(0)).toMatchObject({ email: 'ada|x@example.com', name: 'Ada', ownerPublicKey: ada.publicKey });
    expect(() => openGuardianShare(team[1]!.identity, box, ref(0))).toThrow();
    for (const change of [{ index: 2 }, { threshold: 3 }, { total: 4 }, { setId: newId() }, { ownerId: mallory.id }, { guardianId: team[1]!.id }]) {
      expect(() => openGuardianShare(team[0]!.identity, box, { ...ref(0), ...change })).toThrow();
    }
  });

  it('a server that swaps in its own key gets nothing', async () => {
    const evil = generateKeyPair();
    const swapped = { id: request.id, publicKey: b64.encode(evil.publicKey) };
    expect(await answer(0, open(0), [swapped], request.code)).toBeNull();
    // Offering both only ever answers the real one.
    const r = await answer(0, open(0), [swapped, request], request.code);
    expect(r!.requestId).toBe(request.id);
    expect(() => openReply({ ...request, keys: evil }, r!.sealedReply)).toThrow();
  });

  it('a code is good for one request and one account only', async () => {
    expect(await answer(0, open(0), [{ ...request, id: newId() }], request.code)).toBeNull();
    // Mallory opens a request for herself; the server presents it to Ada's guardians.
    const hers = await createHelpRequest(mallory.email);
    expect(await answer(0, open(0), [hers], hers.code)).toBeNull();
  });

  it('only the newest few requests are considered', async () => {
    const noise = Array.from({ length: 5 }, () => ({ id: newId(), publicKey: b64.encode(generateKeyPair().publicKey) }));
    expect(await answer(0, open(0), [...noise, request], request.code)).toBeNull();
  }, 30_000);

  it('misheard digits are told apart from a wrong code', () => {
    expect(request.code).toMatch(/^\d{20}$/);
    expect(parseGuardianCode(formatGuardianCode(request.code))).toBe(request.code);
    expect(() => parseGuardianCode(request.code.slice(1))).toThrow(/20 digits/);
    for (let i = 0; i < 20; i++) {
      const wrong = request.code.slice(0, i) + ((Number(request.code[i]) + 3) % 10) + request.code.slice(i + 1);
      expect(() => parseGuardianCode(wrong)).toThrow(/digits is wrong/);
    }
  });

  it('refuses to answer when the share was sealed by a different key than the verified one', async () => {
    await expect(answerHelpRequest(team[0]!, open(0), 'changed', [request], request.code)).rejects.toThrow(/key you verified/);
  });

  it('a reply is bound to its request', async () => {
    const other = await createHelpRequest(ada.email);
    expect(() => openReply(other, sealed[0]!)).toThrow(); // different one-time key
    expect(() => openReply({ ...request, id: other.id }, sealed[0]!)).toThrow(); // same key, different request
  });

  it('a server cannot invent replies without having heard the code', async () => {
    // The server plants a set for a vault it controls and answers the request itself, guessing the code.
    const fake = setFor({ ...ada, identity: mallory.identity }, formatRecoveryKey(randomBytes(32)));
    const forged = await answerHelpRequest(team[0]!, open(0, fake), 'verified', [request], request.code);
    expect(openReply(request, forged!.sealedReply).ownerPublicKey).toBe(mallory.publicKey); // only because it knew the code
    expect(() => openReply({ ...request, code: request.code.replace(/^./, (d) => String((Number(d) + 1) % 10)) }, forged!.sealedReply))
      .toThrow(/did not come from someone who heard/);
  });

  it('shares from different sets never combine', async () => {
    const newer = setFor(ada, formatRecoveryKey(randomBytes(32)));
    const old = replies[0]!;
    const fresh = openReply(request, (await answer(1, open(1, newer), [request], request.code))!.sealedReply);
    expect(combineReplies([old, fresh])).toBeNull();
    expect(replyProgress([old, fresh])).toEqual({ have: 1, need: 2 });
    expect(combineReplies([old, { ...fresh, setId: old.setId }])).toBeNull(); // even if the ids are forged
    expect(combineReplies([old, { ...old, index: 2, share: fresh.share }])).toBeNull(); // or everything but the share
  });

  it('one bad share does not spoil the good ones', () => {
    const bad = { ...replies[0]!, share: b64.encode(randomBytes(32)) };
    expect(combineReplies([bad, replies[1]!])).toBeNull();
    expect(combineReplies([bad, replies[1]!, replies[2]!])?.recoveryKey).toBe(recoveryKey);
  });

  it('a claimed threshold below the real one does not help', () => {
    const s3 = setFor(ada, recoveryKey, 3);
    const held = [0, 1].map((i) => open(i, s3));
    const two = held.map((h) => ({ ...replies[0]!, setId: h.setId, index: h.index, threshold: 2, share: h.share, check: h.check }));
    expect(combineReplies(two)).toBeNull();
  });

  it('says when nobody had verified the owner', async () => {
    const r = await answerHelpRequest(team[0]!, open(0), 'unverified', [request], request.code);
    expect(combineReplies([openReply(request, r!.sealedReply), { ...replies[1]!, ownerVerified: false }])?.ownerVerified).toBe(false);
  });

  it('never falls back to seals a quantum computer could open', async () => {
    const privateKey = randomBytes(32); // an account from before v3
    const classic = { privateKey, publicKey: publicKeyFromPrivate(privateKey) };
    const old = b64.encode(classic.publicKey);
    expect(canBeGuardian(old)).toBe(false);
    expect(canBeGuardian(team[0]!.publicKey)).toBe(true);
    const g = team.map((t) => ({ userId: t.id, publicKey: t.publicKey }));
    expect(() => createGuardianSet(ada, [g[0]!, { userId: newId(), publicKey: old }], 2, recoveryKey)).toThrow(/upgrade/);
    expect(() => createGuardianSet({ ...ada, identity: classic }, g, 2, recoveryKey)).toThrow(/upgrade/);
    for (const box of [...set.shares.map((s) => s.sealedShare), ...sealed]) {
      expect(box.startsWith(BRAID_PREFIX)).toBe(true);
    }
    // The server refuses more than 12,000 characters, so the longest names and emails have to fit.
    const long = { ...ada, email: `${'x'.repeat(308)}@example.com`, displayName: '\u6f22'.repeat(80) };
    const wide = setFor(long);
    const ask = await createHelpRequest(long.email);
    const reply = await answerHelpRequest({ ...team[0]!, displayName: long.displayName }, open(0, wide, long), 'verified', [ask], ask.code);
    expect(reply!.sealedReply.length).toBeLessThan(12_000);
    expect(openReply(ask, reply!.sealedReply).guardian).toBe(long.displayName);
    // A server that breaks X25519 and sends a downgraded reply is refused even with the right code.
    const downgraded = sealFrom(classic, request.keys.publicKey, utf8(JSON.stringify({ ...replies[0], code: request.code, email: request.email })), context('guardian-reply', request.id));
    expect(downgraded.startsWith('kv2s.')).toBe(true);
    expect(() => openReply(request, downgraded)).toThrow(/version/);
  });

  it('rejects unsafe sets', () => {
    const g = team.map((t) => ({ userId: t.id, publicKey: t.publicKey }));
    expect(() => createGuardianSet(ada, g, 1, recoveryKey)).toThrow();
    expect(() => createGuardianSet(ada, [g[0]!, g[0]!], 2, recoveryKey)).toThrow(/one share/);
    expect(() => createGuardianSet(ada, [g[0]!, { ...g[1]!, publicKey: g[0]!.publicKey }], 2, recoveryKey)).toThrow(/one share/);
    expect(() => createGuardianSet(ada, [g[0]!, { userId: ada.id, publicKey: ada.publicKey }], 2, recoveryKey)).toThrow(/own guardian/);
  });
});
