// Guardians: social recovery without trusting the server.
//
//   setup      recovery key ─Shamir t-of-n─▶ share i ─sealed to guardian i's verified key─▶ server stores it
//   request    requester's browser makes a one-time key pair and a spoken code
//   help       guardian opens their share, TYPES the code they heard, share is re-sealed to the one-time key
//   finish     requester combines t shares ─▶ recovery key ─▶ the normal recovery flow
//
// The server relays every message, so assume it lies. The spoken code (20 digits) is what stops it:
//
//   code = r (5 digits, random) ‖ h (14 digits) ‖ 1 check digit      h = Argon2id(request, email, one-time key, r)
//
//   * r never leaves the requester's browser except by voice, so the server cannot compute h even for its own
//     key. Swapping the key is a blind guess of 1 in 10^14.
//   * If the code leaks (posted in a chat, or one guardian works with the server), the attacker has to find a key
//     whose h collides: 10^14 Argon2id runs of 64 MiB on average. Memory bandwidth limits a high-end GPU (1 TB/s)
//     to about 1,700 runs a second, so that is about 1,900 GPU-years, or 680,000 GPUs to finish within the 24 hours
//     a request lives.
//   * Replies carry the code back inside the seal. A server that invents a reply has to guess r (1 in 10^5), and
//     the requester's browser gives up after MAX_BAD_REPLIES.
//
// Shares are sealed with their owner's own key: the email a guardian sees comes from inside the sealed share, not from
// the server, so a request for one person cannot be shown as a request for another.
//
// A share or a reply recorded today can open an account years from now, so both must be braided seals (braid.ts).
// The older X25519-only format is refused in both directions.

import { DEFAULT_KDF, deriveMasterKey, formatRecoveryKey, recoveryKeyBytes } from './account';
import { BRAID_PREFIX, isBraidPublicKey } from './braid';
import { CryptoError, fromB64u, fromUtf8, toB64u, utf8, wipe } from './encoding';
import {
  context,
  deriveSubkey,
  equalBytes,
  generateKeyPair,
  openSealedFrom,
  randomBytes,
  sealedSender,
  sealFrom,
  sha256,
} from './primitives';
import { assertThreshold, combineShares, MAX_SHARES, splitSecret, type Share } from './shamir';
import { newId } from './vault';

export const MAX_GUARDIANS = MAX_SHARES;
/** More requests than this for one person are ignored; the server keeps no more than this open. */
export const MAX_OPEN_REQUESTS = 5;
export const MAX_BAD_REPLIES = 3;

// ------------------------------------------------------------------- sealing
// Every seal and key pair in this file goes through these.

/** False for accounts from before v3 that have not signed in since. They can't hold a share until they do. */
export const canBeGuardian = (publicKey: string): boolean => isBraidPublicKey(fromB64u(publicKey));

type KeyPair = ReturnType<typeof generateKeyPair>;

function sealJson(sender: KeyPair, recipientPublicKey: string, value: unknown, aad: Uint8Array): string {
  if (!isBraidPublicKey(sender.publicKey)) throw new CryptoError('Your key needs an upgrade first. Lock your vault, unlock it with your master password and try again');
  if (!canBeGuardian(recipientPublicKey)) throw new CryptoError('They have to sign in once to upgrade their key first');
  const plain = utf8(JSON.stringify(value));
  try {
    return sealFrom(sender, fromB64u(recipientPublicKey), plain, aad);
  } finally {
    wipe(plain);
  }
}

function openJson(recipient: KeyPair, sealed: string, aad: Uint8Array): { sender: string; value: Record<string, unknown> } {
  if (!sealed.startsWith(BRAID_PREFIX)) throw new CryptoError('Unsupported sealed-box version');
  const plain = openSealedFrom(recipient, sealed, aad);
  try {
    const value: unknown = JSON.parse(fromUtf8(plain));
    if (typeof value !== 'object' || value === null) throw new CryptoError('Unexpected share contents');
    return { sender: toB64u(sealedSender(sealed)!), value: value as Record<string, unknown> };
  } finally {
    wipe(plain);
  }
}

// ------------------------------------------------------------------- setup

/** Everything that says which share this is. All of it is bound into the seal. */
export interface ShareRef {
  setId: string;
  ownerId: string;
  guardianId: string;
  index: number;
  threshold: number;
  total: number;
}

const shareAad = (r: ShareRef) =>
  context('guardian-share', r.ownerId, r.guardianId, r.setId, String(r.index), String(r.threshold), String(r.total));

/** Lets whoever combines shares check the result. The key is 256 random bits, so this reveals nothing usable. */
const commitment = (rawKey: Uint8Array) => toB64u(deriveSubkey(rawKey, 'guardian-check'));

const normalizeEmail = (email: string) => email.trim().toLowerCase();

export function createGuardianSet(
  owner: { id: string; email: string; displayName: string; identity: KeyPair },
  guardians: { userId: string; publicKey: string }[],
  threshold: number,
  recoveryKey: string,
): { setId: string; threshold: number; shares: { guardianId: string; index: number; sealedShare: string }[] } {
  assertThreshold(threshold, guardians.length);
  if (new Set(guardians.map((g) => g.userId)).size !== guardians.length || new Set(guardians.map((g) => g.publicKey)).size !== guardians.length) {
    throw new CryptoError('Each guardian can hold only one share');
  }
  if (guardians.some((g) => g.userId === owner.id)) throw new CryptoError('You cannot be your own guardian');
  const raw = recoveryKeyBytes(recoveryKey);
  const shares = splitSecret(raw, threshold, guardians.length);
  try {
    const check = commitment(raw);
    const setId = newId();
    return {
      setId,
      threshold,
      shares: guardians.map((g, i) => {
        const { x, y } = shares[i]!;
        const ref: ShareRef = { setId, ownerId: owner.id, guardianId: g.userId, index: x, threshold, total: guardians.length };
        const body = { email: normalizeEmail(owner.email), name: owner.displayName, share: toB64u(y), check };
        return { guardianId: g.userId, index: x, sealedShare: sealJson(owner.identity, g.publicKey, body, shareAad(ref)) };
      }),
    };
  } finally {
    wipe(raw, ...shares.map((s) => s.y));
  }
}

export interface HeldShare extends ShareRef {
  /** Written by the owner inside the seal; show these, not what the server says. */
  email: string;
  name: string;
  /** The key that sealed the share. Compare with the owner's verified key. */
  ownerPublicKey: string;
  share: string;
  check: string;
}

export function openGuardianShare(identity: KeyPair, sealed: string, ref: ShareRef): HeldShare {
  const { sender, value } = openJson(identity, sealed, shareAad(ref));
  return {
    setId: ref.setId, ownerId: ref.ownerId, guardianId: ref.guardianId, index: ref.index, threshold: ref.threshold, total: ref.total,
    email: str(value.email), name: str(value.name), ownerPublicKey: sender, share: key32(value.share), check: key32(value.check),
  };
}

// ------------------------------------------------------------- spoken code

const R_DIGITS = 5;
const H_DIGITS = 14;
export const GUARDIAN_CODE_DIGITS = R_DIGITS + H_DIGITS + 1;

/** ISO 7064 MOD 11,10: catches every single wrong digit and almost every swap of neighbours. */
function checkDigit(digits: string): string {
  let p = 10;
  for (const d of digits) {
    const s = (p + Number(d)) % 10 || 10;
    p = (s * 2) % 11;
  }
  return String((11 - p) % 10);
}

function digitsFrom(bytes: Uint8Array, count: number): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return (n % 10n ** BigInt(count)).toString().padStart(count, '0');
}

async function spokenCode(r: string, requestId: string, email: string, publicKey: string): Promise<string> {
  const digest = (s: string) => toB64u(sha256(utf8(s)));
  // Hash of the whole key as an opaque string, and of the email because it may contain the separator.
  const bound = context('guardian-code', requestId, digest(normalizeEmail(email)), digest(publicKey));
  const input = toB64u(sha256(bound));
  const out = await deriveMasterKey(`${input}.${r}`, sha256(bound).subarray(0, 16), DEFAULT_KDF);
  const body = r + digitsFrom(out.subarray(0, 16), H_DIGITS);
  return body + checkDigit(body);
}

export const formatGuardianCode = (code: string): string => (code.match(/.{1,4}/g) ?? []).join(' ');

/** Digits of a typed code, or an error that tells the guardian it was misheard rather than forged. */
export function parseGuardianCode(typed: string): string {
  const code = typed.replace(/[\s-]/g, '');
  if (!/^\d+$/.test(code) || code.length !== GUARDIAN_CODE_DIGITS) throw new CryptoError(`The code has ${GUARDIAN_CODE_DIGITS} digits`);
  if (checkDigit(code.slice(0, -1)) !== code.slice(-1)) throw new CryptoError('One of the digits is wrong. Ask them to read the code again');
  return code;
}

// ----------------------------------------------------------------- request

/** Lives only in the requester's tab. `code` must reach guardians by voice, never through the server. */
export interface HelpRequest {
  id: string;
  email: string;
  publicKey: string;
  code: string;
  keys: KeyPair;
}

export async function createHelpRequest(email: string): Promise<HelpRequest> {
  const keys = generateKeyPair();
  const id = newId();
  const publicKey = toB64u(keys.publicKey);
  const code = await spokenCode(digitsFrom(randomBytes(16), R_DIGITS), id, email, publicKey);
  return { id, email: normalizeEmail(email), publicKey, code, keys };
}

const replyAad = (requestId: string) => context('guardian-reply', requestId);

/**
 * Finds the open request the typed code belongs to and answers it. This is the only way to release a share, so
 * a share can never go to a key that was not confirmed out loud. Returns null if no request matches.
 */
export async function answerHelpRequest(
  guardian: { identity: KeyPair; displayName: string },
  held: HeldShare,
  /** Whether the guardian verified the owner's key, from their keyring. */
  ownerKey: 'verified' | 'unverified' | 'changed',
  requests: { id: string; publicKey: string }[],
  typedCode: string,
): Promise<{ requestId: string; sealedReply: string } | null> {
  if (ownerKey === 'changed') throw new CryptoError('This share was not made with the key you verified for them');
  const code = parseGuardianCode(typedCode);
  for (const req of requests.slice(0, MAX_OPEN_REQUESTS)) {
    const expected = await spokenCode(code.slice(0, R_DIGITS), req.id, held.email, req.publicKey);
    if (!equalBytes(utf8(expected), utf8(code))) continue;
    const { setId, ownerId, index, threshold, total, email, share, check, ownerPublicKey } = held;
    const body = {
      code, setId, ownerId, index, threshold, total, email, share, check, ownerPublicKey,
      ownerVerified: ownerKey === 'verified', guardian: guardian.displayName,
    };
    return { requestId: req.id, sealedReply: sealJson(guardian.identity, req.publicKey, body, replyAad(req.id)) };
  }
  return null;
}

// ------------------------------------------------------------------ finish

export interface Reply {
  setId: string;
  ownerId: string;
  index: number;
  threshold: number;
  total: number;
  share: string;
  check: string;
  ownerPublicKey: string;
  ownerVerified: boolean;
  guardian: string;
}

/** Opens a reply and checks that its sender really heard the code. Throws on anything else. */
export function openReply(request: HelpRequest, sealed: string): Reply {
  const { value: v } = openJson(request.keys, sealed, replyAad(request.id));
  if (!equalBytes(utf8(str(v.code)), utf8(request.code))) throw new CryptoError('This reply did not come from someone who heard your code');
  if (str(v.email) !== request.email) throw new CryptoError('This reply is for a different account');
  const index = Number(v.index);
  const threshold = Number(v.threshold);
  const total = Number(v.total);
  assertThreshold(threshold, total);
  if (!Number.isInteger(index) || index < 1 || index > total) throw new CryptoError('Invalid share number');
  return {
    setId: str(v.setId), ownerId: str(v.ownerId), index, threshold, total, share: key32(v.share), check: key32(v.check),
    ownerPublicKey: str(v.ownerPublicKey), ownerVerified: v.ownerVerified === true, guardian: str(v.guardian).slice(0, 80),
  };
}

/** Shares can only be combined within one set, so replies from different sets never mix. */
function groups(replies: Reply[]): Reply[][] {
  const by = new Map<string, Map<number, Reply>>();
  for (const r of replies) {
    const key = [r.setId, r.ownerId, r.threshold, r.total, r.check, r.ownerPublicKey].join('|');
    by.set(key, (by.get(key) ?? new Map<number, Reply>()).set(r.index, r));
  }
  return [...by.values()].map((m) => [...m.values()]).sort((a, b) => b.length - a.length);
}

/** How many usable replies there are and how many are needed (0 while nobody has answered). */
export function replyProgress(replies: Reply[]): { have: number; need: number } {
  const best = groups(replies)[0];
  return best ? { have: best.length, need: best[0]!.threshold } : { have: 0, need: 0 };
}

export interface CombinedRecovery {
  recoveryKey: string;
  /** The recovered identity must have this public key, or the server is offering somebody else's vault. */
  ownerPublicKey: string;
  /** At least one guardian had checked the owner's key in person before. */
  ownerVerified: boolean;
}

/** Recovery key once enough matching shares are in, else null. One wrong share does not spoil the others. */
export function combineReplies(replies: Reply[]): CombinedRecovery | null {
  for (const group of groups(replies)) {
    const { threshold, check, ownerPublicKey } = group[0]!;
    for (const pick of choose(group, threshold)) {
      const shares: Share[] = pick.map((r) => ({ x: r.index, y: fromB64u(r.share) }));
      const raw = combineShares(shares, threshold);
      try {
        if (equalBytes(utf8(commitment(raw)), utf8(check))) {
          return { recoveryKey: formatRecoveryKey(raw), ownerPublicKey, ownerVerified: pick.some((r) => r.ownerVerified) };
        }
      } finally {
        wipe(raw, ...shares.map((s) => s.y));
      }
    }
  }
  return null;
}

/** All k-element subsets; at most 70 for 8 guardians. */
function* choose<T>(items: T[], k: number, from = 0): Generator<T[]> {
  if (k === 0) { yield []; return; }
  for (let i = from; i <= items.length - k; i++) {
    for (const rest of choose(items, k - 1, i + 1)) yield [items[i]!, ...rest];
  }
}

function str(v: unknown): string {
  if (typeof v !== 'string') throw new CryptoError('Unexpected share contents');
  return v;
}

function key32(v: unknown): string {
  const s = str(v);
  if (fromB64u(s).length !== 32) throw new CryptoError('Unexpected share contents');
  return s;
}
