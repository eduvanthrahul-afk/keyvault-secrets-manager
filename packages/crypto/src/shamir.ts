// Shamir secret sharing over GF(256) for 32-byte secrets.
//
// Each secret byte is the constant term of its own random polynomial of degree threshold-1; share x is
// every polynomial evaluated at x. Any `threshold` shares determine the polynomials. With one fewer,
// every possible secret is still equally likely, whatever computing power the attacker has.
//
// A share carries no checksum: combining wrong or too few shares gives a wrong secret, not an error.
// Callers must check the result (guardians.ts uses a commitment).

import { CryptoError, wipe } from './encoding';
import { randomBytes } from './primitives';

export const SECRET_BYTES = 32;
export const MAX_SHARES = 8;

export interface Share {
  /** The point this share was evaluated at: 1..MAX_SHARES. Never 0, which is where the secret sits. */
  x: number;
  y: Uint8Array;
}

/** Multiplication modulo x^8+x^4+x^3+x+1 (the AES field). No branches or table lookups on secret data. */
export function gfMul(a: number, b: number): number {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    p ^= -(b & 1) & a;
    a = ((a << 1) ^ (-(a >> 7) & 0x11b)) & 0xff;
    b >>= 1;
  }
  return p;
}

/** a^254, which is the inverse of a for every a except 0. */
export function gfInv(a: number): number {
  let r = 1;
  for (let i = 0; i < 7; i++) {
    a = gfMul(a, a);
    r = gfMul(r, a);
  }
  return r;
}

export function assertThreshold(threshold: number, count: number): void {
  if (!Number.isInteger(count) || count < 2 || count > MAX_SHARES) throw new CryptoError(`Use between 2 and ${MAX_SHARES} shares`);
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > count) throw new CryptoError('The threshold must be between 2 and the number of shares');
}

export function splitSecret(secret: Uint8Array, threshold: number, count: number): Share[] {
  assertThreshold(threshold, count);
  if (secret.length !== SECRET_BYTES) throw new CryptoError('Secret must be 32 bytes');
  // Coefficients of x^1..x^(threshold-1). A leading zero is allowed: excluding it would leak information.
  const coefficients = Array.from({ length: threshold - 1 }, () => randomBytes(SECRET_BYTES));
  const shares = Array.from({ length: count }, (_, i): Share => {
    const x = i + 1;
    const y = new Uint8Array(SECRET_BYTES);
    for (let b = 0; b < SECRET_BYTES; b++) {
      let acc = 0;
      for (let c = coefficients.length - 1; c >= 0; c--) acc = gfMul(acc ^ coefficients[c]![b]!, x);
      y[b] = acc ^ secret[b]!;
    }
    return { x, y };
  });
  wipe(...coefficients);
  return shares;
}

/** Interpolates at 0. Uses exactly `threshold` shares, so passing more or fewer is a mistake worth catching. */
export function combineShares(shares: Share[], threshold: number): Uint8Array {
  assertThreshold(threshold, MAX_SHARES);
  if (shares.length !== threshold) throw new CryptoError(`Exactly ${threshold} shares are needed`);
  const seen = new Set<number>();
  for (const { x, y } of shares) {
    if (!Number.isInteger(x) || x < 1 || x > MAX_SHARES) throw new CryptoError('Invalid share number');
    if (seen.has(x)) throw new CryptoError('The same share was given twice');
    if (!(y instanceof Uint8Array) || y.length !== SECRET_BYTES) throw new CryptoError('Share must be 32 bytes');
    seen.add(x);
  }
  const out = new Uint8Array(SECRET_BYTES);
  for (const { x, y } of shares) {
    // Lagrange basis at 0; it depends only on the public share numbers.
    let basis = 1;
    for (const other of shares) if (other.x !== x) basis = gfMul(basis, gfMul(other.x, gfInv(other.x ^ x)));
    for (let b = 0; b < SECRET_BYTES; b++) out[b]! ^= gfMul(y[b]!, basis);
  }
  return out;
}
