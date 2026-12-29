// The seal of a public key, derived from its SHA-256. Doubles as an avatar and as a visual check: a
// server that substitutes someone's key produces a different seal.

import { b64, sha256 } from '@keyvault/crypto';
import { useMemo } from 'react';
import { Seal } from './Seal';

interface Props {
  publicKey?: string;
  seed?: string;
  size?: number;
  title?: string;
  className?: string;
}

function digest(publicKey?: string, seed?: string): Uint8Array {
  if (publicKey) {
    try {
      return sha256(b64.decode(publicKey));
    } catch {
      /* fall through */
    }
  }
  return sha256(new TextEncoder().encode(seed ?? 'keyvault'));
}

export function Identicon({ publicKey, seed, size = 28, title, className = '' }: Props) {
  const d = useMemo(() => digest(publicKey, seed), [publicKey, seed]);
  return <Seal digest={d} size={size} title={title} className={`identicon ${className}`} />;
}
