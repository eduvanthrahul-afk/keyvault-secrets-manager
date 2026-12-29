import { openGuardianShare, type HeldShare, type ShareRef } from '@keyvault/crypto';
import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import { api, type HeldShareView } from './api';
import { useVault } from './vault';

type OwnerKey = 'verified' | 'unverified' | 'changed';

/** An upgraded key proves only its old part, so here it counts as not verified yet. */
export function keyTrust(vault: ReturnType<typeof useVault>, person: { userId: string; publicKey: string }): OwnerKey {
  const status = vault.keyStatus(person);
  return status === 'upgraded' ? 'unverified' : status;
}

/** A share this user holds. `share` is null if it can't be opened; `name` and `email` then come from the server. */
export interface Held {
  view: HeldShareView;
  share: HeldShare | null;
  /** The key that sealed the share, compared with the one this user verified for the owner. */
  owner: OwnerKey;
  name: string;
  email: string;
  waiting: boolean;
}

const REFRESH_MS = 30_000;

export function useGuardianOverview() {
  return useQuery({ queryKey: ['guardians', 'mine'], queryFn: api.guardians.overview, refetchInterval: REFRESH_MS });
}

export function useHeldShares() {
  const vault = useVault();
  const query = useQuery({ queryKey: ['guardians', 'held'], queryFn: api.guardians.held, refetchInterval: REFRESH_MS });
  const held = useMemo(() => query.data?.map((v) => openHeld(vault, v)), [query.data, vault]);
  return { ...query, held };
}

// Checking a seal's signature takes a noticeable moment, and the list refreshes all the time. Keyed by the identity
// object, so locking the vault drops everything.
const opened = new WeakMap<object, Map<string, HeldShare | null>>();

function openOnce(identity: Parameters<typeof openGuardianShare>[0], sealed: string, ref: ShareRef): HeldShare | null {
  const cache = opened.get(identity) ?? new Map<string, HeldShare | null>();
  opened.set(identity, cache);
  const key = JSON.stringify([ref, sealed]);
  let share = cache.get(key);
  if (share === undefined) {
    try { share = openGuardianShare(identity, sealed, ref); } catch { share = null; /* tampered with, or not for us */ }
    cache.set(key, share);
  }
  return share;
}

export function openHeld(vault: ReturnType<typeof useVault>, view: HeldShareView): Held {
  const share = openOnce(vault.account!.identity, view.sealedShare, {
    setId: view.setId, ownerId: view.ownerId, guardianId: vault.bundle!.user.id, index: view.index, threshold: view.threshold, total: view.total,
  });
  return {
    view, share,
    owner: share ? keyTrust(vault, { userId: view.ownerId, publicKey: share.ownerPublicKey }) : 'unverified',
    name: share?.name ?? view.ownerName,
    email: share?.email ?? view.ownerEmail,
    waiting: view.requests.length > 0 && !view.requests.some((r) => r.answered),
  };
}
