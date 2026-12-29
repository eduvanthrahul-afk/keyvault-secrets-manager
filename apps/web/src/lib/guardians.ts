import { openGuardianShare, type HeldShare } from '@keyvault/crypto';
import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import { api, type HeldShareView } from './api';
import { useVault, type KeyStatus } from './vault';

/** A share this user holds. `share` is null if it can't be opened; `name` and `email` then come from the server. */
export interface Held {
  view: HeldShareView;
  share: HeldShare | null;
  /** The key that sealed the share, compared with the one this user verified for the owner. */
  owner: KeyStatus;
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

export function openHeld(vault: ReturnType<typeof useVault>, view: HeldShareView): Held {
  let share: HeldShare | null = null;
  try {
    share = openGuardianShare(vault.account!.identity, view.sealedShare, {
      setId: view.setId, ownerId: view.ownerId, guardianId: vault.bundle!.user.id, index: view.index, threshold: view.threshold, total: view.total,
    });
  } catch { /* tampered with, or not for us */ }
  return {
    view, share,
    owner: share ? vault.keyStatus({ userId: view.ownerId, publicKey: share.ownerPublicKey }) : 'unverified',
    name: share?.name ?? view.ownerName,
    email: share?.email ?? view.ownerEmail,
    waiting: view.requests.length > 0 && !view.requests.some((r) => r.answered),
  };
}
