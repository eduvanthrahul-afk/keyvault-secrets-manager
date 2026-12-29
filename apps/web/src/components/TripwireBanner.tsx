import { useQuery } from '@tanstack/react-query';
import { NavLink, useLocation } from 'react-router-dom';
import { api } from '../lib/api';
import { Icon, timeAgo } from './ui';

/** Shared by the banner and the Tripwires page, so both always show the same state. */
export const useTripwires = (projectId: string) =>
  useQuery({ queryKey: ['tripwires', projectId], queryFn: () => api.tripwires.list(projectId), refetchInterval: 15_000 });

/** Stays on every page of the project until an admin acknowledges the alert. */
export function TripwireBanner({ projectId }: { projectId: string }) {
  const { pathname } = useLocation();
  const triggered = useTripwires(projectId).data?.tripwires.filter((t) => t.hitCount > t.acknowledgedHits) ?? [];
  if (triggered.length === 0 || pathname.endsWith('/tripwires')) return null;
  const last = triggered.reduce((a, b) => (a.lastHitAt! > b.lastHitAt! ? a : b));
  return (
    <div className="notice danger row" role="alert">
      <Icon name="alert" />
      <span className="grow">
        <b style={{ fontWeight: 600 }}>Someone is using stolen credentials.</b>{' '}
        {triggered.length === 1 ? <>The decoy token {last.name} was used {timeAgo(last.lastHitAt)}</> : <>{triggered.length} decoy tokens were used, the latest {timeAgo(last.lastHitAt)}</>}
        {last.lastHitIp && <> from {last.lastHitIp}</>}.
      </span>
      <NavLink className="btn sm" to="tripwires">Review</NavLink>
    </div>
  );
}
