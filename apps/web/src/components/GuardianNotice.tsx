import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation } from 'react-router-dom';
import { api } from '../lib/api';
import { useGuardianOverview, useHeldShares } from '../lib/guardians';
import { Button, Icon, errorMessage, timeAgo, useToast } from './ui';
import '../styles/guardians.css';

/** Someone is trying to recover the signed-in user's account. */
function RecoveryAlarm() {
  const { data } = useGuardianOverview();
  const toast = useToast();
  const qc = useQueryClient();
  const stop = useMutation({
    mutationFn: api.guardians.cancelRequests,
    onSuccess: () => { toast('Request stopped. Your guardians no longer see it.'); for (const k of ['guardians', 'activity']) qc.invalidateQueries({ queryKey: [k] }); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const latest = data?.requests[0];
  if (!latest) return null;
  const helped = Math.max(...data.requests.map((r) => r.approvals));
  return (
    <div className="notice danger guardian-notice" role="alert">
      <Icon name="alert" />
      <div className="grow">
        <b>Someone asked your guardians to recover this account.</b>
        <p>Asked {timeAgo(latest.createdAt)}{latest.ip && <> from {latest.ip}</>}. {helped > 0 && <>{helped} of the {data.set!.threshold} guardians needed already helped. </>}If this isn't you, stop it now and tell your guardians.</p>
      </div>
      <Button size="sm" variant="danger" className="solid" busy={stop.isPending} onClick={() => stop.mutate()}>This isn't me, stop it</Button>
    </div>
  );
}

/** App-wide notices. The Account page shows all but the alarm in place, so those are not repeated there. */
export function GuardianNotice() {
  const { pathname } = useLocation();
  const { data } = useGuardianOverview();
  const { held } = useHeldShares();
  if (pathname.startsWith('/app/account')) return <div className="guardian-notices"><RecoveryAlarm /></div>;
  const set = data?.set;
  return (
    <div className="guardian-notices">
      <RecoveryAlarm />
      {held?.filter((h) => h.waiting && !h.view.quiet).map((h) => (
        <div key={h.view.setId} className="notice warn guardian-notice" role="alert">
          <Icon name="users" />
          <div className="grow"><b>{h.name} is locked out and needs your help.</b><p>Call them before you do anything. It takes about a minute.</p></div>
          <Link className="btn sm primary" to={`/app/account#help-${h.view.setId}`}>Help {h.name}</Link>
        </div>
      ))}
      {set && !set.ended && set.usable < set.threshold && (
        <div className="notice warn guardian-notice" role="alert">
          <Icon name="alert" />
          <div className="grow"><b>Your guardians can no longer get you back in.</b><p>{set.usable} of the {set.threshold} you need are left.</p></div>
          <Link className="btn sm" to="/app/account#guardians">Choose guardians</Link>
        </div>
      )}
      {held?.filter((h) => !h.view.accepted && !h.waiting).map((h) => (
        <div key={h.view.setId} className="notice guardian-notice">
          <Icon name="users" />
          <div className="grow"><b>{h.name} picked you as a guardian.</b><p>You may be asked to help them back in one day.</p></div>
          <Link className="btn sm" to={`/app/account#accept-${h.view.setId}`}>See what it means</Link>
        </div>
      ))}
    </div>
  );
}
