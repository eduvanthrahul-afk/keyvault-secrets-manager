import {
  combineReplies, createHelpRequest, MAX_BAD_REPLIES, MIN_PASSWORD_LENGTH, openReply, replyProgress, wipe,
  type CombinedRecovery, type HelpRequest, type Reply,
} from '@keyvault/crypto';
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Quorum } from '../components/Quorum';
import { Button, Field, Icon, PasswordMeter, errorMessage } from '../components/ui';
import { api, ApiError } from '../lib/api';
import '../styles/guardians.css';

const POLL_MS = 4000;

type Ask = { request: HelpRequest; secret: string; expiresAt: string };

/**
 * "Ask my guardians" on the recovery page. The one-time private key and the code exist only in this component:
 * closing the tab throws them away and the person starts again.
 */
export function GuardianRecovery({ choice, email, onEmail, onReset }: {
  choice: ReactNode; email: string; onEmail: (v: string) => void; onReset: (r: CombinedRecovery, newPassword: string) => Promise<void>;
}) {
  const [ask, setAsk] = useState<Ask | null>(null);
  const [replies, setReplies] = useState<Reply[]>([]);
  const [stopped, setStopped] = useState<string | null>(null);
  const [recovered, setRecovered] = useState<CombinedRecovery | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Losing the tab means calling everyone again, so ask before it closes.
  const waiting = !!ask && !stopped;
  useEffect(() => {
    if (!waiting) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [waiting]);

  const keys = useRef<HelpRequest | null>(null);
  useEffect(() => () => wipe(keys.current?.keys.privateKey), []);

  useEffect(() => {
    if (!ask || stopped || recovered) return;
    const seen = new Set<string>();
    const good: Reply[] = [];
    let bad = 0;
    let timer = 0;
    let live = true;
    const end = (text: string) => { live = false; setStopped(text); };
    const tick = async () => {
      try {
        const res = await api.guardians.poll(ask.request.id, ask.secret);
        if (!live) return;
        for (const sealed of res.replies) {
          if (seen.has(sealed) || bad >= MAX_BAD_REPLIES) continue;
          seen.add(sealed);
          try { good.push(openReply(ask.request, sealed)); } catch { bad++; }
        }
        if (bad >= MAX_BAD_REPLIES) return end('Several replies did not come from people who heard your code. The server may be tampering with your recovery, so it was stopped.');
        setReplies([...good]);
        const done = combineReplies(good);
        if (done) { live = false; setRecovered(done); return; }
        if (res.closed) return end('This request was stopped from inside your account. If that was not you, someone else is signed in to it.');
      } catch (e) {
        if (!live) return;
        if (e instanceof ApiError && e.status === 404) return end('This request has expired.');
        // Offline or rate limited: keep waiting.
      }
      if (live) timer = window.setTimeout(() => void tick(), POLL_MS);
    };
    void tick();
    return () => { live = false; window.clearTimeout(timer); };
  }, [ask, stopped, recovered]);

  async function start(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const request = await createHelpRequest(email);
      const { secret, expiresAt } = await api.guardians.ask(request.id, request.email, request.publicKey);
      keys.current = request;
      setAsk({ request, secret, expiresAt });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  function restart() {
    wipe(ask?.request.keys.privateKey);
    setAsk(null); setReplies([]); setStopped(null); setRecovered(null); setError(null);
  }

  async function finish(e: FormEvent) {
    e.preventDefault();
    if (password.length < MIN_PASSWORD_LENGTH) return setError(`Use at least ${MIN_PASSWORD_LENGTH} characters.`);
    setBusy(true);
    setError(null);
    try { await onReset(recovered!, password); } catch (err) { setError(errorMessage(err)); } finally { setBusy(false); }
  }

  const alert = error && <div className="notice danger" role="alert">{error}</div>;

  if (!ask) {
    return (
      <>
        <div>
          <h1>Recover your account</h1>
          <p className="sub">If you chose guardians earlier, they can help you set a new master password. You will need to call them.</p>
        </div>
        {choice}
        <form className="stack" style={{ '--gap': '14px' } as React.CSSProperties} onSubmit={start} noValidate>
          <Field label="Email" type="email" value={email} onChange={(e) => onEmail(e.target.value)} autoComplete="username" required />
          {alert}
          <Button variant="primary" size="lg" type="submit" busy={busy} disabled={!/.+@.+/.test(email)} block>{busy ? 'Preparing your code' : 'Ask my guardians'}</Button>
        </form>
      </>
    );
  }

  if (stopped) {
    return (
      <>
        <div><h1>Recovery stopped</h1></div>
        <div className="notice warn" role="alert"><Icon name="alert" /><span>{stopped}</span></div>
        <Button variant="primary" size="lg" block onClick={restart}>Start again</Button>
      </>
    );
  }

  const { have, need } = replyProgress(replies);
  if (recovered) {
    return (
      <>
        <div>
          <h1>Choose a new password</h1>
          <p className="sub">Your recovery key is back together. Pick a new master password to finish. You can hang up now.</p>
        </div>
        <Quorum total={need} need={need} filled={need} label={`${have} of ${need} guardians helped`} />
        <form className="stack" style={{ '--gap': '14px' } as React.CSSProperties} onSubmit={finish} noValidate>
          <input type="email" autoComplete="username" value={email} readOnly hidden />
          <div className="stack" style={{ '--gap': '8px' } as React.CSSProperties}>
            <Field label="New master password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required autoFocus />
            <PasswordMeter password={password} />
          </div>
          {alert}
          <Button variant="primary" size="lg" type="submit" busy={busy} block>Set new password</Button>
        </form>
      </>
    );
  }

  const groups = ask.request.code.match(/\d{4}/g)!;
  return (
    <>
      <div>
        <h1>Call your guardians</h1>
        <p className="sub">Phone each one, or meet them, and read this code out loud. Don't send it as a message: hearing you is how they know it's you.</p>
      </div>
      <div className="guardian-code" role="group" aria-label={`Your code: ${groups.map((g) => g.split('').join(' ')).join(', ')}`}>
        {groups.map((g, i) => <span key={i} aria-hidden="true">{g}</span>)}
      </div>
      <div className="stack" aria-live="polite" style={{ '--gap': '10px' } as React.CSSProperties}>
        {have === 0 ? (
          <div className="row small muted"><span className="spinner" /> Waiting for the first guardian</div>
        ) : (
          <>
            <Quorum total={need} need={need} filled={have} label={`${have} of ${need} guardians helped`} />
            <ul className="facts">{replies.map((r) => <li key={`${r.setId}-${r.index}`}><Icon name="check" size={14} className="yes" /> {r.guardian} sent their piece</li>)}</ul>
            <div className="row small muted"><span className="spinner" /> {need - have === 1 ? 'One more guardian is needed' : `${need - have} more guardians are needed`}</div>
          </>
        )}
      </div>
      <details className="small">
        <summary>What do they have to do?</summary>
        <ol className="call-steps">
          <li>Sign in to KeyVault and open Account &amp; security.</li>
          <li>Press "Help" next to your name.</li>
          <li>Type the code while you read it.</li>
        </ol>
        <p className="muted">If they don't see your name, you may not have chosen them, or this address has no guardians. For privacy we can't tell you which.</p>
      </details>
      <div className="notice"><Icon name="alert" /><span>Keep this tab open. If it closes you have to start again with a new code. The code works until {new Date(ask.expiresAt).toLocaleString(undefined, { weekday: 'long', hour: 'numeric', minute: '2-digit' })}.</span></div>
      <Button variant="ghost" onClick={restart}>Start over</Button>
    </>
  );
}
