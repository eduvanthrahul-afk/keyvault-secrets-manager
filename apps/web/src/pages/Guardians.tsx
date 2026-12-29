import { answerHelpRequest, canBeGuardian, createGuardianSet, GUARDIAN_CODE_DIGITS, MAX_GUARDIANS, parseGuardianCode, rotateRecoveryKey } from '@keyvault/crypto';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { RecoveryAlarm } from '../components/GuardianNotice';
import { Identicon } from '../components/Identicon';
import { KeyChanged, VerifyIdentity } from '../components/KeyTrust';
import { Quorum } from '../components/Quorum';
import { Button, CopyButton, Field, Icon, Modal, Spinner, downloadText, errorMessage, timeAgo, useToast } from '../components/ui';
import { api, type GuardianCandidate, type GuardianSetView, type GuardianState } from '../lib/api';
import { keyTrust, openHeld, useGuardianOverview, useHeldShares, type Held } from '../lib/guardians';
import { useVault } from '../lib/vault';
import '../styles/guardians.css';

const names = (list: (string | null)[]) => new Intl.ListFormat('en', { type: 'conjunction' }).format(list.filter((n): n is string => !!n));

export function GuardiansSection() {
  const { hash } = useLocation();
  const navigate = useNavigate();
  const overview = useGuardianOverview();
  const { held } = useHeldShares();
  const [dialog, setDialog] = useState<null | 'setup' | 'remove'>(null);
  const top = useRef<HTMLElement>(null);
  const target = /^#(help|accept)-(.+)$/.exec(hash);
  const chosen = target && held?.find((h) => h.view.setId === target[2]);
  const closeHeld = () => navigate('/app/account#guardians', { replace: true });
  const openHeldDialog = (kind: 'help' | 'accept', h: Held) => navigate(`/app/account#${kind}-${h.view.setId}`, { replace: true });

  const linked = hash === '#guardians' || !!target;
  useEffect(() => { if (linked) top.current?.scrollIntoView({ block: 'start' }); }, [linked, overview.isLoading]);

  const set = overview.data?.set;
  return (
    <>
      <section className="section guardians" id="guardians" ref={top}>
        <div className="intro">
          <h3>Guardians</h3>
          <p>People who can help you back in if you lose both your master password and your recovery key. Your recovery key is cut into pieces and each guardian holds one. It takes several of them together, so no single person can get in.</p>
        </div>
        <div className="stack">
          <RecoveryAlarm />
          {overview.isLoading ? <Spinner /> : set ? (
            <MyGuardians set={set} onSetUp={() => setDialog('setup')} onRemove={() => setDialog('remove')} />
          ) : (
            <div className="panel empty">
              <Quorum total={3} need={2} filled={0} label="" />
              <h3>Nobody can help you yet</h3>
              <p>Pick a few people you share projects with, for example three, and decide how many must agree, for example two.</p>
              <Button variant="primary" onClick={() => setDialog('setup')}><Icon name="users" /> Choose guardians</Button>
            </div>
          )}
        </div>
      </section>

      {held && held.length > 0 && (
        <section className="section guardians">
          <div className="intro">
            <h3>People you're a guardian for</h3>
            <p>You hold one piece of their recovery key. You can't open their vault with it, and you will only need it if they ask you.</p>
          </div>
          <div className="panel">{held.map((h) => <HeldRow key={h.view.setId} held={h} onOpen={openHeldDialog} />)}</div>
        </section>
      )}

      <SetUpDialog open={dialog === 'setup'} previous={set ?? null} onClose={() => setDialog(null)} />
      <RemoveDialog open={dialog === 'remove'} onClose={() => setDialog(null)} />
      <HelpDialog held={target?.[1] === 'help' && chosen ? chosen : null} onClose={closeHeld} />
      <AcceptDialog held={target?.[1] === 'accept' && chosen ? chosen : null} onClose={closeHeld} />
    </>
  );
}

// ================================================================ the owner

const STATE: Record<GuardianState, { text: string; badge: string; hint?: string }> = {
  READY: { text: 'Ready', badge: 'ok' },
  INVITED: { text: 'Not confirmed yet', badge: '', hint: 'They can already help. Confirming shows they have seen it and that their piece opens.' },
  LEFT: { text: 'Stepped down', badge: 'danger' },
  DELETED: { text: 'Account deleted', badge: 'danger' },
};

function MyGuardians({ set, onSetUp, onRemove }: { set: GuardianSetView; onSetUp: () => void; onRemove: () => void }) {
  if (set.ended) {
    return (
      <div className="notice warn">
        <Icon name="alert" />
        <div className="stack grow" style={{ '--gap': '10px' } as React.CSSProperties}>
          <span><b>Your guardians need to be set up again.</b> {set.ended === 'RECOVERED' ? 'You used them to get back in' : 'You replaced your recovery key'}, so the pieces they held no longer work.</span>
          <div><Button size="sm" variant="primary" onClick={onSetUp}>Choose guardians again</Button></div>
        </div>
      </div>
    );
  }
  const spare = set.usable - set.threshold;
  return (
    <>
      {spare < 0 && <div className="notice danger" role="alert"><Icon name="alert" /><span><b>These guardians can no longer get you back in.</b> You need {set.threshold} and only {set.usable} {set.usable === 1 ? 'is' : 'are'} left. Choose new ones.</span></div>}
      {spare === 0 && set.usable < set.total && <div className="notice warn"><Icon name="alert" /><span><b>No spare guardian left.</b> All {set.usable} remaining guardians would have to help. Consider choosing a new set.</span></div>}
      <div className="panel">
        <div className="panel-head quorum-head">
          <Quorum total={set.total} need={set.threshold} filled={set.usable} label={`${set.usable} of ${set.total} guardians available, ${set.threshold} needed`} />
          <span className="small"><b>{set.threshold === set.total ? `All ${set.total}` : `Any ${set.threshold} of these ${set.total}`}</b> together can get you back in</span>
        </div>
        {set.guardians.map((g) => {
          const s = STATE[g.state];
          return (
            <div key={g.index} className="member guardian-row">
              {g.publicKey ? <Identicon publicKey={g.publicKey} size={32} /> : <span className="gone"><Icon name="user" /></span>}
              <div>
                <div className="small"><b>{g.displayName ?? 'Former guardian'}</b></div>
                <div className="xs faint clip">{g.email ?? 'They deleted their KeyVault account'}</div>
              </div>
              <span className={`badge ${s.badge}`} title={s.hint}>{s.text}</span>
            </div>
          );
        })}
      </div>
      <Facts can={[`${set.threshold} of them together, after you call them, can give this browser your recovery key back`]}
        cannot={[set.threshold === 2 ? 'One guardian alone learns nothing' : `Fewer than ${set.threshold} guardians learn nothing`, 'The server only keeps sealed pieces it cannot open']}
        warn={`If ${set.threshold} of them work together behind your back, they can take over your account. Pick people who would not.`} />
      <div className="row wrap">
        <Button onClick={onSetUp}>Change guardians</Button>
        <Button variant="danger" onClick={onRemove}>Remove guardians</Button>
      </div>
    </>
  );
}

function Facts({ can, cannot, warn }: { can: string[]; cannot: string[]; warn?: string }) {
  return (
    <ul className="facts">
      {can.map((t) => <li key={t}><Icon name="check" size={14} className="yes" /> {t}</li>)}
      {cannot.map((t) => <li key={t}><Icon name="lock" size={14} /> {t}</li>)}
      {warn && <li><Icon name="alert" size={14} className="warn" /> {warn}</li>}
    </ul>
  );
}

/** Shown once after the recovery key was replaced. Closing needs the "I've stored it" box. */
function NewKit({ recoveryKey, saved, onSaved }: { recoveryKey: string; saved: boolean; onSaved: (v: boolean) => void }) {
  const vault = useVault();
  return (
    <>
      <div className="reveal-box recovery-key" aria-label="Recovery key">{recoveryKey}</div>
      <div className="row wrap">
        <Button onClick={() => { downloadText('keyvault-emergency-kit.txt', `KeyVault recovery key for ${vault.bundle!.user.email}\nCreated: ${new Date().toISOString()}\n\n${recoveryKey}\n\nThis replaces any older Emergency Kit. Keep it offline.\n`); onSaved(true); }}>Download kit</Button>
        <CopyButton value={recoveryKey} label="Copy key" secret />
      </div>
      <label className="check"><input type="checkbox" checked={saved} onChange={(e) => onSaved(e.target.checked)} /><span>I've stored the new recovery key and thrown away the old one.</span></label>
    </>
  );
}

function SetUpDialog({ open, previous, onClose }: { open: boolean; previous: GuardianSetView | null; onClose: () => void }) {
  const vault = useVault();
  const toast = useToast();
  const qc = useQueryClient();
  const candidates = useQuery({ queryKey: ['guardians', 'candidates'], queryFn: api.guardians.candidates, enabled: open });
  const [step, setStep] = useState<'pick' | 'confirm' | 'kit'>('pick');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [chosenNeed, setNeed] = useState<number | null>(null);
  const [pw, setPw] = useState('');
  const [kit, setKit] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => { if (open) setPicked(new Set(previous?.guardians.flatMap((g) => (g.userId && g.state !== 'LEFT' ? [g.userId] : [])))); }, [open]);
  const flip = (set: Set<string>, id: string, on: boolean) => { const n = new Set(set); if (on) n.add(id); else n.delete(id); return n; };

  const people = (candidates.data ?? []).filter((c) => picked.has(c.userId) && canBeGuardian(c.publicKey) && keyTrust(vault, c) !== 'changed');
  const total = people.length;
  const need = Math.min(chosenNeed ?? Math.floor(total / 2) + 1, total);
  const unchecked = people.filter((p) => keyTrust(vault, p) !== 'verified' && !checked.has(p.userId));

  const save = useMutation({
    mutationFn: async () => {
      const currentAuthKey = await vault.authKeyFor(pw);
      await vault.verifyKeys(people);
      const rotated = rotateRecoveryKey(vault.account!);
      const { user } = vault.bundle!;
      const set = createGuardianSet({ id: user.id, email: user.email, displayName: user.displayName, identity: vault.account!.identity }, people, need, rotated.recoveryKey);
      await api.guardians.setUp({ currentAuthKey, ...rotated.request, ...set });
      return rotated.recoveryKey;
    },
    onSuccess: (key) => { setKit(key); setPw(''); setStep('kit'); for (const k of ['guardians', 'activity']) qc.invalidateQueries({ queryKey: [k] }); },
  });

  const close = () => {
    if (step === 'kit') {
      if (!saved) return toast('Store your new recovery key first', 'error');
      toast('Guardians are set up. Tell them, so they are not surprised when you call.');
    }
    if (save.isPending) return;
    setStep('pick'); setPw(''); setKit(null); setSaved(false); setChecked(new Set()); setNeed(null); save.reset(); onClose();
  };

  const footer = step === 'pick' ? (
    <><Button onClick={close}>Cancel</Button><Button variant="primary" disabled={total < 2 || unchecked.length > 0} onClick={() => setStep('confirm')}>Continue</Button></>
  ) : step === 'confirm' ? (
    <><Button onClick={() => { setStep('pick'); save.reset(); }}>Back</Button><Button variant="primary" busy={save.isPending} disabled={!pw} onClick={() => save.mutate()}>Set up guardians</Button></>
  ) : <Button variant="primary" disabled={!saved} onClick={close}>Done</Button>;

  return (
    <Modal open={open} onClose={close} wide footer={footer}
      title={step === 'pick' ? 'Choose your guardians' : step === 'confirm' ? 'Confirm it\'s you' : 'Save your new recovery key'}
      description={step === 'pick' ? 'Pick people you trust and can reach by phone. They need to be in one of your projects.'
        : step === 'confirm' ? 'This replaces your recovery key and cuts the new one into pieces, all in this browser.'
        : `${names(people.map((p) => p.displayName))} now hold the pieces. This is the only time you see the whole key.`}>
      {step === 'pick' && (candidates.isLoading ? <Spinner /> : (candidates.data?.length ?? 0) < 2 ? (
        <div className="empty"><h3>You need at least two people</h3><p>Guardians are chosen from the members of your projects. Add teammates to a project first, then come back.</p></div>
      ) : (
        <>
          <div className="panel pick-list" role="group" aria-label="People in your projects">
            {candidates.data!.map((c) => (
              <PickRow key={c.userId} person={c} picked={picked.has(c.userId)} full={total >= MAX_GUARDIANS} checked={checked.has(c.userId)}
                onPick={(on) => setPicked((s) => flip(s, c.userId, on))} onCheck={(on) => setChecked((s) => flip(s, c.userId, on))} />
            ))}
          </div>
          {total >= 2 && (
            <div className="need">
              <div className="row spread wrap">
                <span className="label" id="need-label">How many must help?</span>
                <div className="need-options" role="group" aria-labelledby="need-label">
                  {Array.from({ length: total - 1 }, (_, i) => i + 2).map((n) => (
                    <button key={n} type="button" aria-pressed={n === need} onClick={() => setNeed(n)}>{n}<span className="sr-only"> of {total}</span></button>
                  ))}
                </div>
              </div>
              <Quorum total={total} need={need} filled={need} label="" />
              <p className="small">{need === total
                ? <><b>All {total}</b> must help. If you lose touch with one of them, this no longer works. Adding one more person is safer.</>
                : <><b>Any {need} of {total}</b> can get you back in. You can lose touch with {total - need === 1 ? 'one of them' : `${total - need} of them`} and still recover.</>}</p>
            </div>
          )}
          {total === 1 && <p className="small muted">Pick at least one more person.</p>}
          {unchecked.length > 0 && <p className="small muted">Check the fingerprint of {names(unchecked.map((p) => p.displayName))} to continue. Otherwise a dishonest server could take their place.</p>}
        </>
      ))}
      {step === 'confirm' && (
        <form className="stack" onSubmit={(e) => { e.preventDefault(); if (pw && !save.isPending) save.mutate(); }}>
          <div className="notice"><Icon name="key" /><span>Your current Emergency Kit stops working. You will get a new one in the next step.</span></div>
          <Field label="Master password" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" autoFocus />
          {save.error && <div className="notice danger" role="alert">{errorMessage(save.error)}</div>}
        </form>
      )}
      {step === 'kit' && kit && <NewKit recoveryKey={kit} saved={saved} onSaved={setSaved} />}
    </Modal>
  );
}

function PickRow({ person, picked, full, checked, onPick, onCheck }: {
  person: GuardianCandidate; picked: boolean; full: boolean; checked: boolean; onPick: (on: boolean) => void; onCheck: (on: boolean) => void;
}) {
  const status = keyTrust(useVault(), person);
  const outdated = !canBeGuardian(person.publicKey);
  const blocked = outdated || status === 'changed';
  return (
    <div className="pick" data-on={(picked && !blocked) || undefined}>
      <label>
        <input type="checkbox" checked={picked && !blocked} disabled={blocked || (full && !picked)} onChange={(e) => onPick(e.target.checked)} />
        <Identicon publicKey={person.publicKey} size={32} />
        <span className="who"><b>{person.displayName}</b><span className="xs faint clip">{person.email}</span></span>
        {status === 'verified' && <span className="badge ok"><Icon name="check" size={12} /> Verified</span>}
      </label>
      {outdated ? <p className="pick-note small muted">{person.displayName} has to sign in once before you can choose them. That upgrades their key.</p>
        : status === 'changed' && <KeyChanged name={person.displayName} />}
      {picked && !blocked && status === 'unverified' && <div className="pick-verify"><VerifyIdentity name={person.displayName} publicKey={person.publicKey} checked={checked} onChange={onCheck} /></div>}
    </div>
  );
}

function RemoveDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const vault = useVault();
  const toast = useToast();
  const qc = useQueryClient();
  const [pw, setPw] = useState('');
  const [kit, setKit] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const remove = useMutation({
    mutationFn: async () => {
      const currentAuthKey = await vault.authKeyFor(pw);
      const rotated = rotateRecoveryKey(vault.account!);
      await api.guardians.remove({ currentAuthKey, ...rotated.request });
      return rotated.recoveryKey;
    },
    onSuccess: (key) => { setKit(key); setPw(''); for (const k of ['guardians', 'activity']) qc.invalidateQueries({ queryKey: [k] }); },
  });
  const close = () => {
    if (kit && !saved) return toast('Store your new recovery key first', 'error');
    setPw(''); setKit(null); setSaved(false); remove.reset(); onClose();
  };
  return (
    <Modal open={open} onClose={close} title={kit ? 'Save your new recovery key' : 'Remove your guardians?'}
      description={kit ? 'Your guardians were removed. This key is now the only way back in without your password.'
        : 'Your recovery key is replaced at the same time, so pieces someone kept are worthless. Your current Emergency Kit stops working and you get a new one.'}
      footer={kit ? <Button variant="primary" disabled={!saved} onClick={close}>Done</Button>
        : <><Button onClick={close}>Cancel</Button><Button variant="danger" className="solid" busy={remove.isPending} disabled={!pw} onClick={() => remove.mutate()}>Remove guardians</Button></>}>
      {kit ? <NewKit recoveryKey={kit} saved={saved} onSaved={setSaved} /> : (
        <>
          <Field label="Master password" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" autoFocus />
          {remove.error && <div className="notice danger" role="alert">{errorMessage(remove.error)}</div>}
        </>
      )}
    </Modal>
  );
}

// ============================================================= the guardian

function HeldRow({ held, onOpen }: { held: Held; onOpen: (kind: 'help' | 'accept', h: Held) => void }) {
  const { view, share, name, email, waiting } = held;
  const answered = view.requests.some((r) => r.answered);
  return (
    <div className="member held-row" data-waiting={waiting || undefined}>
      {share ? <Identicon publicKey={share.ownerPublicKey} size={32} /> : <span className="gone"><Icon name="alert" /></span>}
      <div>
        <div className="small"><b>{name}</b> {held.owner === 'verified' && <span className="badge ok">Verified</span>}</div>
        <div className="xs faint clip">{email}</div>
        <div className="xs muted">{!share ? "Your piece can't be opened. Ask them to set up guardians again."
          : waiting ? `Asked for help ${timeAgo(view.requests[0]!.createdAt)}`
          : answered ? 'You sent your piece. If they had to start over, enter their new code.'
          : `${view.threshold === view.total ? `All ${view.total}` : `${view.threshold} of ${view.total}`} guardians are needed`}</div>
      </div>
      <div className="row">
        {share && waiting && <Button size="sm" variant="primary" onClick={() => onOpen('help', held)}>Help {name}</Button>}
        {share && answered && <Button size="sm" onClick={() => onOpen('help', held)}>Enter a new code</Button>}
        {share && !waiting && !answered && <Button size="sm" variant={view.accepted ? 'default' : 'primary'} onClick={() => onOpen('accept', held)}>{view.accepted ? 'Details' : 'Review'}</Button>}
      </div>
    </div>
  );
}

function AcceptDialog({ held, onClose }: { held: Held | null; onClose: () => void }) {
  const vault = useVault();
  const toast = useToast();
  const qc = useQueryClient();
  const [checked, setChecked] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const done = (text: string) => { toast(text); qc.invalidateQueries({ queryKey: ['guardians'] }); close(); };
  const close = () => { setChecked(false); setLeaving(false); onClose(); };
  const accept = useMutation({
    mutationFn: async () => {
      if (held!.owner === 'unverified') await vault.verifyKeys([{ userId: held!.view.ownerId, publicKey: held!.share!.ownerPublicKey }]);
      await api.guardians.accept(held!.view.setId);
    },
    onSuccess: () => done(`You are now a guardian for ${held!.name}`),
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const leave = useMutation({
    mutationFn: () => api.guardians.withdraw(held!.view.setId),
    onSuccess: () => done(`You are no longer a guardian for ${held!.name}. They have been told.`),
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  if (!held?.share) return <Modal open={false} onClose={onClose} title="">{null}</Modal>;
  const { view, name, share, owner } = held;
  return (
    <Modal open onClose={close} title={view.accepted ? `You're a guardian for ${name}` : `${name} picked you as a guardian`}
      description={`If ${name} ever loses their password and recovery key, ${view.threshold} of ${view.total} guardians can help them back in.`}
      footer={<>
        <Button variant="danger" busy={leave.isPending} onClick={() => (leaving ? leave.mutate() : setLeaving(true))}>{leaving ? 'Really step down?' : view.accepted ? 'Step down' : 'No, thanks'}</Button>
        {view.accepted ? <Button variant="primary" onClick={close}>Close</Button>
          : <Button variant="primary" busy={accept.isPending} disabled={owner === 'changed' || (owner === 'unverified' && !checked)} onClick={() => accept.mutate()}>Accept</Button>}
      </>}>
      <Facts can={['You keep one piece of their recovery key, sealed so only you can open it']}
        cannot={["Your piece alone opens nothing: you can't see their secrets or sign in as them"]}
        warn={`When they ask, call them first. Never pass on your piece because of a message or an email.`} />
      {owner === 'changed' ? <KeyChanged name={name} />
        : owner === 'unverified' && !view.accepted && <VerifyIdentity name={name} detail={share.email} publicKey={share.ownerPublicKey} checked={checked} onChange={setChecked} />}
    </Modal>
  );
}

function HelpDialog({ held, onClose }: { held: Held | null; onClose: () => void }) {
  const vault = useVault();
  const toast = useToast();
  const qc = useQueryClient();
  const [code, setCode] = useState('');
  const [sent, setSent] = useState(false);
  const digits = code.replace(/\D/g, '').length;
  const close = () => { setCode(''); setSent(false); send.reset(); onClose(); };

  const send = useMutation({
    mutationFn: async () => {
      parseGuardianCode(code);
      // They may have opened the request after this page loaded, so look again before saying it doesn't match.
      const fresh = (await api.guardians.held()).find((v) => v.setId === held!.view.setId);
      const now = fresh && openHeld(vault, fresh);
      if (!now?.share) throw new Error('This request is no longer open.');
      const open = now.view.requests.filter((r) => !r.answered);
      const guardian = { identity: vault.account!.identity, displayName: vault.bundle!.user.displayName };
      const answer = await answerHelpRequest(guardian, now.share, now.owner, open, code);
      if (!answer) {
        throw new Error(`This code does not belong to any open request for ${now.name}. Ask them to read it again. If it still doesn't match, stop here: someone may be interfering.`);
      }
      await api.guardians.approve(answer.requestId, answer.sealedReply);
    },
    onSuccess: () => { setSent(true); qc.invalidateQueries({ queryKey: ['guardians'] }); },
  });
  const decline = useMutation({
    mutationFn: () => api.guardians.decline(held!.view.setId),
    onSuccess: () => { toast(`Request declined. ${held!.name} will see it in their account activity.`); qc.invalidateQueries({ queryKey: ['guardians'] }); close(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });

  if (!held?.share) return <Modal open={false} onClose={onClose} title="">{null}</Modal>;
  const { name, email, owner, view } = held;
  if (sent) {
    return (
      <Modal open onClose={close} title="Your piece is on its way" footer={<Button variant="primary" onClick={close}>Done</Button>}>
        <div className="notice ok"><Icon name="check" /><span>{name}'s browser has your piece. {view.threshold} guardians are needed in total, so they may have to call someone else too.</span></div>
        <p className="small muted">Stay on the line until they see your name on their screen.</p>
      </Modal>
    );
  }
  return (
    <Modal open onClose={close} title={`Help ${name} get back in`} description={email}
      footer={<>
        <Button variant="danger" busy={decline.isPending} onClick={() => decline.mutate()}>It wasn't {name}</Button>
        <Button variant="primary" busy={send.isPending} disabled={digits !== GUARDIAN_CODE_DIGITS || owner === 'changed'} onClick={() => send.mutate()}>{send.isPending ? 'Checking the code' : 'Send my piece'}</Button>
      </>}>
      {owner === 'changed' ? <KeyChanged name={name} /> : (
        <form className="stack" style={{ '--gap': '16px' } as React.CSSProperties} onSubmit={(e) => { e.preventDefault(); if (digits === GUARDIAN_CODE_DIGITS && !send.isPending) send.mutate(); }}>
          <ol className="call-steps">
            <li><b>Call {name}, or meet them.</b> Use a number you already had, not one from a message. Make sure it is really them.</li>
            <li><b>Ask for the code on their screen</b> and type it here while they read it out.</li>
          </ol>
          <CodeField value={code} onChange={(v) => { setCode(v); if (send.error) send.reset(); }} />
          {send.error && <div className="notice danger" role="alert"><Icon name="alert" /><span>{errorMessage(send.error)}</span></div>}
          {owner === 'unverified' && <div className="notice warn"><Icon name="alert" /><span>You never checked {name}'s key, so you can't be sure this piece came from them. You can still help. It does not put their secrets at risk.</span></div>}
        </form>
      )}
    </Modal>
  );
}

/** Groups digits by four while typing at the end, and leaves the caret alone when correcting in the middle. */
function CodeField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <Field label="Their code" className="guardian-code-input" code inputMode="numeric" autoComplete="off" spellCheck={false} autoFocus placeholder="0000 0000 0000 0000 0000"
      hint={`${value.replace(/\D/g, '').length} of ${GUARDIAN_CODE_DIGITS} digits`} value={value}
      onChange={(e) => {
        const { value: v, selectionStart } = e.target;
        const clean = v.replace(/[^\d ]/g, '').slice(0, 30);
        onChange(selectionStart === v.length ? clean.replace(/ /g, '').slice(0, GUARDIAN_CODE_DIGITS).replace(/(\d{4})(?=\d)/g, '$1 ') : clean);
      }} />
  );
}
