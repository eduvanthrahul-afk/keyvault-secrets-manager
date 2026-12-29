import { createTripwire, DECOY_PRESETS, generateDecoys, MAX_DECOY_SECRETS, realValuesIn, SECRET_NAME_PATTERN, type Decoy, type DecoyPreset } from '@keyvault/crypto';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useTripwires } from '../components/TripwireBanner';
import { Button, CopyButton, Field, Icon, Modal, SkeletonRows, errorMessage, formatDate, timeAgo, useToast } from '../components/ui';
import { api, type EnvironmentSecrets, type TripwireView } from '../lib/api';
import { useVault } from '../lib/vault';
import '../styles/tripwires.css';
import { useProject } from './Project';

const times = (n: number) => (n === 1 ? 'once' : `${n.toLocaleString()} times`);

/** A line between two posts: taut while armed, snapped once someone has walked into it. */
function Wire({ tripped }: { tripped: boolean }) {
  return (
    <svg className={`tw-wire ${tripped ? 'tripped' : ''}`} viewBox="0 0 64 24" aria-hidden="true">
      <path className="post" d="M4 5v15M60 5v15" />
      {tripped
        ? <><path className="line" d="M4 10c9 0 15 1 20 8M60 10c-8 0-13 1-18 6" /><path className="spark" d="M33 4v5M28 6l2 4M38 6l-2 4" /></>
        : <path className="line" d="M4 10h56" />}
    </svg>
  );
}

export function Tripwires() {
  const { project } = useProject();
  const q = useTripwires(project.id);
  const [creating, setCreating] = useState(false);
  const [issued, setIssued] = useState<Issued | null>(null);
  const list = q.data?.tripwires ?? [];

  return (
    <div className="stack" style={{ '--gap': '16px' } as React.CSSProperties}>
      {q.isLoading ? <div className="panel"><SkeletonRows rows={3} /></div> : q.error ? <div className="notice danger">{errorMessage(q.error)}</div> : list.length === 0 ? (
        <div className="panel empty">
          <Wire tripped={false} />
          <h3>Find out when someone steals your credentials</h3>
          <p>
            A tripwire is a decoy access token that works: whoever finds it gets believable fake secrets. The moment it is used, you get an
            alert that says where it was planted, so you know what has leaked.
          </p>
          <Button variant="primary" onClick={() => setCreating(true)}>Create a tripwire</Button>
        </div>
      ) : (
        <>
          <div className="row spread wrap">
            <p className="muted small" style={{ maxWidth: '64ch' }}>
              Decoy access tokens that return fake secrets. Nobody has a good reason to use one, so any use means someone is trying credentials they found.
            </p>
            <Button variant="primary" onClick={() => setCreating(true)}><Icon name="plus" /> New tripwire</Button>
          </div>
          {q.data?.alertWebhooks === 0 && (
            <div className="notice row tw-nudge">
              <Icon name="bell" />
              <span className="grow">Alerts only appear inside KeyVault. Send them to a channel that only admins can read as well.</span>
              <Link className="btn sm" to="../webhooks?event=tripwire.triggered">Set up alerts</Link>
            </div>
          )}
          {list.map((t) => <TripwireCard key={t.id} tripwire={t} />)}
        </>
      )}
      {!q.isLoading && (
        <p className="xs faint" style={{ maxWidth: '78ch' }}>
          Only admins can see this page, and developers don't see tripwire events in Activity. The server can't read the decoy values, but it has
          to know which tokens are decoys, so someone who steals the whole database can tell them apart.
        </p>
      )}
      {creating && <CreateTripwire onClose={() => setCreating(false)} onIssued={(i) => { setCreating(false); setIssued(i); }} />}
      {issued && <PlantIt issued={issued} onClose={() => setIssued(null)} />}
    </div>
  );
}

// ================================================================== list

function TripwireCard({ tripwire: t }: { tripwire: TripwireView }) {
  const { project } = useProject();
  const toast = useToast();
  const qc = useQueryClient();
  const triggered = t.hitCount > t.acknowledgedHits;
  const [open, setOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const invalidate = () => qc.invalidateQueries({ queryKey: ['tripwires', project.id] });
  const acknowledge = useMutation({
    mutationFn: () => api.tripwires.acknowledge(project.id, t.id, t.hitCount),
    onSuccess: () => { toast('Acknowledged. The tripwire is armed again.'); void invalidate(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const remove = useMutation({
    mutationFn: () => api.tripwires.remove(project.id, t.id),
    onSuccess: () => { setDeleting(false); toast(`Deleted ${t.name}`); void invalidate(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });

  return (
    <article className={`panel tw-card ${triggered ? 'triggered' : ''}`} aria-label={t.name}>
      <div className="tw-head">
        <Wire tripped={triggered} />
        <div className="grow">
          <div className="row wrap" style={{ gap: 8 }}>
            <h3>{t.name}</h3>
            {triggered ? <span className="badge danger"><span className="dot" /> Triggered</span> : <span className="badge ok"><span className="dot" /> Armed</span>}
          </div>
          {t.placement && <p className="small muted tw-where">Planted in {t.placement}</p>}
          <p className="xs faint">
            <span className="code">kvs_{t.tokenId.slice(0, 8)}…</span> returns {t.secretCount} fake {t.secretCount === 1 ? 'secret' : 'secrets'} as {t.environmentName}.
            Created {timeAgo(t.createdAt)}{t.createdBy && ` by ${t.createdBy}`}.
          </p>
        </div>
        <div className="row tw-actions">
          {triggered && <Button size="sm" variant="primary" busy={acknowledge.isPending} onClick={() => acknowledge.mutate()}>Acknowledge</Button>}
          {!triggered && t.hitCount > 0 && <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide history' : `Used ${times(t.hitCount)}`}</Button>}
          <Button size="icon" variant="ghost" aria-label={`Delete ${t.name}`} title="Delete" onClick={() => setDeleting(true)}><Icon name="trash" /></Button>
        </div>
      </div>
      {triggered && (
        <div className="tw-alarm">
          <p>
            <b>Used {times(t.hitCount - t.acknowledgedHits)}{t.acknowledgedHits > 0 && ' since you last acknowledged it'}, last {timeAgo(t.lastHitAt)}{t.lastHitIp && ` from ${t.lastHitIp}`}.</b>
          </p>
          <ol>
            <li>Treat everything stored {t.placement ? <>in {t.placement}</> : 'next to the token'} as stolen, and replace it.</li>
            <li>Check who could reach that place, and whether you recognise the addresses below.</li>
            <li>Acknowledge the alert. The tripwire stays in place and tells you if it is used again.</li>
          </ol>
        </div>
      )}
      {(triggered || open) && <Hits tripwire={t} />}
      {!triggered && open && t.acknowledgedAt && (
        <p className="xs faint tw-ack">Acknowledged {formatDate(t.acknowledgedAt)}{t.acknowledgedBy && ` by ${t.acknowledgedBy}`}</p>
      )}
      <Modal open={deleting} onClose={() => setDeleting(false)} title={`Delete ${t.name}?`}
        description="The planted token stops working and looks like any revoked token. You will no longer be alerted if someone tries it."
        footer={<><Button onClick={() => setDeleting(false)}>Cancel</Button><Button variant="danger" className="solid" busy={remove.isPending} onClick={() => remove.mutate()}>Delete tripwire</Button></>}>
        <p className="small muted">Its history stays in the project's activity log.</p>
      </Modal>
    </article>
  );
}

function Hits({ tripwire: t }: { tripwire: TripwireView }) {
  const { project } = useProject();
  // hitCount in the key: new hits load a new timeline, and the old one stays visible meanwhile
  const q = useQuery({ queryKey: ['tripwire-hits', t.id, t.hitCount], queryFn: () => api.tripwires.hits(project.id, t.id), placeholderData: (old) => old });
  if (q.isLoading) return <SkeletonRows rows={2} />;
  return (
    <div className="timeline tw-hits" role="list" aria-label={`Uses of ${t.name}`}>
      {(q.data ?? []).map((h, i) => (
        <div className="event" role="listitem" key={i}>
          <div className="when" title={formatDate(h.lastAt)}>{timeAgo(h.lastAt)}</div>
          <div>
            <div className="what"><b>{h.overflow ? 'Many other sources' : h.ip ?? 'Unknown address'}</b> <span className="muted">used it {times(h.hits)}{h.hits > 1 && `, first ${formatDate(h.firstAt)}`}</span></div>
            {!h.overflow && <div className="meta code">{h.userAgent || 'No client name sent'}</div>}
          </div>
        </div>
      ))}
    </div>
  );
}

// ================================================================ create

interface Issued { token: string; environmentName: string }

const slugOf = (name: string) => name.toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 40).replace(/^-+|-+$/g, '') || 'production';

function CreateTripwire({ onClose, onIssued }: { onClose: () => void; onIssued: (i: Issued) => void }) {
  const { project } = useProject();
  const vault = useVault();
  const toast = useToast();
  const qc = useQueryClient();
  const [name, setName] = useState('');
  const [placement, setPlacement] = useState('');
  const [environmentName, setEnvironmentName] = useState('Production');
  const [preset, setPreset] = useState<DecoyPreset>('backend');
  const [decoys, setDecoys] = useState<Decoy[]>(() => generateDecoys('backend', project.name));

  const pick = (p: DecoyPreset) => { setPreset(p); setDecoys(generateDecoys(p, project.name)); };
  const edit = (i: number, change: Partial<Decoy>) => setDecoys((all) => all.map((d, j) => (j === i ? { ...d, ...change } : d)));
  const badName = decoys.find((d, i) => !SECRET_NAME_PATTERN.test(d.name) || decoys.findIndex((x) => x.name === d.name) !== i);

  const create = useMutation({
    mutationFn: async () => {
      // Best effort: compares with real secrets this browser has already loaded. Fetching more would leave
      // "read secrets" events that hint at what is going on here.
      const known = project.environments.flatMap((env) => {
        const cached = qc.getQueryData<EnvironmentSecrets>(['secrets', env.id]);
        return env.wrappedKey && cached ? vault.openSecrets(project.id, env, cached.secrets).flatMap((o) => (o.plain ? [o.plain] : [])) : [];
      });
      const real = realValuesIn(decoys, known);
      if (real.length) throw new Error(`${real.join(', ')} has the same value as a real secret in this project. Decoys are meant to be stolen, so change it.`);
      const { token, payload } = createTripwire(decoys);
      const env = environmentName.trim();
      await api.tripwires.create(project.id, { ...payload, name: name.trim(), placement: placement.trim(), environmentName: env, environmentSlug: slugOf(env) });
      return { token, environmentName: env };
    },
    onSuccess: (i) => { void qc.invalidateQueries({ queryKey: ['tripwires', project.id] }); onIssued(i); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });

  return (
    <Modal open wide onClose={onClose} title="New tripwire" description="Describe where you will leave it, then check that the fake secrets look right for that place."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" busy={create.isPending} disabled={!name.trim() || !environmentName.trim() || !decoys.length || !!badName} onClick={() => create.mutate()}>Create tripwire</Button></>}>
      <div className="tw-two">
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Old laptop backup" maxLength={80} autoFocus hint="Shown in the alert" />
        <Field label="Where you will plant it" value={placement} onChange={(e) => setPlacement(e.target.value)} placeholder="the wiki page Deploy runbook" maxLength={200} hint="Tells you what leaked when it goes off" />
      </div>
      <div className="tw-two">
        <div className="field">
          <span className="label">Kind of secrets</span>
          <div className="env-chips">
            {DECOY_PRESETS.map((p) => <button key={p.id} type="button" className={`chip ${preset === p.id ? 'on' : ''}`} aria-pressed={preset === p.id} onClick={() => pick(p.id)}>{p.label}</button>)}
          </div>
        </div>
        <Field label="Environment the thief sees" value={environmentName} onChange={(e) => setEnvironmentName(e.target.value)} maxLength={60} />
      </div>
      <div className="field">
        <div className="row spread">
          <span className="label">Fake secrets</span>
          <Button size="sm" variant="ghost" onClick={() => pick(preset)}><Icon name="rotate" /> New values</Button>
        </div>
        <div className="notice warn"><Icon name="alert" /><span>Never put a real credential here. These values are meant to be stolen. The generated ones are random and give access to nothing.</span></div>
        <div className="tw-decoys">
          {decoys.map((d, i) => (
            <div className="tw-decoy" key={i}>
              <input className="input code" aria-label={`Fake secret ${i + 1} name`} aria-invalid={d === badName || undefined} value={d.name} maxLength={128} spellCheck={false} onChange={(e) => edit(i, { name: e.target.value })} />
              <input className="input code" aria-label={`Fake secret ${i + 1} value`} value={d.value} maxLength={4096} spellCheck={false} autoComplete="off" onChange={(e) => edit(i, { value: e.target.value })} />
              <Button size="icon" variant="ghost" aria-label={`Remove ${d.name || 'secret'}`} onClick={() => setDecoys((all) => all.filter((_, j) => j !== i))}><Icon name="x" /></Button>
            </div>
          ))}
        </div>
        {badName && <span className="error">{SECRET_NAME_PATTERN.test(badName.name) ? `${badName.name} is used twice.` : 'Names can use letters, digits and underscores, and can\'t start with a digit.'}</span>}
        {decoys.length < MAX_DECOY_SECRETS && <div><Button size="sm" onClick={() => setDecoys((all) => [...all, { name: '', value: '' }])}><Icon name="plus" /> Add one</Button></div>}
      </div>
    </Modal>
  );
}

// ================================================================= plant

function PlantIt({ issued, onClose }: { issued: Issued; onClose: () => void }) {
  const url = window.location.origin;
  const { token, environmentName: env } = issued;
  const snippets = [
    { id: 'env', label: '.env file', hint: 'Leave it in an old backup, a home folder or a retired server.', text: `# KeyVault ${env}, read-only\nKEYVAULT_URL=${url}\nKEYVAULT_TOKEN=${token}\n` },
    { id: 'ci', label: 'CI variables', hint: 'Set them as plain variables in a repository or pipeline that no longer deploys.', text: `gh variable set KEYVAULT_URL --body "${url}"\ngh variable set KEYVAULT_TOKEN --body "${token}"\n` },
    { id: 'shell', label: 'Shell profile', hint: 'Add it to the shell profile of a laptop or jump host.', text: `export KEYVAULT_URL=${url}\nexport KEYVAULT_TOKEN=${token}\n` },
    { id: 'wiki', label: 'Wiki page', hint: 'Paste it into an internal page or chat channel.', text: `${env} secrets\n\nInstall the KeyVault CLI, then run:\nKEYVAULT_URL=${url} KEYVAULT_TOKEN=${token} kv export\n` },
  ];
  const [tab, setTab] = useState('env');
  const s = snippets.find((x) => x.id === tab)!;
  return (
    <Modal open wide onClose={onClose} title="Plant your tripwire" description="Copy the token now. This is the only time it's shown."
      footer={<Button variant="primary" onClick={onClose}>I've copied it</Button>}>
      <div className="reveal-box" data-testid="tripwire-token">{token}</div>
      <div><CopyButton value={token} label="Copy token" /></div>
      <div className="field">
        <span className="label">Ready to paste</span>
        <div className="env-chips">
          {snippets.map((x) => <button key={x.id} type="button" className={`chip ${tab === x.id ? 'on' : ''}`} aria-pressed={tab === x.id} onClick={() => setTab(x.id)}>{x.label}</button>)}
        </div>
        <span className="hint">{s.hint}</span>
        <pre className="codeblock" style={{ margin: 0 }}>{s.text}</pre>
        <div><CopyButton value={s.text} label={`Copy ${s.label}`} /></div>
      </div>
      <p className="small muted">To test it, use the token once yourself. You will get a real alert, which you can then acknowledge.</p>
    </Modal>
  );
}
