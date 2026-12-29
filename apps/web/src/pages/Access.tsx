import { useInfiniteQuery, useQueries } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AccessMap } from '../components/AccessMap';
import { Identicon } from '../components/Identicon';
import { Button, Icon, SkeletonRows, downloadText, formatDate, timeAgo } from '../components/ui';
import { buildAccess, holders, lastRead, lostAccess, type AccessModel, type Principal } from '../lib/access';
import { api, atLeast, type AuditEvent, type EnvironmentView, type ProjectDetail } from '../lib/api';
import { useVault } from '../lib/vault';
import { useProject } from './Project';
import '../styles/access.css';

type Person = Extract<Principal, { kind: 'person' }>;
const roleName = (r: string) => r.charAt(0) + r.slice(1).toLowerCase();
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const list = (xs: string[]) => new Intl.ListFormat('en', { type: 'conjunction' }).format(xs);
const MAX_PAGES = 4; // 200 events: enough for "who read this lately" without pulling the whole log

/** Project activity, newest first. Shares its cache with the Activity page. */
function useActivity(project: ProjectDetail, allowed: boolean) {
  const q = useInfiniteQuery({
    queryKey: ['audit', project.id],
    enabled: allowed,
    queryFn: ({ pageParam }) => api.projects.audit(project.id, pageParam),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (last) => (last.length === 50 ? last[last.length - 1]!.seq : undefined),
  });
  const pages = q.data?.pages.length ?? 0;
  const { hasNextPage, isFetching, isError, fetchNextPage } = q;
  useEffect(() => { if (hasNextPage && !isFetching && !isError && pages < MAX_PAGES) void fetchNextPage(); }, [hasNextPage, isFetching, isError, fetchNextPage, pages]);
  const events = useMemo(() => q.data?.pages.flat() ?? [], [q.data]);
  return { events, complete: !!q.data && !hasNextPage, since: events[events.length - 1]?.occurredAt ?? null, available: allowed && !isError };
}
type ActivityLog = ReturnType<typeof useActivity>;

export function Access() {
  const { project } = useProject();
  const vault = useVault();
  const [params, setParams] = useSearchParams();
  const meId = vault.bundle!.user.id;
  const dev = atLeast(project.role, 'DEVELOPER');

  // The server lists an environment's tokens only to developers who hold its key.
  const listable = project.environments.filter((e) => dev && e.wrappedKey);
  const tokenQueries = useQueries({ queries: listable.map((e) => ({ queryKey: ['tokens', e.id], queryFn: () => api.tokens.list(e.id) })) });
  const log = useActivity(project, dev);
  const model = useMemo(() => buildAccess(project, new Map(listable.flatMap((e, i) => (tokenQueries[i]!.data ? [[e.id, tokenQueries[i]!.data!]] : [])))),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [project, ...tokenQueries.map((q) => q.dataUpdatedAt)]);

  const wanted = params.get('show');
  const principal = model.principals.find((p) => p.id === wanted);
  const env = project.environments.find((e) => `e:${e.id}` === wanted);
  const focus = principal?.id ?? (env ? `e:${env.id}` : null);
  const show = (id: string | null, leaving = false) => setParams(id ? { show: id, ...(leaving ? { leaving: '1' } : {}) } : {}, { replace: !leaving });

  if (principal?.kind === 'person' && params.get('leaving')) {
    return <Offboarding key={principal.id} person={principal} model={model} project={project} log={log} back={() => show(principal.id)} />;
  }
  const people = model.principals.filter((p) => p.kind === 'person');
  const tokens = model.principals.filter((p) => p.kind === 'token');
  return (
    <div className="stack" style={{ '--gap': '16px' } as React.CSSProperties}>
      <div className="row spread wrap" style={{ '--gap': '12px' } as React.CSSProperties}>
        <p className="muted small" style={{ maxWidth: '62ch' }}>
          One line is one key held. Roles decide what someone may change; only a key lets them read. Pick a person, token or
          environment to follow its lines.
        </p>
        <div className="row amap-pick">
          <label className="small muted" htmlFor="amap-pick">Show</label>
          <select id="amap-pick" className="select" value={focus ?? ''} onChange={(e) => show(e.target.value || null)}>
            <option value="">Everyone</option>
            <optgroup label="People">{people.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</optgroup>
            {tokens.length > 0 && <optgroup label="Access tokens">{tokens.map((p) => <option key={p.id} value={p.id}>{p.name} ({project.environments.find((e) => e.id === p.reach[0])?.name})</option>)}</optgroup>}
            <optgroup label="Environments">{project.environments.map((e) => <option key={e.id} value={`e:${e.id}`}>{e.name}</option>)}</optgroup>
          </select>
        </div>
      </div>

      <div className="access-layout">
        <aside className="panel access-detail" aria-live="polite">
          {principal?.kind === 'person' ? <PersonDetail person={principal} model={model} project={project} log={log} onLeave={() => show(principal.id, true)} />
            : principal ? <TokenDetail token={principal} project={project} log={log} />
            : env ? <EnvironmentDetail env={env} model={model} log={log} onShow={show} />
            : <Overview model={model} project={project} onShow={show} />}
        </aside>
        <div className="panel access-canvas">
          <AccessMap model={model} environments={project.environments} focus={focus} onFocus={show} meId={meId} />
        </div>
      </div>

      <details className="panel access-table">
        <summary>Show as a table</summary>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Who or what</th><th>Role</th>{project.environments.map((e) => <th key={e.id}>{e.name}</th>)}</tr></thead>
            <tbody>
              {model.principals.map((p) => (
                <tr key={p.id}>
                  <td><button type="button" className="link" onClick={() => show(p.id)}>{p.name}</button></td>
                  <td className="muted">{p.kind === 'person' ? roleName(p.member.role) : 'Access token'}</td>
                  {project.environments.map((e) => <td key={e.id}>{p.reach.includes(e.id) ? 'Can read' : <span className="faint">No key</span>}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
      <Limits model={model} log={log} />
    </div>
  );
}

// ================================================================ details

function Overview({ model, project, onShow }: { model: AccessModel; project: ProjectDetail; onShow: (id: string) => void }) {
  const tokens = model.principals.filter((p) => p.kind === 'token');
  const keyless = model.principals.filter((p): p is Person => p.kind === 'person' && p.reach.length === 0);
  const forever = tokens.filter((t) => !t.token.expiresAt);
  const unused = tokens.filter((t) => !t.token.lastUsedAt);
  const stale = project.environments.filter((e) => e.rotationNeeded);
  const Names = ({ of }: { of: Principal[] }) => <>{of.map((p, i) => <span key={p.id}>{i > 0 && ', '}<button type="button" className="link" onClick={() => onShow(p.id)}>{p.name}</button>{p.kind === 'token' && ` (${project.environments.find((e) => e.id === p.reach[0])?.name})`}</span>)}</>;
  return (
    <>
      <h3>Worth a look</h3>
      <ul className="access-notes">
        {stale.length > 0 && <li><b>{list(stale.map((e) => e.name))} {stale.length === 1 ? 'needs' : 'need'} a new key.</b> Someone who lost access may still hold the old one, and they are not on this map. <Link to="../environments">Rotate</Link></li>}
        {forever.length > 0 && <li><b>{count(forever.length, 'token')} never {forever.length === 1 ? 'expires' : 'expire'}:</b> <Names of={forever} /></li>}
        {unused.length > 0 && <li><b>{count(unused.length, 'token')} never used:</b> <Names of={unused} /></li>}
        {keyless.length > 0 && <li><b>{count(keyless.length, 'person', 'people')} can open nothing:</b> <Names of={keyless} /></li>}
        {!stale.length && !forever.length && !unused.length && !keyless.length && <li className="muted">Nothing stands out. Every token expires and has been used, and no key is waiting to be rotated.</li>}
      </ul>
      <h3>Someone leaving?</h3>
      <p className="small muted">Pick the person. You get every secret they could read, and a checklist of what to replace.</p>
    </>
  );
}

/** ", last read 2 hours ago", or how far back we looked. */
function ReadNote({ at, log }: { at: string | null; log: ActivityLog }) {
  if (!log.available) return null;
  if (at) return <span title={formatDate(at)}>, last read {timeAgo(at)}</span>;
  return <span>{log.complete ? ', no read recorded' : log.since ? `, no read since ${new Date(log.since).toLocaleDateString()}` : ''}</span>;
}

function PersonDetail({ person, model, project, log, onLeave }: { person: Person; model: AccessModel; project: ProjectDetail; log: ActivityLog; onLeave: () => void }) {
  const { member } = person;
  const made = model.principals.filter((p) => p.kind === 'token' && p.token.createdBy === member.email);
  const lost = lostAccess(log.events, member);
  return (
    <>
      <div className="row" style={{ '--gap': '12px' } as React.CSSProperties}>
        <Identicon publicKey={member.publicKey} size={48} title={`Seal of ${member.email}`} />
        <div style={{ minWidth: 0 }}><h3>{member.displayName}</h3><div className="small muted ellipsis">{member.email}</div><span className="badge" style={{ marginTop: 4 }}>{roleName(member.role)}</span></div>
      </div>
      <Reach envs={project.environments} reach={person.reach} note={(e) => <ReadNote at={lastRead(log.events, person, e.id)} log={log} />} />
      {lost.length > 0 && <p className="small muted">Could open {list(lost.map((l) => `${project.environments.find((e) => e.id === l.envId)?.name ?? 'a deleted environment'} until ${new Date(l.at).toLocaleDateString()}`))}.</p>}
      {made.length > 0 && <p className="small"><b>Created {count(made.length, 'token')}:</b> {list(made.map((t) => t.name))}. Whoever has a token can use it, not only {member.displayName}.</p>}
      {atLeast(member.role, 'ADMIN') && person.reach.length < project.environments.length && <p className="small muted">As {member.role === 'OWNER' ? 'an owner' : 'an admin'} they can manage members, but to open the rest they need someone who holds the key to share it.</p>}
      <Button variant="primary" onClick={onLeave}>Plan for {member.displayName} leaving</Button>
    </>
  );
}

function Reach({ envs, reach, note }: { envs: EnvironmentView[]; reach: string[]; note: (e: EnvironmentView) => React.ReactNode }) {
  return (
    <ul className="reach">
      {envs.map((e) => (
        <li key={e.id} className={reach.includes(e.id) ? 'on' : ''}>
          <Icon name={reach.includes(e.id) ? 'key' : 'lock'} size={14} />
          <span><b>{e.name}</b><br /><span className="xs">{reach.includes(e.id) ? <>{count(e.secretCount, 'secret')}{note(e)}</> : 'No key'}</span></span>
        </li>
      ))}
    </ul>
  );
}

function TokenDetail({ token: p, project, log }: { token: Extract<Principal, { kind: 'token' }>; project: ProjectDetail; log: ActivityLog }) {
  const { token } = p;
  return (
    <>
      <div><h3>{token.name}</h3><div className="small muted">Access token, read-only</div></div>
      <Reach envs={project.environments.filter((e) => p.reach.includes(e.id))} reach={p.reach} note={(e) => <ReadNote at={lastRead(log.events, p, e.id)} log={log} />} />
      <dl className="facts">
        <div><dt>Created by</dt><dd>{token.createdBy ?? 'a deleted account'}, {timeAgo(token.createdAt)}</dd></div>
        <div><dt>Expires</dt><dd>{token.expiresAt ? timeAgo(token.expiresAt) : 'Never'}</dd></div>
        <div><dt>Last used</dt><dd>{token.lastUsedAt ? <>{timeAgo(token.lastUsedAt)}{token.lastUsedIp && ` from ${token.lastUsedIp}`}</> : 'Never'}</dd></div>
      </dl>
      <p className="small muted">Anyone who has this token can use it. KeyVault can't tell who that is.</p>
      <Link className="btn" to="../tokens">Manage tokens</Link>
    </>
  );
}

function EnvironmentDetail({ env, model, log, onShow }: { env: EnvironmentView; model: AccessModel; log: ActivityLog; onShow: (id: string) => void }) {
  const who = holders(model, env.id);
  const hidden = model.hiddenTokens.find((t) => t.env.id === env.id);
  return (
    <>
      <div><h3>{env.name}</h3><div className="small muted">{count(env.secretCount, 'secret')}, key version {env.keyVersion}{env.protected && ', changes need review'}</div></div>
      {env.rotationNeeded && <p className="notice warn">Someone lost access and the key hasn't been rotated. They may still hold it.</p>}
      <p className="small">{who.length === 0 ? 'Nobody can open it.' : `${count(who.length, 'holder')} of the key:`}</p>
      <ul className="holders">
        {who.map((p) => (
          <li key={p.id}>
            {p.kind === 'person' ? <Identicon publicKey={p.member.publicKey} size={20} /> : <Icon name="terminal" size={18} />}
            <span className="grow"><button type="button" className="link" onClick={() => onShow(p.id)}>{p.name}</button>
              <br /><span className="xs faint">{p.kind === 'person' ? roleName(p.member.role) : 'Token'}<ReadNote at={lastRead(log.events, p, env.id)} log={log} /></span></span>
          </li>
        ))}
      </ul>
      {hidden && <p className="small muted">{count(hidden.count, 'active token')} can open it too. You can't list them without developer access and this environment's key.</p>}
    </>
  );
}

function Limits({ model, log }: { model: AccessModel; log: ActivityLog }) {
  return (
    <section className="access-limits" aria-labelledby="limits-title">
      <h3 id="limits-title">What this can't show</h3>
      <ul>
        <li>Copies. A value that was copied, exported or passed to a program can be anywhere.</li>
        <li>People who already left, or lost a key before it was rotated. Rotating is what locks them out.</li>
        <li>Who is behind an access token. It works for anyone who has it.</li>
        <li>Who was told the offline phrase. Where one is required, a person can't read until they enter it.</li>
        {model.hiddenTokens.length > 0 && <li>Names of tokens in {list(model.hiddenTokens.map((t) => t.env.name))}. The server only lists them to developers who hold that key.</li>}
        <li>{!log.available ? 'Who read what. The activity log is visible to developers and above.'
          : log.complete ? 'Reads are recorded per environment, not per secret.'
          : `Reads are recorded per environment, not per secret, and only the latest ${log.events.length} events are used here.`}</li>
        <li>A lie by the server. Names and grants come from it, so a compromised server could leave someone out. It still couldn't open anything itself.</li>
      </ul>
    </section>
  );
}

// ============================================================ offboarding

function Offboarding({ person, model, project, log, back }: { person: Person; model: AccessModel; project: ProjectDetail; log: ActivityLog; back: () => void }) {
  const vault = useVault();
  const { member } = person;
  const name = member.displayName;
  const envs = project.environments.filter((e) => person.reach.includes(e.id));
  const readable = envs.filter((e) => e.wrappedKey);
  const [done, setDone] = useState<Set<string>>(new Set());
  const queries = useQueries({ queries: readable.map((e) => ({ queryKey: ['secrets', e.id], queryFn: () => api.secrets.list(e.id) })) });
  const loading = queries.some((q) => q.isLoading);
  const failed = queries.some((q) => q.isError);

  const secrets = useMemo(() => new Map(readable.map((env, i) => {
    const opened = queries[i]!.data ? vault.openSecrets(project.id, env, queries[i]!.data!.secrets) : [];
    return [env.id, opened.map(({ view, plain }) => ({ id: view.id, name: plain?.name ?? null, updatedAt: view.updatedAt }))
      .sort((a, b) => (a.name ?? '~').localeCompare(b.name ?? '~'))] as const;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  })), [queries.map((q) => q.dataUpdatedAt).join()]);

  const own = model.principals.filter((p) => p.kind === 'token' && p.token.createdBy === member.email);
  const affected = model.principals.filter((p) => p.kind === 'token' && p.reach.some((id) => person.reach.includes(id)));
  const envName = (id: string) => project.environments.find((e) => e.id === id)!.name;

  // One flat list drives the screen, the progress count and the exported file.
  interface Item { id: string; text: string; note?: string }
  interface Step { title: string; why: string; link?: [string, string]; groups: { title?: string; note?: React.ReactNode; plainNote?: string; items: Item[] }[] }
  const plan: Step[] = [
    {
      title: `Remove ${name} from the project`, link: ['../members', 'Open Members'],
      why: `This deletes their sealed keys${own.length ? ` and revokes the ${count(own.length, 'token')} they created: ${list(own.map((t) => t.name))}` : ''}.`,
      groups: [{ items: [{ id: 'remove', text: `Remove ${name} (${member.email})` }] }],
    },
    {
      title: 'Rotate the environment keys', link: ['../environments', 'Open Environments'],
      why: `${name} may have kept a copy of a key. A new key protects every value you set from now on.`,
      groups: [{ items: envs.map((e) => ({ id: `rotate:${e.id}`, text: `Rotate the key of ${e.name}` })) }],
    },
    {
      title: 'Replace the values they could read',
      why: 'Rotation can\'t take back what was already read. Create a new credential where it was issued, then save it here.',
      groups: envs.map((e) => {
        const at = lastRead(log.events, person, e.id);
        const seen = !log.available ? undefined : at ? `${name} last read this environment on ${formatDate(at)}.`
          : log.complete ? `No read by ${name} is recorded here.` : `No read by ${name} in the latest ${log.events.length} events.`;
        return {
          title: e.name, plainNote: seen,
          note: <>{seen}{!e.wrappedKey && <> You don't hold this key, so you can't see the names. Ask someone who does to open this page.</>}</>,
          items: e.wrappedKey
            ? (secrets.get(e.id) ?? []).map((s) => ({ id: `secret:${e.id}:${s.id}`, text: s.name ?? 'A secret that failed to decrypt', note: `changed ${timeAgo(s.updatedAt)}` }))
            : [{ id: `hidden:${e.id}`, text: `${count(e.secretCount, 'secret')} in ${e.name}, names not visible to you` }],
        };
      }),
    },
    {
      title: 'Issue new access tokens', link: ['../tokens', 'Open Access tokens'],
      why: 'Rotating a key revokes every token of that environment, whoever created it. These jobs stop until they get a new one.',
      groups: [{
        items: [...affected.map((t) => ({ id: `token:${t.id}`, text: `${t.name} (${envName(t.reach[0]!)})` })),
          ...model.hiddenTokens.filter((t) => person.reach.includes(t.env.id)).map((t) => ({ id: `tokens:${t.env.id}`, text: `${count(t.count, 'token')} in ${t.env.name}, names not visible to you` }))],
      }],
    },
  ];
  const steps = plan.filter((s) => s.groups.some((g) => g.items.length));
  const all = steps.flatMap((s) => s.groups.flatMap((g) => g.items));
  const ticked = all.filter((i) => done.has(i.id)).length;
  const secretCount = all.filter((i) => i.id.startsWith('secret:')).length + envs.filter((e) => !e.wrappedKey).reduce((n, e) => n + e.secretCount, 0);

  const exportFile = () => {
    const md = [
      `# Offboarding ${name} from ${project.name}`, '',
      `${member.email}, ${roleName(member.role)}. Written ${formatDate(new Date().toISOString())}. Contains secret names, no values.`, '',
      ...steps.flatMap((s, i) => [
        `## ${i + 1}. ${s.title}`, '', s.why, '',
        ...s.groups.flatMap((g) => [...(g.title ? [`### ${g.title}`, ''] : []), ...(g.plainNote ? [g.plainNote, ''] : []), ...g.items.map((it) => `- [${done.has(it.id) ? 'x' : ' '}] ${it.text}`), '']),
      ]),
      '## Not covered', '',
      '- Copies made outside KeyVault, and one-time links',
      '- Environments they lost access to earlier, and secrets that have since been deleted',
      '- Older versions of the secrets above were readable too',
    ].join('\n');
    downloadText(`offboarding-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'member'}.md`, md + '\n');
  };

  return (
    <div className="stack offboarding" style={{ '--gap': '16px' } as React.CSSProperties}>
      <div><Button size="sm" variant="ghost" onClick={back}>Back to the map</Button></div>
      <div className="row spread wrap" style={{ '--gap': '16px' } as React.CSSProperties}>
        <div className="row" style={{ '--gap': '14px' } as React.CSSProperties}>
          <Identicon publicKey={member.publicKey} size={48} title={`Seal of ${member.email}`} />
          <div>
            <h2>If {name} leaves</h2>
            <p className="muted">{envs.length === 0 ? `${name} holds no keys, so there is nothing to replace.`
              : `They can read ${count(secretCount, 'secret')} in ${list(envs.map((e) => e.name))}.`}</p>
          </div>
        </div>
        <Button variant="primary" disabled={loading || failed} onClick={exportFile}><Icon name="download" /> Export checklist</Button>
      </div>
      {failed && <div className="notice danger" role="alert">Some environments couldn't be loaded, so this list is incomplete. Reload to try again.</div>}
      <p className="small faint">{ticked} of {all.length} done. Ticks last until you leave this page; the exported file keeps them. The file contains secret names, no values.</p>
      <ol className="plan">
        {steps.map((s) => (
          <li key={s.title} className="panel">
            <div className="row spread wrap"><h3>{s.title}</h3>{s.link && <Link className="btn sm" to={s.link[0]}>{s.link[1]}</Link>}</div>
            <p className="small muted">{s.why}</p>
            {s.groups.map((g, i) => (
              <fieldset key={i}>
                <legend className={g.title ? 'label' : 'sr-only'}>{g.title ?? s.title}</legend>
                {g.note && <p className="xs faint">{g.note}</p>}
                {loading && g.title ? <SkeletonRows rows={3} cols={1} /> : (
                  <div className={g.title ? 'plan-items' : ''}>
                    {g.items.map((it) => (
                      <label key={it.id} className="check">
                        <input type="checkbox" checked={done.has(it.id)} onChange={() => setDone((d) => { const n = new Set(d); if (!n.delete(it.id)) n.add(it.id); return n; })} />
                        <span className={it.id.startsWith('secret:') ? 'code' : ''}>{it.text}{it.note && <span className="xs faint plan-note">{it.note}</span>}</span>
                      </label>
                    ))}
                    {g.items.length === 0 && <span className="small faint">No secrets here now.</span>}
                  </div>
                )}
              </fieldset>
            ))}
          </li>
        ))}
      </ol>
      <Limits model={model} log={log} />
    </div>
  );
}
