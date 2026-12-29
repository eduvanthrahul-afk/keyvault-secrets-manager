import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Button, CopyButton, Field, Icon, Modal, Spinner, errorMessage, timeAgo, useToast } from '../components/ui';
import { api, type WebhookFormat, type WebhookView } from '../lib/api';
import { useProject } from './Project';

const VERIFY_SNIPPET = `import crypto from 'node:crypto';

// Express: app.post('/keyvault', express.raw({ type: 'application/json' }), handler)
function verify(rawBody, header, secret) {
  const { t, v1 } = Object.fromEntries(header.split(',').map((p) => p.split('=')));
  if (Math.abs(Date.now() / 1000 - Number(t)) > 300) return false; // replay window
  const expected = crypto.createHmac('sha256', secret).update(\`\${t}.\${rawBody}\`).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(v1), Buffer.from(expected));
}`;

const SLACK_DEFAULT_EVENTS = ['secret.created', 'secret.updated', 'secret.deleted', 'environment.key_rotated', 'change_request.opened'];
const JSON_DEFAULT_EVENTS = ['secret.created', 'secret.updated', 'secret.deleted', 'environment.key_rotated'];

const isSlackUrl = (u: string) => { try { return new URL(u.trim()).hostname === 'hooks.slack.com'; } catch { return false; } };

/** A Slack webhook URL is a credential (anyone holding it can post to the channel), so only show its host. */
const displayUrl = (w: WebhookView) => (w.format === 'slack' && isSlackUrl(w.url) ? 'hooks.slack.com/services/••••••' : w.url);

export function Webhooks() {
  const { project } = useProject();
  const toast = useToast();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['webhooks', project.id], queryFn: () => api.webhooks.list(project.id) });
  const wanted = useSearchParams()[0].get('event'); // ?event=… opens the form with just that event (linked from Tripwires)
  const [creating, setCreating] = useState(!!wanted);
  const [url, setUrl] = useState('');
  const [envId, setEnvId] = useState('');
  const [format, setFormat] = useState<WebhookFormat>('slack');
  const [events, setEvents] = useState<Set<string>>(new Set(wanted ? [wanted] : SLACK_DEFAULT_EVENTS));
  const [secret, setSecret] = useState<string | null>(null);
  const [inspect, setInspect] = useState<WebhookView | null>(null);
  const invalidate = () => qc.invalidateQueries({ queryKey: ['webhooks', project.id] });

  const pickFormat = (f: WebhookFormat) => { setFormat(f); if (!wanted) setEvents(new Set(f === 'slack' ? SLACK_DEFAULT_EVENTS : JSON_DEFAULT_EVENTS)); };
  const onUrl = (v: string) => { setUrl(v); if (isSlackUrl(v) && format !== 'slack') pickFormat('slack'); };
  const slackUrlLooksWrong = format === 'slack' && url.trim() !== '' && !isSlackUrl(url);

  const create = useMutation({
    mutationFn: () => api.webhooks.create(project.id, url.trim(), [...events], envId || null, format),
    onSuccess: (r) => {
      setCreating(false); setUrl(''); invalidate();
      // Slack doesn't verify signatures, so skip the secret dialog and post a hello to the channel instead
      if (r.webhook.format === 'slack') ping.mutate(r.webhook);
      else setSecret(r.signingSecret);
    },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const ping = useMutation({
    mutationFn: (w: WebhookView) => api.webhooks.ping(project.id, w.id),
    onSuccess: (d, w) => {
      const slack = w.format === 'slack';
      const ok = d.status === 'SUCCEEDED';
      toast(ok ? (slack ? 'Test message posted to Slack' : `Ping delivered (HTTP ${d.responseCode})`) : `Test failed: ${d.lastError}`, ok ? 'info' : 'error');
      invalidate();
    },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const toggle = useMutation({ mutationFn: (w: WebhookView) => api.webhooks.toggle(project.id, w.id, !w.enabled), onSuccess: invalidate });
  const remove = useMutation({ mutationFn: (id: string) => api.webhooks.remove(project.id, id), onSuccess: () => { toast('Webhook deleted'); invalidate(); } });

  const envName = (id: string | null) => (id ? project.environments.find((e) => e.id === id)?.name ?? 'deleted' : 'All environments');

  return (
    <div className="stack" style={{ '--gap': '16px' } as React.CSSProperties}>
      <div className="row spread wrap">
        <p className="muted small" style={{ maxWidth: '70ch' }}>
          Post to a Slack channel when secrets change, or notify your deploy pipeline so services restart with fresh values. Messages contain
          metadata only: KeyVault can't send secret names or values because it can't read them. JSON payloads are signed with HMAC-SHA256.
        </p>
        <Button variant="primary" onClick={() => setCreating(true)}><Icon name="plus" /> Add webhook</Button>
      </div>

      <div className="panel">
        {q.isLoading ? <Spinner /> : q.data?.webhooks.length ? (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Endpoint</th><th>Scope</th><th>Last delivery</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {q.data.webhooks.map((w) => (
                  <tr key={w.id}>
                    <td style={{ maxWidth: 360 }}>
                      <div className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
                        {w.format === 'slack' && <span className="badge">Slack</span>}
                        <span className="code small" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{displayUrl(w)}</span>
                      </div>
                      <div className="xs faint">{w.events.join(', ')}</div>
                    </td>
                    <td className="small">{envName(w.environmentId)}</td>
                    <td className="small">
                      {!w.enabled ? <span className="badge">Disabled</span>
                        : w.lastStatus === 'SUCCEEDED' ? <span className="badge ok">Delivered</span>
                        : w.lastStatus === 'FAILED' || w.consecutiveFailures > 0 ? <span className="badge danger">Failing ({w.consecutiveFailures})</span>
                        : w.lastStatus === 'PENDING' ? <span className="badge brass">Retrying</span> : <span className="faint">never</span>}
                      {w.lastDeliveryAt && <div className="xs faint" style={{ marginTop: 2 }}>{timeAgo(w.lastDeliveryAt)}</div>}
                    </td>
                    <td className="actions">
                      <Button size="sm" busy={ping.isPending && ping.variables?.id === w.id} onClick={() => ping.mutate(w)}>Send test</Button>
                      <Button size="sm" variant="ghost" onClick={() => setInspect(w)}>Deliveries</Button>
                      <Button size="sm" variant="ghost" onClick={() => toggle.mutate(w)}>{w.enabled ? 'Disable' : 'Enable'}</Button>
                      <Button size="icon" variant="ghost" aria-label="Delete webhook" onClick={() => remove.mutate(w.id)}><Icon name="trash" /></Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty">
            <h3>No webhooks yet</h3>
            <p>Connect a Slack channel so your team sees every change and review request, or point one at your CI (GitHub Actions repository_dispatch, a Vercel deploy hook, or your own endpoint) to redeploy whenever a secret changes.</p>
            <Button variant="primary" onClick={() => { pickFormat('slack'); setCreating(true); }}>Connect Slack</Button>
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-head"><h3>Verify signatures</h3><CopyButton value={VERIFY_SNIPPET} label="Copy" /></div>
        <div className="panel-body"><pre className="codeblock" style={{ margin: 0 }}>{VERIFY_SNIPPET}</pre></div>
      </div>

      <Modal open={creating} onClose={() => setCreating(false)} title="Add webhook" description="Must be a public https:// endpoint. Private and internal addresses are rejected."
        footer={<><Button onClick={() => setCreating(false)}>Cancel</Button><Button variant="primary" busy={create.isPending} disabled={!url.trim() || events.size === 0} onClick={() => create.mutate()}>{format === 'slack' ? 'Connect Slack' : 'Add webhook'}</Button></>}>
        <div className="field">
          <span className="label">Send to</span>
          <div className="env-chips">
            <button type="button" className={`chip ${format === 'slack' ? 'on' : ''}`} aria-pressed={format === 'slack'} onClick={() => pickFormat('slack')}>Slack channel</button>
            <button type="button" className={`chip ${format === 'json' ? 'on' : ''}`} aria-pressed={format === 'json'} onClick={() => pickFormat('json')}>Custom endpoint (signed JSON)</button>
          </div>
        </div>
        <Field label={format === 'slack' ? 'Slack webhook URL' : 'Endpoint URL'} value={url} onChange={(e) => onUrl(e.target.value)}
          placeholder={format === 'slack' ? 'https://hooks.slack.com/services/T…/B…/…' : 'https://api.example.com/hooks/keyvault'} autoFocus code
          hint={format === 'slack' ? (
            <>
              In Slack: <a href="https://api.slack.com/apps?new_app=1" target="_blank" rel="noreferrer">create an app</a> → Incoming Webhooks → turn
              on → Add New Webhook → pick a channel, then paste the URL here. Mattermost and other Slack-compatible URLs work too.
              {slackUrlLooksWrong && <><br /><span style={{ color: 'var(--warning)' }}>This isn't a hooks.slack.com URL. That's fine for Slack-compatible tools; otherwise double-check it.</span></>}
            </>
          ) : undefined} />
        <div className="field">
          <label htmlFor="wh-env">Environment</label>
          <select id="wh-env" className="select" value={envId} onChange={(e) => setEnvId(e.target.value)}>
            <option value="">All environments</option>
            {project.environments.map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
          </select>
        </div>
        <div className="field">
          <span className="label">Events</span>
          <div className="env-chips">
            {(q.data?.events ?? []).map((ev) => (
              <button key={ev} type="button" className={`chip ${events.has(ev) ? 'on' : ''}`} aria-pressed={events.has(ev)}
                onClick={() => setEvents((s) => { const n = new Set(s); if (n.has(ev)) n.delete(ev); else n.add(ev); return n; })}>{ev}</button>
            ))}
          </div>
          {events.has('tripwire.triggered') && <span className="hint">Everyone who can read this channel or endpoint will learn that the project has tripwires. Use one that only admins can see.</span>}
        </div>
      </Modal>

      <Modal open={!!secret} onClose={() => setSecret(null)} title="Save the signing secret" description="Use it to verify the X-KeyVault-Signature header. It is shown only once."
        footer={<Button variant="primary" onClick={() => setSecret(null)}>I've stored it</Button>}>
        <div className="reveal-box">{secret}</div>
        <CopyButton value={secret ?? ''} label="Copy secret" secret />
      </Modal>

      {inspect && <Deliveries webhook={inspect} onClose={() => setInspect(null)} />}
    </div>
  );
}

function Deliveries({ webhook, onClose }: { webhook: WebhookView; onClose: () => void }) {
  const { project } = useProject();
  const toast = useToast();
  const q = useQuery({ queryKey: ['deliveries', webhook.id], queryFn: () => api.webhooks.deliveries(project.id, webhook.id), refetchInterval: 3000 });
  const redeliver = useMutation({
    mutationFn: (id: string) => api.webhooks.redeliver(project.id, id),
    onSuccess: () => { toast('Queued for redelivery'); void q.refetch(); },
  });
  return (
    <Modal open onClose={onClose} wide title="Recent deliveries" description={displayUrl(webhook)}>
      {q.isLoading ? <Spinner /> : q.data?.length ? (
        <div className="panel table-wrap">
          <table className="table">
            <thead><tr><th>Event</th><th>Status</th><th>Attempts</th><th>When</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>{q.data.map((d) => (
              <tr key={d.id}>
                <td className="code small">{d.event}</td>
                <td>
                  <span className={`badge ${d.status === 'SUCCEEDED' ? 'ok' : d.status === 'FAILED' ? 'danger' : 'brass'}`}>{d.status.toLowerCase()}{d.responseCode ? ` · ${d.responseCode}` : ''}</span>
                  {d.lastError && d.status !== 'SUCCEEDED' && <div className="xs faint" style={{ marginTop: 2, maxWidth: 260 }}>{d.lastError}</div>}
                  {d.status === 'PENDING' && d.attempts > 0 && <div className="xs faint">next try {timeAgo(d.nextAttemptAt)}</div>}
                </td>
                <td className="small">{d.attempts}</td>
                <td className="small muted">{timeAgo(d.createdAt)}</td>
                <td className="actions">{d.status !== 'SUCCEEDED' && <Button size="sm" onClick={() => redeliver.mutate(d.id)}>Retry now</Button>}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : <p className="muted small">No deliveries yet. Use "Send test".</p>}
    </Modal>
  );
}
