import {
  b64,
  createOfflinePhrase,
  decryptSecret,
  encryptSecret,
  generateEnvironmentKey,
  newId,
  wipe,
} from '@keyvault/crypto';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Identicon } from '../components/Identicon';
import { KeyChanged, VerifyIdentity, fp } from '../components/KeyTrust';
import { Button, CopyButton, Field, Icon, Modal, errorMessage, useToast } from '../components/ui';
import { api, atLeast, ROLE_RANK, type EnvironmentView, type MemberView, type Role, type UserLookup } from '../lib/api';
import { useVault } from '../lib/vault';
import { useProject } from './Project';

const ROLES: { role: Role; blurb: string }[] = [
  { role: 'VIEWER', blurb: 'Read secrets in granted environments' },
  { role: 'DEVELOPER', blurb: 'Read and change secrets, create access tokens' },
  { role: 'ADMIN', blurb: 'Manage members, environments and key rotation' },
  { role: 'OWNER', blurb: 'Everything, including deleting the project' },
];

// ================================================================ members

export function Members() {
  const { project, refetch } = useProject();
  const vault = useVault();
  const toast = useToast();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<MemberView | null>(null);
  const [verifying, setVerifying] = useState<{ m: MemberView; env: EnvironmentView } | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const me = vault.bundle!.user.id;
  const isAdmin = atLeast(project.role, 'ADMIN');

  const grant = useMutation({
    mutationFn: async ({ m, env, on }: { m: MemberView; env: EnvironmentView; on: boolean }) => {
      if (!on) return api.projects.revokeGrant(project.id, env.id, m.userId);
      if (vault.keyStatus(m) !== 'verified') await vault.verifyKeys([m]); // only reached after the user confirmed it below
      const key = vault.envKey(project.id, env);
      return api.projects.setGrant(project.id, env.id, m.userId,
        vault.sealEnvKey(key, m.publicKey, project.id, env.id, env.keyVersion), env.keyVersion);
    },
    onSuccess: (_, v) => { toast(v.on ? `Granted ${v.env.name} to ${v.m.displayName}` : `Revoked ${v.env.name}. Rotate its key to finish.`); setVerifying(null); refetch(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const role = useMutation({
    mutationFn: ({ m, r }: { m: MemberView; r: Role }) => api.projects.changeRole(project.id, m.userId, r),
    onSuccess: () => { toast('Role updated'); refetch(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const remove = useMutation({
    mutationFn: (m: MemberView) => api.projects.removeMember(project.id, m.userId),
    onSuccess: (_, m) => {
      setRemoving(null);
      qc.invalidateQueries({ queryKey: ['projects'] });
      if (m.userId === me) { toast(`You left ${project.name}`); navigate('/app'); } else { toast(`Removed ${m.displayName}`); refetch(); }
    },
    onError: (e) => toast(errorMessage(e), 'error'),
  });

  const canManage = (m: MemberView) => isAdmin && (project.role === 'OWNER' || ROLE_RANK[m.role] < ROLE_RANK[project.role]);

  return (
    <div className="stack" style={{ '--gap': '16px' } as React.CSSProperties}>
      <div className="row spread wrap">
        <p className="muted small" style={{ maxWidth: '64ch' }}>
          Roles decide what the server lets each person do. Environment chips decide what they can decrypt: a filled chip means
          that environment's key is sealed to their identity.
        </p>
        {isAdmin && <Button variant="primary" onClick={() => setAdding(true)}><Icon name="plus" /> Add member</Button>}
      </div>
      <div className="panel">
        {project.members.map((m) => (
          <div className="member" key={m.userId}>
            <Identicon publicKey={m.publicKey} size={36} title={`Seal of ${m.email}`} />
            <div style={{ minWidth: 0 }} className="stack" >
              <div>
                <div className="row" style={{ '--gap': '8px' } as React.CSSProperties}>
                  <b>{m.displayName}</b>{m.userId === me && <span className="badge">you</span>}
                  {m.userId !== me && vault.keyStatus(m) === 'verified' && <span className="badge ok" title="You confirmed this person's fingerprint">Verified</span>}
                  {m.userId !== me && vault.keyStatus(m) === 'changed' && <span className="badge danger" title="This key is different from the one you verified">Key changed</span>}
                </div>
                <div className="small muted">{m.email}</div>
                <div className="fingerprint" title="Public key fingerprint">{fp(m.publicKey)}</div>
              </div>
              <div className="env-chips" role="group" aria-label={`Environment access for ${m.email}`}>
                {project.environments.map((env) => {
                  const on = m.environmentIds.includes(env.id);
                  const can = canManage(m) && !!env.wrappedKey && m.userId !== me;
                  return (
                    <button key={env.id} type="button" className={`chip ${on ? 'on' : ''}`} disabled={!can || grant.isPending} aria-pressed={on}
                      title={can ? (on ? `Revoke ${env.name}` : `Grant ${env.name}`) : on ? 'Has access' : 'No access'}
                      onClick={() => { if (on || vault.keyStatus(m) === 'verified') grant.mutate({ m, env, on: !on }); else { setConfirmed(false); setVerifying({ m, env }); } }}>
                      {on ? <Icon name="key" size={12} /> : <Icon name="lock" size={12} />} {env.name}
                    </button>
                  );
                })}
              </div>
            </div>
            <div className="row">
              {canManage(m) && m.userId !== me ? (
                <select className="select" style={{ minHeight: 32, width: 'auto' }} value={m.role} aria-label={`Role for ${m.email}`}
                  onChange={(e) => role.mutate({ m, r: e.target.value as Role })}>
                  {ROLES.filter((r) => project.role === 'OWNER' || ROLE_RANK[r.role] <= ROLE_RANK[project.role]).map((r) => <option key={r.role} value={r.role}>{r.role.toLowerCase()}</option>)}
                </select>
              ) : <span className="badge">{m.role.toLowerCase()}</span>}
              {(canManage(m) || m.userId === me) && (
                <Button size="sm" variant="danger" onClick={() => setRemoving(m)}>{m.userId === me ? 'Leave' : 'Remove'}</Button>
              )}
            </div>
          </div>
        ))}
      </div>
      <AddMember open={adding} onClose={() => setAdding(false)} />
      <Modal open={!!verifying} onClose={() => setVerifying(null)} title={`Grant ${verifying?.env.name} to ${verifying?.m.displayName}`}
        footer={<><Button onClick={() => setVerifying(null)}>Cancel</Button><Button variant="primary" busy={grant.isPending} disabled={!confirmed || (!!verifying && vault.keyStatus(verifying.m) === 'changed')} onClick={() => verifying && grant.mutate({ ...verifying, on: true })}>Verify and grant</Button></>}>
        {verifying && (vault.keyStatus(verifying.m) === 'changed' ? <KeyChanged name={verifying.m.displayName} />
          : <VerifyIdentity name={verifying.m.displayName} detail={verifying.m.email} publicKey={verifying.m.publicKey} checked={confirmed} onChange={setConfirmed} />)}
      </Modal>
      <Modal open={!!removing} onClose={() => setRemoving(null)} title={removing?.userId === me ? `Leave ${project.name}?` : `Remove ${removing?.displayName}?`}
        description={removing?.userId === me ? 'You lose access immediately. Someone will need to add you back.' : 'Their sealed keys are deleted. Environments they could read are flagged for key rotation, because they may have kept a copy.'}
        footer={<><Button onClick={() => setRemoving(null)}>Cancel</Button><Button variant="danger" className="solid" busy={remove.isPending} onClick={() => removing && remove.mutate(removing)}>{removing?.userId === me ? 'Leave project' : 'Remove member'}</Button></>}>
        <span />
      </Modal>
    </div>
  );
}

function AddMember({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { project, refetch } = useProject();
  const vault = useVault();
  const toast = useToast();
  const [email, setEmail] = useState('');
  const [found, setFound] = useState<UserLookup | null>(null);
  const [verified, setVerified] = useState(false);
  const [role, setRole] = useState<Role>('DEVELOPER');
  const [envs, setEnvs] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | null>(null);
  const grantable = project.environments.filter((e) => e.wrappedKey);

  const status = found && vault.keyStatus({ userId: found.id, publicKey: found.publicKey });

  const reset = () => { setEmail(''); setFound(null); setVerified(false); setEnvs(new Set()); setError(null); setRole('DEVELOPER'); };
  const close = () => { reset(); onClose(); };

  const lookup = useMutation({
    mutationFn: () => api.users.lookup(email),
    onSuccess: (u) => { setFound(u); setVerified(vault.keyStatus({ userId: u.id, publicKey: u.publicKey }) === 'verified'); setError(null); setEnvs(new Set(grantable.filter((e) => e.slug !== 'production').map((e) => e.id))); },
    onError: (e) => setError(errorMessage(e)),
  });
  const add = useMutation({
    mutationFn: async () => {
      await vault.verifyKeys([{ userId: found!.id, publicKey: found!.publicKey }]);
      return api.projects.addMember(project.id, {
        userId: found!.id, role,
        grants: grantable.filter((e) => envs.has(e.id)).map((env) => ({
          environmentId: env.id,
          wrappedKey: vault.sealEnvKey(vault.envKey(project.id, env), found!.publicKey, project.id, env.id, env.keyVersion),
        })),
      });
    },
    onSuccess: () => { toast(`Added ${found!.displayName}`); refetch(); close(); },
    onError: (e) => setError(errorMessage(e)),
  });

  return (
    <Modal open={open} onClose={close} wide title="Add a member"
      description="They need a KeyVault account first. Environment keys are sealed to their public key in your browser."
      footer={found ? <><Button onClick={() => setFound(null)}>Back</Button><Button variant="primary" busy={add.isPending} disabled={!verified || status === 'changed'} onClick={() => add.mutate()}>Add {found.displayName}</Button></> : <><Button onClick={close}>Cancel</Button><Button variant="primary" busy={lookup.isPending} disabled={!email} onClick={() => lookup.mutate()}>Find account</Button></>}>
      {!found ? (
        <form onSubmit={(e) => { e.preventDefault(); lookup.mutate(); }}>
          <Field label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoFocus placeholder="teammate@company.com" />
        </form>
      ) : (
        <>
          {status === 'changed' ? <KeyChanged name={found.displayName} />
            : <VerifyIdentity name={found.displayName} detail={found.email} publicKey={found.publicKey} checked={verified} onChange={setVerified} />}
          <div className="field">
            <label htmlFor="role">Role</label>
            <select id="role" className="select" value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {ROLES.filter((r) => project.role === 'OWNER' || ROLE_RANK[r.role] <= ROLE_RANK[project.role]).map((r) => <option key={r.role} value={r.role}>{r.role.toLowerCase()}: {r.blurb}</option>)}
            </select>
          </div>
          <div className="field">
            <span className="label">Environments they can decrypt</span>
            <div className="env-chips">
              {grantable.map((e) => (
                <button key={e.id} type="button" className={`chip ${envs.has(e.id) ? 'on' : ''}`} aria-pressed={envs.has(e.id)}
                  onClick={() => setEnvs((s) => { const n = new Set(s); if (n.has(e.id)) n.delete(e.id); else n.add(e.id); return n; })}>
                  <Icon name={envs.has(e.id) ? 'key' : 'lock'} size={12} /> {e.name}
                </button>
              ))}
            </div>
            {grantable.some((e) => envs.has(e.id) && vault.requiresPhrase(e)) && (
              <p className="small muted">They will also be asked for this project's offline phrase. Tell them in person or on a call: <code style={{ overflowWrap: 'anywhere' }}>{vault.offlinePhrase(project.id)}</code></p>
            )}
          </div>
        </>
      )}
      {error && <div className="notice danger" role="alert">{error}</div>}
    </Modal>
  );
}

// ============================================================ environments

export function Environments() {
  const { project, refetch } = useProject();
  const vault = useVault();
  const toast = useToast();
  const qc = useQueryClient();
  const isAdmin = atLeast(project.role, 'ADMIN');
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [rotating, setRotating] = useState<EnvironmentView | null>(null);
  const [deleting, setDeleting] = useState<EnvironmentView | null>(null);
  const [renaming, setRenaming] = useState<EnvironmentView | null>(null);
  const [newName, setNewName] = useState('');

  const add = useMutation({
    mutationFn: async () => {
      const id = newId();
      const key = generateEnvironmentKey();
      const phrase = vault.offlinePhrase(project.id) ?? undefined; // a project that uses one uses it for every new environment
      if (phrase) await vault.saveOfflinePhrase(project.id, phrase, { [id]: 1 });
      const wrappedKey = vault.sealEnvKey(key, b64.encode(vault.account!.identity.publicKey), project.id, id, 1, phrase);
      wipe(key);
      const slug = name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'env';
      return api.projects.createEnvironment(project.id, { id, name: name.trim(), slug, grants: [{ userId: vault.bundle!.user.id, wrappedKey }] });
    },
    onSuccess: () => { toast(`Created ${name}`); setName(''); setAdding(false); refetch(); qc.invalidateQueries({ queryKey: ['projects'] }); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const remove = useMutation({
    mutationFn: (env: EnvironmentView) => api.projects.deleteEnvironment(project.id, env.id),
    onSuccess: () => { toast('Environment deleted'); setDeleting(null); refetch(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const protect = useMutation({
    mutationFn: ({ env, enabled }: { env: EnvironmentView; enabled: boolean }) => api.projects.setProtection(project.id, env.id, enabled),
    onSuccess: (_, v) => { toast(v.enabled ? `${v.env.name} now requires review` : `${v.env.name} accepts direct changes`); refetch(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const rename = useMutation({
    mutationFn: () => api.projects.renameEnvironment(project.id, renaming!.id, newName.trim()),
    onSuccess: () => { toast('Renamed'); setRenaming(null); refetch(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });

  return (
    <div className="stack" style={{ '--gap': '16px' } as React.CSSProperties}>
      <div className="row spread wrap">
        <p className="muted small" style={{ maxWidth: '64ch' }}>Every environment has its own 256-bit key. Rotating it re-encrypts every secret and its history in your browser, then re-seals the new key for the people who should keep access.</p>
        {isAdmin && <Button variant="primary" onClick={() => setAdding(true)}><Icon name="plus" /> New environment</Button>}
      </div>
      <div className="panel table-wrap">
        <table className="table">
          <thead><tr><th>Environment</th><th>Secrets</th><th>Tokens</th><th>Key</th><th>Changes</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {project.environments.map((e) => (
              <tr key={e.id}>
                <td><b>{e.name}</b> <span className="faint xs code">{e.slug}</span></td>
                <td>{e.secretCount}</td>
                <td>{e.tokenCount}</td>
                <td>
                  <div className="row" style={{ '--gap': '6px' } as React.CSSProperties}>
                    <span className="badge">v{e.keyVersion}</span>
                    {vault.requiresPhrase(e) && <span className="badge accent" title="Opening this key also takes the project's offline phrase">Offline phrase</span>}
                    {e.rotationNeeded ? <span className="badge brass">Rotation recommended</span> : e.wrappedKey ? <span className="badge ok">You hold it</span> : <span className="badge">No access</span>}
                  </div>
                </td>
                <td>
                  {isAdmin ? (
                    <label className="check" title="Require an admin's approval for changes by developers">
                      <input type="checkbox" checked={e.protected} disabled={protect.isPending} onChange={(ev) => protect.mutate({ env: e, enabled: ev.target.checked })} />
                      <span>{e.protected ? 'Require review' : 'Direct'}</span>
                    </label>
                  ) : e.protected ? <span className="badge accent">Review required</span> : <span className="faint small">Direct</span>}
                </td>
                <td className="actions">
                  {isAdmin && e.wrappedKey && <Button size="sm" variant={e.rotationNeeded ? 'brass' : 'default'} onClick={() => setRotating(e)}><Icon name="rotate" /> Rotate key</Button>}
                  {isAdmin && <Button size="icon" variant="ghost" aria-label={`Rename ${e.name}`} onClick={() => { setRenaming(e); setNewName(e.name); }}><Icon name="edit" /></Button>}
                  {isAdmin && project.environments.length > 1 && <Button size="icon" variant="ghost" aria-label={`Delete ${e.name}`} onClick={() => setDeleting(e)}><Icon name="trash" /></Button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Modal open={adding} onClose={() => setAdding(false)} title="New environment" description="A new key is generated and sealed to you. Grant teammates access from Members."
        footer={<><Button onClick={() => setAdding(false)}>Cancel</Button><Button variant="primary" busy={add.isPending} disabled={!name.trim()} onClick={() => add.mutate()}>Create environment</Button></>}>
        <Field label="Name" value={name} onChange={(e) => setName(e.target.value)} maxLength={40} placeholder="Preview" autoFocus />
      </Modal>
      <Modal open={!!renaming} onClose={() => setRenaming(null)} title={`Rename ${renaming?.name}`}
        footer={<><Button onClick={() => setRenaming(null)}>Cancel</Button><Button variant="primary" busy={rename.isPending} disabled={!newName.trim()} onClick={() => rename.mutate()}>Rename</Button></>}>
        <Field label="Name" value={newName} onChange={(e) => setNewName(e.target.value)} maxLength={40} autoFocus />
      </Modal>
      <Modal open={!!deleting} onClose={() => setDeleting(null)} title={`Delete ${deleting?.name}?`}
        description={`All ${deleting?.secretCount ?? 0} secrets, their history and ${deleting?.tokenCount ?? 0} access tokens are deleted. This cannot be undone.`}
        footer={<><Button onClick={() => setDeleting(null)}>Cancel</Button><Button variant="danger" className="solid" busy={remove.isPending} onClick={() => deleting && remove.mutate(deleting)}>Delete environment</Button></>}>
        <span />
      </Modal>
      {rotating && <RotateKey env={rotating} onClose={() => setRotating(null)} />}
    </div>
  );
}

/** Accounts that have not signed in since v3 still have a bare 32-byte X25519 key. */
const isClassicKey = (publicKey: string) => publicKey.length === 43;

function RotateKey({ env, onClose }: { env: EnvironmentView; onClose: () => void }) {
  const { project, refetch } = useProject();
  const vault = useVault();
  const toast = useToast();
  const qc = useQueryClient();
  const holders = project.members.filter((m) => m.environmentIds.includes(env.id));
  const me = vault.bundle!.user.id;
  const changed = (m: MemberView) => m.userId !== me && vault.keyStatus(m) === 'changed';
  const [keep, setKeep] = useState<Set<string>>(new Set(holders.filter((m) => !changed(m)).map((m) => m.userId)));
  const [confirmed, setConfirmed] = useState<Set<string>>(new Set());
  const kept = project.members.filter((m) => keep.has(m.userId));
  const required = vault.requiresPhrase(env);
  const [usePhrase, setUsePhrase] = useState(required || !!vault.offlinePhrase(project.id));
  const [newPhrase] = useState(createOfflinePhrase);
  const [stored, setStored] = useState(false);
  const known = vault.offlinePhrase(project.id);
  const phrase = usePhrase ? known ?? newPhrase : undefined;
  const classic = usePhrase ? kept.filter((m) => m.userId !== me && isClassicKey(m.publicKey)) : [];
  const unverified = kept.filter((m) => m.userId !== me && vault.keyStatus(m) !== 'verified');

  const rotate = useMutation({
    mutationFn: async () => {
      const ref = { projectId: project.id, environmentId: env.id };
      if (unverified.length) await vault.verifyKeys(unverified); // the button is disabled until each one is confirmed
      const identity = vault.account!.identity;
      const oldKey = vault.envKey(project.id, env);
      const snap = await api.secrets.rotationSnapshot(env.id);
      const newKey = generateEnvironmentKey();
      try {
        const secrets = vault.openSecrets(project.id, env, snap.secrets).map(({ view: s, plain }) => {
          // Re-encrypting would make a rolled-back or damaged secret look authentic, so stop instead.
          if (!plain) throw new Error('A secret failed its integrity check. Open the Secrets tab to see why, then rotate.');
          const cur = encryptSecret(newKey, ref, s.id, plain, s.version);
          return {
            id: s.id, ...cur,
            versions: (snap.versions[s.id] ?? []).map((v) => {
              const p = decryptSecret(oldKey, ref, s.id, v);
              return { version: v.version, ...encryptSecret(newKey, ref, s.id, p, v.version) };
            }),
          };
        });
        // Before the server switches keys: if anything fails now, nobody is locked out.
        if (phrase) await vault.saveOfflinePhrase(project.id, phrase, { [env.id]: snap.keyVersion + 1 });
        const grants = kept.map((m) => ({
          userId: m.userId,
          wrappedKey: vault.sealEnvKey(newKey, m.userId === me ? b64.encode(identity.publicKey) : m.publicKey, project.id, env.id, snap.keyVersion + 1, phrase),
        }));
        return await api.secrets.rotate(env.id, { expectedKeyVersion: snap.keyVersion, grants, secrets });
      } finally {
        wipe(newKey);
      }
    },
    onSuccess: (r) => {
      toast(`Rotated to key v${r.newKeyVersion}: ${r.secretsReencrypted} ${r.secretsReencrypted === 1 ? 'secret' : 'secrets'} re-encrypted, ${r.tokensRevoked} ${r.tokensRevoked === 1 ? 'token' : 'tokens'} revoked`);
      qc.invalidateQueries({ queryKey: ['secrets', env.id] });
      qc.invalidateQueries({ queryKey: ['projects'] });
      refetch();
      onClose();
    },
    onError: (e) => toast(errorMessage(e), 'error'),
  });

  return (
    <Modal open onClose={onClose} wide title={`Rotate the ${env.name} key`}
      description="Your browser decrypts every secret and every past version, encrypts them under a fresh key, and seals that key to the people you keep below."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="brass" busy={rotate.isPending} disabled={unverified.some((m) => !confirmed.has(m.userId)) || classic.length > 0 || (usePhrase && !known && !stored)} onClick={() => rotate.mutate()}><Icon name="rotate" /> Rotate key</Button></>}>
      <div className="notice warn small">
        {env.tokenCount === 1 ? `The access token for ${env.name} stops working, because it holds the old key. Issue a new one afterwards.` : `All ${env.tokenCount} access tokens for ${env.name} stop working, because they hold the old key. Issue new ones afterwards.`}
        Rotation protects future changes; if someone may have copied secret values, change those values at their source too.
      </div>
      <div className="field">
        <span className="label">Who keeps access</span>
        <div className="stack" style={{ '--gap': '8px' } as React.CSSProperties}>
          {project.members.map((m) => (
            <label key={m.userId} className="check">
              <input type="checkbox" checked={keep.has(m.userId)} disabled={m.userId === me || changed(m)}
                onChange={(e) => setKeep((s) => { const n = new Set(s); if (e.target.checked) n.add(m.userId); else n.delete(m.userId); return n; })} />
              <span>{m.displayName} <span className="faint">({m.email}, {m.role.toLowerCase()})</span>{changed(m) && <> <span className="badge danger">Key changed, can't keep access</span></>}</span>
            </label>
          ))}
        </div>
      </div>
      <div className="field">
        <span className="label">Offline phrase</span>
        <label className="check">
          <input type="checkbox" checked={usePhrase} disabled={required} onChange={(e) => setUsePhrase(e.target.checked)} />
          <span>Also require a phrase that never passes through the server</span>
        </label>
        <p className="xs faint" style={{ maxWidth: '64ch' }}>
          The new key then can't be opened with public-key cryptography alone, so it stays safe even if all of it is broken one day.
          Everyone you keep enters the phrase once, on their first visit. {required && 'This environment already requires it, and that can\'t be undone.'}
        </p>
        {phrase && (
          <>
            <div className="row wrap" style={{ gap: 10 }}><code data-testid="offline-phrase" style={{ overflowWrap: 'anywhere' }}>{phrase}</code><CopyButton value={phrase} label="Copy phrase" /></div>
            <p className="xs faint">Tell people in person or on a call. Don't send it through KeyVault, and don't post it next to the project.</p>
            {!known && <label className="check"><input type="checkbox" checked={stored} onChange={(e) => setStored(e.target.checked)} /><span>I've stored this phrase somewhere safe.</span></label>}
          </>
        )}
        {classic.length > 0 && <div className="notice warn small">{classic.map((m) => m.displayName).join(', ')} must sign in with their password once before you can use a phrase with them. That upgrades their keys.</div>}
      </div>
      {unverified.length > 0 && (
        <div className="field">
          <span className="label">Verify before sharing the new key</span>
          <div className="stack" style={{ '--gap': '16px' } as React.CSSProperties}>
            {unverified.map((m) => (
              <VerifyIdentity key={m.userId} name={m.displayName} detail={m.email} publicKey={m.publicKey} checked={confirmed.has(m.userId)}
                onChange={(v) => setConfirmed((s) => { const n = new Set(s); if (v) n.add(m.userId); else n.delete(m.userId); return n; })} />
            ))}
          </div>
        </div>
      )}
    </Modal>
  );
}

