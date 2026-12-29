import { b64, fingerprint, grantSender, isUpgradeOf, offlineStrand, unwrapUnverifiedEnvKey, wipe } from '@keyvault/crypto';
import { useMutation } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { api, type EnvironmentView, type ProjectDetail } from '../lib/api';
import { forget } from '../lib/freshness';
import { useVault } from '../lib/vault';
import { Identicon } from './Identicon';
import { Button, Field, Icon, errorMessage, useToast } from './ui';

export const fp = (pk: string) => { try { return fingerprint(b64.decode(pk)); } catch { return 'invalid key'; } };

/** Someone's public key plus the "I checked it with them" box. */
export function VerifyIdentity({ name, detail, publicKey, checked, onChange }: { name: string; detail?: string; publicKey: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="stack" style={{ '--gap': '10px' } as React.CSSProperties}>
      <div className="row" style={{ gap: 16, alignItems: 'flex-start' }}>
        <Identicon publicKey={publicKey} size={56} title={`Identicon of ${name}`} />
        <div className="stack" style={{ '--gap': '6px' } as React.CSSProperties}>
          <b>{name}</b>
          {detail && <span className="small muted">{detail}</span>}
          <span className="fingerprint">{fp(publicKey)}</span>
          <p className="xs faint" style={{ maxWidth: '48ch' }}>Ask {name} to open Account &amp; security and read you their fingerprint, or compare identicons on a call. A match proves the server didn't swap in its own key.</p>
        </div>
      </div>
      <label className="check"><input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} /><span>I've confirmed this fingerprint with {name} through another channel.</span></label>
    </div>
  );
}

export function KeyChanged({ name }: { name: string }) {
  return (
    <div className="notice danger" role="alert">
      <Icon name="alert" />
      <span>{name}'s key is different from the one you verified earlier. KeyVault keys never change, so the server may be impersonating them. Contact them another way.</span>
    </div>
  );
}

/** Shown instead of a project's pages until every environment key comes from a source the user trusts. */
export function KeyTrustGate({ project, pending, refetch }: { project: ProjectDetail; pending: EnvironmentView[]; refetch: () => void }) {
  const vault = useVault();
  const toast = useToast();
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const toggle = (id: string, on: boolean) => setChecked((s) => { const n = new Set(s); if (on) n.add(id); else n.delete(id); return n; });

  /** A grant made before its sender upgraded carries only the X25519 part of their key. */
  const senderOf = (key: string) => project.members.find((m) => m.publicKey === key || isUpgradeOf(key, m.publicKey));

  // One card per problem, or per person for keys that only need their sender confirmed.
  const groups = new Map<string, EnvironmentView[]>();
  for (const env of pending) {
    const trust = vault.keyTrust(project.id, env);
    const id = trust === 'unverified' ? grantSender(env.wrappedKey!)! : trust;
    groups.set(id, [...(groups.get(id) ?? []), env]);
  }

  // A project loaded before someone rotated in another tab also looks old, so reload once before believing it.
  const rechecked = useRef(false);
  useEffect(() => {
    if (groups.has('old') && !rechecked.current) { rechecked.current = true; refetch(); }
  });

  // Re-wrapping the key for ourselves records the confirmation in a form the server cannot forge.
  const reseal = async (envs: EnvironmentView[]) => {
    const identity = vault.account!.identity;
    for (const env of envs) {
      const ref = { projectId: project.id, environmentId: env.id };
      const version = env.grantKeyVersion!;
      const key = unwrapUnverifiedEnvKey(identity, env.wrappedKey!, ref, version);
      const mine = vault.sealEnvKey(key, b64.encode(identity.publicKey), project.id, env.id, version);
      wipe(key);
      await api.projects.resealOwnGrant(project.id, env.id, mine, version);
    }
  };
  const confirm = useMutation({
    mutationFn: async ({ sender, envs }: { sender: string | null; envs: EnvironmentView[] }) => {
      const member = sender ? senderOf(sender) : undefined;
      if (member) await vault.verifyKeys([member]);
      // Sent by a stranger, or by a member before their identity was upgraded: keep our own copy instead.
      if (member?.publicKey !== sender) await reseal(envs);
    },
    onSuccess: () => { toast('Key source confirmed'); refetch(); },
    onError: (e) => toast(errorMessage(e), 'error'),
  });
  const acceptRestore = (envs: EnvironmentView[]) => {
    envs.forEach((e) => forget(vault.bundle!.user.id, e.id));
    vault.recheck();
  };

  return (
    <div className="stack" style={{ '--gap': '16px' } as React.CSSProperties}>
      {[...groups].map(([id, envs]) => {
        const names = envs.map((e) => e.name).join(', ');
        if (id === 'old') {
          return (
            <Card key={id} title={`Older key received for ${names}`}
              text="This browser has already used a newer key here. Either the database was restored from a backup, or the server is replaying old data. Ask whoever runs the server before you continue.">
              <Button onClick={() => acceptRestore(envs)}>The database was restored, continue</Button>
            </Card>
          );
        }
        if (id === 'phrase') return <PhraseCard key={id} projectId={project.id} envs={envs} names={names} />;
        if (id === 'stripped') {
          return (
            <Card key={id} title={`The key for ${names} is missing its offline phrase`}
              text="This environment required the project's offline phrase before, and this key was made without it. That is what a compromised server or admin account would send. Check with your project admins in person before you do anything else." />
          );
        }
        if (id === 'broken') {
          return (
            <Card key={id} title={`The key for ${names} can't be opened`}
              text="It was not made for you, or it was altered. Ask a project admin to revoke your access to this environment and grant it again." />
          );
        }
        const button = <Button variant="primary" disabled={!checked.has(id)} busy={confirm.isPending} onClick={() => confirm.mutate({ sender: id === 'legacy' ? null : id, envs })}>Confirm and open</Button>;
        if (id === 'legacy') {
          return (
            <Card key={id} title={`Confirm your existing access to ${names}`}
              text="These keys were shared before KeyVault recorded who sent them. If you already used this project before the update, confirm once and you won't be asked again. If it is new to you, check with the person who added you first.">
              <label className="check"><input type="checkbox" checked={checked.has(id)} onChange={(e) => toggle(id, e.target.checked)} /><span>I used this project before, or I've checked with the person who added me.</span></label>
              {button}
            </Card>
          );
        }
        const member = senderOf(id);
        return (
          <Card key={id} title={`Confirm who shared ${names} with you`}
            text="Anything you save here is encrypted with a key this person sent you. Checking it is really them stops a compromised server from slipping in a key of its own.">
            {member && vault.keyStatus(member) === 'changed' ? <KeyChanged name={member.displayName} /> : (
              <>
                {!member && <div className="notice danger" role="alert"><Icon name="alert" /><span>The sender isn't a member of this project. It may be someone who has left, or a key planted by the server. Only continue if you can match this fingerprint to a person you know.</span></div>}
                <VerifyIdentity name={member?.displayName ?? 'the sender'} detail={member?.email} publicKey={member?.publicKey ?? id} checked={checked.has(id)} onChange={(v) => toggle(id, v)} />
                {button}
              </>
            )}
          </Card>
        );
      })}
    </div>
  );
}

/** Asked once per project. The phrase is tried locally and only its encrypted copy is stored. */
function PhraseCard({ projectId, envs, names }: { projectId: string; envs: EnvironmentView[]; names: string }) {
  const vault = useVault();
  const toast = useToast();
  const [phrase, setPhrase] = useState('');
  const [error, setError] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: async () => {
      const text = phrase.trim().toUpperCase();
      const strand = offlineStrand(text, projectId);
      try {
        for (const e of envs) wipe(unwrapUnverifiedEnvKey(vault.account!.identity, e.wrappedKey!, { projectId, environmentId: e.id }, e.grantKeyVersion!, strand));
      } catch { throw new Error('That phrase is for a different project, or it has been replaced'); } finally { wipe(strand); }
      await vault.saveOfflinePhrase(projectId, text, Object.fromEntries(envs.map((e) => [e.id, e.grantKeyVersion!])));
    },
    onSuccess: () => toast('Offline phrase accepted'),
    onError: (e) => setError(errorMessage(e)),
  });
  return (
    <Card title={`Enter the offline phrase to open ${names}`}
      text="This project adds a phrase that never passes through the server. Ask the person who added you to tell you in person or on a call. You only need it once.">
      <form className="stack" style={{ '--gap': '12px', width: '100%', maxWidth: 460 } as React.CSSProperties} onSubmit={(e) => { e.preventDefault(); setError(null); save.mutate(); }}>
        <Field label="Offline phrase" value={phrase} onChange={(e) => setPhrase(e.target.value)} placeholder="KVO-" autoComplete="off" spellCheck={false} error={error} />
        <div><Button variant="primary" type="submit" busy={save.isPending} disabled={!phrase.trim()}>Open {names}</Button></div>
      </form>
    </Card>
  );
}

function Card({ title, text, children }: { title: string; text: string; children?: React.ReactNode }) {
  return (
    <section className="panel stack" style={{ padding: 20, '--gap': '14px', alignItems: 'flex-start' } as React.CSSProperties} aria-label={title}>
      <h3>{title}</h3>
      <p className="small muted" style={{ maxWidth: '70ch' }}>{text}</p>
      {children}
    </section>
  );
}
