import { useEffect, useMemo, useState } from 'react';
import type { Attack, DemoRecord, Outcome } from '../lib/demo';
import { Icon } from './Icon';
import { Seal } from './Seal';

type Demo = typeof import('../lib/demo');

const ATTACKS: { id: Attack; label: string; did: string; why: string }[] = [
  { id: 'flip', label: 'Flip one bit', did: 'One random bit of the stored value was changed.', why: 'The ciphertext carries an authentication tag. Any change breaks it, so nothing is decrypted at all.' },
  { id: 'move', label: 'Move it to staging', did: 'The same record was filed under staging, and we even gave staging the same key.', why: 'The project, environment and secret id are bound into the ciphertext. It only opens in the place it was written for.' },
  { id: 'relabel', label: 'Pass off the old value as new', did: 'Version 1 was handed back labelled as version 2.', why: 'The version is bound in too. An old value can only be sent with its old number, and your browser remembers it has seen a newer one.' },
  { id: 'none', label: 'Hand it back unchanged', did: 'The record was returned exactly as stored.', why: 'It opens here because this tab made the key. A server never receives it.' },
];

/** Marks the characters that differ from what was stored. */
function Changed({ text, from }: { text: string; from: string }) {
  if (text === from) return <>{text}</>;
  const parts: { t: string; hit: boolean }[] = [];
  for (let i = 0; i < text.length; i++) {
    const hit = text[i] !== from[i];
    const last = parts[parts.length - 1];
    if (last && last.hit === hit) last.t += text[i]; else parts.push({ t: text[i]!, hit });
  }
  return <>{parts.map((p, i) => (p.hit ? <mark key={i}>{p.t}</mark> : p.t))}</>;
}

function Stored({ record, original }: { record: DemoRecord; original: DemoRecord }) {
  const rows: [string, string, string][] = [
    ['environment', record.environment, original.environment],
    ['secret id', record.id, original.id],
    ['version', String(record.version), String(original.version)],
    ['name', record.nameCiphertext, original.nameCiphertext],
    ['value', record.valueCiphertext, original.valueCiphertext],
    ['name index', record.nameIndex, original.nameIndex],
  ];
  return (
    <dl className="demo-record">
      {rows.map(([k, now, was]) => (
        <div key={k}><dt>{k}</dt><dd data-field={k}><Changed text={now} from={was} /></dd></div>
      ))}
    </dl>
  );
}

export function LandingDemo() {
  const [demo, setDemo] = useState<Demo | null>(null);
  const [failed, setFailed] = useState(false);
  const [name, setName] = useState('PAYMENTS_API_KEY');
  const [value, setValue] = useState('type-a-secret-here');
  const [outcome, setOutcome] = useState<Outcome | null>(null);

  // Encryption code is only fetched once the page has painted.
  useEffect(() => {
    let live = true;
    const load = () => import('../lib/demo').then((d) => { if (live) setDemo(d); }, () => { if (live) setFailed(true); });
    const idle = window.requestIdleCallback ?? ((f: () => void) => window.setTimeout(f, 200));
    idle(() => void load());
    return () => { live = false; };
  }, []);

  const stored = useMemo(() => {
    if (!demo) return null;
    try { return { ok: demo.store(name, value) }; } catch (e) { return { error: (e as Error).message }; }
  }, [demo, name, value]);
  const edit = (set: (v: string) => void) => (e: { target: { value: string } }) => { set(e.target.value); setOutcome(null); };

  const current = stored?.ok?.current;
  const shown = outcome?.record ?? current;
  const attack = ATTACKS.find((a) => a.id === outcome?.attack);
  return (
    <section className="demo" aria-label="Try it: encrypt a secret in this tab">
      <div className="demo-grid">
        <div className="demo-side">
          <h2>You type a secret</h2>
          <div className="field">
            <label htmlFor="demo-name">Name</label>
            <input id="demo-name" className="input code" value={name} onChange={edit(setName)} maxLength={60} spellCheck={false} autoComplete="off" />
          </div>
          <div className="field">
            <label htmlFor="demo-value">Value</label>
            <input id="demo-value" className="input code" value={value} onChange={edit(setValue)} maxLength={120} spellCheck={false} autoComplete="off" />
          </div>
          <p className="demo-note">This runs the same encryption code as the app, in this tab. Nothing you type here is sent anywhere.</p>
        </div>

        <div className="demo-stored">
          <div className="demo-stored-text">
            <h2>{outcome && outcome.attack !== 'none' ? 'The server hands back' : 'The server stores'}</h2>
            {failed ? <p className="notice danger" role="alert">The encryption code couldn't be loaded. Check your connection and reload the page.</p>
              : stored?.error ? <p className="notice warn" role="alert">{stored.error}</p>
              : shown && current ? <Stored record={shown} original={current} />
              : <p className="demo-note" role="status">Making a key in this tab…</p>}
          </div>
          <div className={`demo-seal ${outcome?.error ? 'refused' : ''}`}>
            {demo && shown && <Seal digest={demo.digestOf(shown)} size={190} title="Seal drawn from the stored record" />}
            {outcome && <span className={`stamp ${outcome.error ? '' : 'ok'}`} aria-hidden="true">{outcome.error ? 'Refused' : 'Opened'}</span>}
          </div>
        </div>
      </div>

      <div className="demo-attack">
        <h2>Now be the server, and cheat</h2>
        <div className="demo-actions">
          {ATTACKS.map((a) => (
            <button key={a.id} type="button" className="btn" aria-pressed={outcome?.attack === a.id} disabled={!stored?.ok}
              onClick={() => setOutcome(demo!.attempt(a.id, stored!.ok!))}>{a.label}</button>
          ))}
        </div>
        <div className="demo-result" role="status" data-refused={outcome ? !!outcome.error : undefined}>
          {outcome && attack ? (
            <>
              <p>{attack.did}</p>
              {outcome.error
                ? <p className="demo-error"><Icon name="x" /> <code>{outcome.error}</code></p>
                : <p className="demo-ok"><Icon name="check" /> <code>{outcome.opened!.name}={outcome.opened!.value}</code></p>}
              <p className="muted">{attack.why}</p>
            </>
          ) : <p className="muted">Pick one. The changed record goes through the real decryption function, with the right key, and you see its real answer.</p>}
        </div>
        {demo && current && (
          <details className="demo-proof">
            <summary>Check it yourself</summary>
            <p>The key, the ids and the stored record. Decrypt it with your own XChaCha20-Poly1305 code, or with <code>decryptSecret</code> from <code>packages/crypto</code>.</p>
            <pre tabIndex={0}>{JSON.stringify(demo.proof(current), null, 2)}</pre>
          </details>
        )}
      </div>
    </section>
  );
}
