import { useEffect, useId, useState } from 'react';
import { Link } from 'react-router-dom';
import { Icon } from '../components/Icon';
import { LandingDemo } from '../components/LandingDemo';
import { Logo } from '../components/Logo';
import { Seal } from '../components/Seal';
import { api } from '../lib/api';
import { weave } from '../lib/guilloche';
import '../styles/landing.css';

const REPO = 'https://github.com/eduvanthrahul-afk/keyvault-secrets-manager';
const SECURITY = `${REPO}/blob/main/docs/SECURITY.md`;

const ROSETTE = [weave(400, 352, 40, 28, 8, 0.2, 840), weave(400, 262, 52, 18, 12, 0, 540), weave(400, 158, 54, 12, 12, 0.35, 480), weave(400, 66, 34, 8, 10, 0, 240)];

const PRIMITIVES = [
  ['Master password', 'Argon2id', '64 MiB, 3 passes, in your browser. The client refuses weaker settings from the server.'],
  ['Secrets', 'XChaCha20-Poly1305', 'Bound to the project, environment, secret, field and version they were written for.'],
  ['Sharing', 'X25519 and ML-KEM-768', 'Combined with X-Wing, a published recipe. Reading a recorded share means breaking both. You can add a phrase that you pass on in person.'],
  ['Unique names', 'HMAC-SHA256', 'The server can refuse a duplicate name without knowing the name.'],
  ['Audit log', 'SHA-256 chain', 'Editing or removing an entry breaks every entry after it.'],
  ['Passkeys', 'WebAuthn PRF', 'The unlock key is derived inside your device.'],
];

/** A strip of woven line work, as along the edge of a certificate. */
function Band() {
  const id = useId();
  const wave = (phase: number) => {
    let d = '';
    for (let x = 0; x <= 48; x += 2) d += `${x ? 'L' : 'M'}${x} ${(7 + 5.5 * Math.sin(((x / 48) * 2 + phase) * Math.PI)).toFixed(2)}`;
    return d;
  };
  return (
    <svg className="band" width="100%" height="14" aria-hidden="true">
      <defs><pattern id={id} width="48" height="14" patternUnits="userSpaceOnUse">{[0, 0.33, 0.67, 1, 1.33, 1.67].map((p) => <path key={p} d={wave(p)} />)}</pattern></defs>
      <rect width="100%" height="14" fill={`url(#${id})`} />
    </svg>
  );
}

// Three fixed digests, only to draw the guardians figure.
const GUARDIANS = [[4, 3, 2, 1, 2, 1, 0, 0, 181, 109], [8, 6, 5, 2, 1, 0, 0, 0, 214, 91], [1, 1, 3, 0, 3, 2, 0, 0, 87, 236]].map((b) => Uint8Array.from(b));

export function Landing() {
  const [signedIn, setSignedIn] = useState(false);
  useEffect(() => { void api.auth.session().then(() => setSignedIn(true), () => {}); }, []);
  const start = <Link className="btn primary lg" to={signedIn ? '/app' : '/register'}>{signedIn ? 'Open your vault' : 'Create a vault'}</Link>;

  return (
    <div className="landing">
      <header className="site-nav">
        <div className="inner">
          <Link to="/" className="brand" style={{ padding: 0 }}><Logo /> KeyVault</Link>
          <nav className="links" aria-label="Sections">
            <a href="#limits">What the server sees</a>
            <a href="#defences">Defences</a>
            <a href="#cli">Command line</a>
            <a href={REPO} rel="noreferrer">GitHub</a>
          </nav>
          <div className="right">
            {signedIn ? <Link className="btn primary" to="/app">Open your vault</Link> : (
              <>
                <Link className="btn ghost" to="/login">Sign in</Link>
                <Link className="btn primary" to="/register">Create a vault</Link>
              </>
            )}
          </div>
        </div>
      </header>

      <main>
        <section className="hero">
          <svg className="hero-rosette" viewBox="0 0 800 800" aria-hidden="true">
            <defs><linearGradient id="iris" x1="0" y1="0" x2="1" y2="1"><stop offset="0.12" className="iris-a" /><stop offset="0.5" className="iris-b" /><stop offset="0.88" className="iris-c" /></linearGradient></defs>
            {ROSETTE.map((d) => <path key={d.length} d={d} stroke="url(#iris)" />)}
          </svg>
          <div className="container">
            <div className="hero-copy">
              <h1>A secrets manager its own server can't read</h1>
              <p className="lede">
                KeyVault encrypts your team's API keys and environment variables before they leave the browser or the
                command line. The server stores and shares them without holding a key that opens them.
              </p>
              <div className="cta">{start}<a className="btn lg" href={SECURITY} rel="noreferrer">Read the security model</a></div>
            </div>
            <div className="note"><Band /><LandingDemo /><Band /></div>
          </div>
        </section>

        <section className="container block" id="limits">
          <h2>What the server can and can't see</h2>
          <div className="ledger">
            <div>
              <h3>It can't</h3>
              <ul>
                <li>Read secret names, values or notes</li>
                <li>Open an environment key, even with a full copy of the database</li>
                <li>Learn your master password, or reset it</li>
                <li>Move a secret between environments or relabel its version</li>
              </ul>
            </div>
            <div>
              <h3>It can</h3>
              <ul>
                <li>See project and environment names, member emails and roles</li>
                <li>See when secrets are read or changed, and roughly how long they are</li>
                <li>Delete data or refuse to answer</li>
                <li>Send you altered web code. Every browser app has this limit; the command line tool doesn't load code from the server</li>
              </ul>
            </div>
          </div>
          <p className="after">The <a href={SECURITY} rel="noreferrer">security document</a> covers the key hierarchy, the attacks we test against and the known limits.</p>
        </section>

        <section className="container block" id="defences">
          <h2>For the days things go wrong</h2>
          <div className="defences">
            <article>
              <h3>Someone finds a token</h3>
              <div>
                <p><b>Tripwires</b> are decoy access tokens. Leave one in an old CI config or a wiki page. Whoever uses it gets
                  believable fake secrets, and the project shows an alarm. A webhook can carry it to your chat.</p>
              </div>
              <pre className="terminal" aria-label="Example"><span className="p"># in a forgotten .env.backup</span>{'\n'}KEYVAULT_TOKEN=kvs_…</pre>
            </article>
            <article>
              <h3>A teammate is locked out</h3>
              <div>
                <p><b>Guardians</b> are teammates who can help you back in, for example any two of three. Each holds one sealed
                  share. One share alone reveals nothing, and the server can't open any of them.</p>
              </div>
              <div className="shares" role="img" aria-label="Three guardian seals, two of them enough to recover">
                {GUARDIANS.map((g, i) => <span key={i} className={i < 2 ? 'on' : ''}><Seal digest={g} size={64} /></span>)}
              </div>
            </article>
            <article>
              <h3>The server lies</h3>
              <div>
                <p><b>The lockfile</b> is a small file you commit to git. It remembers every secret's version, so the command line
                  tool stops when a server serves an old secret or leaves one out. It contains no names or values.</p>
              </div>
              <pre className="terminal" aria-label="Commands"><span className="p">$</span> kv lock{'\n'}<span className="p">$</span> git add keyvault.lock{'\n'}<span className="p">$</span> kv run --locked -- npm start</pre>
            </article>
            <article>
              <h3>A secret ends up in the code</h3>
              <div>
                <p><b>Leak scanning</b> searches your files for the exact values in your vault, not for text that looks like a key.
                  The comparison happens on your machine.</p>
              </div>
              <pre className="terminal" aria-label="Command"><span className="p">$</span> kv scan</pre>
            </article>
          </div>
        </section>

        <section className="container block" id="cli">
          <h2>In your pipeline without a .env file</h2>
          <div className="cli">
            <div>
              <p>Create an access token for one environment, store it as a CI secret, and put <code>kv run</code> in front of
                your command. Secrets are decrypted in memory and passed to that process only.</p>
              <p className="muted">Tokens are read-only and can expire. The server keeps a hash to recognise a token, and can't use it to decrypt.</p>
            </div>
            <div className="stack">
              <pre className="terminal" aria-label="Command"><span className="p">$</span> kv run -- npm start</pre>
              <pre className="terminal" aria-label="GitHub Actions step"><span className="p"># .github/workflows/deploy.yml</span>{'\n'}- run: kv run -- npm run migrate{'\n'}  env:{'\n'}    KEYVAULT_TOKEN: {'${{ secrets.KEYVAULT_TOKEN }}'}{'\n'}    KEYVAULT_URL: https://keyvault.example.com</pre>
            </div>
          </div>
        </section>

        <section className="container block">
          <h2>What it is built from</h2>
          <div className="table-wrap">
            <table className="table primitives">
              <thead><tr><th>For</th><th>Uses</th><th>How</th></tr></thead>
              <tbody>{PRIMITIVES.map(([a, b, c]) => <tr key={a}><td>{a}</td><td className="nowrap">{b}</td><td className="muted">{c}</td></tr>)}</tbody>
            </table>
          </div>
          <p className="after">The algorithms and X-Wing are published. The way KeyVault puts them together has not been independently audited.</p>
        </section>

        <section className="container closing">
          <div>
            <h2>Run it yourself</h2>
            <p>It runs as one container next to PostgreSQL. Try it free for a month. After that you need a <a href={`${REPO}/blob/main/COMMERCIAL.md`} rel="noreferrer">paid licence</a>.</p>
          </div>
          <div className="cta">{start}<a className="btn lg" href={REPO} rel="noreferrer"><Icon name="github" /> View source</a></div>
        </section>
      </main>

      <footer className="footer">
        <div className="inner">
          <span>KeyVault, free trial then paid licence</span>
          <span className="row" style={{ gap: 16 }}>
            <Link to="/login">Sign in</Link>
            <Link to="/recover">Recover an account</Link>
            <a href={SECURITY} rel="noreferrer">Security</a>
            <a href={REPO} rel="noreferrer">GitHub</a>
          </span>
        </div>
      </footer>
    </div>
  );
}
