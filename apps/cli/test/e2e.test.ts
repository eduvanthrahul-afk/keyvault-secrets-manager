// Runs the bundled CLI as a separate process against a small HTTP server that holds real ciphertext and
// can be told to misbehave: replay old versions, leave secrets out, bring deleted ones or old keys back.
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createServiceToken, encrypt, context, encryptSecret, generateEnvironmentKey, newId, utf8 } from '@keyvault/crypto';
import { buildSync } from 'esbuild';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const API_KEY = 'zR7-qP2x/Lm9+Tä4';
const DB_URL = 'postgres://app:hG5!kd93Lq@db.internal/app';
const ref = { projectId: newId(), environmentId: newId() };
const ID = { api: newId(), db: newId(), mode: newId(), extra: newId() };

type Row = { id: string; version: number; nameCiphertext: string; valueCiphertext: string; commentCiphertext: null };
let envKey = generateEnvironmentKey();
let keyVersion = 1;
let access = createServiceToken(envKey, ref);
let rows: Row[] = [];
let requests = 0;
let server: Server;
let url = '';
let tmp = '';
let kvFile = '';
let dir = '';

const row = (id: string, name: string, value: string, version: number): Row =>
  ({ id, version, ...encryptSecret(envKey, ref, id, { name, value }, version), commentCiphertext: null });
const api = (version = 2, value = API_KEY) => row(ID.api, 'API_KEY', value, version);
const db = () => row(ID.db, 'DATABASE_URL', DB_URL, 1);
const mode = () => row(ID.mode, 'MODE', 'on', 1);

const cleanEnv = (): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: path.join(tmp, 'gitconfig') };
  for (const k of Object.keys(env)) if (/^(KEYVAULT_|GIT_(DIR|INDEX|WORK))/.test(k)) delete env[k];
  return env;
};

interface Result { code: number; stdout: string; stderr: string }

function start(args: string[], over: { cwd?: string; env?: NodeJS.ProcessEnv; token?: boolean } = {}): { proc: ChildProcess; result: Promise<Result> } {
  const env = { ...cleanEnv(), KEYVAULT_URL: url, ...(over.token === false ? {} : { KEYVAULT_TOKEN: access.token }), ...over.env };
  const proc = spawn(process.execPath, [kvFile, ...args], { cwd: over.cwd ?? dir, env });
  let stdout = '';
  let stderr = '';
  proc.stdout.setEncoding('utf8').on('data', (d) => (stdout += d));
  proc.stderr.setEncoding('utf8').on('data', (d) => (stderr += d));
  return { proc, result: new Promise((resolve) => proc.on('close', (code) => resolve({ code: code ?? -1, stdout, stderr }))) };
}
const kv = (args: string[], over?: Parameters<typeof start>[1]) => start(args, over).result;

// Asynchronous, because the hook of a commit needs the server in this process to answer.
function git(args: string[], cwd = dir, extra: NodeJS.ProcessEnv = {}): Promise<Result> {
  const proc = spawn('git', args, { cwd, env: { ...cleanEnv(), KEYVAULT_URL: url, KEYVAULT_TOKEN: access.token, ...extra } });
  let text = '';
  proc.stdout.on('data', (d) => (text += d));
  proc.stderr.on('data', (d) => (text += d));
  return new Promise((resolve) => proc.on('close', (code) => resolve({ code: code ?? -1, stdout: text, stderr: text })));
}
async function repo(): Promise<void> {
  expect((await git(['init', '-q', '-b', 'main'])).code).toBe(0);
}
const put = (file: string, text: string | Uint8Array) => {
  mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  writeFileSync(path.join(dir, file), text);
};

beforeAll(async () => {
  tmp = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'kv e2e ')));
  kvFile = path.join(tmp, 'kv.mjs');
  // Same flags as "npm run build".
  buildSync({ entryPoints: [path.resolve('src/main.ts')], bundle: true, platform: 'node', format: 'esm', target: 'node22', outfile: kvFile, banner: { js: '#!/usr/bin/env node' }, logLevel: 'error' });
  writeFileSync(path.join(tmp, 'gitconfig'), '[user]\n\tname = Test\n\temail = test@example.com\n[core]\n\tautocrlf = false\n');
  server = createServer((req, res) => {
    requests++;
    if (!req.headers.authorization?.startsWith(`KV-Service-Token ${access.tokenId}.`)) return void res.writeHead(401).end('{"detail":"no"}');
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ ...ref, environmentName: 'Production', environmentSlug: 'production', keyVersion, tokenId: access.tokenId, wrappedEnvKey: access.wrappedEnvKey, secrets: rows }));
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => {
  server?.close();
  rmSync(tmp, { recursive: true, force: true, maxRetries: 5 });
});
beforeEach(() => {
  dir = mkdtempSync(path.join(tmp, 'w-'));
  envKey = generateEnvironmentKey();
  keyVersion = 1;
  access = createServiceToken(envKey, ref);
  rows = [api(), db(), mode()];
  requests = 0;
});

const lockText = () => readFileSync(path.join(dir, 'keyvault.lock'), 'utf8');

describe('existing commands', () => {
  it('list, get, export, whoami, dry-run and errors behave as before', async () => {
    expect(await kv(['list'])).toEqual({ code: 0, stdout: 'API_KEY\nDATABASE_URL\nMODE\n', stderr: '' });
    expect((await kv(['get', 'API_KEY'])).stdout).toBe(API_KEY);
    expect(JSON.parse((await kv(['export', '-f', 'json'])).stdout)).toEqual({ API_KEY, DATABASE_URL: DB_URL, MODE: 'on' });
    expect((await kv(['whoami'])).stdout).toContain(`environment: Production (${ref.environmentId})\nsecrets:     3`);
    expect((await kv(['run', '--dry-run', '--', 'x', 'y'])).stdout).toContain('would inject 3 secret(s): API_KEY, DATABASE_URL, MODE\ncommand: x y\n');
    expect(await kv(['get', 'NOPE'])).toEqual({ code: 1, stdout: '', stderr: 'kv: NOPE is not set in Production\n' });
    expect(await kv(['--version'])).toMatchObject({ code: 0, stdout: '3.0.0\n' });
  });

  it('gives help and checks usage without a token or a request', async () => {
    const opts = { token: false };
    expect((await kv([], opts)).stdout).toContain('kv scan');
    for (const c of ['run', 'list', 'export', 'get', 'whoami', 'doctor', 'lock', 'verify', 'scan', 'hook']) {
      const a = await kv([c, '--help'], opts);
      expect(a.code).toBe(0);
      expect(a.stdout.startsWith(`kv ${c}`)).toBe(true);
    }
    expect(await kv(['bogus'], opts)).toMatchObject({ code: 1, stderr: 'kv: Unknown command "bogus". Run kv --help.\n' });
    expect(await kv(['run', '--nope'], opts)).toMatchObject({ code: 1, stderr: expect.stringMatching(/^kv: Unknown option '--nope'[^]*Run kv --help\.\n$/) });
    // A check that would silently not happen is an error.
    expect(await kv(['list', '--locked'], opts)).toMatchObject({ code: 1, stderr: expect.stringContaining('does not support --locked') });
    expect(await kv(['list'], opts)).toMatchObject({ code: 1, stderr: expect.stringContaining('No token') });
    expect(requests).toBe(0);
  });

  it('reports an unreachable server in one line', async () => {
    const r = await kv(['list'], { env: { KEYVAULT_URL: 'http://127.0.0.1:1' } });
    expect(r.code).toBe(1);
    expect(r.stderr).toMatch(/^kv: Could not reach http:\/\/127\.0\.0\.1:1: .*\n$/);
  });

  it('refuses two secrets with one name, even without a lockfile', async () => {
    rows = [api(), row(ID.extra, 'API_KEY', 'deleted long ago', 1)];
    expect(await kv(['get', 'API_KEY'])).toMatchObject({ code: 1, stdout: '', stderr: expect.stringContaining('sent API_KEY twice') });
  });
});

describe('a malicious server against keyvault.lock', () => {
  const attempt = async (...expected: string[]) => {
    // Every way of using the secrets has to fail before anything is printed or started.
    for (const args of [['get', 'API_KEY', '--locked'], ['export', '--locked'], ['run', '--locked', '--', process.execPath, '-e', 'console.log("started")'], ['scan', '--locked']]) {
      const r = await kv(args);
      expect(r, args.join(' ')).toMatchObject({ code: 1, stdout: '' });
      for (const e of expected) expect(r.stderr).toContain(e);
    }
    const v = await kv(['verify']);
    expect(v.code).toBe(2);
    for (const e of expected) expect(v.stdout).toContain(e);
  };

  it('is caught rolling back, omitting, editing and swapping', async () => {
    expect(await kv(['lock'])).toEqual({ code: 0, stdout: 'Production: locked 3 secret(s) in keyvault.lock\n', stderr: '' });
    const text = lockText();
    for (const s of ['API_KEY', API_KEY, 'postgres', 'MODE']) expect(text).not.toContain(s);
    expect(await kv(['verify'])).toMatchObject({ code: 0 });
    expect((await kv(['get', 'API_KEY', '--locked'])).stdout).toBe(API_KEY);

    rows = [api(1, 'the old key'), db(), mode()];
    await attempt('API_KEY is version 1, older than the locked version 2');
    rows = [api(), mode()];
    await attempt(`a locked secret is missing (id ${ID.db}, version 1)`);
    rows = [];
    await attempt(ID.api, ID.db, ID.mode);
    rows = [api(2, 'another version 2'), db(), mode()];
    await attempt('API_KEY is still version 2, but its contents differ');
    // An old-format ciphertext carries no version, so the server relabels it as the newest one.
    const legacy = (field: string, text: string) => encrypt(envKey, utf8(text), context('secret', ref.projectId, ref.environmentId, ID.api, field));
    rows = [{ id: ID.api, version: 99, nameCiphertext: legacy('name', 'API_KEY'), valueCiphertext: legacy('value', 'ancient'), commentCiphertext: null }, db(), mode()];
    await attempt('API_KEY claims version 99');

    // kv lock must not wave any of it through either.
    rows = [api(1, 'the old key'), mode()];
    for (const flag of [[], ['--accept-removed'], ['--accept-rotation']]) expect(await kv(['lock', ...flag])).toMatchObject({ code: 2, stdout: '' });
    expect(lockText()).toBe(text);
    expect((await kv(['lock', '--force'])).code).toBe(0);
  });

  it('allows newer versions and additions, --frozen does not', async () => {
    await kv(['lock']);
    rows = [api(3, 'a new key value'), db(), mode(), row(ID.extra, 'EXTRA', 'x', 1)];
    const r = await kv(['get', 'API_KEY', '--locked']);
    expect(r).toMatchObject({ code: 0, stdout: 'a new key value' });
    expect(r.stderr).toContain('API_KEY is newer: version 2 -> 3');
    expect(r.stderr).toContain('EXTRA was added (version 1)');
    expect(await kv(['get', 'API_KEY', '--frozen'])).toMatchObject({ code: 1, stdout: '' });
    expect(await kv(['verify'])).toMatchObject({ code: 0 });
    const v = await kv(['verify', '--frozen', '--json']);
    expect(v.code).toBe(2);
    expect(JSON.parse(v.stdout)).toMatchObject({ ok: false, problems: [], changes: [{ kind: 'newer' }, { kind: 'added' }] });
    expect(await kv(['lock'])).toMatchObject({ code: 0 });
    expect(await kv(['verify', '--frozen'])).toMatchObject({ code: 0 });
  });

  it('cannot bring a deleted secret back', async () => {
    await kv(['lock']);
    rows = [api(), db()];
    expect(await kv(['lock'])).toMatchObject({ code: 2, stderr: expect.stringContaining('--accept-removed') });
    expect(await kv(['lock', '--accept-removed'])).toMatchObject({ code: 0 });
    expect(await kv(['verify', '--frozen'])).toMatchObject({ code: 0 });
    rows = [api(), db(), mode()];
    await attempt('MODE was deleted earlier and is being served again');
  });

  it('needs explicit consent to lock again after a key rotation', async () => {
    await kv(['lock']);
    const before = { envKey, access, rows, text: lockText() };
    envKey = generateEnvironmentKey();
    access = createServiceToken(envKey, ref);
    keyVersion = 2;
    rows = [api(), db(), mode()];
    await attempt('the environment key was rotated after locking (locked version 1, now 2)', '--accept-rotation');
    expect(await kv(['lock'])).toMatchObject({ code: 2 });
    rows = [api(1, 'old'), db(), mode()]; // consent to a rotation is no consent to a rollback
    expect(await kv(['lock', '--accept-rotation'])).toMatchObject({ code: 2, stderr: expect.stringContaining('older than the locked version') });
    rows = [api(), db(), mode()];
    expect(await kv(['lock', '--accept-rotation'])).toMatchObject({ code: 0 });
    expect(await kv(['verify', '--frozen'])).toMatchObject({ code: 0 });

    // The old token and everything that belonged to it, brought back to life.
    ({ access, rows } = before);
    keyVersion = 1;
    await attempt('key version 1, older than the locked version 2');
    keyVersion = 2;
    await attempt('different environment key');
    expect(await kv(['lock', '--accept-rotation'])).toMatchObject({ code: 2 });
  });

  it('fails closed on a missing, foreign or edited lockfile and finds it from a subfolder', async () => {
    expect(await kv(['get', 'API_KEY', '--locked'])).toMatchObject({ code: 1, stdout: '', stderr: expect.stringContaining('does not exist') });
    await repo();
    await kv(['lock']);
    mkdirSync(path.join(dir, 'a/b'), { recursive: true });
    expect(await kv(['verify'], { cwd: path.join(dir, 'a/b') })).toMatchObject({ code: 0 });
    const text = lockText();
    put('keyvault.lock', text.replace('"version": 2', '"version": 1'));
    await attempt('was edited by hand');
    put('keyvault.lock', '{ "lockfileVersion": 1, "environments": [] }');
    await attempt('has no entry in the lockfile');
    put('keyvault.lock', `<<<<<<< ours\n${text}`);
    expect(await kv(['get', 'API_KEY', '--locked'])).toMatchObject({ code: 1, stdout: '', stderr: expect.stringContaining('merge conflicts') });
  });
});

describe('kv scan', () => {
  it('finds real values in a tree, respects .gitignore and never prints a value', async () => {
    await repo();
    put('.gitignore', 'ignored/\n.env\n');
    put('src/a.js', `// ok\nconst k = '${API_KEY}';\n`);
    put('k8s.yaml', `data:\n  auth: ${Buffer.from(`admin:${API_KEY}:x`).toString('base64')}\n`);
    put('win.txt', Buffer.from(`\ufeff${DB_URL}`, 'utf16le'));
    put('ignored/x', API_KEY);
    put('.env', `API_KEY=${API_KEY}`);
    put('blob.bin', Buffer.concat([Buffer.alloc(4), Buffer.from(API_KEY)]));
    const r = await kv(['scan']);
    expect(r.code).toBe(2);
    expect(r.stdout.split('\n').slice(0, 4).sort()).toEqual([
      expect.stringMatching(/^3 leak\(s\) of Production secrets in 4 file\(s\); searched for 2 of 3 secret\(s\)$/),
      'k8s.yaml:2  API_KEY  (base64)', 'src/a.js:2  API_KEY  (raw)', 'win.txt:1  DATABASE_URL  (raw)',
    ]);
    expect(r.stdout).toContain('  MODE: shorter than 8 characters');
    expect(r.stdout).toContain('Skipped 1 binary file(s)');
    expect(r.stdout + r.stderr).not.toContain(API_KEY);
    expect((await kv(['scan', '.env', 'ignored'])).stdout).toContain('2 leak(s)');
    const j = JSON.parse((await kv(['scan', 'src', '--json'], { cwd: dir })).stdout);
    expect(j.findings).toEqual([{ file: 'src/a.js', line: 2, secret: 'API_KEY', encoding: 'raw' }]);
    expect(await kv(['scan', '--ignore', 'API_KEY', 'src'])).toMatchObject({ code: 0 });
    expect(await kv(['scan', 'nope'])).toMatchObject({ code: 1, stderr: 'kv: nope does not exist\n' });
  });

  it('works outside a repository and masks a secret in a file name', async () => {
    rows = [row(ID.api, 'API_KEY', 'file-Name.k3y9', 1)];
    put('sub/file-Name.k3y9.txt', 'nothing');
    const r = await kv(['scan']);
    expect(r).toMatchObject({ code: 2 });
    expect(r.stdout).toContain('sub/[redacted].txt (in the name)  API_KEY  (raw)');
    expect(r.stdout).not.toContain('k3y9');
  });

  it('scans the index and not the working tree with --staged', async () => {
    await repo();
    put('a.txt', `x\n${API_KEY}\n`);
    expect(await kv(['scan', '--staged'])).toMatchObject({ code: 0 });
    await git(['add', 'a.txt']);
    put('a.txt', 'clean');
    expect(await kv(['scan', '--staged'])).toMatchObject({ code: 2, stdout: expect.stringContaining('a.txt:2  API_KEY  (raw)') });
    await git(['add', 'a.txt']);
    expect(await kv(['scan', '--staged'])).toMatchObject({ code: 0 });
  });

  it('finds deleted secrets and commit messages with --history, and names the commit', async () => {
    await repo();
    put('ü b.txt', `1\n2\n${API_KEY}`);
    await git(['add', '.']);
    await git(['commit', '-qm', 'one']);
    const first = (await git(['rev-parse', '--short', 'HEAD'])).stdout.trim();
    put('ü b.txt', 'gone');
    await git(['commit', '-qam', `rotate ${DB_URL}`]);
    expect(await kv(['scan'])).toMatchObject({ code: 0 });
    const r = await kv(['scan', '--history']);
    expect(r.code).toBe(2);
    expect(r.stdout).toContain(`ü b.txt:3  API_KEY  (raw)  since commit ${first}\n`);
    expect(r.stdout).toMatch(/^commit \w{10} \(message\):\d+ {2}DATABASE_URL/m);
    expect(r.stdout + r.stderr).not.toContain('hG5');
  });
});

describe('kv hook', () => {
  it('installs without a token, stops leaking commits and uninstalls', async () => {
    await repo();
    expect(await kv(['hook', 'install', '--ignore', 'MODE'], { token: false })).toMatchObject({ code: 0, stdout: expect.stringContaining('Installed') });
    expect(requests).toBe(0);
    put('a.txt', API_KEY);
    await git(['add', '.']);
    const bad = await git(['commit', '-m', 'leak']);
    expect(bad.code).not.toBe(0);
    expect(bad.stdout).toContain('a.txt:1  API_KEY');
    put('a.txt', 'fine');
    const noToken = await git(['commit', '-am', 'x'], dir, { KEYVAULT_TOKEN: '' });
    expect(noToken.code).not.toBe(0);
    expect(noToken.stdout).toContain('NOT checked');
    const good = await git(['commit', '-am', 'fine']);
    expect(good.code, good.stdout).toBe(0);
    // The hook belongs to all worktrees; git runs it there with GIT_DIR and GIT_INDEX_FILE set.
    const tree = `${dir}-tree`;
    await git(['worktree', 'add', '-q', tree]);
    expect(await kv(['hook', 'install'], { cwd: tree })).toMatchObject({ code: 0, stdout: expect.stringContaining('Updated') });
    writeFileSync(path.join(tree, 'b.txt'), API_KEY);
    await git(['add', '.'], tree);
    expect((await git(['commit', '-m', 'leak'], tree)).stdout).toContain('b.txt:1  API_KEY');
    expect(await kv(['hook', 'uninstall'])).toMatchObject({ code: 0 });
    expect(existsSync(path.join(dir, '.git/hooks/pre-commit'))).toBe(false);
  });

  it('never touches a foreign hook', async () => {
    await repo();
    const file = path.join(dir, '.git/hooks/pre-commit');
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, '#!/bin/sh\necho mine\n');
    for (const args of [['install'], ['install', '--force'], ['uninstall']]) expect(await kv(['hook', ...args])).toMatchObject({ code: 1, stdout: '' });
    expect(readFileSync(file, 'utf8')).toBe('#!/bin/sh\necho mine\n');
  });

  it('follows core.hooksPath, without machine paths in a committed folder', async () => {
    await repo();
    await git(['config', 'core.hooksPath', '.githooks']);
    mkdirSync(path.join(dir, 'deep'));
    expect(await kv(['hook', 'install'], { cwd: path.join(dir, 'deep') })).toMatchObject({ code: 0 });
    const text = readFileSync(path.join(dir, '.githooks/pre-commit'), 'utf8');
    expect(text).toContain('kv scan --staged');
    expect(text).not.toContain('kv.mjs');
    const shared = path.join(tmp, 'shared-hooks');
    await git(['config', 'core.hooksPath', shared.replaceAll('\\', '/')]);
    expect(await kv(['hook', 'install'])).toMatchObject({ code: 1, stderr: expect.stringContaining('--shared') });
    expect(await kv(['hook', 'install', '--shared'])).toMatchObject({ code: 0 });
    expect(existsSync(path.join(shared, 'pre-commit'))).toBe(true);
    expect(await kv(['hook', 'install'], { cwd: tmp })).toMatchObject({ code: 1, stderr: expect.stringContaining('Not inside a git working tree') });
  });
});

describe('kv run', () => {
  const script = (body: string) => {
    put('child.mjs', body);
    return [process.execPath, 'child.mjs'];
  };

  it('masks output split at any byte, keeps the exit code and leaves other bytes alone', async () => {
    const cmd = script(`
      const wait = () => new Promise((r) => setTimeout(r, 2));
      for (const b of Buffer.from('<' + process.env.API_KEY + '>')) { process.stdout.write(Buffer.of(b)); await wait(); }
      process.stderr.write(Buffer.from('u:' + process.env.API_KEY).toString('base64') + ' ' + encodeURIComponent(process.env.DATABASE_URL));
      process.stdout.write(Buffer.of(13, 10));
      process.exitCode = 7;`);
    const r = await kv(['run', '--redact', '--', ...cmd]);
    expect(r.code).toBe(7);
    expect(r.stdout).toBe('<[redacted]>\r\n');
    expect(r.stderr).toMatch(/^kv: too short to redact: MODE\n.{0,4}\[redacted\].{0,3} \[redacted\]$/);
    const plain = await kv(['run', '--', ...cmd]);
    expect(plain).toMatchObject({ code: 7, stdout: `<${API_KEY}>\r\n` });
  });

  it('prints promptly and delivers large output completely', async () => {
    const { proc, result } = start(['run', '--redact', '--', ...script(`process.stdout.write('ready> '); process.stdin.once('data', () => { process.stdin.destroy(); process.stdout.write('x'.repeat(5e6) + process.env.API_KEY + '\\nend'); });`)]);
    await new Promise<void>((resolve) => proc.stdout!.on('data', () => resolve()));
    proc.stdin!.write('go\n'); // only sent after the prompt arrived
    const r = await result;
    expect(r.code).toBe(0);
    expect(r.stdout.length).toBe('ready> '.length + 5e6 + '[redacted]\nend'.length);
    expect(r.stdout.endsWith('xx[redacted]\nend')).toBe(true);
  });

  it('does not pass on the token and reports a missing command', async () => {
    const r = await kv(['run', '--redact', '--', ...script(`console.log(String(process.env.KEYVAULT_TOKEN))`)]);
    expect(r.stdout).toBe('undefined\n');
    for (const flags of [[], ['--redact']]) expect(await kv(['run', ...flags, '--', 'no-such-command-kv'])).toMatchObject({ code: 127, stderr: expect.stringContaining('could not start') });
  });

  it.skipIf(process.platform === 'win32')('forwards signals', async () => {
    for (const flags of [[], ['--redact']]) {
      const { proc, result } = start(['run', ...flags, '--', ...script(`process.on('SIGTERM', () => { console.log('bye'); process.exit(3); }); setInterval(() => {}, 1e3); console.log('up');`)]);
      await new Promise<void>((resolve) => proc.stdout!.on('data', () => resolve()));
      proc.kill('SIGTERM');
      expect(await result).toMatchObject({ code: 3, stdout: 'up\nbye\n' });
    }
  });
});
