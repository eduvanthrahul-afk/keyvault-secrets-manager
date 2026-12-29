import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { CliError, printable } from './core';

/**
 * On Windows a bare "git" is looked up in the current folder first, so scanning an untrusted folder that
 * contains a git.exe would run it. Resolve through absolute PATH entries only.
 */
let gitCommand: string | undefined;
function git(): string {
  if (process.platform !== 'win32') return 'git';
  gitCommand ??= (process.env.PATH ?? '').split(';').map((d) => d.replace(/"/g, ''))
    .filter((d) => path.isAbsolute(d)).map((d) => path.join(d, 'git.exe')).find((f) => existsSync(f));
  if (!gitCommand) throw new CliError('git was not found on PATH');
  return gitCommand;
}

// Repository settings can make git run other programs, which have no business seeing the access token.
function env(): NodeJS.ProcessEnv {
  const { KEYVAULT_TOKEN: _token, ...rest } = process.env;
  return rest;
}

const SAFE = ['-c', 'core.fsmonitor=false'];

export interface GitResult {
  ok: boolean;
  stdout: Buffer;
  stderr: string;
}

export function tryGit(args: string[], cwd = process.cwd(), input?: string): GitResult {
  const r = spawnSync(git(), [...SAFE, ...args], { cwd, env: env(), input, maxBuffer: 2 ** 30, windowsHide: true });
  if (r.error) throw new CliError(`Could not run git: ${r.error.message}`);
  return { ok: r.status === 0, stdout: r.stdout, stderr: printable(r.stderr.toString('utf8').trim().replace(/\s*\n\s*/g, '; ')) };
}

export function runGit(args: string[], cwd?: string, input?: string): Buffer {
  const r = tryGit(args, cwd, input);
  if (!r.ok) throw new CliError(`git ${args[0]} failed: ${r.stderr}`);
  return r.stdout;
}

export const nulList = (b: Buffer): string[] => b.toString('utf8').split('\0').filter(Boolean);

export function repoRoot(cwd = process.cwd()): string | null {
  const r = tryGit(['rev-parse', '--show-toplevel'], cwd);
  const root = r.stdout.toString('utf8').replace(/\r?\n$/, '');
  return r.ok && root ? path.resolve(root) : null;
}

export interface GitObject {
  sha: string;
  type: string;
  size: number;
}

/** Type and size of each object. Objects that are not available (partial clones) come back as type "missing". */
export function objectInfo(shas: string[]): GitObject[] {
  if (!shas.length) return [];
  return runGit(['cat-file', '--batch-check'], undefined, shas.join('\n') + '\n').toString('utf8').trimEnd().split('\n').map((l) => {
    const [sha = '', type = '', size = '0'] = l.split(' ');
    return { sha, type, size: Number(size) };
  });
}

/** Contents of many objects through a single git process, one at a time so memory stays flat. */
export async function* readObjects(shas: string[]): AsyncGenerator<{ sha: string; content: Buffer }> {
  if (!shas.length) return;
  const proc: ChildProcessWithoutNullStreams = spawn(git(), [...SAFE, 'cat-file', '--batch'], { env: env(), windowsHide: true });
  const failure = new Promise<never>((_, reject) => proc.once('error', (e) => reject(new CliError(`Could not run git: ${e.message}`))));
  failure.catch(() => {});
  proc.stdin.on('error', () => {}); // git died; reported below as a short read
  proc.stderr.resume();
  proc.stdin.end(shas.join('\n') + '\n');

  const chunks = proc.stdout[Symbol.asyncIterator]() as AsyncIterator<Buffer>;
  let parts: Buffer[] = [];
  let have = 0;
  const more = async () => {
    const r = await Promise.race([chunks.next(), failure]);
    if (r.done) throw new CliError('git cat-file stopped early');
    parts.push(r.value);
    have += r.value.length;
  };
  const buffered = () => {
    if (parts.length > 1) parts = [Buffer.concat(parts)];
    return parts[0] ?? Buffer.alloc(0);
  };
  const take = (n: number) => {
    const all = buffered();
    parts = [all.subarray(n)];
    have -= n;
    return all.subarray(0, n);
  };
  try {
    for (const _ of shas) {
      while (!buffered().includes(10)) await more();
      const header = take(buffered().indexOf(10) + 1).toString('utf8').trimEnd().split(' ');
      if (header.length !== 3) throw new CliError(`git object ${header[0]} is not available`);
      const size = Number(header[2]);
      while (have < size + 1) await more(); // the content is followed by a newline
      yield { sha: header[0]!, content: take(size + 1).subarray(0, size) };
    }
  } finally {
    proc.kill();
  }
}
