// Finding, reading and writing keyvault.lock. The comparison itself is in packages/crypto/src/lockfile.ts.
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { checkLock, findLockEntry, LOCKFILE_NAME, parseLockfile, type Lockfile, type LockReport, type LockSubject } from '@keyvault/crypto';
import { CliError, printable, type FetchedEnvironment } from './core';

export interface LockOptions {
  lockfile?: string;
  frozen?: boolean;
}

/**
 * The nearest keyvault.lock, looking upwards but never above the repository. Outside a repository only the
 * current folder counts, so a lockfile planted in a shared parent such as /tmp is not picked up.
 */
export function findLockfile(cwd = process.cwd()): string {
  const here = path.join(cwd, LOCKFILE_NAME);
  let found: string | undefined;
  for (let dir = cwd; ; dir = path.dirname(dir)) {
    const file = path.join(dir, LOCKFILE_NAME);
    if (!found && existsSync(file)) found = file;
    if (existsSync(path.join(dir, '.git'))) return found ?? here;
    if (path.dirname(dir) === dir) return here;
  }
}

export function readLockfile(file: string): Lockfile | undefined {
  let text: string;
  try {
    text = readFileSync(file, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw new CliError(`Could not read ${file}: ${(e as Error).message}`);
  }
  try {
    return parseLockfile(text);
  } catch (e) {
    throw new CliError(`${file}: ${printable((e as Error).message)}`);
  }
}

/** Written next to the target and renamed, so an interrupted run never leaves half a lockfile. */
export function writeLockfile(file: string, text: string): void {
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    writeFileSync(tmp, text, { flag: 'wx' });
    renameSync(tmp, file);
  } catch (e) {
    rmSync(tmp, { force: true });
    throw new CliError(`Could not write ${file}: ${(e as Error).message}`);
  }
}

export const subjectOf = (env: FetchedEnvironment): LockSubject =>
  ({ projectId: env.projectId, environmentId: env.environmentId, name: env.environmentName, keyVersion: env.keyVersion, secrets: env.secrets });

export function lockPath(opts: LockOptions): string {
  return opts.lockfile ? path.resolve(opts.lockfile) : findLockfile();
}

export function checkAgainstLockfile(env: FetchedEnvironment, opts: LockOptions): LockReport & { file: string } {
  const file = lockPath(opts);
  const lock = readLockfile(file);
  if (!lock) throw new CliError(`${file} does not exist. Create it with kv lock and commit it.`);
  const subject = subjectOf(env);
  return { file, ...checkLock(env.lockKey, findLockEntry(lock, subject), subject) };
}

export function describe(report: LockReport): string[] {
  return [
    ...report.problems.map((p) => `  [x] ${printable(p.message)}`),
    ...report.changes.map((c) => `  [+] ${c.secret} ${c.kind === 'added' ? `was added (version ${c.version})` : `is newer: version ${c.lockedVersion} -> ${c.version}`}`),
  ];
}

export const failed = (report: LockReport, frozen = false): boolean => report.problems.length > 0 || (frozen && report.changes.length > 0);

/** The next step, which depends on what went wrong. Never suggests accepting something without checking it. */
export function advice(report: LockReport): string {
  const codes = new Set(report.problems.map((p) => p.code));
  if (codes.has('not-locked')) return 'Run kv lock with this token and commit the result.';
  if (codes.has('key-rotated')) return 'If an admin rotated the key on purpose, run kv lock --accept-rotation with a token created after that.';
  if (codes.has('missing') && codes.size === 1) return 'If it was deleted on purpose (check the audit log), run kv lock --accept-removed.';
  if (codes.size) return 'The server may be replaying old data. If you restored a backup, run kv lock --force after checking the values.';
  return 'Run kv lock and commit the result to accept these changes.';
}

/** For --locked and --frozen: throws before any secret is used. Allowed changes go to stderr. */
export function requireLock(env: FetchedEnvironment, opts: LockOptions): void {
  const report = checkAgainstLockfile(env, opts);
  const name = printable(env.environmentName);
  if (failed(report, opts.frozen)) {
    const lines = describe(opts.frozen ? report : { ...report, changes: [] });
    throw new CliError(`${name} does not match ${report.file}\n${lines.join('\n')}\n${advice(report)}`);
  }
  if (report.changes.length) process.stderr.write(`kv: ${name} has changed since it was locked\n${describe(report).join('\n')}\n`);
}
