import path from 'node:path';
import { checkLock, consentFor, createLockEntry, findLockEntry, LOCKFILE_NAME, serializeLockfile, withLockEntry } from '@keyvault/crypto';
import { out, warn, type Command } from '../command';
import { CliError, printable } from '../core';
import { advice, checkAgainstLockfile, describe, failed, lockPath, readLockfile, subjectOf, writeLockfile } from '../lock';

export const lock: Command = {
  name: 'lock',
  help: `kv lock [--accept-removed] [--accept-rotation] [--force] [--lockfile <file>]

Records the current secrets of this token's environment in ${LOCKFILE_NAME}. Commit the file: it is the
memory that lets kv notice a server that serves old secrets or leaves some out. It holds ids, version
numbers and keyed digests, no names or values. Run it once per environment; they share one file.

Newer versions and added secrets are recorded without questions. Anything a dishonest server could also
cause is refused until you say it was intended:

  --accept-removed    Locked secrets are gone because someone deleted them
  --accept-rotation   The environment key was rotated. Contents cannot be compared across a rotation, so
                      check that it really happened. Missing or older secrets are still refused
  --force             Accept anything, for example after restoring the database from a backup
  --lockfile <file>   Use this file instead of the nearest ${LOCKFILE_NAME}
`,
  supports: ['lockfile', 'accept-removed', 'accept-rotation'],
  async run(ctx) {
    const env = await ctx.load();
    const file = lockPath(ctx.opts);
    const existing = readLockfile(file);
    const now = subjectOf(env);
    const entry = existing && findLockEntry(existing, now);
    const name = printable(env.environmentName);
    let changes: string[] = [];
    if (entry) {
      const report = checkLock(env.lockKey, entry, now);
      const refused = report.problems.filter((p) => {
        const consent = consentFor(p);
        return !(ctx.opts.force || consent === 'none' || (consent === 'removed' && ctx.opts['accept-removed'])
          || (consent === 'rotation' && ctx.opts['accept-rotation']));
      });
      if (refused.length) {
        const open = { problems: refused, changes: [] };
        throw new CliError(`${name} was not locked again\n${describe(open).join('\n')}\n${advice(open)}`, 2);
      }
      changes = describe(report);
      if (report.problems.some((p) => p.code === 'key-rotated' || p.code === 'key-mismatch')) {
        warn('contents could not be compared with the old lock because the key changed. Review the values once.');
      }
    }
    writeLockfile(file, serializeLockfile(withLockEntry(existing, createLockEntry(env.lockKey, now, entry))));
    const shown = path.relative(process.cwd(), file) || file;
    return out(`${name}: locked ${env.secrets.length} secret(s) in ${shown}\n${changes.map((l) => `${l}\n`).join('')}`);
  },
};

export const verify: Command = {
  name: 'verify',
  help: `kv verify [--frozen] [--json] [--lockfile <file>]

Compares what the server serves with ${LOCKFILE_NAME}. Exit code 2 when a locked secret is missing, older
than locked, or has other contents under the same version, when a deleted secret is back, when the
environment key changed, or when the lockfile was edited by hand. Newer versions and added secrets are
listed and allowed.

  --frozen            Refuse newer versions and added secrets too
  --json              Print a JSON report
  --lockfile <file>   Use this file instead of the nearest ${LOCKFILE_NAME}

kv run, kv export, kv get and kv scan do the same check first with --locked or --frozen.
`,
  supports: ['locked', 'frozen', 'lockfile'],
  async run(ctx) {
    const env = await ctx.load(false); // the check below reports instead of throwing
    const { file, problems, changes } = checkAgainstLockfile(env, ctx.opts);
    const report = { problems, changes };
    const bad = failed(report, ctx.opts.frozen);
    if (ctx.opts.json) {
      out(JSON.stringify({ ok: !bad, environment: env.environmentName, lockfile: file, ...report }, null, 2) + '\n');
    } else {
      const name = printable(env.environmentName);
      const lines = describe(report).map((l) => `${l}\n`).join('');
      if (bad) out(`${name} does not match ${file}\n${lines}${advice(report)}\n`);
      else out(`${name} matches ${file} (${env.secrets.length} secret(s))\n${lines}`);
    }
    return bad ? 2 : 0;
  },
};
