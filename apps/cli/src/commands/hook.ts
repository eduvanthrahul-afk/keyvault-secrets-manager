import { chmodSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { SECRET_NAME_PATTERN } from '@keyvault/crypto';
import { out, type Command } from '../command';
import { CliError, printable } from '../core';
import { repoRoot, runGit } from '../git';

const MARKER = '# Installed by "kv hook install". Remove it with "kv hook uninstall".';
const quote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

/** The hook must also work where kv is not on PATH, so it can remember the exact program that installed it. */
export function hookScript(ignore: string[], program?: { node: string; script: string }): string {
  const args = ['scan', '--staged', ...ignore.flatMap((n) => ['--ignore', n])].join(' ');
  const slashes = (p: string) => quote(p.replaceAll('\\', '/'));
  const call = program
    ? `if [ -f ${slashes(program.script)} ] && [ -x ${slashes(program.node)} ]; then
  ${slashes(program.node)} ${slashes(program.script)} ${args}
else
  kv ${args}
fi`
    : `kv ${args}`;
  return `#!/bin/sh
${MARKER}
${call}
status=$?
if [ $status -ne 0 ] && [ $status -ne 2 ]; then
  echo "kv: the staged files were NOT checked for secrets, so the commit was stopped." >&2
  echo "kv: fix the problem above, or skip the check once with: git commit --no-verify" >&2
fi
exit $status
`;
}

function inside(dir: string, parent: string): boolean {
  const rel = path.relative(parent, dir);
  return rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function locate(shared: boolean): { file: string; committed: boolean } {
  const root = repoRoot();
  if (!root) throw new CliError('Not inside a git working tree');
  const gitPath = (...args: string[]) => path.resolve(root, runGit(['rev-parse', ...args], root).toString('utf8').replace(/\r?\n$/, ''));
  // git resolves both worktrees (hooks live in the main repository) and core.hooksPath. Run from the root,
  // because that is what a relative core.hooksPath refers to.
  const hooks = gitPath('--git-path', 'hooks');
  const common = gitPath('--git-common-dir');
  const inGitDir = inside(hooks, common);
  if (!inGitDir && !inside(hooks, root) && !shared) {
    throw new CliError(`core.hooksPath points to ${hooks}, which other repositories may use too. Add --shared if you want the hook there.`);
  }
  return { file: path.join(hooks, 'pre-commit'), committed: !inGitDir };
}

function readHook(file: string): string | null {
  try {
    if (!lstatSync(file).isFile()) return ''; // a link: writing would change some other file
    return readFileSync(file, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw e;
  }
}

const isOurs = (text: string) => text.split(/\r?\n/)[1] === MARKER;

export const hook: Command = {
  name: 'hook',
  help: `kv hook install [--ignore <NAME>] [--shared]
kv hook uninstall

Adds a git pre-commit hook that runs kv scan --staged and stops a commit that contains a secret. An
existing hook of your own is never changed. Works in git worktrees and with core.hooksPath.

Installing needs no token. Committing does: set KEYVAULT_TOKEN_FILE (or KEYVAULT_TOKEN) in your shell.
Without it, or when the server cannot be reached, the commit is stopped too. git commit --no-verify skips
the hook once.

  --ignore <NAME>   Passed on to kv scan. May be repeated
  --shared          Install even if core.hooksPath is a folder outside this repository
`,
  supports: ['ignore', 'shared'],
  run(ctx) {
    const { ignore = [], shared = false } = ctx.opts;
    const [action] = ctx.args;
    if (action !== 'install' && action !== 'uninstall') throw new CliError('Usage: kv hook install | uninstall');
    const { file, committed } = locate(shared);
    const existing = readHook(file);
    if (action === 'uninstall') {
      if (existing === null) return out('No pre-commit hook is installed\n');
      if (!isOurs(existing)) throw new CliError(`${file} was not installed by kv, so it was left alone`);
      rmSync(file);
      return out(`Removed ${printable(file)}\n`);
    }

    // The names end up in a shell script.
    for (const name of ignore) if (!SECRET_NAME_PATTERN.test(name)) throw new CliError(`${printable(name)} is not a secret name`);
    if (existing !== null && !isOurs(existing)) {
      throw new CliError(`${file} already exists and was not installed by kv. Add this line to it instead:\n  kv scan --staged || exit $?`);
    }
    // A hooks folder inside the working tree is usually committed: paths of this machine do not belong in it.
    const script = hookScript(ignore, committed ? undefined : { node: process.execPath, script: path.resolve(process.argv[1]!) });
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, script, { mode: 0o755, flag: existing === null ? 'wx' : 'w' });
    chmodSync(file, 0o755);
    return out(`${existing === null ? 'Installed' : 'Updated'} ${printable(file)}\n`);
  },
};
