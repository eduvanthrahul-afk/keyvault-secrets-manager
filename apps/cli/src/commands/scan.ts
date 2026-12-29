import { lstatSync, readdirSync, readFileSync, type Stats } from 'node:fs';
import path from 'node:path';
import { createRedactor, createScanner, toScannable, type SecretScanner } from '@keyvault/crypto';
import { LOCK_FLAGS, LOCK_HELP, out, warn, type Command } from '../command';
import { CliError, printable } from '../core';
import { nulList, objectInfo, readObjects, repoRoot, runGit, tryGit } from '../git';

const MAX_BYTES = 20 * 1024 * 1024;

export interface Finding {
  file: string;
  line: number | null;
  secret: string;
  encoding: string;
  commit?: string;
}

/** One thing to look at. `content` is null when it could not be read. */
interface Item {
  label: string;
  content: Buffer | null;
}

class Report {
  findings: Finding[] = [];
  scanned = 0;
  binary = 0;
  /** Not looked at although they might matter, so they are always listed. */
  tooLarge: string[] = [];
  unreadable: string[] = [];
  private readonly hide: (text: string) => string;

  constructor(private readonly scanner: SecretScanner, secrets: { name: string; value: string }[]) {
    // A file NAME can contain a secret as well, and then printing the name would print the value.
    const searched = new Set(scanner.searched);
    const redactor = createRedactor(secrets.filter((s) => searched.has(s.name)));
    this.hide = (text) => {
      const s = redactor.stream();
      return printable(Buffer.concat([s.push(Buffer.from(text)), s.end()]).toString('utf8'));
    };
  }

  /** Returns whether the content held a secret. */
  add({ label, content }: Item, commit?: string): boolean {
    const file = this.hide(label);
    for (const m of this.scanner.scan(Buffer.from(label))) this.findings.push({ file, line: null, secret: m.secret, encoding: m.encoding, ...(commit && { commit }) });
    if (!content) {
      this.unreadable.push(file);
      return false;
    }
    const text = toScannable(content);
    if (!text) {
      this.binary++;
      return false;
    }
    this.scanned++;
    const found = this.scanner.scan(text);
    for (const m of found) this.findings.push({ file, line: m.line, secret: m.secret, encoding: m.encoding, ...(commit && { commit }) });
    return found.length > 0;
  }

  large(label: string): void {
    this.tooLarge.push(this.hide(label));
  }
}

// --------------------------------------------------------------- working tree

/** Files under a folder: what git tracks plus new files that are not ignored, or everything outside a repository. */
function filesUnder(dir: string): string[] {
  // Asking for an ignored folder by name (kv scan dist) means the user wants it scanned.
  const inRepo = repoRoot(dir) !== null && !tryGit(['check-ignore', '-q', '.'], dir).ok;
  if (inRepo) {
    const listed = nulList(runGit(['ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', '.'], dir));
    return [...new Set(listed)].map((f) => path.join(dir, f));
  }
  return walk(dir);
}

function walk(dir: string): string[] {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    warn(`not scanned, could not be read: ${printable(dir)} (${(e as NodeJS.ErrnoException).code})`);
    return [];
  }
  return entries.flatMap((e) => {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) return e.name === '.git' || e.name === 'node_modules' ? [] : walk(full);
    return e.isFile() ? [full] : [];
  });
}

function scanTree(paths: string[], report: Report): void {
  const seen = new Set<string>();
  const files = (paths.length ? paths : ['.']).flatMap((p) => {
    let stat: Stats;
    try {
      stat = lstatSync(p);
    } catch {
      throw new CliError(`${printable(p)} does not exist`);
    }
    return stat.isDirectory() ? filesUnder(path.resolve(p)) : [path.resolve(p)];
  });
  for (const file of files) {
    if (seen.has(file)) continue;
    seen.add(file);
    const label = (path.relative(process.cwd(), file) || file).replaceAll('\\', '/');
    let content: Buffer | null = null;
    try {
      const stat = lstatSync(file);
      if (!stat.isFile()) continue; // links and submodules
      if (stat.size > MAX_BYTES) {
        report.large(label);
        continue;
      }
      content = readFileSync(file);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ENOENT') continue; // deleted but still tracked
    }
    report.add({ label, content });
  }
}

// ------------------------------------------------------------------------ git

/** What the next commit would contain, which can differ from the files on disk. */
async function scanStaged(paths: string[], report: Report): Promise<void> {
  const fields = nulList(runGit(['diff', '--cached', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff', '--diff-filter=d', ...(paths.length ? ['--', ...paths] : [])]));
  const labels = new Map<string, string[]>();
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const [, mode, , sha] = fields[i]!.split(' '); // ":oldmode newmode oldsha newsha status"
    if (mode === '160000' || !sha) continue; // a submodule is a commit of another repository
    labels.set(sha, [...(labels.get(sha) ?? []), fields[i + 1]!]);
  }
  await scanObjects([...labels.keys()], (sha) => labels.get(sha)!, report);
}

/** Every version of every file on any branch or tag, and commit messages. Each distinct content is read once. */
async function scanHistory(paths: string[], report: Report): Promise<void> {
  if (runGit(['rev-parse', '--is-shallow-repository']).toString('utf8').trim() === 'true') {
    warn('this is a shallow clone, so only part of the history can be scanned (git fetch --unshallow gets the rest)');
  }
  const labels = new Map<string, string>();
  const objects = runGit(['-c', 'core.quotePath=false', 'rev-list', '--objects', '--all', ...(paths.length ? ['--', ...paths] : [])]).toString('utf8');
  for (const line of objects.split('\n')) {
    const at = line.indexOf(' ');
    if (line) labels.set(at < 0 ? line : line.slice(0, at), at < 0 ? '' : line.slice(at + 1));
  }
  await scanObjects([...labels.keys()], (sha, type) => [type === 'blob' ? labels.get(sha)! : `${type} ${sha.slice(0, 10)} (message)`], report, (sha, type) => {
    if (type !== 'blob') return sha.slice(0, 10);
    const r = tryGit(['log', '--all', '-m', '--reverse', '--format=%h', `--find-object=${sha}`]);
    return r.stdout.toString('utf8').split('\n')[0] || undefined;
  });
}

async function scanObjects(shas: string[], labelsOf: (sha: string, type: string) => string[], report: Report, commitOf?: (sha: string, type: string) => string | undefined): Promise<void> {
  const types = new Map<string, string>();
  for (const o of objectInfo(shas)) {
    if (o.type === 'tree') continue;
    if (o.type === 'missing') report.add({ label: labelsOf(o.sha, 'blob')[0]!, content: null });
    else if (o.size > MAX_BYTES) report.large(labelsOf(o.sha, o.type)[0]!);
    else types.set(o.sha, o.type);
  }
  for await (const { sha, content } of readObjects([...types.keys()])) {
    const type = types.get(sha)!;
    for (const label of labelsOf(sha, type)) {
      const from = report.findings.length;
      // Looking up the commit is slow, so only do it for hits.
      if (report.add({ label, content }) && commitOf) {
        const commit = commitOf(sha, type);
        if (commit) for (const f of report.findings.slice(from)) f.commit = commit;
      }
    }
  }
}

// -------------------------------------------------------------------- command

export const scan: Command = {
  name: 'scan',
  help: `kv scan [paths...] [--staged | --history] [--json] [--ignore <NAME>] [--locked|--frozen]

Searches files for the actual values of this token's secrets: as they are, and base64, base64url, hex,
URL and JSON encoded, also in the middle of a larger encoded text. Prints file, line, secret name and
encoding, never a value. Exit code 2 when something was found.

Without paths it scans the current folder. In a git repository ignored files are left out, unless you
name them. Binary files and files over ${MAX_BYTES / 1024 / 1024} MB are not scanned.

Values shorter than 8 characters or as plain as "production" would match everywhere, so they are not
searched for. The report names them.

  --staged          Scan what is staged for the next commit
  --history         Scan every version of every file on all branches and tags, and commit messages
  --json            Print a JSON report
  --ignore <NAME>   Do not search for this secret. May be repeated
${LOCK_HELP}`,
  supports: ['staged', 'history', 'ignore', ...LOCK_FLAGS],
  async run(ctx) {
    const { staged, history, ignore = [], json } = ctx.opts;
    if (staged && history) throw new CliError('Use either --staged or --history');
    if ((staged || history) && !repoRoot()) throw new CliError('Not inside a git working tree');
    const env = await ctx.load();
    for (const name of ignore) if (!env.secrets.some((s) => s.name === name)) warn(`--ignore ${printable(name)}: no such secret`);
    const secrets = env.secrets.map(({ name, value }) => ({ name, value }));
    const scanner = createScanner(secrets, ignore);
    const report = new Report(scanner, secrets);
    if (staged) await scanStaged(ctx.args, report);
    else if (history) await scanHistory(ctx.args, report);
    else scanTree(ctx.args, report);

    const { findings, scanned, binary, tooLarge, unreadable } = report;
    if (json) {
      out(JSON.stringify({
        environment: env.environmentName, findings, scanned, skipped: { binary, tooLarge, unreadable },
        secrets: { searched: scanner.searched, skipped: scanner.skipped },
      }, null, 2) + '\n');
    } else {
      let text = '';
      for (const f of findings) text += `${f.file}${f.line === null ? ' (in the name)' : `:${f.line}`}  ${f.secret}  (${f.encoding})${f.commit ? `  since commit ${f.commit}` : ''}\n`;
      const what = history ? 'object(s) in history' : staged ? 'staged file(s)' : 'file(s)';
      text += `${findings.length} leak(s) of ${printable(env.environmentName)} secrets in ${scanned} ${what}; searched for ${scanner.searched.length} of ${secrets.length} secret(s)\n`;
      if (scanner.skipped.length) text += `Not searched for:\n${scanner.skipped.map((s) => `  ${s.name}: ${s.reason}\n`).join('')}`;
      if (binary) text += `Skipped ${binary} binary file(s)\n`;
      out(text);
      if (findings.length) warn(history || !staged ? 'change every secret listed above at its source: anyone with a copy of the files has it' : 'take the values out before committing');
    }
    for (const f of tooLarge) warn(`not scanned, too large: ${f}`);
    for (const f of unreadable) warn(`not scanned, could not be read: ${f}`);
    return findings.length ? 2 : 0;
  },
};
