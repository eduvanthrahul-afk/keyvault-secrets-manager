import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { OPTIONS, out, STRICT, warn, type Command, type Context, type Options } from './command';
import { hook } from './commands/hook';
import { lock, verify } from './commands/lock';
import { run } from './commands/run';
import { scan } from './commands/scan';
import { doctor, exportCmd, get, list, whoami } from './commands/secrets';
import { CliError, fetchEnvironment } from './core';
import { requireLock } from './lock';

const COMMANDS: Command[] = [run, list, exportCmd, get, whoami, doctor, lock, verify, scan, hook];

const CONFIGURATION = `Configuration (flags override environment variables):
  KEYVAULT_TOKEN            Access token (kvs_…), created under Project → Access tokens
  KEYVAULT_TOKEN_FILE       Path to a file holding the token (Docker/Kubernetes secrets)
  --token                   Same, but visible to other users via the process list; avoid it
  --url,   KEYVAULT_URL     Server URL (default http://localhost:8080)
`;

const HELP = `kv: KeyVault CLI

Secrets are fetched as ciphertext and decrypted locally with your access token.

Use secrets:
  kv run [options] -- <command> [args...]   Run a command with secrets as env vars
                                            (--redact masks them in its output)
  kv list                                   Print secret names only (never values)
  kv export [--format dotenv|json|shell]    Print secrets, or write them with --out <file>
  kv get <NAME>                             Print one secret's value
  kv whoami                                 Show which project/environment the token reads

Check them:
  kv doctor                                 Find weak values, live keys in the wrong place, broken references
  kv lock                                   Record the current state in keyvault.lock, to be committed
  kv verify                                 Detect a server that serves old secrets or leaves some out
                                            (or add --locked to run, export, get and scan)
  kv scan [paths] [--staged|--history]      Find the real secret values in files or git history
  kv hook install                           Scan every commit before it is made

kv <command> --help shows all options of a command.
Values may reference other secrets (\${HOST}:\${PORT}); they are resolved locally before use.
Exit code 2 means a check found something, 1 that the command failed.

${CONFIGURATION}`;

async function main(argv: string[]): Promise<number> {
  const dash = argv.indexOf('--');
  const own = dash >= 0 ? argv.slice(0, dash) : argv;
  const child = dash >= 0 ? argv.slice(dash + 1) : [];
  const { opts, positionals } = parse(own);
  const [name, ...args] = positionals;
  if (opts.version) return out('3.0.0\n');
  if (!name) return out(HELP);

  const wanted = name === 'help' ? args[0] : name;
  const command = COMMANDS.find((c) => c.name === wanted);
  if (opts.help || name === 'help') return out(command ? `${command.help}\n${CONFIGURATION}` : HELP);
  if (!command) throw new CliError(`Unknown command "${name}". Run kv --help.`);
  const unsupported = STRICT.find((o) => opts[o] !== undefined && !command.supports?.includes(o));
  if (unsupported) throw new CliError(`kv ${name} does not support --${unsupported}. Run kv ${name} --help.`);

  // Command-line arguments are readable by every local user (ps, /proc/<pid>/cmdline) and often end up in
  // shell history and CI logs, so a token passed with --token is effectively disclosed. Prefer env/file.
  if (opts.token) warn('warning: --token is visible in the process list and shell history; use KEYVAULT_TOKEN or KEYVAULT_TOKEN_FILE');

  const load: Context['load'] = async (enforceLock = true) => {
    const token = opts.token ?? process.env.KEYVAULT_TOKEN ?? readTokenFile(process.env.KEYVAULT_TOKEN_FILE);
    if (!token) throw new CliError('No token. Set KEYVAULT_TOKEN or KEYVAULT_TOKEN_FILE.');
    const env = await fetchEnvironment(opts.url ?? process.env.KEYVAULT_URL ?? 'http://localhost:8080', token);
    if (enforceLock && (opts.locked || opts.frozen)) requireLock(env, opts);
    return env;
  };
  return command.run({ opts, args, child, load });
}

function parse(args: string[]): { opts: Options; positionals: string[] } {
  try {
    const { values, positionals } = parseArgs({ args, allowPositionals: true, options: OPTIONS });
    return { opts: values, positionals };
  } catch (e) {
    throw new CliError(`${(e as Error).message}\nRun kv --help.`);
  }
}

function readTokenFile(path: string | undefined): string | undefined {
  if (!path) return undefined;
  try {
    return readFileSync(path, 'utf8').trim();
  } catch (e) {
    throw new CliError(`Could not read KEYVAULT_TOKEN_FILE (${path}): ${(e as Error).message}`);
  }
}

/** process.exit() drops what a pipe has not taken yet, so wait for it first. */
const flush = (stream: NodeJS.WriteStream) => new Promise<void>((resolve) => {
  if (stream.destroyed || !stream.writableLength) resolve();
  else stream.write('', () => resolve());
});

main(process.argv.slice(2)).then(
  (code) => code,
  (e) => {
    warn(e instanceof CliError ? e.message : String((e as Error).stack ?? e));
    return e instanceof CliError ? e.exitCode : 1;
  },
).then(async (code) => {
  await Promise.all([flush(process.stdout), flush(process.stderr)]);
  process.exit(code);
});
