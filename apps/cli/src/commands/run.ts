import type { Readable, Writable } from 'node:stream';
import { createRedactor, type Redactor, type SecretPlaintext } from '@keyvault/crypto';
import { LOCK_FLAGS, LOCK_HELP, loadValues, out, warn, type Command } from '../command';
import { buildEnv, CliError, dryRunText } from '../core';
import { launch } from '../spawn';

export const run: Command = {
  name: 'run',
  help: `kv run [--no-override] [--dry-run] [--redact] [--locked|--frozen] -- <command> [args...]

Runs a command with the secrets as environment variables. Nothing is written to disk and the access
token is not passed on. Exits with the command's exit code.

  --no-override     Keep variables that are already set
  --dry-run         Print the names and the command, and do not start it
  --redact          Replace secret values in the command's output with [redacted], also when they are
                    base64, hex, URL or JSON encoded. Its output then goes through a pipe instead of the
                    terminal, so many programs turn off colours and progress bars, and kv waits until
                    every process that holds the output open has finished
${LOCK_HELP}`,
  supports: ['redact', ...LOCK_FLAGS],
  async run(ctx) {
    const command = ctx.child.length ? ctx.child : ctx.args;
    if (!command.length) throw new CliError('Usage: kv run -- <command> [args...]');
    const { values } = await loadValues(ctx);
    const override = !ctx.opts['no-override'];
    if (ctx.opts['dry-run']) return out(dryRunText(command, values, process.env, override));
    return execute(command, buildEnv(process.env, values, override), ctx.opts.redact ? values : undefined);
  },
};

function execute(command: string[], env: NodeJS.ProcessEnv, redact?: SecretPlaintext[]): Promise<number> {
  const redactor = redact && createRedactor(redact);
  if (redactor?.unmasked.length) warn(`too short to redact: ${redactor.unmasked.join(', ')}`);
  return new Promise((resolve) => {
    const proc = launch(command, env, redactor ? ['inherit', 'pipe', 'pipe'] : 'inherit');
    const forward = (sig: NodeJS.Signals) => proc.kill(sig);
    process.on('SIGINT', forward);
    process.on('SIGTERM', forward);
    proc.on('error', (e) => {
      warn(`could not start ${command[0]}: ${e.message}`);
      resolve(127);
    });
    const done = (code: number | null, signal: NodeJS.Signals | null) => resolve(code ?? (signal ? 128 : 1));
    if (!redactor) {
      proc.on('exit', done);
      return;
    }
    const drained = Promise.all([mask(redactor, proc.stdout!, process.stdout), mask(redactor, proc.stderr!, process.stderr)]);
    // "close" and not "exit": output may still be in the pipe when the process is gone.
    proc.on('close', (code, signal) => void drained.then(() => done(code, signal)));
  });
}

/** Copies a stream with secrets masked. Resolves when everything has been handed to the destination. */
export async function mask(redactor: Redactor, from: Readable, to: Writable): Promise<void> {
  const stream = redactor.stream();
  // When the reader goes away (kv run --redact ... | head), close our end so the command notices as well.
  to.on('error', () => from.destroy());
  const write = (bytes: Uint8Array) => bytes.length === 0 || to.write(bytes) || to.destroyed
    || new Promise<void>((resolve) => {
      const events = ['drain', 'error', 'close'];
      const settle = () => {
        for (const e of events) to.off(e, settle);
        resolve();
      };
      for (const e of events) to.on(e, settle);
    });
  try {
    for await (const chunk of from) await write(stream.push(chunk as Buffer));
  } catch {
    // The pipe broke, so there is nobody left to write to.
  }
  if (!to.destroyed) await write(stream.end());
}
