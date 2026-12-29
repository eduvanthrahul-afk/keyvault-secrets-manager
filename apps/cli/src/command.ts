import type { ParseArgsConfig } from 'node:util';
import { resolveAll, type FetchedEnvironment } from './core';
import type { SecretPlaintext } from '@keyvault/crypto';

/** One flat table, so a flag means the same thing everywhere. */
export const OPTIONS = {
  token: { type: 'string' },
  url: { type: 'string' },
  format: { type: 'string', short: 'f', default: 'dotenv' },
  'no-override': { type: 'boolean', default: false },
  'dry-run': { type: 'boolean', default: false },
  out: { type: 'string' },
  force: { type: 'boolean', default: false },
  json: { type: 'boolean', default: false },
  'fail-on': { type: 'string' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
  redact: { type: 'boolean' },
  locked: { type: 'boolean' },
  frozen: { type: 'boolean' },
  lockfile: { type: 'string' },
  'accept-removed': { type: 'boolean' },
  'accept-rotation': { type: 'boolean' },
  staged: { type: 'boolean' },
  history: { type: 'boolean' },
  ignore: { type: 'string', multiple: true },
  shared: { type: 'boolean' },
} as const satisfies ParseArgsConfig['options'];

export type OptionName = keyof typeof OPTIONS;

export interface Options {
  token?: string;
  url?: string;
  format: string;
  'no-override': boolean;
  'dry-run': boolean;
  out?: string;
  force: boolean;
  json: boolean;
  'fail-on'?: string;
  help?: boolean;
  version?: boolean;
  redact?: boolean;
  locked?: boolean;
  frozen?: boolean;
  lockfile?: string;
  'accept-removed'?: boolean;
  'accept-rotation'?: boolean;
  staged?: boolean;
  history?: boolean;
  ignore?: string[];
  shared?: boolean;
}

/**
 * Flags that change what is checked or masked. Dropping one silently would give false confidence, so a
 * command that does not support it refuses. (The older flags are ignored where they mean nothing.)
 */
export const STRICT: readonly OptionName[] = ['redact', 'locked', 'frozen', 'lockfile', 'accept-removed', 'accept-rotation', 'staged', 'history', 'ignore', 'shared'];

export interface Context {
  opts: Options;
  args: string[];
  /** Everything after "--". */
  child: string[];
  /** Fetches and decrypts, and applies --locked/--frozen unless told not to. Needs a token, so only call it when used. */
  load(enforceLock?: boolean): Promise<FetchedEnvironment>;
}

export interface Command {
  name: string;
  /** Shown by `kv <command> --help`. */
  help: string;
  /** Which of the STRICT flags it understands. */
  supports?: readonly OptionName[];
  run(ctx: Context): Promise<number> | number;
}

export const LOCK_FLAGS = ['locked', 'frozen', 'lockfile'] as const;
export const LOCK_HELP = `  --locked          Refuse unless the secrets agree with keyvault.lock (see kv verify --help)
  --frozen          Like --locked, and also refuse newer versions and added secrets
  --lockfile <file> Use this lockfile instead of the nearest keyvault.lock
`;

/** Values with their ${REFERENCES} filled in. */
export async function loadValues(ctx: Context): Promise<{ env: FetchedEnvironment; values: SecretPlaintext[] }> {
  const env = await ctx.load();
  return { env, values: resolveAll(env.secrets) };
}

export function out(text: string): number {
  process.stdout.write(text);
  return 0;
}

export const warn = (text: string): void => void process.stderr.write(`kv: ${text}\n`);
