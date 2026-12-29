import { analyzeHealth } from '@keyvault/crypto';
import { LOCK_FLAGS, LOCK_HELP, loadValues, out, type Command } from '../command';
import { CliError, doctorJson, format, formatNames, parseFailOn, printable, shouldFail, writeSecretFile } from '../core';

export const list: Command = {
  name: 'list',
  help: `kv list

Prints the names of the secrets the token can read, one per line. Never prints values.
`,
  run: async (ctx) => out(formatNames((await ctx.load()).secrets)),
};

export const exportCmd: Command = {
  name: 'export',
  help: `kv export [--format dotenv|json|shell] [--out <file> [--force]] [--locked|--frozen]

Prints all secrets, or writes them to a file.

  -f, --format      dotenv (default), json or shell
  --out <file>      Write to a new file with mode 0600
  --force           Overwrite the file if it exists
${LOCK_HELP}`,
  supports: LOCK_FLAGS,
  async run(ctx) {
    const { values } = await loadValues(ctx);
    const text = format(values, ctx.opts.format);
    if (!ctx.opts.out) return out(text);
    writeSecretFile(ctx.opts.out, text, ctx.opts.force);
    return 0;
  },
};

export const get: Command = {
  name: 'get',
  help: `kv get <NAME> [--locked|--frozen]

Prints one secret's value. The trailing newline is left out when the output is not a terminal.

${LOCK_HELP}`,
  supports: LOCK_FLAGS,
  async run(ctx) {
    const name = ctx.args[0];
    if (!name) throw new CliError('Usage: kv get <NAME>');
    const { env, values } = await loadValues(ctx);
    const s = values.find((x) => x.name === name);
    if (!s) throw new CliError(`${name} is not set in ${printable(env.environmentName)}`);
    return out(s.value + (process.stdout.isTTY ? '\n' : ''));
  },
};

export const whoami: Command = {
  name: 'whoami',
  help: `kv whoami

Shows which project and environment the token reads.
`,
  async run(ctx) {
    const env = await ctx.load();
    return out(`project:     ${env.projectId}\nenvironment: ${printable(env.environmentName)} (${env.environmentId})\nsecrets:     ${env.secrets.length}\n`);
  },
};

export const doctor: Command = {
  name: 'doctor',
  help: `kv doctor [--json] [--fail-on critical|warning]

Checks secrets for live keys in the wrong place, weak values and broken references.
Exit code 2 on critical findings, or on warnings too with --fail-on warning.

  --json            Print a JSON report
  --fail-on <level> critical (default) or warning
`,
  async run(ctx) {
    const failOn = parseFailOn(ctx.opts['fail-on']);
    const env = await ctx.load();
    const { score, findings } = analyzeHealth([{ slug: env.environmentSlug, name: env.environmentName, secrets: env.secrets }]);
    if (ctx.opts.json) {
      out(doctorJson(env.environmentName, score, findings));
    } else {
      const icon = { critical: 'x', warning: '!', info: '-' } as const;
      let text = `${printable(env.environmentName)}: health ${score}/100, ${findings.length} finding(s)\n`;
      for (const f of findings) text += `  [${icon[f.severity]}] ${f.secret}: ${f.message}\n      ${f.fix}\n`;
      out(text);
    }
    return shouldFail(findings, failOn) ? 2 : 0;
  },
};
