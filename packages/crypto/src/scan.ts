// Finds known secret values in files and streams. Ordinary scanners guess from the shape of a string; here
// the real values are known, so a match is a leak and not a guess. Used by `kv scan` and `kv run --redact`.
//
// Results carry secret names, line numbers and encodings, never a value. Works on bytes, so it does not
// care about the text encoding around a match or about characters split across chunks.

import { toB64u, toHex, utf8 } from './encoding';
import { resolveReferences } from './insights';

export interface ScanTarget {
  name: string;
  value: string;
}

export interface ScanMatch {
  secret: string;
  encoding: string;
  /** 1-based. */
  line: number;
}

export interface SkippedSecret {
  name: string;
  reason: string;
}

// ------------------------------------------------------------- which values

const MIN_SCAN_LENGTH = 8;
const MIN_REDACT_LENGTH = 4;
const COMMON = new Set(['password', 'passw0rd', 'password1', 'password123', 'changeme', 'change-me', 'change_me', 'postgres', 'postgresql',
  'administrator', '12345678', '123456789', '1234567890', 'localhost', 'development', 'production', 'undefined', 'disabled', 'keyvault', 'minioadmin']);
const SENSITIVE_NAME = /(PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|PRIVATE|API_?KEY|_KEY$|^KEY$|CREDENTIAL|SALT)/i;
const WORD = /^(?:[a-z]{1,20}|[A-Z]{1,20}|[A-Z][a-z]{1,19})?\d{0,4}$/;
const wordy = (s: string) => s.split(/[-_.~+@:,/\\\s]+/).every((p) => WORD.test(p));

/** Why searching for this value would mostly produce noise, or null when it is worth searching for. */
export function skipReason(name: string, value: string): string | null {
  const v = value.trim();
  if (utf8(v).length < MIN_SCAN_LENGTH) return `shorter than ${MIN_SCAN_LENGTH} characters`;
  if (new Set(v).size < 5) return 'too repetitive';
  if (COMMON.has(v.toLowerCase())) return 'a common word';
  const url = /^[a-z][a-z0-9+.-]*:\/\/(?:([^/?#]*)@)?[^/?#]*([^?#]*)([\s\S]*)$/i.exec(v);
  if (url) {
    const [user = '', password = ''] = (url[1] ?? '').split(':');
    const plain = !url[3] && wordy(url[2]!) && wordy(user) && (!password || password.length < 4 || COMMON.has(password.toLowerCase()));
    return plain ? 'a URL without credentials' : null;
  }
  const ordinary = 'looks like an ordinary word, host or path';
  if (/^(~|\.{1,2})?\/[^/]/.test(v) && wordy(v)) return ordinary;
  // A name such as DB_PASSWORD says the value is a credential, however plain it looks.
  if (SENSITIVE_NAME.test(name)) return null;
  if (/^[\d\s.,:/+-]+$/.test(v)) return 'only digits';
  // Long runs of words may be a passphrase, so only short ones and hosts, paths and emails are skipped.
  if (wordy(v) && (v.length < 20 || /[/.@]/.test(v))) return ordinary;
  return null;
}

// ---------------------------------------------------------------- encodings

interface Pattern {
  secret: string;
  encoding: string;
  bytes: Uint8Array;
}

/** Every form of a value to look for. Keyed by the text, so a form that equals an earlier one is dropped. */
function formsOf(value: string): Map<string, string> {
  const forms = new Map<string, string>();
  const add = (encoding: string, text: string) => {
    if (text && !forms.has(text)) forms.set(text, encoding);
  };
  const v = value.trim();
  const lf = v.replace(/\r\n/g, '\n');
  add('raw', v);
  add('raw', lf);
  add('raw', lf.replace(/\n/g, '\r\n'));
  // PEM bodies are often indented (YAML) or re-wrapped, so each full line of one counts as the secret.
  if (/^-----BEGIN /m.test(v)) for (const line of lf.split('\n')) if (/^[A-Za-z0-9+/]{48,}$/.test(line)) add('raw, one line of it', line);

  // JSON.stringify, plus writers that escape "/" (PHP), non-ASCII (Python) or HTML characters (Go).
  for (const t of new Set([v, lf])) {
    const json = JSON.stringify(t).slice(1, -1);
    const ascii = (s: string, re: RegExp) => s.replace(re, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
    const nonAscii = /[\u007f-\uffff]/g;
    add('JSON-escaped', json);
    add('JSON-escaped', json.replace(/\//g, '\\/'));
    add('JSON-escaped', ascii(json, nonAscii));
    add('JSON-escaped', ascii(json.replace(/\//g, '\\/'), nonAscii));
    add('JSON-escaped', ascii(json, /[<>&\u2028\u2029]/g));
  }

  const bytes = utf8(v);
  // Throws on unpaired surrogates, which cannot come out of a decrypted secret but would crash a caller.
  const url = encodeURIComponent(new TextDecoder().decode(bytes));
  const strict = url.replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  for (const u of [url, strict, url.replace(/%20/g, '+'), strict.replace(/%20/g, '+')]) {
    add('URL-encoded', u);
    add('URL-encoded', u.replace(/%[0-9A-F]{2}/g, (h) => h.toLowerCase()));
  }
  if (bytes.length < MIN_SCAN_LENGTH) return forms;

  add('hex', toHex(bytes));
  add('hex', toHex(bytes).toUpperCase());

  const b64 = (s: string) => s.replace(/-/g, '+').replace(/_/g, '/');
  const both = (u: string) => {
    add('base64', b64(u));
    add('base64url', u);
  };
  // The value may sit anywhere inside a larger encoded text ("user:password"). Encode it after 0, 1 and 2
  // unknown bytes and keep only the characters that no neighbouring byte can change.
  for (let before = 0; before < 3; before++) {
    const padded = new Uint8Array(before + bytes.length);
    padded.set(bytes, before);
    both(toB64u(padded).slice([0, 2, 3][before], Math.floor((padded.length * 8) / 6)));
  }
  const whole = toB64u(bytes);
  both(whole); // including the last, padded character
  for (const width of [64, 76]) {
    if (whole.length <= width) continue;
    const lines = b64(whole).replace(new RegExp(`.{${width}}(?=.)`, 'g'), '$&\n');
    add('base64', lines);
    add('base64', lines.replace(/\n/g, '\r\n'));
  }
  return forms;
}

/** "postgres://app:s3cret@db" leaks just as much when only the password is pasted somewhere. */
function urlPasswords(value: string): string[] {
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/?#:@]*:([^/?#]*)@/i.exec(value.trim());
  if (!m) return [];
  try {
    return [...new Set([decodeURIComponent(m[1]!), m[1]!])];
  } catch {
    return [m[1]!];
  }
}

function patternsFor(secret: string, value: string, min: number, passwords = true): Pattern[] {
  const out: Pattern[] = [];
  for (const [text, encoding] of formsOf(value)) {
    const bytes = utf8(text);
    if (bytes.length >= min) out.push({ secret, encoding, bytes });
  }
  if (passwords) {
    for (const pw of urlPasswords(value)) {
      if (utf8(pw).length < min || COMMON.has(pw.toLowerCase())) continue;
      out.push(...patternsFor(secret, pw, min, false).map((p) => ({ ...p, encoding: `${p.encoding}, its password` })));
    }
  }
  return out;
}

// ----------------------------------------------------------------- matching

/**
 * Multi-pattern search (Wu-Manber): looks at the last two bytes of a window and skips ahead by as much as
 * all patterns allow. The cost depends on the size of the text, hardly on the number of secrets.
 */
class Matcher {
  private readonly window: number;
  private readonly shift = new Uint8Array(65536);
  private readonly buckets = new Map<number, Pattern[]>();
  private readonly byFirst: Pattern[][] = Array.from({ length: 256 }, () => []);
  readonly longest: number;

  constructor(patterns: Pattern[]) {
    this.longest = patterns.reduce((n, p) => Math.max(n, p.bytes.length), 0);
    this.window = patterns.reduce((n, p) => Math.min(n, p.bytes.length), 8);
    this.shift.fill(this.window - 1);
    for (const p of patterns) {
      const b = p.bytes;
      for (let j = 1; j < this.window; j++) {
        const pair = (b[j - 1]! << 8) | b[j]!;
        this.shift[pair] = Math.min(this.shift[pair]!, this.window - 1 - j);
      }
      const key = tail4(b, this.window - 1);
      const bucket = this.buckets.get(key);
      if (bucket) bucket.push(p);
      else this.buckets.set(key, [p]);
      this.byFirst[b[0]!]!.push(p);
    }
    for (const list of this.byFirst) list.sort((x, y) => y.bytes.length - x.bytes.length);
  }

  /** Calls back for every match, ordered by start. */
  find(text: Uint8Array, onMatch: (p: Pattern, start: number) => void): void {
    if (!this.longest) return;
    const { shift, window } = this;
    for (let i = window - 1; i < text.length; ) {
      const skip = shift[(text[i - 1]! << 8) | text[i]!]!;
      if (skip) {
        i += skip;
        continue;
      }
      const start = i - window + 1;
      for (const p of this.buckets.get(tail4(text, i)) ?? []) {
        if (start + p.bytes.length <= text.length && startsWith(text, start, p.bytes, p.bytes.length)) onMatch(p, start);
      }
      i++;
    }
  }

  /** The earliest position from which the rest of the text could still grow into a match. */
  unfinished(text: Uint8Array): number {
    for (let at = Math.max(0, text.length - this.longest + 1); at < text.length; at++) {
      const rest = text.length - at;
      for (const p of this.byFirst[text[at]!]!) {
        if (p.bytes.length <= rest) break; // sorted by length
        if (startsWith(text, at, p.bytes, rest)) return at;
      }
    }
    return text.length;
  }
}

const tail4 = (b: Uint8Array, i: number) => (b[i - 3]! << 24) | (b[i - 2]! << 16) | (b[i - 1]! << 8) | b[i]!;

function startsWith(text: Uint8Array, at: number, pattern: Uint8Array, length: number): boolean {
  for (let i = 0; i < length; i++) if (text[at + i] !== pattern[i]) return false;
  return true;
}

// ------------------------------------------------------------------ scanning

export interface SecretScanner {
  /** Names of the secrets being searched for. */
  readonly searched: string[];
  readonly skipped: SkippedSecret[];
  /** At most one match per secret and line. */
  scan(content: Uint8Array): ScanMatch[];
}

export function createScanner(targets: ScanTarget[], ignore: Iterable<string> = []): SecretScanner {
  const ignored = new Set(ignore);
  const resolved = resolveReferences(targets);
  const searched: string[] = [];
  const skipped: SkippedSecret[] = [];
  const patterns: Pattern[] = [];
  for (const { name } of targets) {
    // Leaks hold the value an app sees, so look for the resolved one. A broken reference stays as stored.
    const { value } = resolved.get(name)!;
    const reason = ignored.has(name) ? 'ignored on request' : skipReason(name, value);
    if (reason) {
      skipped.push({ name, reason });
    } else {
      searched.push(name);
      patterns.push(...patternsFor(name, value, MIN_SCAN_LENGTH));
    }
  }
  const matcher = new Matcher(patterns);
  return {
    searched,
    skipped,
    scan(content) {
      const out: ScanMatch[] = [];
      const seen = new Set<string>();
      let line = 1;
      let counted = 0;
      matcher.find(content, (p, start) => {
        for (; counted < start; counted++) if (content[counted] === 10) line++;
        const key = `${line} ${p.secret}`;
        if (seen.has(key)) return;
        seen.add(key);
        out.push({ secret: p.secret, encoding: p.encoding, line });
      });
      return out;
    },
  };
}

/** File contents as searchable bytes, or null for binary data (git's rule: a NUL near the start). */
export function toScannable(content: Uint8Array): Uint8Array | null {
  // Windows PowerShell's ">" writes UTF-16, which would otherwise pass for binary.
  if (content[0] === 0xff && content[1] === 0xfe) return utf8(new TextDecoder('utf-16le').decode(content));
  if (content[0] === 0xfe && content[1] === 0xff) return utf8(new TextDecoder('utf-16be').decode(content));
  return content.subarray(0, 8000).includes(0) ? null : content;
}

// ----------------------------------------------------------------- redaction

const MASK = utf8('[redacted]');

export interface Redactor {
  /** Secrets too short to mask without wrecking the output. */
  readonly unmasked: string[];
  /** A redactor for one stream. push() returns what is safe to print now, end() the rest. */
  stream(): { push(chunk: Uint8Array): Uint8Array; end(): Uint8Array };
}

/**
 * Masks secrets in output. Unlike a scan it does not judge how secret a value looks: everything of four
 * bytes or more is masked, because a stray mask costs less than a leak.
 */
export function createRedactor(secrets: ScanTarget[]): Redactor {
  const masked = (s: ScanTarget) => utf8(s.value.trim()).length >= MIN_REDACT_LENGTH;
  const matcher = new Matcher(secrets.filter(masked).flatMap((s) => patternsFor(s.name, s.value, MIN_REDACT_LENGTH)));
  return {
    unmasked: secrets.filter((s) => s.value.trim() && !masked(s)).map((s) => s.name),
    stream() {
      // Bytes that may be the start of a secret and so cannot be printed yet. Nothing else is held back.
      let held: Uint8Array = new Uint8Array(0);
      // How many of the held bytes belong to a match whose mask was already printed.
      let covered = 0;

      const run = (chunk: Uint8Array, final: boolean): Uint8Array => {
        const text = new Uint8Array(held.length + chunk.length);
        text.set(held);
        text.set(chunk, held.length);
        // Every match that starts before `safe` is complete, so [0, safe) can be decided now.
        const safe = final ? text.length : matcher.unfinished(text);

        // `done` is the end of what was printed or masked so far. Overlapping and touching matches share one
        // mask, so a match can also start inside a mask printed for an earlier chunk.
        const parts: Uint8Array[] = [];
        let done = covered;
        let masking = covered > 0;
        matcher.find(text, (p, start) => {
          if (start >= safe) return;
          if (start > done || !masking) {
            parts.push(text.subarray(done, start), MASK);
            masking = true;
          }
          done = Math.max(done, start + p.bytes.length);
        });
        if (done < safe) {
          parts.push(text.subarray(done, safe));
          done = safe;
        }
        held = text.slice(safe);
        covered = done - safe;

        const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
        let at = 0;
        for (const p of parts) {
          out.set(p, at);
          at += p.length;
        }
        return out;
      };
      return { push: (chunk) => run(chunk, false), end: () => run(new Uint8Array(0), true) };
    },
  };
}
