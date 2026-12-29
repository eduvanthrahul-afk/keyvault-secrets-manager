import { describe, expect, it } from 'vitest';
import { createRedactor, createScanner, fromUtf8, skipReason, toHex, toScannable, utf8 } from '../src';

const b64 = (s: string) => btoa(String.fromCharCode(...utf8(s)));
const utf16 = (s: string, big = false) => Uint8Array.from([...s].flatMap((c) => {
  const bytes = [c.charCodeAt(0) & 255, c.charCodeAt(0) >> 8];
  return big ? bytes.reverse() : bytes;
}));
const KEY = 'sk+9f/aQ7_zÖ"x&Lm2';
const PEM = `-----BEGIN PRIVATE KEY-----\n${'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDJ4eYh3kPz7QaX'.slice(0, 64)}\n${'Zq8sVb2nT5wYc1RfGh6JkLm9PoIuYtReWqAsDfGhJkLzXcVbNm0123456789+/ab'.slice(0, 64)}\nc2hvcnQ=\n-----END PRIVATE KEY-----\n`;
const scanner = createScanner([{ name: 'KEY', value: KEY }, { name: 'PEM', value: PEM }, { name: 'DB', value: 'postgres://app:p%40ss-w0rd!9@db/app' }]);
const hits = (text: string) => scanner.scan(utf8(text)).map((m) => `${m.secret}:${m.line}:${m.encoding}`);

describe('scan', () => {
  it('finds values as they are, with the right line', () => {
    expect(hits(`a\r\nb\nx = '${KEY}'\n`)).toEqual(['KEY:3:raw']);
    expect(hits(`${KEY}${KEY}\n${KEY}`)).toEqual(['KEY:1:raw', 'KEY:2:raw']); // one per line
    expect(hits(KEY.slice(0, -1))).toEqual([]);
  });

  it('finds base64 at every alignment and whatever surrounds the value', () => {
    for (const before of ['', 'u', 'us', 'usr', 'user:', '\xff\xfe']) {
      for (const after of ['', '!', '!!', '!!!']) {
        const enc = b64(before + KEY + after);
        expect(hits(`Authorization: Basic ${enc}`), before + after).toEqual([expect.stringMatching(/^KEY:1:base64/)]);
        expect(hits(enc.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, ''))).toEqual([expect.stringMatching(/^KEY:1:base64/)]);
      }
    }
  });

  it('finds hex, URL and JSON forms', () => {
    const hex = toHex(utf8(KEY));
    expect(hits(hex)).toEqual(['KEY:1:hex']);
    expect(hits(hex.toUpperCase())).toEqual(['KEY:1:hex']);
    expect(hits(`https://x/?k=${encodeURIComponent(KEY)}`)).toEqual(['KEY:1:URL-encoded']);
    expect(hits(encodeURIComponent(KEY).replace(/%../g, (h) => h.toLowerCase()))).toEqual(['KEY:1:URL-encoded']);
    expect(hits(JSON.stringify({ k: KEY }))).toEqual(['KEY:1:JSON-escaped']);
    expect(hits(JSON.stringify(KEY).replace('/', '\\/'))).toEqual(['KEY:1:JSON-escaped']);
    expect(hits(JSON.stringify(KEY).replace('Ö', '\\u00d6'))).toEqual(['KEY:1:JSON-escaped']);
    expect(hits(JSON.stringify(KEY).replaceAll('&', '\\u0026'))).toEqual(['KEY:1:JSON-escaped']);
  });

  it('finds multi-line values with other line endings, on one line, indented or wrapped', () => {
    expect(hits(PEM)).toContain('PEM:1:raw');
    expect(hits(PEM.replace(/\n/g, '\r\n'))).toContain('PEM:1:raw');
    expect(hits(`KEY="${PEM.replace(/\n/g, '\\n')}"`)).toEqual(['PEM:1:JSON-escaped']);
    expect(hits(PEM.replace(/^/gm, '    '))).toEqual(['PEM:2:raw, one line of it', 'PEM:3:raw, one line of it']);
    expect(hits(b64(PEM.trim()).replace(/.{76}/g, '$&\n'))).toEqual(['PEM:1:base64']);
    expect(hits('-----BEGIN PRIVATE KEY-----\nsome other key\n')).toEqual([]);
  });

  it('finds the password of a connection string on its own', () => {
    expect(hits('PGPASSWORD=p@ss-w0rd!9')).toEqual(['DB:1:raw, its password']);
    expect(hits('p%40ss-w0rd!9')).toEqual(['DB:1:URL-encoded, its password']);
  });

  it('searches for values with references filled in', () => {
    const s = createScanner([{ name: 'PW', value: 'q8Zt-51xY' }, { name: 'URL', value: 'db://${PW}@h1/x' }]);
    expect(s.scan(utf8('db://q8Zt-51xY@h1/x')).map((m) => m.secret).sort()).toEqual(['PW', 'URL']);
  });

  it('agrees with a naive search on random data', () => {
    let seed = 7;
    const rnd = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
    for (let round = 0; round < 200; round++) {
      const word = () => Array.from({ length: 8 + rnd(6) }, () => 'abcde7'[rnd(6)]).join('');
      const values = Array.from({ length: 5 }, (_, i) => ({ name: `S${i}_KEY`, value: word() })).filter((v) => !skipReason(v.name, v.value));
      const text = Array.from({ length: 30 }, () => (rnd(4) ? word() : values[rnd(values.length)]?.value ?? '') + (rnd(5) ? '' : '\n')).join('');
      const expected = text.split('\n').flatMap((l, i) => values.filter((v) => l.includes(v.value)).map((v) => `${i + 1} ${v.name}`));
      expect(createScanner(values).scan(utf8(text)).map((m) => `${m.line} ${m.secret}`).sort()).toEqual(expected.sort());
    }
  });

  it('is fast with many secrets', () => {
    const many = Array.from({ length: 500 }, (_, i) => ({ name: `K${i}`, value: toHex(utf8(`secret-${i}-${i * 7919}`)) }));
    const s = createScanner(many);
    const text = utf8('const answer = compute(input, { retries: 3 }); // https://example.com/docs\n'.repeat(140_000)); // 10 MB
    const start = performance.now();
    expect(s.scan(text)).toEqual([]);
    expect(performance.now() - start).toBeLessThan(3000);
  });

  it('skips values that would match everywhere and says why', () => {
    const skip = (name: string, value: string) => skipReason(name, value) !== null;
    for (const v of ['', 'true', '5432', 'production', 'eu-central-1', '123456789012', 'https://api.example.com/v1', 'db.internal.example.com', '/var/lib/app', 'ops@example.com']) {
      expect(skip('SETTING', v), v).toBe(true);
    }
    for (const v of ['https://hooks.slack.com/services/T024BE7LD/B0/x8Kq', 'postgres://app:hunter22x@db/app', 'https://9f8e7d6c5b4a@sentry.io/1', 'correct horse battery staple', 'aB3xK9mQ']) {
      expect(skip('SETTING', v), v).toBe(false);
    }
    // The name tells: this is a credential even though it looks plain.
    expect(skip('DB_PASSWORD', 'sunflower')).toBe(false);
    expect(skip('DB_PASSWORD', '83920174')).toBe(false);
    expect(skip('DB_PASSWORD', 'postgres')).toBe(true);
    expect(skip('TOKEN_URL', 'https://auth.example.com/oauth/token')).toBe(true);
    const s = createScanner([{ name: 'ENV', value: 'production' }, { name: 'KEY', value: KEY }, { name: 'NOISY', value: 'x9-y8-z7-w6' }], ['NOISY']);
    expect(s.searched).toEqual(['KEY']);
    expect(s.skipped.map((x) => x.name)).toEqual(['ENV', 'NOISY']);
    expect(s.scan(utf8('production x9-y8-z7-w6'))).toEqual([]);
  });

  it('reads UTF-16 with a BOM and recognises binary data', () => {
    expect(scanner.scan(toScannable(utf16(`\ufeffa\n${KEY}`))!)).toMatchObject([{ secret: 'KEY', line: 2 }]);
    expect(scanner.scan(toScannable(utf16(`\ufeff${KEY}`, true))!)).toHaveLength(1);
    expect(toScannable(Uint8Array.of(0x7f, 0x45, 0, 1))).toBeNull();
  });
});

describe('redaction', () => {
  const secrets = [{ name: 'KEY', value: KEY }, { name: 'PIN', value: '4711' }, { name: 'LONG', value: '4711-and-more' }, { name: 'AA', value: 'aaaa' }, { name: 'X', value: 'on' }];
  const redactor = createRedactor(secrets);
  const pieces = (bytes: Uint8Array, size: number) => {
    const s = redactor.stream();
    const out: Uint8Array[] = [];
    for (let i = 0; i < bytes.length; i += size) out.push(s.push(bytes.subarray(i, i + size)));
    out.push(s.end());
    return fromUtf8(Uint8Array.from(out.flatMap((o) => [...o])));
  };

  it('gives the same result for every chunk size, including splits inside characters', () => {
    const text = `é ${KEY} 4711 4711-and-more 4711-and 日本 user=${b64(`me:${KEY}`)} aaaaaaaaaa end ${KEY.slice(0, 9)}`;
    const whole = pieces(utf8(text), 1e6);
    expect(whole).toMatch(/^é \[redacted\] \[redacted\] \[redacted\] \[redacted\]-and 日本 user=.{0,6}\[redacted\].{0,4} \[redacted\] end /);
    for (const s of [KEY, '4711', 'aaaa', '-more']) expect(whole).not.toContain(s);
    expect(whole.endsWith(KEY.slice(0, 9))).toBe(true); // an unfinished match is ordinary text
    for (let size = 1; size < 40; size++) expect(pieces(utf8(text), size), `chunk size ${size}`).toBe(whole);
  });

  it('holds back only what could become a secret', () => {
    const s = redactor.stream();
    expect(fromUtf8(s.push(utf8('Continue? [y/N] ')))).toBe('Continue? [y/N] ');
    expect(fromUtf8(s.push(utf8('port 47')))).toBe('port ');
    expect(fromUtf8(s.push(utf8('12\n')))).toBe('4712\n');
  });

  it('does not hold back an endless repetition of a secret', () => {
    const s = redactor.stream();
    let printed = '';
    for (let i = 0; i < 1000; i++) printed += fromUtf8(s.push(utf8('aaa')));
    printed += fromUtf8(s.push(utf8(' done'))) + fromUtf8(s.end());
    expect(printed).toBe('[redacted] done');
  });

  it('passes other bytes through unchanged and names what it cannot mask', () => {
    const bin = Uint8Array.of(0, 255, 128, 13, 10, 0xc3);
    expect([...redactor.stream().push(bin)]).toEqual([...bin]);
    expect(redactor.unmasked).toEqual(['X']);
    const none = createRedactor([]).stream();
    expect(fromUtf8(none.push(utf8('hi')))).toBe('hi');
  });
});
