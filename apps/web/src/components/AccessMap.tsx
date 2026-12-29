import { useEffect, useRef, useState } from 'react';
import { holders, type AccessModel, type Principal } from '../lib/access';
import type { EnvironmentView } from '../lib/api';
import { Identicon } from './Identicon';

const HEAD = 26; // group heading
const clip = (s: string, px: number, per = 6.7) => { const n = Math.max(3, Math.floor(px / per)); return s.length > n ? `${s.slice(0, n - 1)}…` : s; };
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * Every person and token on the left, every environment on the right, one engraved line per key held.
 * Drawn at real pixel size from the measured width, so text stays readable from a phone to a desktop.
 * Clicking is a shortcut: the picker and the table on the page do the same for keyboards and screen readers.
 */
export function AccessMap({ model, environments, focus, onFocus, meId }: {
  model: AccessModel; environments: EnvironmentView[]; focus: string | null; onFocus: (id: string | null) => void; meId: string;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const ro = new ResizeObserver(([e]) => setWidth(Math.floor(e!.contentRect.width)));
    ro.observe(box.current!);
    return () => ro.disconnect();
  }, []);

  const n = model.principals.length;
  const rowH = n <= 12 ? 38 : n <= 24 ? 28 : 20;
  const narrow = width < 560;
  const seal = narrow ? 0 : rowH >= 38 ? 28 : rowH >= 28 ? 22 : 0;
  const left = Math.min(230, width * 0.36);
  const right = narrow ? 104 : 124;
  const x1 = left + 6;
  const x2 = width - right - 12;

  // Rows, with a heading above the people and above the tokens.
  const y = new Map<string, number>();
  const heads: { label: string; y: number }[] = [];
  let cursor = 0;
  for (const [kind, label] of [['person', 'People'], ['token', 'Access tokens']] as const) {
    const group = model.principals.filter((p) => p.kind === kind);
    if (!group.length) continue;
    if (cursor) cursor += 10;
    heads.push({ label, y: cursor + 15 });
    cursor += HEAD;
    for (const p of group) { y.set(p.id, cursor + rowH / 2); cursor += rowH; }
  }

  // Environments: a bar whose length is the number of keys, so width of the bundle reads as exposure.
  const counts = environments.map((e) => holders(model, e.id).length);
  const threads = counts.reduce((a, b) => a + b, 0);
  const minBar = narrow ? 74 : 64;
  const height = Math.max(cursor, environments.length * (minBar + 14)) + 6;
  const gap = 16;
  const pitch = Math.min(9, Math.max(1.5, (height - environments.length * (gap + 20)) / Math.max(1, threads)));
  const bars = counts.map((c) => Math.max(minBar, c * pitch + 14));
  const spare = (height - bars.reduce((a, b) => a + b, 0)) / (environments.length + 1);
  let top = spare;
  const nodes = environments.map((env, i) => { const node = { env, y: top, h: bars[i]!, count: counts[i]! }; top += bars[i]! + spare; return node; });

  const lit = (p: Principal, envId: string) => !focus || focus === p.id || focus === `e:${envId}`;
  const envLit = (envId: string) => !focus || focus.startsWith('e:') ? !focus || focus === `e:${envId}` : !!model.principals.find((p) => p.id === focus)?.reach.includes(envId);
  const rowLit = (p: Principal) => !focus || focus === p.id || (focus.startsWith('e:') && p.reach.includes(focus.slice(2)));
  const toggle = (id: string) => onFocus(focus === id ? null : id);
  const people = model.principals.filter((p) => p.kind === 'person').length;

  return (
    <div ref={box} className="amap">
      {width > 0 && (
        <svg width={width} height={height} role="img"
          aria-label={`${plural(people, 'person', 'people')} and ${plural(n - people, 'access token')} connected to the environments they can open. ${nodes.map((d) => `${d.env.name}: ${d.count}`).join(', ')}. The table below has the same information.`}>
          <g fill="none">
            {nodes.flatMap(({ env, y: ny, h }) => {
              const who = holders(model, env.id);
              const start = ny + h / 2 - ((who.length - 1) * pitch) / 2;
              return who.map((p, i) => {
                const a = y.get(p.id)!;
                const b = start + i * pitch;
                const mid = (x1 + x2) / 2;
                return <path key={p.id + env.id} d={`M${x1} ${a}C${mid} ${a} ${mid} ${b} ${x2} ${b}`}
                  className={`amap-line ${p.kind} ${focus ? (lit(p, env.id) ? 'on' : 'off') : ''}`} />;
              });
            })}
          </g>
          {heads.map((h) => <text key={h.label} x="8" y={h.y} className="amap-head">{h.label}</text>)}
          {model.principals.map((p) => {
            const cy = y.get(p.id)!;
            const tx = seal ? 8 + seal + 9 : 8;
            const you = p.kind === 'person' && p.member.userId === meId ? ' (you)' : '';
            return (
              <g key={p.id} className={`amap-row ${focus === p.id ? 'sel' : ''} ${rowLit(p) ? '' : 'dim'}`} onClick={() => toggle(p.id)}>
                <title>{p.name}{p.kind === 'person' ? `, ${p.member.email}` : ', access token'}</title>
                <rect x="0" y={cy - rowH / 2 + 1} width={left} height={rowH - 2} rx="4" />
                {!!seal && p.kind === 'person' && <g transform={`translate(8 ${cy - seal / 2})`}><Identicon publicKey={p.member.publicKey} size={seal} /></g>}
                {!!seal && p.kind === 'token' && <path transform={`translate(${8 + seal / 2 - 8} ${cy - 8})`} d="M2 3h12v10H2zM5 6.5 7 8.5 5 10.5M8.5 10.5h3" className="amap-token" />}
                <text x={tx} y={cy + 4}>{clip(p.name + you, left - tx - 6)}</text>
                {p.reach.length > 0 && <circle cx={x1} cy={cy} r="2.6" className={`amap-knot ${p.kind}`} />}
              </g>
            );
          })}
          {nodes.map(({ env, y: ny, h }) => {
            const who = holders(model, env.id);
            const ppl = who.filter((p) => p.kind === 'person').length;
            const hidden = model.hiddenTokens.find((t) => t.env.id === env.id)?.count;
            const lines = [plural(ppl, 'person', 'people'), hidden ? `${plural(hidden, 'token')} hidden` : plural(who.length - ppl, 'token'), ...(h >= 64 ? [plural(env.secretCount, 'secret')] : [])];
            const ty = ny + h / 2 - (lines.length * 16) / 2 + 3;
            return (
              <g key={env.id} data-env={env.slug} className={`amap-env ${focus === `e:${env.id}` ? 'sel' : ''} ${envLit(env.id) ? '' : 'dim'}`} onClick={() => toggle(`e:${env.id}`)}>
                <rect x={x2 + 8} y={ny} width={right + 4} height={h} rx="4" className="hit" />
                <rect x={x2} y={ny} width="5" height={h} rx="2.5" className="bar" />
                <text x={x2 + 18} y={ty} className="name">{clip(env.name, right - 14, 7.6)}</text>
                {lines.map((l, i) => <text key={i} x={x2 + 18} y={ty + 17 + i * 16} className="sub">{l}</text>)}
              </g>
            );
          })}
        </svg>
      )}
    </div>
  );
}
