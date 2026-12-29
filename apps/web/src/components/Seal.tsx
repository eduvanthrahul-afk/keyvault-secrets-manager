import { useMemo } from 'react';
import { sealGlyph, sealShape } from '../lib/guilloche';

/** The engraved seal of a 32-byte digest. Decorative unless it has a title. */
export function Seal({ digest, size, title, className = '' }: { digest: Uint8Array; size: number; title?: string; className?: string }) {
  const art = useMemo(() => (size < 44 ? { glyph: sealGlyph(digest, size >= 24) } : { shape: sealShape(digest) }), [digest, size]);
  const { hue, marks } = art.glyph ?? art.shape!;
  return (
    <svg className={`seal ${className}`} width={size} height={size} viewBox="0 0 100 100" style={{ '--seal-hue': hue } as React.CSSProperties}
      role={title ? 'img' : undefined} aria-label={title} aria-hidden={title ? undefined : true}>
      {title && <title>{title}</title>}
      {art.glyph ? <path d={art.glyph.d} fillRule="evenodd" className="seal-solid" /> : (
        <>
          <circle cx="50" cy="50" r="49" className="seal-field" />
          <path d={art.shape!.outer} className="seal-line" strokeWidth={size < 64 ? 1.7 : 1} />
          <path d={art.shape!.inner} className="seal-line two" strokeWidth={size < 64 ? 1.9 : 1.1} />
          <path d={art.shape!.core} className="seal-solid" />
        </>
      )}
      {marks.map(([x, y]) => <circle key={`${x}${y}`} cx={x} cy={y} r={art.glyph ? 3.6 : 2.6} className="seal-solid" />)}
    </svg>
  );
}
