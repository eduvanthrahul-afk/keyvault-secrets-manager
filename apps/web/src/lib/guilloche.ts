// Guilloche: the interlaced line work engraved on banknotes and certificates so that a changed copy is
// easy to spot. Here the line work is computed from bytes (a key or a ciphertext), so two different
// inputs give visibly different seals. Pure geometry, no dependencies: the landing page uses it too.

const TAU = Math.PI * 2;

/** A closed curve r(θ) sampled into an SVG path centred on (c, c). */
export function ring(r: (t: number) => number, c: number, steps: number): string {
  let d = '';
  for (let i = 0; i < steps; i++) {
    const t = (i / steps) * TAU - Math.PI / 2;
    const q = r(t);
    d += `${i ? 'L' : 'M'}${(c + q * Math.cos(t)).toFixed(2)} ${(c + q * Math.sin(t)).toFixed(2)}`;
  }
  return `${d}Z`;
}

/** `strands` copies of one wave, evenly out of phase: the woven band of a banknote rosette. */
export function weave(c: number, radius: number, amp: number, lobes: number, strands: number, harmonic = 0, steps = lobes * 16): string {
  let d = '';
  for (let s = 0; s < strands; s++) {
    const p = (s / strands) * TAU;
    d += ring((t) => radius + amp * (Math.cos(lobes * t + p) + harmonic * Math.cos(2 * lobes * t - p)) / (1 + harmonic), c, steps);
  }
  return d;
}

export interface SealShape { hue: number; outer: string; inner: string; core: string; marks: [number, number][] }

const MARKS = 16;

function edgeMarks(h: Uint8Array): [number, number][] {
  const marks: [number, number][] = [];
  for (let i = 0; i < MARKS; i++) {
    if (((h[8 + (i >> 3)]! >> (i & 7)) & 1) === 0) continue;
    const t = (i / MARKS) * TAU - Math.PI / 2;
    marks.push([50 + 45.5 * Math.cos(t), 50 + 45.5 * Math.sin(t)]);
  }
  return marks;
}

/**
 * The seal of a digest on a 100x100 field. What someone comparing two seals can count: 16 edge marks
 * (one bit each), 6 to 13 outer lobes, 3 to 10 inner petals, and one of 12 inks.
 */
export function sealShape(h: Uint8Array): SealShape {
  const outerLobes = 6 + (h[1]! % 8);
  const petals = 3 + (h[2]! % 8);
  const depth = 5 + (h[3]! % 4) * 1.5;
  const reach = 0.55 + (h[4]! % 4) * 0.12;
  return {
    hue: (h[0]! % 12) * 30,
    outer: weave(50, 32, depth, outerLobes, 4, (h[5]! % 3) * 0.25),
    inner: weave(50, 17, 17 * reach, petals, 3, 0, 120),
    core: ring((t) => 6 + 2 * Math.cos(petals * t), 50, 60),
    marks: edgeMarks(h),
  };
}

/** Too small for line work: the outer lobes as a solid blank with the petals cut out of it. */
export function sealGlyph(h: Uint8Array, withMarks: boolean): { hue: number; d: string; marks: [number, number][] } {
  const outerLobes = 6 + (h[1]! % 8);
  const petals = 3 + (h[2]! % 8);
  const scale = withMarks ? 0.8 : 1;
  return {
    hue: (h[0]! % 12) * 30,
    d: ring((t) => scale * (43 + 5 * Math.cos(outerLobes * t)), 50, outerLobes * 10) + ring((t) => scale * (19 + 9 * Math.cos(petals * t)), 50, petals * 12),
    marks: withMarks ? edgeMarks(h) : [],
  };
}
