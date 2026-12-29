import '../styles/guardians.css';

/** A key cut into `total` pieces with `filled` of them present; the mark shows how many are needed. */
export function Quorum({ total, need, filled, label }: { total: number; need: number; filled: number; label: string }) {
  return (
    <div className="quorum" role="img" aria-label={label}>
      <span className="bow" data-done={filled >= need || undefined} />
      {Array.from({ length: total }, (_, i) => (
        <span key={i} className="piece" data-on={i < filled || undefined} data-last={i === need - 1 && need < total ? true : undefined} />
      ))}
    </div>
  );
}
