import { estimatePasswordBits } from '@keyvault/crypto';
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
} from 'react';
import { Icon } from './Icon';

export { Icon };

// -------------------------------------------------------------- buttons

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'brass' | 'danger' | 'ghost' | 'default';
  size?: 'sm' | 'lg' | 'icon';
  busy?: boolean;
  block?: boolean;
};

export function Button({ variant = 'default', size, busy, block, className, children, disabled, ...rest }: BtnProps) {
  const cls = ['btn', variant !== 'default' && variant, size, block && 'block', className].filter(Boolean).join(' ');
  return (
    <button className={cls} disabled={disabled || busy} aria-busy={busy || undefined} {...rest}>
      {busy && <span className="spinner" aria-hidden="true" />}
      {children}
    </button>
  );
}

// ---------------------------------------------------------------- menu

/**
 * Small dropdown: a trigger button plus a popover of items. The popover is
 * position: fixed so it is not clipped by scrolling parents such as .tabs.
 */
export function Menu({ trigger, label, triggerClassName = 'btn sm', align = 'end', children }: {
  trigger: ReactNode;
  label: string;
  triggerClassName?: string;
  align?: 'start' | 'end';
  children: (close: () => void) => ReactNode;
}) {
  const [pos, setPos] = useState<{ top: number; left?: number; right?: number } | null>(null);
  const wrap = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const id = useId();
  const close = useCallback(() => setPos(null), []);
  const open = () => {
    const r = btn.current!.getBoundingClientRect();
    setPos(align === 'end' ? { top: r.bottom + 6, right: window.innerWidth - r.right } : { top: r.bottom + 6, left: r.left });
  };
  useEffect(() => {
    if (!pos) return;
    wrap.current?.querySelector<HTMLElement>('[role=menuitem]')?.focus();
    const onDown = (e: MouseEvent) => { if (!wrap.current?.contains(e.target as Node)) close(); };
    const onKey = (e: KeyboardEvent) => {
      const items = Array.from(wrap.current?.querySelectorAll<HTMLElement>('[role=menuitem]') ?? []);
      const i = items.indexOf(document.activeElement as HTMLElement);
      if (e.key === 'Escape') { e.stopPropagation(); close(); btn.current?.focus(); }
      else if (e.key === 'ArrowDown') { e.preventDefault(); items[(i + 1) % items.length]?.focus(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); items[(i - 1 + items.length) % items.length]?.focus(); }
      else if (e.key === 'Tab') close();
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey, true);
    window.addEventListener('resize', close);
    window.addEventListener('scroll', close, true);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey, true);
      window.removeEventListener('resize', close);
      window.removeEventListener('scroll', close, true);
    };
  }, [pos, close]);
  return (
    <div className="menu-wrap" ref={wrap}>
      <button ref={btn} type="button" className={triggerClassName} aria-haspopup="menu" aria-expanded={!!pos} aria-controls={pos ? id : undefined}
        aria-label={label} title={label} onClick={() => (pos ? close() : open())}>
        {trigger}
      </button>
      {pos && <div id={id} className="menu" role="menu" aria-label={label} style={pos} onClick={close}>{children(close)}</div>}
    </div>
  );
}

// --------------------------------------------------------------- fields

type FieldProps = InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: ReactNode; error?: string | null; code?: boolean };

export function Field({ label, hint, error, code, className, ...rest }: FieldProps) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} className={`input ${code ? 'code' : ''} ${className ?? ''}`} aria-invalid={error ? true : undefined}
        aria-describedby={hint || error ? `${id}-d` : undefined} {...rest} />
      {error ? <span id={`${id}-d`} className="error">{error}</span> : hint ? <span id={`${id}-d`} className="hint">{hint}</span> : null}
    </div>
  );
}

export function PasswordMeter({ password }: { password: string }) {
  const bits = estimatePasswordBits(password);
  const level = password.length < 12 ? 1 : bits < 60 ? 1 : bits < 80 ? 2 : 3;
  const label = password.length === 0 ? 'Use 12+ characters. A few unrelated words works well.'
    : password.length < 12 ? `${12 - password.length} more characters needed`
    : level === 1 ? 'Weak: add length or variety' : level === 2 ? 'Fair: longer is better' : 'Strong';
  return (
    <div className="stack" style={{ '--gap': '6px' } as React.CSSProperties}>
      <div className="meter" data-level={level} aria-hidden="true">
        <span style={{ width: `${Math.min(100, (bits / 100) * 100)}%` }} />
      </div>
      <span className="xs faint" aria-live="polite">{label}</span>
    </div>
  );
}

// --------------------------------------------------------------- modal

export function Modal({ open, onClose, title, children, footer, wide, description }: {
  open: boolean; onClose: () => void; title: string; children: ReactNode; footer?: ReactNode; wide?: boolean; description?: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} aria-labelledby={titleId} className={`modal ${wide ? 'wide' : ''}`} onClose={onClose} onCancel={(e) => { e.preventDefault(); onClose(); }}
      onClick={(e) => { if (e.target === ref.current) onClose(); }}>
      {open && (
        <>
          <div className="modal-head">
            <div>
              <h3 id={titleId}>{title}</h3>
              {description && <p className="small muted" style={{ marginTop: 6 }}>{description}</p>}
            </div>
            <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close"><Icon name="x" /></Button>
          </div>
          <div className="modal-body">{children}</div>
          {footer && <div className="modal-foot">{footer}</div>}
        </>
      )}
    </dialog>
  );
}

// --------------------------------------------------------------- toasts

export interface ToastAction { label: string; onClick: () => void; durationMs?: number }
interface Toast { id: number; text: string; kind: 'info' | 'error'; action?: ToastAction }
type PushToast = (text: string, kind?: Toast['kind'], action?: ToastAction) => void;
const ToastCtx = createContext<PushToast>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const push = useCallback<PushToast>((text, kind = 'info', action) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-3), { id, text, kind, action }]);
    window.setTimeout(() => dismiss(id), action?.durationMs ?? (kind === 'error' ? 6000 : 3200));
  }, [dismiss]);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`}>
            <span className="grow">{t.text}</span>
            {t.action && <button type="button" className="toast-action" onClick={() => { t.action!.onClick(); dismiss(t.id); }}>{t.action.label}</button>}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

/** Placeholder rows while data loads; keeps layout stable instead of a spinner flash. */
export function SkeletonRows({ rows = 5, cols = 3 }: { rows?: number; cols?: number }) {
  return (
    <div className="skeleton-rows" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div className="skeleton-row" key={i}>
          {Array.from({ length: cols }, (_, j) => <span key={j} className="skeleton" style={{ width: `${[28, 46, 14][j % 3]! + ((i * 7) % 12)}%` }} />)}
        </div>
      ))}
    </div>
  );
}

/** True when keyboard focus is somewhere the user is typing (shortcuts must not fire there). */
export function isTyping(): boolean {
  const el = document.activeElement as HTMLElement | null;
  return !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable);
}

export function anyDialogOpen(): boolean {
  return !!document.querySelector('dialog[open]');
}

export const useToast = () => useContext(ToastCtx);

// ----------------------------------------------------------- clipboard

/** Copies, then clears the clipboard after 30s if it still holds the secret. */
export async function copySecret(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
  window.setTimeout(async () => {
    try {
      if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText('');
    } catch {
      /* readText needs permission; best effort only */
    }
  }, 30_000);
}

export function CopyButton({ value, label = 'Copy', iconOnly, secret }: { value: string | (() => string); label?: string; iconOnly?: boolean; secret?: boolean }) {
  const [done, setDone] = useState(false);
  const toast = useToast();
  return (
    <Button size={iconOnly ? 'icon' : 'sm'} variant={iconOnly ? 'ghost' : 'default'} aria-label={iconOnly ? label : undefined} title={label}
      onClick={async () => {
        try {
          const v = typeof value === 'function' ? value() : value;
          if (secret) await copySecret(v); else await navigator.clipboard.writeText(v);
          setDone(true);
          window.setTimeout(() => setDone(false), 1400);
        } catch (e) {
          toast((e as Error).message || 'Copy failed', 'error');
        }
      }}>
      <Icon name={done ? 'check' : 'copy'} />
      {!iconOnly && (done ? 'Copied' : label)}
    </Button>
  );
}

// --------------------------------------------------------------- misc

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : 'Something went wrong';
}

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const diff = (new Date(iso).getTime() - Date.now()) / 1000;
  const abs = Math.abs(diff);
  if (abs < 45) return 'just now';
  if (abs < 3600) return rtf.format(Math.round(diff / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), 'hour');
  if (abs < 86400 * 30) return rtf.format(Math.round(diff / 86400), 'day');
  return new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function formatDate(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function Spinner({ label = 'Loading' }: { label?: string }) {
  return <div className="center-fill muted row"><span className="spinner" /> <span>{label}…</span></div>;
}
