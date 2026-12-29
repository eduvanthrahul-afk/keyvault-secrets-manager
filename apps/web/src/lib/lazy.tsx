import { Component, lazy, type ComponentType, type ReactNode } from 'react';

const loaders: (() => Promise<unknown>)[] = [];

/** A route component in its own chunk: `page(() => import('./pages/Health'), 'Health')`. */
export function page<K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) {
  loaders.push(load);
  return lazy(() => load().then((m) => ({ default: m[name] })));
}

/**
 * Fetches the remaining pages while the browser is idle. Besides making navigation instant, it means a
 * deploy that replaces the chunks doesn't break a tab that is already open.
 */
export function preloadPages() {
  const idle = window.requestIdleCallback ?? ((f: () => void) => window.setTimeout(f, 500));
  idle(() => loaders.forEach((load) => void load().catch(() => {})));
}

const isChunkError = (e: unknown) =>
  /dynamically imported module|importing a module script failed|unable to preload css/i.test(e instanceof Error ? e.message : '');

const RELOADED = 'kv-chunk-reload';

interface Props { children: ReactNode; resetKey: string; /** Only where no keys can be in memory: reloading locks the vault. */ autoReload?: boolean }

/** Catches a page that failed to load (usually replaced by a deploy) or to render, and says what to do. */
export class PageBoundary extends Component<Props, { error: unknown }> {
  state: { error: unknown } = { error: null };
  static getDerivedStateFromError(error: unknown) { return { error }; }

  componentDidCatch(error: unknown) {
    if (!this.props.autoReload || !isChunkError(error)) return;
    try {
      // At most once a minute, so a file that is really missing doesn't cause a reload loop.
      if (Date.now() - Number(sessionStorage.getItem(RELOADED) ?? 0) < 60_000) return;
      sessionStorage.setItem(RELOADED, String(Date.now()));
      window.location.reload();
    } catch { /* no storage: leave the message on screen */ }
  }

  componentDidUpdate(prev: Props) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) return this.props.children;
    const chunk = isChunkError(this.state.error);
    return (
      <div className="page"><div className="panel empty" role="alert">
        <h3>{chunk ? "This page couldn't be loaded" : 'This page stopped working'}</h3>
        <p>{chunk
          ? 'KeyVault was probably updated while this tab was open, or the connection dropped. Reload to get the current version. If your vault is open, you will need to unlock it again.'
          : 'Reload to try again. If your vault is open, you will need to unlock it again.'}</p>
        <button type="button" className="btn primary" onClick={() => window.location.reload()}>Reload</button>
      </div></div>
    );
  }
}
