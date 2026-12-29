import { lazy, StrictMode, Suspense, useRef } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, useLocation } from 'react-router-dom';
import { PageBoundary } from './lib/lazy';
import { applyTheme, getThemePref } from './lib/theme';
import { Landing } from './pages/Landing';
import './styles/app.css';

applyTheme(getThemePref());

// Everything that touches keys or crypto lives behind this import, so the landing page stays small.
const AppRoutes = lazy(() => import('./routes'));

function Root() {
  const { pathname } = useLocation();
  const landing = pathname === '/';
  // Once loaded the app stays mounted: unmounting it would drop the keys of an unlocked vault.
  const started = useRef(false);
  if (!landing) started.current = true;
  return (
    <>
      {landing && <Landing />}
      {started.current && (
        <PageBoundary resetKey={pathname} autoReload>
          <Suspense fallback={landing ? null : <div className="center-fill muted"><span className="spinner" /> Loading…</div>}>
            <AppRoutes />
          </Suspense>
        </PageBoundary>
      )}
    </>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <Root />
    </BrowserRouter>
  </StrictMode>,
);
