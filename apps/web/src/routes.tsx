import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { Suspense, type ReactNode } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { Spinner, ToastProvider } from './components/ui';
import { installWorkerKdf } from './lib/kdf';
import { page } from './lib/lazy';
import { VaultProvider, useVault } from './lib/vault';
import { ProjectIndex, ProjectLayout } from './pages/Project';
import { Projects } from './pages/Projects';
import { Shell } from './pages/Shell';

// One chunk per page. A new project section also needs its line in lib/sections.ts.
const Access = page(() => import('./pages/Access'), 'Access');
const Account = page(() => import('./pages/Account'), 'Account');
const Activity = page(() => import('./pages/ProjectExtras'), 'Activity');
const Changes = page(() => import('./pages/Changes'), 'Changes');
const Compare = page(() => import('./pages/Insights'), 'Compare');
const Environments = page(() => import('./pages/Team'), 'Environments');
const Health = page(() => import('./pages/Insights'), 'Health');
const LockScreen = page(() => import('./pages/AuthPages'), 'LockScreen');
const Login = page(() => import('./pages/AuthPages'), 'Login');
const Members = page(() => import('./pages/Team'), 'Members');
const ProjectSettings = page(() => import('./pages/ProjectExtras'), 'ProjectSettings');
const Recover = page(() => import('./pages/AuthPages'), 'Recover');
const Register = page(() => import('./pages/AuthPages'), 'Register');
const Secrets = page(() => import('./pages/Secrets'), 'Secrets');
const SendCreate = page(() => import('./pages/Send'), 'SendCreate');
const SendOpen = page(() => import('./pages/Send'), 'SendOpen');
const Tokens = page(() => import('./pages/ProjectExtras'), 'Tokens');
const Tripwires = page(() => import('./pages/Tripwires'), 'Tripwires');
const Webhooks = page(() => import('./pages/Webhooks'), 'Webhooks');

installWorkerKdf();

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 15_000, retry: 1, refetchOnWindowFocus: false } },
});

function RequireVault({ children }: { children: ReactNode }) {
  const { status } = useVault();
  const location = useLocation();
  if (status === 'loading') return <Spinner />;
  if (status === 'signed-out') return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  if (status === 'locked') return <LockScreen />;
  return <>{children}</>;
}

export default function AppRoutes() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <VaultProvider>
          <Suspense fallback={<Spinner />}>
            <Routes>
              <Route path="/" element={null} />
              <Route path="/login" element={<Login />} />
              <Route path="/register" element={<Register />} />
              <Route path="/recover" element={<Recover />} />
              <Route path="/s/:id" element={<SendOpen />} />
              <Route path="/app" element={<RequireVault><Shell /></RequireVault>}>
                <Route index element={<Projects />} />
                <Route path="send" element={<SendCreate />} />
                <Route path="account" element={<Account />} />
                <Route path="p/:projectId" element={<ProjectLayout />}>
                  <Route index element={<ProjectIndex />} />
                  <Route path="secrets" element={<Secrets />} />
                  <Route path="changes" element={<Changes />} />
                  <Route path="webhooks" element={<Webhooks />} />
                  <Route path="health" element={<Health />} />
                  <Route path="compare" element={<Compare />} />
                  <Route path="access" element={<Access />} />
                  <Route path="members" element={<Members />} />
                  <Route path="environments" element={<Environments />} />
                  <Route path="tokens" element={<Tokens />} />
                  <Route path="tripwires" element={<Tripwires />} />
                  <Route path="activity" element={<Activity />} />
                  <Route path="settings" element={<ProjectSettings />} />
                </Route>
              </Route>
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
        </VaultProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}
