import { useQuery } from '@tanstack/react-query';
import { Suspense, useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { CommandPalette } from '../components/CommandPalette';
import { GuardianNotice } from '../components/GuardianNotice';
import { Identicon } from '../components/Identicon';
import { Logo } from '../components/Logo';
import { Button, Icon, Menu, Modal, SkeletonRows, anyDialogOpen, isTyping } from '../components/ui';
import { api, type ProjectSummary } from '../lib/api';
import { PageBoundary, preloadPages } from '../lib/lazy';
import { SECTIONS, sectionsFor } from '../lib/sections';
import { applyTheme, getThemePref, type ThemePref } from '../lib/theme';
import { useVault } from '../lib/vault';

const navClass = ({ isActive }: { isActive: boolean }) => `nav-link ${isActive ? 'active' : ''}`;

/** The project and section in the current URL. */
function useProjectRoute(projects: ProjectSummary[] | undefined) {
  const [, id, section = ''] = /^\/app\/p\/([^/]+)(?:\/([^/]+))?/.exec(useLocation().pathname) ?? [];
  // Shares its cache entry with ProjectLayout, so this never causes a request of its own.
  const detail = useQuery({ queryKey: ['project', id], queryFn: () => api.projects.get(id!), retry: false, enabled: !!id }).data;
  const summary = projects?.find((p) => p.id === id);
  const role = detail?.role ?? summary?.role;
  return id ? {
    id, section, groups: role ? sectionsFor(role) : [], name: detail?.name ?? summary?.name ?? 'Project',
    openChanges: detail?.environments.reduce((n, e) => n + e.openChangeRequests, 0) ?? 0,
  } : null;
}
type ProjectRoute = NonNullable<ReturnType<typeof useProjectRoute>>;

function Breadcrumbs({ project }: { project: ProjectRoute | null }) {
  const { pathname } = useLocation();
  const parts: { label: string; to?: string }[] = [];
  if (project) {
    parts.push({ label: 'Projects', to: '/app' }, { label: project.name, to: `/app/p/${project.id}` });
    if (project.section) parts.push({ label: SECTIONS.find((s) => s.to === project.section)?.label ?? project.section });
  } else if (pathname.startsWith('/app/account')) parts.push({ label: 'Account & security' });
  else if (pathname.startsWith('/app/send')) parts.push({ label: 'One-time share' });
  else parts.push({ label: 'Projects' });
  return (
    <nav className={`crumbs ${project ? 'in-project' : ''}`} aria-label="Breadcrumb">
      {parts.map((p, i) => (
        <span key={i} className="crumb">
          {i > 0 && <span className="sep">/</span>}
          {p.to && i < parts.length - 1 ? <Link to={p.to}>{p.label}</Link> : <span className="here">{p.label}</span>}
        </span>
      ))}
    </nav>
  );
}

/** Phones: the current section doubles as a native picker for the others. */
function SectionPicker({ project }: { project: ProjectRoute }) {
  const navigate = useNavigate();
  return (
    <select className="section-picker" aria-label="Go to section" value={project.section} onChange={(e) => navigate(`/app/p/${project.id}/${e.target.value}`)}>
      {project.groups.map(([group, sections]) => (
        <optgroup key={group} label={group}>
          {sections.map((s) => <option key={s.to} value={s.to}>{s.label}</option>)}
        </optgroup>
      ))}
    </select>
  );
}

function ProjectNav({ project, projects }: { project: ProjectRoute; projects: ProjectSummary[] | undefined }) {
  return (
    <>
      <Menu label="Switch project" align="start" triggerClassName="project-switch"
        trigger={<><Identicon seed={project.id} size={22} /><span className="grow ellipsis">{project.name}</span><Icon name="chevronDown" size={14} /></>}>
        {() => (
          <>
            {projects?.map((p) => (
              <Link key={p.id} to={`/app/p/${p.id}`} role="menuitem" className={`menu-item ${p.id === project.id ? 'active' : ''}`}>
                <Identicon seed={p.id} size={18} /> <span className="ellipsis">{p.name}</span>
              </Link>
            ))}
            <div className="menu-sep" />
            <Link to="/app" role="menuitem" className="menu-item"><Icon name="grid" /> All projects</Link>
          </>
        )}
      </Menu>
      <nav className="section-nav" aria-label="Project sections">
        {project.groups.map(([group, sections]) => (
          <div key={group} role="group" aria-label={group}>
            {group !== sections[0]!.label && <div className="nav-group" aria-hidden="true">{group}</div>}
            {sections.map((s) => (
              <NavLink key={s.to} to={`/app/p/${project.id}/${s.to}`} className={navClass}>
                <Icon name={s.icon} /> {s.label}
                {s.to === 'changes' && project.openChanges > 0 && <span className="badge accent count">{project.openChanges}</span>}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
    </>
  );
}

function ThemeSwitch() {
  const [pref, setPref] = useState<ThemePref>(getThemePref());
  const opts: [ThemePref, 'sun' | 'moon' | 'monitor', string][] = [['light', 'sun', 'Light'], ['dark', 'moon', 'Dark'], ['system', 'monitor', 'System']];
  return (
    <div className="theme-switch" role="group" aria-label="Theme">
      {opts.map(([v, icon, label]) => (
        <button key={v} type="button" aria-pressed={pref === v} title={label} aria-label={`${label} theme`}
          onClick={() => { applyTheme(v); setPref(v); }}><Icon name={icon} size={14} /></button>
      ))}
    </div>
  );
}

export function Shell() {
  const vault = useVault();
  const location = useLocation();
  const [open, setOpen] = useState(false);
  const [palette, setPalette] = useState(false);
  const [help, setHelp] = useState(false);
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.projects.list });
  const project = useProjectRoute(projects.data);

  useEffect(() => setOpen(false), [location.pathname]);
  useEffect(preloadPages, []);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setPalette((p) => !p); }
      else if (e.key === '?' && !isTyping() && !anyDialogOpen()) { e.preventDefault(); setHelp(true); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
  const mac = /Mac|iPhone|iPad/.test(navigator.platform);

  return (
    <div className="shell">
      <nav className={`sidebar ${open ? 'open' : ''}`} aria-label="Primary">
        <div className="row spread">
          <Link to="/app" className="brand"><Logo /> KeyVault</Link>
          <Button variant="ghost" size="icon" className="mobile-only" aria-label="Close navigation" onClick={() => setOpen(false)}><Icon name="x" /></Button>
        </div>
        <button type="button" className="search-btn" onClick={() => setPalette(true)}>
          <Icon name="search" size={14} /> Search <span className="kbd">{mac ? '⌘' : 'Ctrl'} K</span>
        </button>
        {project ? <ProjectNav project={project} projects={projects.data} /> : (
          <>
            <NavLink end to="/app" className={navClass}><Icon name="grid" /> All projects</NavLink>
            <div className="nav-group">Projects</div>
            {projects.data?.map((p) => (
              <NavLink key={p.id} to={`/app/p/${p.id}`} className={navClass}>
                <Identicon seed={p.id} size={18} />
                <span className="grow ellipsis">{p.name}</span>
                {p.rotationNeeded && <span className="dot" title="Key rotation recommended" />}
              </NavLink>
            ))}
            {projects.data?.length === 0 && <p className="xs faint" style={{ padding: '2px 8px' }}>No projects yet.</p>}
          </>
        )}

        <div className="sidebar-foot">
          <NavLink to="/app/send" className={navClass}><Icon name="send" /> One-time share</NavLink>
          <NavLink to="/app/account" className={navClass}><Icon name="user" /> Account &amp; security</NavLink>
          <div className="user-card">
            <Identicon publicKey={vault.bundle?.publicKey} size={30} title="Your seal" />
            <div className="grow">
              <div className="name">{vault.bundle?.user.displayName}</div>
              <div className="email">{vault.bundle?.user.email}</div>
            </div>
          </div>
          <div className="row spread" style={{ padding: '0 4px 4px' }}>
            <ThemeSwitch />
            <div className="row" style={{ gap: 4 }}>
              <Button size="icon" variant="ghost" onClick={() => vault.lock()} title="Lock vault (wipes keys from memory)" aria-label="Lock"><Icon name="lock" /></Button>
              <Button size="icon" variant="ghost" onClick={() => vault.logout()} title="Sign out" aria-label="Sign out"><Icon name="logout" /></Button>
            </div>
          </div>
        </div>
      </nav>
      <div className="scrim" onClick={() => setOpen(false)} />

      <div className="main-col">
        <header className="topbar">
          <Button variant="ghost" size="icon" className="mobile-only" aria-label="Open navigation" aria-expanded={open} onClick={() => setOpen(true)}><Icon name="menu" /></Button>
          <Breadcrumbs project={project} />
          {project && <SectionPicker project={project} />}
          <div className="actions">
            <span className="badge ok" title="Keys are decrypted in this tab only"><span className="dot" /> Unlocked</span>
          </div>
        </header>
        <main className="main" id="main">
          <GuardianNotice />
          <PageBoundary resetKey={location.pathname}>
            <Suspense fallback={<div className="page"><div className="panel"><SkeletonRows /></div></div>}><Outlet /></Suspense>
          </PageBoundary>
        </main>
      </div>
      <CommandPalette open={palette} onClose={() => setPalette(false)} />
      <Modal open={help} onClose={() => setHelp(false)} title="Keyboard shortcuts">
        <div className="shortcuts">
          {([
            ['Search projects and actions', [mac ? '⌘' : 'Ctrl', 'K']],
            ['Filter secrets', ['/']],
            ['Add a secret', ['N']],
            ['Import a .env file', ['I']],
            ['Reveal or hide all values', ['R']],
            ['Save inline edit', ['↵']],
            ['Save in the editor', [mac ? '⌘' : 'Ctrl', '↵']],
            ['Cancel, clear selection', ['Esc']],
            ['Select a range of rows', ['Shift', 'click']],
            ['Import by pasting a .env', [mac ? '⌘' : 'Ctrl', 'V']],
            ['Show this help', ['?']],
          ] as [string, string[]][]).map(([label, keys]) => (
            <div key={label} style={{ display: 'contents' }}>
              <span>{label}</span>
              <span className="keys">{keys.map((k) => <span key={k} className="kbd">{k}</span>)}</span>
            </div>
          ))}
        </div>
      </Modal>
    </div>
  );
}
