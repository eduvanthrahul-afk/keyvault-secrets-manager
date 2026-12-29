import type { IconName } from '../components/Icon';
import { atLeast, type Role } from './api';

/**
 * Every section of a project, in menu order. This is the only place to add one: the sidebar, the
 * phone menu, breadcrumbs and the command palette read this list. The route itself goes in routes.tsx.
 */
export interface Section { to: string; label: string; icon: IconName; group: 'Secrets' | 'Access' | 'Project'; min?: Role }

export const SECTIONS: Section[] = [
  { to: 'secrets', label: 'Secrets', icon: 'key', group: 'Secrets' },
  { to: 'changes', label: 'Changes', icon: 'history', group: 'Secrets' },
  { to: 'compare', label: 'Compare', icon: 'diff', group: 'Secrets' },
  { to: 'health', label: 'Health', icon: 'shield', group: 'Secrets' },

  { to: 'access', label: 'Access map', icon: 'reach', group: 'Access' },
  { to: 'members', label: 'Members', icon: 'users', group: 'Access' },
  { to: 'tokens', label: 'Access tokens', icon: 'terminal', group: 'Access', min: 'DEVELOPER' },
  { to: 'tripwires', label: 'Tripwires', icon: 'bell', group: 'Access', min: 'ADMIN' },

  { to: 'environments', label: 'Environments', icon: 'layers', group: 'Project' },
  { to: 'activity', label: 'Activity', icon: 'activity', group: 'Project', min: 'DEVELOPER' },
  { to: 'webhooks', label: 'Webhooks', icon: 'hook', group: 'Project', min: 'ADMIN' },
  { to: 'settings', label: 'Settings', icon: 'settings', group: 'Project', min: 'ADMIN' },
];

/** The sections this role can use, with their group headings, in order. */
export function sectionsFor(role: Role): [string, Section[]][] {
  const groups = new Map<string, Section[]>();
  for (const s of SECTIONS) if (atLeast(role, s.min ?? 'VIEWER')) groups.set(s.group, [...(groups.get(s.group) ?? []), s]);
  return [...groups];
}
