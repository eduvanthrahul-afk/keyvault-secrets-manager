// Who can open what, worked out from data the client already has. A key grant decides access, not a
// role: an admin without a grant can't decrypt, and a viewer with one can.

import type { AuditEvent, EnvironmentView, MemberView, ProjectDetail, TokenView } from './api';

export type Principal =
  | { id: string; kind: 'person'; name: string; reach: string[]; member: MemberView }
  | { id: string; kind: 'token'; name: string; reach: string[]; token: TokenView };

export interface AccessModel {
  principals: Principal[];
  /** Environments whose tokens the server won't list for us, with how many there are. */
  hiddenTokens: { env: EnvironmentView; count: number }[];
}

export function buildAccess(project: ProjectDetail, tokens: Map<string, TokenView[]>): AccessModel {
  const order = project.environments.map((e) => e.id);
  const sorted = (ids: string[]) => order.filter((id) => ids.includes(id));
  const people = project.members.map((m): Principal => ({ id: `m:${m.userId}`, kind: 'person', name: m.displayName, reach: sorted(m.environmentIds), member: m }));
  const machines = project.environments.flatMap((e) => (tokens.get(e.id) ?? []).filter(active)
    .map((t): Principal => ({ id: `t:${t.id}`, kind: 'token', name: t.name, reach: [e.id], token: t })));
  return {
    principals: [...people, ...machines],
    hiddenTokens: project.environments.filter((e) => e.tokenCount > 0 && !tokens.has(e.id)).map((env) => ({ env, count: env.tokenCount })),
  };
}

const active = (t: TokenView) => !t.expiresAt || new Date(t.expiresAt).getTime() > Date.now();

export const holders = (model: AccessModel, envId: string) => model.principals.filter((p) => p.reach.includes(envId));

/** Latest recorded read of an environment by a person or token, in the events loaded so far. */
export function lastRead(events: AuditEvent[], principal: Principal, envId: string): string | null {
  const actor = principal.id.slice(2);
  return events.find((e) => e.action === 'secrets.read' && e.targetId === envId && e.actorId === actor)?.occurredAt ?? null;
}

/** Environments this person was removed from, as far as the loaded events go. */
export function lostAccess(events: AuditEvent[], member: MemberView): { envId: string; at: string }[] {
  const seen = new Set<string>();
  return events.flatMap((e) => {
    if (e.action !== 'grant.revoked' || e.details.user !== member.userId || !e.targetId || seen.has(e.targetId)) return [];
    seen.add(e.targetId);
    return member.environmentIds.includes(e.targetId) ? [] : [{ envId: e.targetId, at: e.occurredAt }];
  });
}
