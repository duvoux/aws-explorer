// /aws Identity view: who can do what in the account. One GetAccountAuthorizationDetails call (users, groups, roles,
// their attached and inline policies, trust policies, last use, local policy documents) plus the credential report
// (passwords, MFA, access keys, root), Identity Center (permission sets, who is assigned on this account), identity
// providers (OIDC, SAML, Cognito) and the roles that trust them, alerts, and the IAM policy simulator. Every read is
// free; changes go through the resource's context menu (right click), like everywhere else on the page.

import { escapeHtml as esc, post, type AwsError, type Res } from './aws';
import type { Ctx } from './awsWrite';

type Tab = 'alerts' | 'users' | 'roles' | 'groups' | 'policies' | 'sso' | 'providers' | 'simulate';
type Sev = 'crit' | 'warn' | 'info';
interface Alert { sev: Sev; text: string; open?: string }
interface Auth { users: any[]; groups: any[]; roles: any[]; policies: any[] }
interface Sso { region: string; instance: string; store: string; sets: { arn: string; name: string; desc: string; session: string; managed: string[]; assigned: { type: string; id: string; name: string }[] }[]; users: any[]; groups: any[] }

const L = {
  fr: {
    title: 'Identité', reload: 'relire', loading: 'lecture des identités…', whoami: 'pont :', tabs: { alerts: 'alertes', users: 'utilisateurs', roles: 'rôles', groups: 'groupes', policies: 'politiques', sso: 'Identity Center', providers: 'fournisseurs', simulate: 'simulateur' } as Record<Tab, string>,
    filter: 'filtrer…', none: 'aucun', pick: '← choisissez un élément', actions: '⋯ actions', inv: 'inventaire', simulate: 'simuler',
    trust: 'Qui peut assumer ce rôle', attached: 'Politiques attachées', inline: 'Politiques en ligne', viaGroups: 'Via les groupes', groups: 'Groupes', members: 'Membres',
    boundary: 'Limite de permissions', lastUsed: 'Dernière utilisation', never: 'jamais', created: 'créé', keys: 'Clés d’accès', mfa: 'MFA', console: 'Console',
    usedBy: 'Utilisé par (inventaire)', attachedTo: 'Attachée à', doc: 'Document', profiles: 'Profils d’instance', cond: 'avec condition', session: 'session max',
    noSso: 'Identity Center : aucune instance dans les régions inventoriées.', ssoSets: 'Jeux de permissions', ssoUsers: 'Utilisateurs', ssoGroups: 'Groupes', onAcct: 'sur ce compte',
    trusts: 'Rôles qui lui font confiance', providers: 'Fournisseurs d’identité', noProv: 'Aucun fournisseur OIDC, SAML ou Cognito.',
    simTitle: 'Simulateur de politiques IAM (iam:SimulatePrincipalPolicy, gratuit, ne change rien)', principal: 'Identité', actionsL: 'Actions (ex. s3:GetObject ec2:TerminateInstances)', resources: 'Ressources (ARN, * par défaut)', run: '▶ simuler',
    decision: { allowed: 'autorisé', implicitDeny: 'refusé (rien ne l’autorise)', explicitDeny: 'refusé (Deny explicite)' } as Record<string, string>, by: 'par',
    noAlert: 'Aucune alerte.', report: 'rapport d’identifiants', noReport: 'rapport d’identifiants indisponible',
    a: {
      rootMfa: 'Compte root sans MFA', rootKey: 'Le compte root a une clé d’accès active', rootUsed: (d: number) => `Compte root utilisé il y a ${d} j`,
      noMfa: (u: string) => `${u} : accès console sans MFA`, oldKey: (u: string, d: number) => `${u} : clé d’accès active de ${d} jours`, unusedKey: (u: string) => `${u} : clé d’accès active jamais utilisée ou inutilisée depuis 90 j`,
      inactive: (u: string) => `${u} : aucune activité depuis 90 jours`, admin: (who: string, p: string) => `${who} a ${p}`, star: (p: string) => `${p} autorise Action "*" sur Resource "*"`,
      anyone: (r: string) => `${r} : n’importe qui peut l’assumer (Principal "*" sans condition)`, external: (r: string, a: string) => `${r} : le compte externe ${a} peut l’assumer`,
      unusedRole: (r: string) => `${r} : inutilisé depuis 90 jours`, inlineUser: (u: string) => `${u} : politique en ligne sur un utilisateur`, noAnalyzer: 'Aucun Access Analyzer actif : les accès externes ne sont pas surveillés.',
      userPolicy: (u: string) => `${u} : politiques attachées directement à l’utilisateur (plutôt via un groupe)`,
    },
  },
  en: {
    title: 'Identity', reload: 'reload', loading: 'reading identities…', whoami: 'bridge:', tabs: { alerts: 'alerts', users: 'users', roles: 'roles', groups: 'groups', policies: 'policies', sso: 'Identity Center', providers: 'providers', simulate: 'simulator' } as Record<Tab, string>,
    filter: 'filter…', none: 'none', pick: '← pick an item', actions: '⋯ actions', inv: 'inventory', simulate: 'simulate',
    trust: 'Who can assume this role', attached: 'Attached policies', inline: 'Inline policies', viaGroups: 'Through groups', groups: 'Groups', members: 'Members',
    boundary: 'Permissions boundary', lastUsed: 'Last used', never: 'never', created: 'created', keys: 'Access keys', mfa: 'MFA', console: 'Console',
    usedBy: 'Used by (inventory)', attachedTo: 'Attached to', doc: 'Document', profiles: 'Instance profiles', cond: 'with a condition', session: 'max session',
    noSso: 'Identity Center: no instance in the inventoried regions.', ssoSets: 'Permission sets', ssoUsers: 'Users', ssoGroups: 'Groups', onAcct: 'on this account',
    trusts: 'Roles that trust it', providers: 'Identity providers', noProv: 'No OIDC, SAML or Cognito provider.',
    simTitle: 'IAM policy simulator (iam:SimulatePrincipalPolicy, free, changes nothing)', principal: 'Identity', actionsL: 'Actions (e.g. s3:GetObject ec2:TerminateInstances)', resources: 'Resources (ARN, * by default)', run: '▶ simulate',
    decision: { allowed: 'allowed', implicitDeny: 'denied (nothing allows it)', explicitDeny: 'denied (explicit Deny)' } as Record<string, string>, by: 'by',
    noAlert: 'No alert.', report: 'credential report', noReport: 'credential report unavailable',
    a: {
      rootMfa: 'Root account without MFA', rootKey: 'The root account has an active access key', rootUsed: (d: number) => `Root account used ${d} days ago`,
      noMfa: (u: string) => `${u}: console access without MFA`, oldKey: (u: string, d: number) => `${u}: active access key ${d} days old`, unusedKey: (u: string) => `${u}: active access key never used or unused for 90 days`,
      inactive: (u: string) => `${u}: no activity for 90 days`, admin: (who: string, p: string) => `${who} has ${p}`, star: (p: string) => `${p} allows Action "*" on Resource "*"`,
      anyone: (r: string) => `${r}: anyone can assume it (Principal "*" without a condition)`, external: (r: string, a: string) => `${r}: external account ${a} can assume it`,
      unusedRole: (r: string) => `${r}: unused for 90 days`, inlineUser: (u: string) => `${u}: inline policy on a user`, noAnalyzer: 'No active Access Analyzer: external access is not monitored.',
      userPolicy: (u: string) => `${u}: policies attached to the user directly (better through a group)`,
    },
  },
  es: {
    title: 'Identidad', reload: 'releer', loading: 'leyendo las identidades…', whoami: 'puente:', tabs: { alerts: 'alertas', users: 'usuarios', roles: 'roles', groups: 'grupos', policies: 'políticas', sso: 'Identity Center', providers: 'proveedores', simulate: 'simulador' } as Record<Tab, string>,
    filter: 'filtrar…', none: 'ninguno', pick: '← elija un elemento', actions: '⋯ acciones', inv: 'inventario', simulate: 'simular',
    trust: 'Quién puede asumir este rol', attached: 'Políticas asociadas', inline: 'Políticas en línea', viaGroups: 'A través de los grupos', groups: 'Grupos', members: 'Miembros',
    boundary: 'Límite de permisos', lastUsed: 'Último uso', never: 'nunca', created: 'creado', keys: 'Claves de acceso', mfa: 'MFA', console: 'Consola',
    usedBy: 'Usado por (inventario)', attachedTo: 'Asociada a', doc: 'Documento', profiles: 'Perfiles de instancia', cond: 'con condición', session: 'sesión máx.',
    noSso: 'Identity Center: ninguna instancia en las regiones inventariadas.', ssoSets: 'Conjuntos de permisos', ssoUsers: 'Usuarios', ssoGroups: 'Grupos', onAcct: 'en esta cuenta',
    trusts: 'Roles que confían en él', providers: 'Proveedores de identidad', noProv: 'Ningún proveedor OIDC, SAML o Cognito.',
    simTitle: 'Simulador de políticas IAM (iam:SimulatePrincipalPolicy, gratuito, no cambia nada)', principal: 'Identidad', actionsL: 'Acciones (p. ej. s3:GetObject ec2:TerminateInstances)', resources: 'Recursos (ARN, * por defecto)', run: '▶ simular',
    decision: { allowed: 'permitido', implicitDeny: 'denegado (nada lo permite)', explicitDeny: 'denegado (Deny explícito)' } as Record<string, string>, by: 'por',
    noAlert: 'Ninguna alerta.', report: 'informe de credenciales', noReport: 'informe de credenciales no disponible',
    a: {
      rootMfa: 'Cuenta root sin MFA', rootKey: 'La cuenta root tiene una clave de acceso activa', rootUsed: (d: number) => `Cuenta root usada hace ${d} días`,
      noMfa: (u: string) => `${u}: acceso a la consola sin MFA`, oldKey: (u: string, d: number) => `${u}: clave de acceso activa de ${d} días`, unusedKey: (u: string) => `${u}: clave de acceso activa nunca usada o sin uso desde hace 90 días`,
      inactive: (u: string) => `${u}: sin actividad desde hace 90 días`, admin: (who: string, p: string) => `${who} tiene ${p}`, star: (p: string) => `${p} permite Action "*" sobre Resource "*"`,
      anyone: (r: string) => `${r}: cualquiera puede asumirlo (Principal "*" sin condición)`, external: (r: string, a: string) => `${r}: la cuenta externa ${a} puede asumirlo`,
      unusedRole: (r: string) => `${r}: sin uso desde hace 90 días`, inlineUser: (u: string) => `${u}: política en línea en un usuario`, noAnalyzer: 'Ningún Access Analyzer activo: los accesos externos no se vigilan.',
      userPolicy: (u: string) => `${u}: políticas asociadas directamente al usuario (mejor a través de un grupo)`,
    },
  },
};

const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0 text-xs';
const SEV: Record<Sev, string> = { crit: 'text-terminal-red', warn: 'text-terminal-yellow', info: 'text-terminal-dim' };
const arr = (x: unknown): any[] => (x == null ? [] : Array.isArray(x) ? x : [x]);
const days = (d?: string) => (d && !/^(N\/A|no_information|not_supported)$/.test(d) ? Math.floor((Date.now() - new Date(d).getTime()) / 86400000) : null);
const day = (d?: string) => (d && !/^(N\/A|no_information|not_supported)$/.test(d) ? String(d).slice(0, 10) : '');
/** Policy documents come decoded from boto3; still accept URL-encoded JSON */
export function policyDoc(d: unknown): any {
  if (d && typeof d === 'object') return d;
  if (typeof d !== 'string') return {};
  for (const s of [d, (() => { try { return decodeURIComponent(d); } catch { return d; } })()]) { try { return JSON.parse(s); } catch { /* next */ } }
  return {};
}
const adminLike = (d: unknown) => arr(policyDoc(d).Statement).some((s) => s.Effect === 'Allow' && arr(s.Action).includes('*') && arr(s.Resource).includes('*'));
/** Principals a trust policy allows: { type: AWS | Service | Federated | *, value, cond } */
export function principals(d: unknown) {
  const out: { type: string; v: string; cond: boolean }[] = [];
  for (const s of arr(policyDoc(d).Statement)) {
    if (s.Effect !== 'Allow') continue;
    const cond = !!s.Condition && Object.keys(s.Condition).length > 0;
    if (s.Principal === '*') out.push({ type: 'AWS', v: '*', cond });
    else for (const [t, v] of Object.entries(s.Principal ?? {})) for (const x of arr(v)) out.push({ type: t, v: String(x), cond });
  }
  return out;
}
const pname = (p: any): string => p.PolicyName ?? String(p.Arn ?? '').split('/').pop() ?? '';
const acctOf = (v: string) => v.match(/^(\d{12})$/)?.[1] ?? v.match(/^arn:aws[\w-]*:iam::(\d{12}):/)?.[1] ?? '';
const pre = (o: unknown) => `<pre class="whitespace-pre-wrap break-all text-terminal-white bg-black/30 rounded p-2 max-h-80 overflow-auto">${esc(JSON.stringify(o, null, 2))}</pre>`;

export class IamView {
  private T;
  private tab: Tab = 'alerts';
  private auth: Auth | null = null;
  private report: Record<string, string>[] | null = null;
  private sso: Sso | null | undefined;
  private alerts: Alert[] = [];
  private loadedFor = '';
  private busy = false;
  private sel = '';
  private docs = new Map<string, unknown>();
  private simArn = '';

  constructor(private el: HTMLElement, private ctx: Ctx, private current: () => string, private menu: (r: Res, x: number, y: number) => void) {
    const T = (this.T = L[ctx.lang]);
    el.innerHTML = `<div class="text-xs space-y-2">
      <div class="flex flex-wrap items-center gap-2"><b class="text-terminal-cyan text-sm">🪪 ${T.title}</b>
        <button data-i="reload" type="button" class="${btn}">↻ ${T.reload}</button><span data-i="status" class="text-terminal-dim"></span></div>
      <div data-i="tabs" class="flex flex-wrap gap-1">${(Object.keys(T.tabs) as Tab[]).map((t) => `<button type="button" data-tab="${t}" class="chip ${btn}">${T.tabs[t]}</button>`).join('')}</div>
      <div data-i="body"></div></div>`;
    el.addEventListener('click', (e) => this.click(e as MouseEvent));
    el.addEventListener('contextmenu', (e) => this.rightClick(e as MouseEvent));
    el.addEventListener('input', (e) => { if ((e.target as HTMLElement).dataset.i === 'q') this.renderList(); });
  }

  private q = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-i="${s}"]`) as E;
  private mine = (): Res[] => (this.ctx.inv()?.res ?? []).filter((r) => !r.acct || r.acct === this.current());
  private resByArn = (arn: string) => this.mine().find((r) => r.id === arn);
  private g = (service: string, op: string, params: Record<string, unknown> = {}, region = 'us-east-1', maxItems?: number) =>
    post<any>(this.ctx.bridge()!, '/call', { service, op, region, params, maxItems }).then((r) => r.result);

  open() {
    if (this.loadedFor !== this.current() || !this.auth) this.load();
    else this.render();
  }

  async load() {
    if (!this.ctx.bridge() || this.busy) return;
    this.busy = true;
    this.loadedFor = this.current();
    this.auth = null; this.report = null; this.sso = undefined; this.docs.clear(); this.sel = '';
    this.q('status').textContent = this.T.loading;
    this.q('body').innerHTML = '';
    const info = this.ctx.info();
    try {
      const d = await this.g('iam', 'GetAccountAuthorizationDetails', { Filter: ['User', 'Role', 'Group', 'LocalManagedPolicy'] }, 'us-east-1', 20000);
      this.auth = { users: d.UserDetailList ?? [], groups: d.GroupDetailList ?? [], roles: d.RoleDetailList ?? [], policies: d.Policies ?? [] };
      this.report = await this.credReport();
      this.alerts = this.compute();
      this.q('status').innerHTML = `${this.T.whoami} <span class="text-terminal-white">${esc(info?.arn ?? '')}</span> · ${this.auth.users.length} users · ${this.auth.roles.length} roles · ${this.auth.groups.length} groups · ${this.auth.policies.length} policies${this.report ? '' : ` · <span class="text-terminal-yellow">${this.T.noReport}</span>`}`;
    } catch (e) {
      const err = e as AwsError;
      this.q('status').innerHTML = `<span class="text-terminal-red">✗ ${esc(err.code || '')} ${esc(err.message)}</span>`;
    } finally {
      this.busy = false;
    }
    this.render();
  }

  /** The credential report: asked for, then read (a few seconds the first time) */
  private async credReport(): Promise<Record<string, string>[] | null> {
    for (let i = 0; i < 6; i++) {
      try {
        const r = await this.g('iam', 'GetCredentialReport');
        const lines = atob(r.Content ?? '').trim().split(/\r?\n/);
        const head = lines.shift()?.split(',') ?? [];
        return lines.map((l) => Object.fromEntries(l.split(',').map((v, j) => [head[j], v])));
      } catch (e) {
        const code = (e as AwsError).code ?? '';
        if (!/ReportNotPresent|ReportExpired|ReportInProgress|NotPresent|Expired|InProgress/i.test(code + (e as Error).message)) return null;
        try { await this.g('iam', 'GenerateCredentialReport'); } catch { return null; }
        await new Promise((r) => setTimeout(r, 1500));
      }
    }
    return null;
  }

  private compute(): Alert[] {
    const A = this.T.a, out: Alert[] = [], a = this.auth!;
    const known = new Set([this.ctx.info()?.account ?? '', ...(this.ctx.info()?.accounts ?? []).map((x) => x.account ?? '')].filter(Boolean));
    for (const u of this.report ?? []) {
      if (u.user === '<root_account>') {
        if (u.mfa_active === 'false') out.push({ sev: 'crit', text: A.rootMfa });
        if (u.access_key_1_active === 'true' || u.access_key_2_active === 'true') out.push({ sev: 'crit', text: A.rootKey });
        const d = days(u.password_last_used);
        if (d !== null && d < 30) out.push({ sev: 'warn', text: A.rootUsed(d) });
        continue;
      }
      const open = `user:${u.user}`;
      if (u.password_enabled === 'true' && u.mfa_active === 'false') out.push({ sev: 'crit', text: A.noMfa(u.user), open });
      for (const k of ['1', '2']) {
        if (u[`access_key_${k}_active`] !== 'true') continue;
        const age = days(u[`access_key_${k}_last_rotated`]), used = days(u[`access_key_${k}_last_used_date`]);
        if (age !== null && age > 90) out.push({ sev: 'warn', text: A.oldKey(u.user, age), open });
        if (used === null || used > 90) out.push({ sev: 'warn', text: A.unusedKey(u.user), open });
      }
      const last = [u.password_last_used, u.access_key_1_last_used_date, u.access_key_2_last_used_date].map(days).filter((x): x is number => x !== null);
      if ((days(u.user_creation_time) ?? 0) > 90 && (!last.length || Math.min(...last) > 90)) out.push({ sev: 'info', text: A.inactive(u.user), open });
    }
    const adminArns = new Set(['arn:aws:iam::aws:policy/AdministratorAccess', ...a.policies.filter((p) => adminLike(this.defaultDoc(p))).map((p) => p.Arn)]);
    for (const p of a.policies) if (adminLike(this.defaultDoc(p))) out.push({ sev: 'warn', text: A.star(pname(p)), open: `policy:${p.Arn}` });
    const check = (kind: string, name: string, att: any[], inl: any[]) => {
      for (const x of att) if (adminArns.has(x.PolicyArn)) out.push({ sev: kind === 'role' ? 'info' : 'warn', text: A.admin(`${kind} ${name}`, x.PolicyName), open: `${kind}:${name}` });
      for (const x of inl) if (adminLike(x.PolicyDocument)) out.push({ sev: 'warn', text: A.admin(`${kind} ${name}`, `${x.PolicyName} (inline *:*)`), open: `${kind}:${name}` });
    };
    for (const u of a.users) {
      check('user', u.UserName, u.AttachedManagedPolicies ?? [], u.UserPolicyList ?? []);
      if ((u.UserPolicyList ?? []).length) out.push({ sev: 'info', text: A.inlineUser(u.UserName), open: `user:${u.UserName}` });
      else if ((u.AttachedManagedPolicies ?? []).length) out.push({ sev: 'info', text: A.userPolicy(u.UserName), open: `user:${u.UserName}` });
    }
    for (const g of a.groups) check('group', g.GroupName, g.AttachedManagedPolicies ?? [], g.GroupPolicyList ?? []);
    for (const r of a.roles) {
      const open = `role:${r.RoleName}`;
      check('role', r.RoleName, r.AttachedManagedPolicies ?? [], r.RolePolicyList ?? []);
      for (const p of principals(r.AssumeRolePolicyDocument)) {
        if (p.type !== 'AWS') continue;
        if (p.v === '*' && !p.cond) out.push({ sev: 'crit', text: A.anyone(r.RoleName), open });
        const ac = acctOf(p.v);
        if (ac && !known.has(ac)) out.push({ sev: p.cond ? 'info' : 'warn', text: A.external(r.RoleName, ac), open });
      }
      const used = days(r.RoleLastUsed?.LastUsedDate);
      if (!String(r.Path).startsWith('/aws-service-role/') && (days(r.CreateDate) ?? 0) > 90 && (used === null || used > 90)) out.push({ sev: 'info', text: A.unusedRole(r.RoleName), open });
    }
    if (!this.mine().some((r) => r.kind === 'access analyzer' && r.status === 'ACTIVE')) out.push({ sev: 'info', text: A.noAnalyzer });
    const rank = { crit: 0, warn: 1, info: 2 };
    return out.sort((x, y) => rank[x.sev] - rank[y.sev]);
  }

  private defaultDoc(p: any) {
    return (p.PolicyVersionList ?? []).find((v: any) => v.IsDefaultVersion)?.Document;
  }

  private render() {
    for (const b of this.el.querySelectorAll<HTMLButtonElement>('[data-tab]')) {
      b.setAttribute('aria-pressed', String(b.dataset.tab === this.tab));
      if (b.dataset.tab === 'alerts') b.textContent = `${this.T.tabs.alerts}${this.alerts.length ? ` (${this.alerts.filter((a) => a.sev !== 'info').length}/${this.alerts.length})` : ''}`;
    }
    const body = this.q('body');
    if (!this.auth) return;
    if (this.tab === 'alerts') { body.innerHTML = this.alertsHtml(); return; }
    if (this.tab === 'simulate') { body.innerHTML = this.simHtml(this.simArn); return; }
    if (this.tab === 'sso' && this.sso === undefined) { body.innerHTML = `<p class="text-terminal-dim">…</p>`; this.loadSso(); return; }
    body.innerHTML = `<div class="grid gap-3 items-start lg:grid-cols-[minmax(14rem,22rem)_1fr]">
      <div><input data-i="q" placeholder="${this.T.filter}" autocomplete="off" spellcheck="false" class="w-full mb-1 bg-black/40 border border-terminal-green/30 rounded px-1" />
        <ul data-i="list" class="overflow-y-auto border border-terminal-green/20 rounded p-1" style="max-height: 62vh"></ul></div>
      <div data-i="detail" class="min-w-0"><p class="text-terminal-dim">${this.T.pick}</p></div></div>`;
    this.renderList();
    if (this.sel && this.tabOf(this.sel) === this.tab) this.detail(this.sel);
  }

  /** Items of the list tabs: [key, label, info] */
  private items(): [string, string, string][] {
    const a = this.auth!;
    const rep = new Map((this.report ?? []).map((u) => [u.user, u]));
    switch (this.tab) {
      case 'users': return a.users.map((u) => { const r = rep.get(u.UserName); return [`user:${u.UserName}`, u.UserName, [(u.GroupList ?? []).join(', '), r?.mfa_active === 'true' ? 'MFA' : '', r?.password_enabled === 'true' ? 'console' : '', r && (r.access_key_1_active === 'true' || r.access_key_2_active === 'true') ? 'keys' : ''].filter(Boolean).join(' · ')]; });
      case 'roles': return a.roles.map((r) => [`role:${r.RoleName}`, r.RoleName, [principals(r.AssumeRolePolicyDocument).map((p) => (p.type === 'Service' ? p.v.replace('.amazonaws.com', '') : p.type === 'AWS' ? acctOf(p.v) || p.v : p.v.split('/').pop())).slice(0, 3).join(', '), r.RoleLastUsed?.LastUsedDate ? `↻ ${day(r.RoleLastUsed.LastUsedDate)}` : ''].filter(Boolean).join(' · ')]);
      case 'groups': return a.groups.map((g) => [`group:${g.GroupName}`, g.GroupName, `${a.users.filter((u) => (u.GroupList ?? []).includes(g.GroupName)).length} users`]);
      case 'policies': {
        const local = a.policies.map((p): [string, string, string] => [`policy:${p.Arn}`, pname(p), `${p.AttachmentCount ?? 0} · local`]);
        const aws = new Map<string, string>();
        for (const x of [...a.users, ...a.groups, ...a.roles]) for (const p of x.AttachedManagedPolicies ?? []) if (p.PolicyArn.includes(':aws:policy/')) aws.set(p.PolicyArn, p.PolicyName);
        return [...local, ...[...aws].map(([arn, n]): [string, string, string] => [`policy:${arn}`, n, 'AWS'])];
      }
      case 'providers': return this.mine().filter((r) => ['oidc provider', 'saml provider', 'user pool', 'identity pool'].includes(r.kind)).map((r) => [`prov:${r.key}`, r.name, r.kind]);
      case 'sso': return this.sso ? [...this.sso.sets.map((s): [string, string, string] => [`set:${s.arn}`, s.name, `${s.assigned.length} ${this.T.onAcct}`]),
        ...this.sso.users.map((u): [string, string, string] => [`ssouser:${u.UserId}`, u.UserName, u.DisplayName ?? '']),
        ...this.sso.groups.map((g): [string, string, string] => [`ssogroup:${g.GroupId}`, g.DisplayName, 'group'])] : [];
      default: return [];
    }
  }

  private renderList() {
    const ul = this.q('list');
    if (!ul) return;
    const f = (this.q<HTMLInputElement>('q')?.value ?? '').trim().toLowerCase();
    const it = this.items().filter(([, n, i]) => !f || `${n} ${i}`.toLowerCase().includes(f));
    const empty = this.tab === 'providers' ? this.T.noProv : this.tab === 'sso' && !this.sso ? this.T.noSso : this.T.none;
    ul.innerHTML = it.length ? it.map(([k, n, i]) => `<li class="pick ${k === this.sel ? 'on' : ''}" data-k="${esc(k)}"><span class="text-terminal-white">${esc(n)}</span>${i ? ` <span class="text-terminal-dim">${esc(i)}</span>` : ''}</li>`).join('') : `<li class="text-terminal-dim">${esc(empty)}</li>`;
  }

  private alertsHtml() {
    if (!this.alerts.length) return `<p class="text-terminal-green">✓ ${this.T.noAlert}</p>`;
    return `<ul class="space-y-0.5">${this.alerts.map((a) => `<li class="${a.open ? 'pick' : ''} ${SEV[a.sev]}" ${a.open ? `data-k="${esc(a.open)}"` : ''}>${a.sev === 'crit' ? '✗' : a.sev === 'warn' ? '⚠' : '·'} ${esc(a.text)}</li>`).join('')}</ul>`;
  }

  private chip(k: string, label: string, cls = 'text-terminal-cyan') {
    return `<span class="pick ${cls}" data-k="${esc(k)}">${esc(label)}</span>`;
  }

  private policyChips(att: any[]) {
    return att.length ? att.map((p) => this.chip(`policy:${p.PolicyArn}`, p.PolicyName, p.PolicyArn.includes(':aws:policy/') ? 'text-terminal-green' : 'text-terminal-cyan')).join(' ') : `<span class="text-terminal-dim">${this.T.none}</span>`;
  }

  private inlineList(l: any[]) {
    return l.length ? l.map((p) => `<details><summary class="cursor-pointer text-terminal-cyan">${esc(p.PolicyName)}</summary>${pre(policyDoc(p.PolicyDocument))}</details>`).join('') : `<span class="text-terminal-dim">${this.T.none}</span>`;
  }

  private head(title: string, arn: string, extra = '') {
    const r = this.resByArn(arn);
    return `<div class="flex flex-wrap items-baseline gap-2 mb-2"><b class="text-terminal-cyan text-sm">${esc(title)}</b><span class="text-terminal-dim break-all">${esc(arn)}</span>
      ${r ? `<button type="button" data-act="${esc(r.key)}" class="${btn}">${this.T.actions}</button><button type="button" data-inv="${esc(r.key)}" class="${btn}">${this.T.inv}</button>` : ''}
      ${/:(user|role|group)\//.test(arn) ? `<button type="button" data-sim="${esc(arn)}" class="${btn}">${this.T.simulate}</button>` : ''}${extra}</div>`;
  }

  private sec(t: string, html: string) {
    return `<div class="mb-2"><p class="text-terminal-yellow">${esc(t)}</p><div class="pl-2">${html}</div></div>`;
  }

  private usedBy(arn: string) {
    const hits = this.mine().filter((r) => r.id !== arn && JSON.stringify(r.raw ?? {}).includes(arn)).slice(0, 50);
    return hits.length ? hits.map((r) => `<span class="pick text-terminal-white" data-inv="${esc(r.key)}">${esc(r.kind)} · ${esc(r.name)}</span>`).join('<br>') : `<span class="text-terminal-dim">${this.T.none}</span>`;
  }

  private async detail(k: string) {
    this.sel = k;
    this.el.querySelectorAll('[data-i="list"] [data-k]').forEach((li) => li.classList.toggle('on', (li as HTMLElement).dataset.k === k));
    const box = this.q('detail');
    if (!box) return;
    const T = this.T, a = this.auth!;
    const [type, ...rest] = k.split(':');
    const id = rest.join(':');
    try {
      if (type === 'user') {
        const u = a.users.find((x) => x.UserName === id);
        if (!u) return;
        const rep = (this.report ?? []).find((x) => x.user === id);
        const groups = a.groups.filter((g) => (u.GroupList ?? []).includes(g.GroupName));
        box.innerHTML = this.head(`user ${u.UserName}`, u.Arn) +
          this.sec(T.console, rep ? `${rep.password_enabled === 'true' ? `password · ${T.lastUsed} ${esc(day(rep.password_last_used)) || T.never}` : '—'} · ${T.mfa} ${rep.mfa_active === 'true' ? '<span class="text-terminal-green">✓</span>' : '<span class="text-terminal-red">✗</span>'}` : `<span class="text-terminal-dim">${T.noReport}</span>`) +
          this.sec(T.keys, '<span data-i="keys" class="text-terminal-dim">…</span>') +
          this.sec(T.groups, groups.length ? groups.map((g) => this.chip(`group:${g.GroupName}`, g.GroupName)).join(' ') : T.none) +
          this.sec(T.attached, this.policyChips(u.AttachedManagedPolicies ?? [])) +
          this.sec(T.inline, this.inlineList(u.UserPolicyList ?? [])) +
          this.sec(T.viaGroups, groups.map((g) => `${esc(g.GroupName)} : ${this.policyChips(g.AttachedManagedPolicies ?? [])} ${(g.GroupPolicyList ?? []).map((p: any) => esc(p.PolicyName) + ' (inline)').join(' ')}`).join('<br>') || T.none) +
          (u.PermissionsBoundary ? this.sec(T.boundary, this.policyChips([{ PolicyArn: u.PermissionsBoundary.PermissionsBoundaryArn, PolicyName: u.PermissionsBoundary.PermissionsBoundaryArn.split('/').pop() }])) : '') +
          `<p class="text-terminal-dim">${T.created} ${day(u.CreateDate)}</p>`;
        const keys = (await this.g('iam', 'ListAccessKeys', { UserName: id })).AccessKeyMetadata ?? [];
        const mfa = (await this.g('iam', 'ListMFADevices', { UserName: id })).MFADevices ?? [];
        const rows = await Promise.all(keys.map(async (x: any) => {
          const lu = await this.g('iam', 'GetAccessKeyLastUsed', { AccessKeyId: x.AccessKeyId }).catch(() => ({}));
          const l = lu.AccessKeyLastUsed ?? {};
          const age = days(x.CreateDate) ?? 0;
          return `<span class="${x.Status === 'Active' ? (age > 90 ? 'text-terminal-yellow' : 'text-terminal-white') : 'text-terminal-dim'}">${esc(x.AccessKeyId)} · ${esc(x.Status)} · ${age} j · ${T.lastUsed} ${l.LastUsedDate ? `${esc(day(l.LastUsedDate))} ${esc(l.ServiceName ?? '')} ${esc(l.Region ?? '')}` : T.never}</span>`;
        }));
        const kb = this.q('keys');
        if (kb && this.sel === k) kb.innerHTML = (rows.join('<br>') || T.none) + (mfa.length ? `<br>${T.mfa} : ${mfa.map((m: any) => esc(String(m.SerialNumber).split('/').pop() ?? '')).join(', ')}` : '');
      } else if (type === 'role') {
        const r = a.roles.find((x) => x.RoleName === id);
        if (!r) return;
        const ps = principals(r.AssumeRolePolicyDocument);
        box.innerHTML = this.head(`role ${r.RoleName}`, r.Arn) +
          (r.Description ? `<p class="text-terminal-dim mb-2">${esc(r.Description)}</p>` : '') +
          this.sec(T.trust, ps.map((p) => `<span class="${p.type === 'AWS' && p.v === '*' ? 'text-terminal-red' : p.type === 'Service' ? 'text-terminal-green' : 'text-terminal-white'}">${esc(p.type)} ${esc(p.v)}</span>${p.cond ? ` <span class="text-terminal-dim">(${T.cond})</span>` : ''}`).join('<br>') || T.none) +
          `<details class="mb-2"><summary class="cursor-pointer text-terminal-dim">${T.doc}</summary>${pre(policyDoc(r.AssumeRolePolicyDocument))}</details>` +
          this.sec(T.attached, this.policyChips(r.AttachedManagedPolicies ?? [])) +
          this.sec(T.inline, this.inlineList(r.RolePolicyList ?? [])) +
          (r.PermissionsBoundary ? this.sec(T.boundary, this.policyChips([{ PolicyArn: r.PermissionsBoundary.PermissionsBoundaryArn, PolicyName: r.PermissionsBoundary.PermissionsBoundaryArn.split('/').pop() }])) : '') +
          this.sec(T.lastUsed, r.RoleLastUsed?.LastUsedDate ? `${esc(day(r.RoleLastUsed.LastUsedDate))} ${esc(r.RoleLastUsed.Region ?? '')}` : T.never) +
          ((r.InstanceProfileList ?? []).length ? this.sec(T.profiles, r.InstanceProfileList.map((p: any) => this.resByArn(p.Arn) ? `<span class="pick text-terminal-white" data-inv="${esc(this.resByArn(p.Arn)!.key)}">${esc(p.InstanceProfileName)}</span>` : esc(p.InstanceProfileName)).join(', ')) : '') +
          this.sec(T.usedBy, this.usedBy(r.Arn)) +
          `<p class="text-terminal-dim">${T.created} ${day(r.CreateDate)} · ${T.session} ${Math.round((r.MaxSessionDuration ?? 3600) / 3600)} h</p>`;
      } else if (type === 'group') {
        const g = a.groups.find((x) => x.GroupName === id);
        if (!g) return;
        const members = a.users.filter((u) => (u.GroupList ?? []).includes(id));
        box.innerHTML = this.head(`group ${g.GroupName}`, g.Arn) +
          this.sec(T.members, members.map((u) => this.chip(`user:${u.UserName}`, u.UserName)).join(' ') || T.none) +
          this.sec(T.attached, this.policyChips(g.AttachedManagedPolicies ?? [])) +
          this.sec(T.inline, this.inlineList(g.GroupPolicyList ?? []));
      } else if (type === 'policy') {
        const local = a.policies.find((p) => p.Arn === id);
        const who = [...a.users.map((u) => ['user', u.UserName, u.AttachedManagedPolicies]), ...a.groups.map((g) => ['group', g.GroupName, g.AttachedManagedPolicies]), ...a.roles.map((r) => ['role', r.RoleName, r.AttachedManagedPolicies])]
          .filter(([, , att]) => (att ?? []).some((p: any) => p.PolicyArn === id)).map(([t, n]) => this.chip(`${t}:${n}`, `${t} ${n}`));
        box.innerHTML = this.head(`policy ${id.split('/').pop()}`, id) +
          this.sec(T.attachedTo, who.join(' ') || T.none) + this.sec(T.doc, '<div data-i="doc" class="text-terminal-dim">…</div>');
        let doc = local ? this.defaultDoc(local) : this.docs.get(id);
        if (!doc) {
          const p = (await this.g('iam', 'GetPolicy', { PolicyArn: id })).Policy;
          doc = (await this.g('iam', 'GetPolicyVersion', { PolicyArn: id, VersionId: p.DefaultVersionId })).PolicyVersion?.Document;
          this.docs.set(id, doc);
        }
        const db = this.q('doc');
        if (db && this.sel === k) db.innerHTML = pre(policyDoc(doc));
      } else if (type === 'prov') {
        const r = this.mine().find((x) => x.key === id);
        if (!r) return;
        const needle = r.kind === 'identity pool' ? r.id : r.kind === 'user pool' ? `cognito-idp.${r.region}.amazonaws.com/${r.id}` : r.id;
        const trusting = a.roles.filter((ro) => JSON.stringify(policyDoc(ro.AssumeRolePolicyDocument)).includes(r.kind === 'oidc provider' ? r.name : needle)
          || (r.kind === 'identity pool' && principals(ro.AssumeRolePolicyDocument).some((p) => p.v === 'cognito-identity.amazonaws.com') && JSON.stringify(policyDoc(ro.AssumeRolePolicyDocument)).includes(r.id)));
        box.innerHTML = this.head(`${r.kind} ${r.name}`, r.id) +
          this.sec(T.trusts, trusting.map((ro) => this.chip(`role:${ro.RoleName}`, ro.RoleName)).join(' ') || T.none) + '<div data-i="pdet"></div>';
        const det = r.kind === 'oidc provider' ? await this.g('iam', 'GetOpenIDConnectProvider', { OpenIDConnectProviderArn: r.id })
          : r.kind === 'identity pool' ? await this.g('cognito-identity', 'DescribeIdentityPool', { IdentityPoolId: r.id }, r.region)
          : r.raw;
        const pd = this.q('pdet');
        if (pd && this.sel === k) pd.innerHTML = pre(det);
      } else if (type === 'set' && this.sso) {
        const s = this.sso.sets.find((x) => x.arn === id);
        if (!s) return;
        box.innerHTML = this.head(`permission set ${s.name}`, s.arn) + (s.desc ? `<p class="text-terminal-dim mb-2">${esc(s.desc)}</p>` : '') +
          this.sec(`${T.attachedTo} (${T.onAcct})`, s.assigned.map((x) => this.chip(`sso${x.type === 'GROUP' ? 'group' : 'user'}:${x.id}`, `${x.type.toLowerCase()} ${x.name}`)).join(' ') || T.none) +
          this.sec(T.attached, s.managed.map((arn) => this.chip(`policy:${arn}`, arn.split('/').pop()!, 'text-terminal-green')).join(' ') || T.none) +
          `<p class="text-terminal-dim">${T.session} ${esc(s.session)}</p><div data-i="inl"></div>`;
        const inl = await this.g('sso-admin', 'GetInlinePolicyForPermissionSet', { InstanceArn: this.sso.instance, PermissionSetArn: s.arn }, this.sso.region).catch(() => ({}));
        const ib = this.q('inl');
        if (ib && this.sel === k && inl.InlinePolicy) ib.innerHTML = this.sec(T.inline, pre(policyDoc(inl.InlinePolicy)));
      } else if ((type === 'ssouser' || type === 'ssogroup') && this.sso) {
        const x = type === 'ssouser' ? this.sso.users.find((u) => u.UserId === id) : this.sso.groups.find((g) => g.GroupId === id);
        if (!x) return;
        const sets = this.sso.sets.filter((s) => s.assigned.some((a2) => a2.id === id));
        box.innerHTML = this.head(`${type === 'ssouser' ? 'user' : 'group'} ${x.UserName ?? x.DisplayName}`, id) +
          this.sec(`${T.ssoSets} (${T.onAcct})`, sets.map((s) => this.chip(`set:${s.arn}`, s.name)).join(' ') || T.none) + pre(x);
      }
    } catch (e) {
      box.insertAdjacentHTML('beforeend', `<p class="text-terminal-red">✗ ${esc((e as AwsError).code || '')} ${esc((e as Error).message)}</p>`);
    }
  }

  /** Identity Center: the instance found by the inventory, its permission sets and who has them on this account */
  private async loadSso() {
    const inst = this.mine().find((r) => r.kind === 'identity center');
    if (!inst) { this.sso = null; this.render(); return; }
    const region = inst.region, I = inst.id, store = inst.raw?.IdentityStoreId ?? '';
    const acct = this.ctx.info()?.account ?? '';
    try {
      const arns: string[] = (await this.g('sso-admin', 'ListPermissionSets', { InstanceArn: I }, region)).PermissionSets ?? [];
      const [users, groups] = await Promise.all([
        store ? this.g('identitystore', 'ListUsers', { IdentityStoreId: store }, region).then((r) => r.Users ?? []).catch(() => []) : [],
        store ? this.g('identitystore', 'ListGroups', { IdentityStoreId: store }, region).then((r) => r.Groups ?? []).catch(() => []) : [],
      ]);
      const name = (t: string, id: string) => (t === 'GROUP' ? groups.find((g: any) => g.GroupId === id)?.DisplayName : users.find((u: any) => u.UserId === id)?.UserName) ?? id;
      const sets = await Promise.all(arns.map(async (arn) => {
        const [d, m, as] = await Promise.all([
          this.g('sso-admin', 'DescribePermissionSet', { InstanceArn: I, PermissionSetArn: arn }, region).then((r) => r.PermissionSet ?? {}),
          this.g('sso-admin', 'ListManagedPoliciesInPermissionSet', { InstanceArn: I, PermissionSetArn: arn }, region).then((r) => (r.AttachedManagedPolicies ?? []).map((p: any) => p.Arn)).catch(() => []),
          acct ? this.g('sso-admin', 'ListAccountAssignments', { InstanceArn: I, AccountId: acct, PermissionSetArn: arn }, region).then((r) => r.AccountAssignments ?? []).catch(() => []) : [],
        ]);
        return { arn, name: d.Name ?? arn.split('/').pop(), desc: d.Description ?? '', session: d.SessionDuration ?? '', managed: m,
          assigned: as.map((x: any) => ({ type: x.PrincipalType, id: x.PrincipalId, name: name(x.PrincipalType, x.PrincipalId) })) };
      }));
      this.sso = { region, instance: I, store, sets, users, groups };
    } catch (e) {
      this.sso = null;
      this.q('status').insertAdjacentHTML('beforeend', ` · <span class="text-terminal-red">Identity Center: ${esc((e as Error).message)}</span>`);
    }
    if (this.tab === 'sso') this.render();
  }

  private simHtml(arn = '') {
    const T = this.T, a = this.auth!;
    const opts = [...a.users.map((u) => u.Arn), ...a.roles.map((r) => r.Arn), ...a.groups.map((g) => g.Arn)];
    return `<div class="space-y-2 max-w-3xl"><p class="text-terminal-dim">${T.simTitle}</p>
      <label class="block">${T.principal} <select data-i="sp" class="w-full bg-black/40 border border-terminal-green/40 rounded px-1">${opts.map((o) => `<option ${o === arn ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>
      <label class="block">${T.actionsL}<textarea data-i="sa" rows="2" spellcheck="false" class="w-full bg-black/40 border border-terminal-green/30 rounded px-1">s3:ListAllMyBuckets ec2:TerminateInstances iam:CreateUser</textarea></label>
      <label class="block">${T.resources}<input data-i="sr" value="*" spellcheck="false" class="w-full bg-black/40 border border-terminal-green/30 rounded px-1" /></label>
      <button type="button" data-i="srun" class="${btn}">${T.run}</button><div data-i="sout"></div></div>`;
  }

  private async simulate() {
    const T = this.T;
    const out = this.q('sout');
    const actions = this.q<HTMLTextAreaElement>('sa').value.split(/[\s,]+/).filter(Boolean);
    const resources = this.q<HTMLInputElement>('sr').value.split(/[\s,]+/).filter(Boolean);
    if (!actions.length) return;
    out.innerHTML = '<p class="text-terminal-dim">…</p>';
    try {
      const r = await this.g('iam', 'SimulatePrincipalPolicy', { PolicySourceArn: this.q<HTMLSelectElement>('sp').value, ActionNames: actions, ...(resources.length ? { ResourceArns: resources } : {}) });
      out.innerHTML = `<table class="text-left mt-2"><tbody>${(r.EvaluationResults ?? []).map((e: any) => `<tr><td class="pr-3 text-terminal-white">${esc(e.EvalActionName)}</td><td class="pr-3 text-terminal-dim">${esc(e.EvalResourceName)}</td>
        <td class="pr-3 ${e.EvalDecision === 'allowed' ? 'text-terminal-green' : e.EvalDecision === 'explicitDeny' ? 'text-terminal-red' : 'text-terminal-yellow'}">${esc(T.decision[e.EvalDecision] ?? e.EvalDecision)}</td>
        <td class="text-terminal-dim">${(e.MatchedStatements ?? []).length ? `${T.by} ${esc([...new Set((e.MatchedStatements ?? []).map((m: any) => m.SourcePolicyId))].join(', '))}` : ''}${(e.MissingContextValues ?? []).length ? ` · context: ${esc(e.MissingContextValues.join(', '))}` : ''}</td></tr>`).join('')}</tbody></table>`;
    } catch (e) {
      out.innerHTML = `<p class="text-terminal-red">✗ ${esc((e as AwsError).code || '')} ${esc((e as Error).message)}</p>`;
    }
  }

  private click(e: MouseEvent) {
    const t = e.target as HTMLElement;
    const d = (s: string) => t.closest(`[${s}]`) as HTMLElement | null;
    if (t.closest('[data-i="reload"]')) { this.load(); return; }
    if (t.closest('[data-i="srun"]')) { this.simulate(); return; }
    const tab = d('data-tab');
    if (tab) { this.tab = tab.dataset.tab as Tab; this.render(); return; }
    const act = d('data-act');
    if (act) { const r = this.mine().find((x) => x.key === act.dataset.act); if (r) this.menu(r, e.clientX, e.clientY); return; }
    const inv = d('data-inv');
    if (inv) { this.ctx.openRes(inv.dataset.inv!); return; }
    const sim = d('data-sim');
    if (sim) { this.simArn = sim.dataset.sim!; this.tab = 'simulate'; this.render(); return; }
    const k = d('data-k');
    if (k) this.go(k.dataset.k!);
  }

  private tabOf(k: string): Tab | undefined {
    return ({ user: 'users', role: 'roles', group: 'groups', policy: 'policies', prov: 'providers', set: 'sso', ssouser: 'sso', ssogroup: 'sso' } as Record<string, Tab>)[k.split(':')[0]];
  }

  /** Opens an item, switching to its tab when it lives in another one (render() then opens it) */
  private go(k: string) {
    const tab = this.tabOf(k) ?? this.tab;
    this.sel = k;
    if (tab !== this.tab) { this.tab = tab; this.render(); } else this.detail(k);
  }

  /** Right click on an item that is also in the inventory: the resource's context menu (every IAM change) */
  private rightClick(e: MouseEvent) {
    const k = (e.target as HTMLElement).closest('[data-k]') as HTMLElement | null;
    if (!k || !this.auth) return;
    const [type, ...rest] = k.dataset.k!.split(':');
    const id = rest.join(':');
    const a = this.auth;
    const arn = type === 'user' ? a.users.find((u) => u.UserName === id)?.Arn : type === 'role' ? a.roles.find((r) => r.RoleName === id)?.Arn
      : type === 'group' ? a.groups.find((g) => g.GroupName === id)?.Arn : type === 'policy' ? id : type === 'set' ? id : undefined;
    const r = type === 'prov' ? this.mine().find((x) => x.key === id) : arn ? this.resByArn(arn) : undefined;
    if (!r) return;
    e.preventDefault();
    this.menu(r, e.clientX, e.clientY);
  }
}
