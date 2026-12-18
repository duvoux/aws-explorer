// /aws Identity Center in the paths view: who can do what, and why. Permission sets → accounts → the groups and
// users assigned → the people in those groups, with their status as the identity provider pushed it (SCIM:
// Entra ID, Okta…), where each group and user comes from (IdP or created in Identity Center), and from any person
// the access they end up with (account × permission set, directly or through which group). Problems: a disabled
// person still in a group that grants access, an assignment to a principal that no longer exists, a permission set
// not provisioned to its latest version, direct user assignments, empty groups that grant access.
// Changes (bridge --write / --delete): assign a permission set, remove an assignment, re-provision, add or remove
// a group member (warned when the group is synchronised by the IdP: the next sync may undo it).

import { escapeHtml as esc, post, type Res, type State } from './aws';
import { confirmCall, type Ctx } from './awsWrite';
import type { ChainProvider, N, Act } from './awsChain';

type Lang = 'fr' | 'en' | 'es';
interface Ext { Issuer: string; Id: string }
interface U { id: string; name: string; display: string; emails: string; status?: string; ext: Ext[]; created: string; createdBy: string; updated: string; updatedBy: string; title: string }
interface G { id: string; name: string; desc: string; ext: Ext[]; created: string; updated: string; members: { uid: string; mid: string }[]; err?: string }
interface PS { arn: string; name: string; desc: string; session: string; relay: string; created: string; accts: string[]; outdated: Set<string> }
interface Asg { acct: string; set: string; type: 'USER' | 'GROUP'; pid: string }
interface Model {
  inst: Res; region: string; I: string; store: string; owner: string;
  users: Map<string, U>; groups: Map<string, G>; sets: Map<string, PS>; accts: Map<string, { name: string; status: string; email: string }>;
  asg: Asg[]; ofUser: Map<string, string[]>; hasStatus: boolean; trunc: string[]; alerts: { text: string; key: string }[];
}

const L = {
  fr: {
    section: 'Identity Center', overview: 'vue d’ensemble', sets: 'Permission sets', groups: 'Groupes', users: 'Utilisateurs', accounts: 'Comptes',
    members: 'Membres', access: 'Accès donnés', effective: 'Accès effectifs', policies: 'Politiques', principals: 'Assignés', noInst: 'aucune instance Identity Center dans l’inventaire (compte de gestion ou administrateur délégué, région de l’instance)',
    source: 'source', idp: (i: string) => `IdP via SCIM (${i})`, local: 'créé dans Identity Center', status: 'statut', emails: 'e-mails', created: 'créé', updated: 'modifié', by: 'par', title: 'fonction',
    direct: 'en direct', via: (g: string) => `via ${g}`, provisioned: 'provisionné', outdated: 'pas à la dernière version', session: 'durée de session', relay: 'relay state', desc: 'description',
    store: 'identity store', owner: 'compte propriétaire', region: 'région', counts: 'contenu', statusNote: 'statut des personnes',
    statusHow: 'Identity Center ne connaît que ce que l’IdP lui pousse en SCIM (active=false → DISABLED). Une personne désactivée dans Entra ID mais pas encore synchronisée (cycle d’environ 40 min) apparaît encore ENABLED ; l’IdP lui-même ne se lit pas par l’API AWS.',
    noStatus: 'la réponse de ListUsers ne contient pas UserStatus : boto3 du pont trop ancien (≥ 1.40.70 environ). Mettez à jour boto3 (pip install -U boto3) pour voir qui est désactivé.',
    unknown: 'inconnu', role: 'rôle IAM créé dans le compte', managed: 'gérées AWS', customer: 'gérées client (par nom)', inline: 'inline', boundary: 'permissions boundary', none: 'aucun',
    trunc: (w: string) => `lecture tronquée : ${w}`, nMembers: (n: number) => `${n} membre${n > 1 ? 's' : ''}`, nAccts: (n: number) => `${n} compte${n > 1 ? 's' : ''}`, unused: 'assigné nulle part',
    a: { assign: '＋ assigner', provision: '⟳ provisionner', unassign: '✕ retirer', addMember: '＋ membre', rmMember: '✕ retirer du groupe' },
    f: { acct: 'compte (12 chiffres)', type: 'type (GROUP ou USER)', who: 'nom du groupe / de l’utilisateur', user: 'nom d’utilisateur' },
    scim: 'Groupe synchronisé par l’IdP (SCIM) : la prochaine synchronisation peut annuler ce changement. Faites-le de préférence dans l’IdP.',
    w: {
      disabled: (u: string, g: string, s: string, a: string) => `${u} est désactivé mais reste dans ${g}, qui donne ${s} sur ${a}`,
      disabledDirect: (u: string, s: string, a: string) => `${u} est désactivé mais garde une assignation directe ${s} sur ${a}`,
      gone: (t: string, id: string, s: string, a: string) => `${s} sur ${a} assigné à un ${t === 'GROUP' ? 'groupe' : 'utilisateur'} qui n’existe plus (${id})`,
      outdated: (s: string, n: number) => `${s} : ${n} compte${n > 1 ? 's' : ''} pas à la dernière version (à re-provisionner)`,
      direct: (u: string, s: string, a: string) => `${u} a ${s} sur ${a} en direct, hors des groupes de l’IdP`,
      empty: (g: string) => `${g} donne des accès mais n’a aucun membre`,
      localUser: (u: string) => `${u} a été créé dans Identity Center, pas par l’IdP`,
    },
  },
  en: {
    section: 'Identity Center', overview: 'overview', sets: 'Permission sets', groups: 'Groups', users: 'Users', accounts: 'Accounts',
    members: 'Members', access: 'Access granted', effective: 'Effective access', policies: 'Policies', principals: 'Assigned', noInst: 'no Identity Center instance in the inventory (management or delegated administrator account, the instance’s region)',
    source: 'source', idp: (i: string) => `IdP via SCIM (${i})`, local: 'created in Identity Center', status: 'status', emails: 'emails', created: 'created', updated: 'updated', by: 'by', title: 'title',
    direct: 'direct', via: (g: string) => `via ${g}`, provisioned: 'provisioned', outdated: 'not at the latest version', session: 'session duration', relay: 'relay state', desc: 'description',
    store: 'identity store', owner: 'owner account', region: 'region', counts: 'content', statusNote: 'people’s status',
    statusHow: 'Identity Center only knows what the IdP pushes through SCIM (active=false → DISABLED). Someone disabled in Entra ID but not synchronised yet (a cycle of about 40 min) still shows ENABLED; the IdP itself cannot be read through the AWS API.',
    noStatus: 'the ListUsers answer has no UserStatus: the bridge’s boto3 is too old (about ≥ 1.40.70). Update boto3 (pip install -U boto3) to see who is disabled.',
    unknown: 'unknown', role: 'IAM role created in the account', managed: 'AWS managed', customer: 'customer managed (by name)', inline: 'inline', boundary: 'permissions boundary', none: 'none',
    trunc: (w: string) => `read truncated: ${w}`, nMembers: (n: number) => `${n} member${n > 1 ? 's' : ''}`, nAccts: (n: number) => `${n} account${n > 1 ? 's' : ''}`, unused: 'assigned nowhere',
    a: { assign: '＋ assign', provision: '⟳ provision', unassign: '✕ remove', addMember: '＋ member', rmMember: '✕ remove from group' },
    f: { acct: 'account (12 digits)', type: 'type (GROUP or USER)', who: 'group / user name', user: 'user name' },
    scim: 'Group synchronised by the IdP (SCIM): the next sync may undo this change. Better do it in the IdP.',
    w: {
      disabled: (u: string, g: string, s: string, a: string) => `${u} is disabled but still in ${g}, which grants ${s} on ${a}`,
      disabledDirect: (u: string, s: string, a: string) => `${u} is disabled but keeps a direct assignment ${s} on ${a}`,
      gone: (t: string, id: string, s: string, a: string) => `${s} on ${a} assigned to a ${t === 'GROUP' ? 'group' : 'user'} that no longer exists (${id})`,
      outdated: (s: string, n: number) => `${s}: ${n} account${n > 1 ? 's' : ''} not at the latest version (re-provision)`,
      direct: (u: string, s: string, a: string) => `${u} has ${s} on ${a} directly, outside the IdP groups`,
      empty: (g: string) => `${g} grants access but has no member`,
      localUser: (u: string) => `${u} was created in Identity Center, not by the IdP`,
    },
  },
  es: {
    section: 'Identity Center', overview: 'vista general', sets: 'Permission sets', groups: 'Grupos', users: 'Usuarios', accounts: 'Cuentas',
    members: 'Miembros', access: 'Accesos otorgados', effective: 'Accesos efectivos', policies: 'Políticas', principals: 'Asignados', noInst: 'ninguna instancia de Identity Center en el inventario (cuenta de administración o administrador delegado, región de la instancia)',
    source: 'origen', idp: (i: string) => `IdP vía SCIM (${i})`, local: 'creado en Identity Center', status: 'estado', emails: 'correos', created: 'creado', updated: 'modificado', by: 'por', title: 'cargo',
    direct: 'directo', via: (g: string) => `vía ${g}`, provisioned: 'aprovisionado', outdated: 'no está en la última versión', session: 'duración de sesión', relay: 'relay state', desc: 'descripción',
    store: 'identity store', owner: 'cuenta propietaria', region: 'región', counts: 'contenido', statusNote: 'estado de las personas',
    statusHow: 'Identity Center solo conoce lo que el IdP le envía por SCIM (active=false → DISABLED). Alguien desactivado en Entra ID pero aún no sincronizado (ciclo de unos 40 min) aparece todavía ENABLED; el IdP no se puede leer con la API de AWS.',
    noStatus: 'la respuesta de ListUsers no contiene UserStatus: boto3 del puente demasiado antiguo (≥ 1.40.70 aprox.). Actualice boto3 (pip install -U boto3) para ver quién está desactivado.',
    unknown: 'desconocido', role: 'rol IAM creado en la cuenta', managed: 'administradas por AWS', customer: 'administradas por el cliente (por nombre)', inline: 'inline', boundary: 'permissions boundary', none: 'ninguno',
    trunc: (w: string) => `lectura truncada: ${w}`, nMembers: (n: number) => `${n} miembro${n > 1 ? 's' : ''}`, nAccts: (n: number) => `${n} cuenta${n > 1 ? 's' : ''}`, unused: 'sin asignar',
    a: { assign: '＋ asignar', provision: '⟳ aprovisionar', unassign: '✕ quitar', addMember: '＋ miembro', rmMember: '✕ quitar del grupo' },
    f: { acct: 'cuenta (12 dígitos)', type: 'tipo (GROUP o USER)', who: 'nombre del grupo / usuario', user: 'nombre de usuario' },
    scim: 'Grupo sincronizado por el IdP (SCIM): la próxima sincronización puede deshacer este cambio. Mejor hacerlo en el IdP.',
    w: {
      disabled: (u: string, g: string, s: string, a: string) => `${u} está desactivado pero sigue en ${g}, que otorga ${s} en ${a}`,
      disabledDirect: (u: string, s: string, a: string) => `${u} está desactivado pero conserva una asignación directa ${s} en ${a}`,
      gone: (t: string, id: string, s: string, a: string) => `${s} en ${a} asignado a un ${t === 'GROUP' ? 'grupo' : 'usuario'} que ya no existe (${id})`,
      outdated: (s: string, n: number) => `${s}: ${n} cuenta${n > 1 ? 's' : ''} no está${n > 1 ? 'n' : ''} en la última versión (re-aprovisionar)`,
      direct: (u: string, s: string, a: string) => `${u} tiene ${s} en ${a} directamente, fuera de los grupos del IdP`,
      empty: (g: string) => `${g} otorga accesos pero no tiene miembros`,
      localUser: (u: string) => `${u} se creó en Identity Center, no por el IdP`,
    },
  },
};

const MAX_PAIRS = 800;
const day = (s: unknown) => (s ? String(s).slice(0, 10) : '');
async function pool<T>(items: T[], n: number, fn: (x: T) => Promise<void>) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) await fn(items[i++]); }));
}

export class IcProvider implements ChainProvider {
  section = 'Identity Center';
  private T;
  private model: Promise<Model | null> | null = null;

  constructor(private ctx: Ctx, private changed: () => void) { this.T = L[ctx.lang as Lang]; this.section = this.T.section; }

  owns(key: string) { return key.startsWith('ic:'); }
  alias(r: Res) { return r.kind === 'identity center' ? 'ic:o' : undefined; }
  reset() { this.model = null; this.cache = null; }

  private inst(): Res | undefined {
    const l = (this.ctx.inv()?.res ?? []).filter((r) => r.kind === 'identity center');
    const me = this.ctx.info()?.account;
    return l.find((r) => r.account === me) ?? l[0];
  }

  private g(m: { region: string; acct?: string }, service: string, op: string, params: Record<string, unknown>, maxItems = 5000): Promise<any> {
    return post<any>(this.ctx.bridge()!, '/call', { service, op, region: m.region, params, maxItems, ...(m.acct ? { account: m.acct } : {}) }).then((r) => {
      if (r.truncated) (this.trunc ??= []).push(`${service}:${op}`);
      return r.result;
    });
  }
  private trunc: string[] | null = null;

  private instKey = '';
  private load(): Promise<Model | null> {
    const k = this.inst()?.key ?? '';
    if (k !== this.instKey) { this.instKey = k; this.model = null; }
    return (this.model ??= this.read().catch((e) => { this.model = null; throw e; }));
  }

  private async read(): Promise<Model | null> {
    const inst = this.inst();
    if (!inst || !this.ctx.bridge()) return null;
    this.trunc = [];
    const at = { region: inst.region, acct: inst.acct };
    const I = inst.id, store = inst.raw?.IdentityStoreId ?? inst.info ?? '';
    const [rawUsers, rawGroups, setArns, orgAccts] = await Promise.all([
      this.g(at, 'identitystore', 'ListUsers', { IdentityStoreId: store }).then((r) => r.Users ?? []),
      this.g(at, 'identitystore', 'ListGroups', { IdentityStoreId: store }).then((r) => r.Groups ?? []),
      this.g(at, 'sso-admin', 'ListPermissionSets', { InstanceArn: I }).then((r) => r.PermissionSets ?? []),
      this.g({ region: 'us-east-1', acct: inst.acct }, 'organizations', 'ListAccounts', {}).then((r) => r.Accounts ?? []).catch(() => []),
    ]);
    const users = new Map<string, U>(rawUsers.map((u: any) => [u.UserId, {
      id: u.UserId, name: u.UserName ?? u.UserId, display: u.DisplayName ?? [u.Name?.GivenName, u.Name?.FamilyName].filter(Boolean).join(' '),
      emails: (u.Emails ?? []).map((e: any) => e.Value).filter(Boolean).join(', '), status: u.UserStatus, ext: u.ExternalIds ?? [],
      created: day(u.CreatedAt), createdBy: u.CreatedBy ?? '', updated: day(u.UpdatedAt), updatedBy: u.UpdatedBy ?? '', title: u.Title ?? '',
    }]));
    const groups = new Map<string, G>(rawGroups.map((g: any) => [g.GroupId, { id: g.GroupId, name: g.DisplayName ?? g.GroupId, desc: g.Description ?? '', ext: g.ExternalIds ?? [], created: day(g.CreatedAt), updated: day(g.UpdatedAt), members: [] }]));
    const sets = new Map<string, PS>();
    const accts = new Map<string, { name: string; status: string; email: string }>(orgAccts.map((a: any) => [a.Id, { name: a.Name ?? a.Id, status: a.Status ?? '', email: a.Email ?? '' }]));
    for (const a of this.ctx.info()?.accounts ?? []) if (a.account && !accts.has(a.account)) accts.set(a.account, { name: a.key, status: '', email: '' });
    await Promise.all([
      pool([...groups.values()].slice(0, 500), 6, async (g) => {
        try {
          const r = await this.g(at, 'identitystore', 'ListGroupMemberships', { IdentityStoreId: store, GroupId: g.id });
          g.members = (r.GroupMemberships ?? []).filter((x: any) => x.MemberId?.UserId).map((x: any) => ({ uid: x.MemberId.UserId, mid: x.MembershipId }));
        } catch (e) { g.err = (e as Error).message; }
      }),
      pool(setArns as string[], 6, async (arn) => {
        const [d, prov, old] = await Promise.all([
          this.g(at, 'sso-admin', 'DescribePermissionSet', { InstanceArn: I, PermissionSetArn: arn }).then((r) => r.PermissionSet ?? {}),
          this.g(at, 'sso-admin', 'ListAccountsForProvisionedPermissionSet', { InstanceArn: I, PermissionSetArn: arn }).then((r) => r.AccountIds ?? []).catch(() => []),
          this.g(at, 'sso-admin', 'ListAccountsForProvisionedPermissionSet', { InstanceArn: I, PermissionSetArn: arn, ProvisioningStatus: 'LATEST_PERMISSION_SET_NOT_PROVISIONED' }).then((r) => r.AccountIds ?? []).catch(() => []),
        ]);
        sets.set(arn, { arn, name: d.Name ?? arn.split('/').pop(), desc: d.Description ?? '', session: d.SessionDuration ?? '', relay: d.RelayState ?? '', created: day(d.CreatedDate), accts: prov, outdated: new Set(old) });
      }),
    ]);
    const asg: Asg[] = [];
    const pairs = [...sets.values()].flatMap((s) => s.accts.map((a) => [s.arn, a] as const));
    if (pairs.length > MAX_PAIRS) this.trunc.push(`ListAccountAssignments ${MAX_PAIRS}/${pairs.length}`);
    await pool(pairs.slice(0, MAX_PAIRS), 8, async ([set, acct]) => {
      const r = await this.g(at, 'sso-admin', 'ListAccountAssignments', { InstanceArn: I, AccountId: acct, PermissionSetArn: set }).catch(() => ({}));
      for (const x of r.AccountAssignments ?? []) asg.push({ acct, set, type: x.PrincipalType, pid: x.PrincipalId });
    });
    const ofUser = new Map<string, string[]>();
    for (const g of groups.values()) for (const m of g.members) ofUser.set(m.uid, [...(ofUser.get(m.uid) ?? []), g.id]);
    const m: Model = {
      inst, region: inst.region, I, store, owner: inst.account ?? '', users, groups, sets, accts, asg, ofUser,
      hasStatus: !users.size || [...users.values()].some((u) => u.status), trunc: this.trunc, alerts: [],
    };
    m.alerts = this.alerts(m);
    this.cache = m;
    return m;
  }

  // ── Names and alerts ──
  private acctName = (m: Model, id: string) => { const a = m.accts.get(id); return a && a.name !== id ? `${a.name} (${id})` : id; };
  private setName = (m: Model, arn: string) => m.sets.get(arn)?.name ?? arn.split('/').pop() ?? arn;
  private pName = (m: Model, a: { type: string; pid: string }) => (a.type === 'GROUP' ? m.groups.get(a.pid)?.name : m.users.get(a.pid)?.name) ?? '';
  private uState = (u: U): State | undefined => (u.status === 'DISABLED' ? 'term' : u.status === 'ENABLED' ? 'ok' : undefined);

  /** The access a user ends up with: [assignment, group id or '' when direct] */
  private access(m: Model, uid: string): [Asg, string][] {
    const gs = m.ofUser.get(uid) ?? [];
    return m.asg.flatMap((a): [Asg, string][] => (a.type === 'USER' && a.pid === uid ? [[a, '']] : a.type === 'GROUP' && gs.includes(a.pid) ? [[a, a.pid]] : []));
  }

  private alerts(m: Model) {
    const W = this.T.w, out: { text: string; key: string }[] = [];
    const scim = [...m.users.values()].some((u) => u.ext.length) || [...m.groups.values()].some((g) => g.ext.length);
    for (const a of m.asg) {
      const s = this.setName(m, a.set), ac = this.acctName(m, a.acct);
      if (!this.pName(m, a)) out.push({ text: W.gone(a.type, a.pid, s, ac), key: `ic:s:${a.set}` });
      else if (a.type === 'USER') out.push({ text: W.direct(m.users.get(a.pid)!.name, s, ac), key: `ic:u:${a.pid}` });
    }
    for (const u of m.users.values()) {
      if (u.status === 'DISABLED') for (const [a, g] of this.access(m, u.id)) {
        const s = this.setName(m, a.set), ac = this.acctName(m, a.acct);
        out.push({ text: g ? W.disabled(u.name, m.groups.get(g)!.name, s, ac) : W.disabledDirect(u.name, s, ac), key: `ic:u:${u.id}` });
      }
      if (scim && !u.ext.length) out.push({ text: W.localUser(u.name), key: `ic:u:${u.id}` });
    }
    for (const s of m.sets.values()) if (s.outdated.size) out.push({ text: W.outdated(s.name, s.outdated.size), key: `ic:s:${s.arn}` });
    for (const g of m.groups.values()) if (!g.err && !g.members.length && m.asg.some((a) => a.type === 'GROUP' && a.pid === g.id)) out.push({ text: W.empty(g.name), key: `ic:g:${g.id}` });
    return out;
  }
  private warnsFor(m: Model, key: string) { return m.alerts.filter((a) => a.key === key).map((a) => a.text); }

  /** Right click on a node: what can be copied (from the model already read; nothing is read for it) */
  copies(key: string): [string, string][] {
    const m = this.cache;
    if (!m) return [];
    const [, t, ...rest] = key.split(':');
    const id = rest.join(':');
    const u = m.users.get(id), g = m.groups.get(id), s = m.sets.get(id);
    if (t === 'u' && u) return [['UserName', u.name], ['UserId', id], ['e-mail', u.emails], ...u.ext.map((e): [string, string] => ['externalId', e.Id])];
    if (t === 'g' && g) return [['DisplayName', g.name], ['GroupId', id], ...g.ext.map((e): [string, string] => ['externalId', e.Id])];
    if (t === 's' && s) return [['ARN', id], ['Name', s.name]];
    if (t === 'a') return [['AccountId', id]];
    if (t === 'o') return [['InstanceArn', m.I], ['IdentityStoreId', m.store]];
    return [];
  }
  private cache: Model | null = null;

  // ── List ──
  async entries() {
    const m = await this.load();
    if (!m) return [];
    const T = this.T;
    const bad = (k: string) => m.alerts.some((a) => a.key === k);
    return [
      { key: 'ic:o', title: `◆ ${T.overview}`, sub: m.alerts.length ? `⚠ ${m.alerts.length}` : '', state: (m.alerts.length ? 'warn' : 'ok') as State },
      ...[...m.sets.values()].sort((a, b) => a.name.localeCompare(b.name)).map((s) => ({ key: `ic:s:${s.arn}`, title: `⛨ ${s.name}`, sub: T.nAccts(s.accts.length), state: (bad(`ic:s:${s.arn}`) ? 'warn' : 'ok') as State })),
      ...[...m.groups.values()].sort((a, b) => a.name.localeCompare(b.name)).map((g) => ({ key: `ic:g:${g.id}`, title: `👥 ${g.name}`, sub: `${g.members.length}${g.ext.length ? ' · IdP' : ''}`, state: (bad(`ic:g:${g.id}`) ? 'warn' : 'ok') as State })),
      ...[...m.users.values()].sort((a, b) => a.name.localeCompare(b.name)).map((u) => ({ key: `ic:u:${u.id}`, title: `👤 ${u.name}`, sub: u.status === 'DISABLED' ? 'DISABLED' : u.display, state: bad(`ic:u:${u.id}`) ? 'warn' as State : this.uState(u) })),
      ...[...new Set(m.asg.map((a) => a.acct))].sort().map((a) => ({ key: `ic:a:${a}`, title: `▣ ${m.accts.get(a)?.name ?? a}`, sub: a })),
    ];
  }

  // ── Trees ──
  async build(key: string): Promise<N> {
    const m = await this.load();
    const T = this.T;
    if (!m) return { kind: T.section, title: '', warn: [T.noInst] };
    const [, t, ...rest] = key.split(':');
    const id = rest.join(':');
    switch (t) {
      case 's': return this.setRoot(m, id);
      case 'g': return this.groupRoot(m, id);
      case 'u': return this.userRoot(m, id);
      case 'a': return this.acctRoot(m, id);
      default: return this.overview(m);
    }
  }

  private overview(m: Model): N {
    const T = this.T;
    const issuers = [...new Set([...m.users.values(), ...m.groups.values()].flatMap((x) => x.ext.map((e) => e.Issuer)))];
    const dis = [...m.users.values()].filter((u) => u.status === 'DISABLED').length;
    const warn = m.alerts.map((a) => a.text);
    if (!m.hasStatus) warn.unshift(T.noStatus);
    for (const w of m.trunc) warn.push(T.trunc(w));
    const list = (title: string, kids: N[]): N => ({ kind: title, title: '', status: String(kids.length), kids });
    return {
      kind: T.section, title: m.inst.name, key: m.inst.key, state: m.inst.state, warn,
      lines: [[T.store, m.store], [T.region, m.region], [T.owner, m.owner], ['ARN', m.I],
        [T.source, issuers.length ? T.idp(issuers.join(', ')) : T.local],
        [T.counts, `${m.sets.size} permission sets · ${m.groups.size} ${T.groups.toLowerCase()} · ${m.users.size} ${T.users.toLowerCase()}${dis ? ` (${dis} DISABLED)` : ''} · ${m.asg.length} assignments`],
        [T.statusNote, T.statusHow]],
      kids: [
        list(T.sets, [...m.sets.values()].map((s) => this.setLeaf(m, s))),
        list(T.groups, [...m.groups.values()].map((g) => this.groupLeaf(m, g))),
        list(T.users, [...m.users.values()].map((u) => this.userLeaf(m, u))),
        list(T.accounts, [...new Set(m.asg.map((a) => a.acct))].map((a) => ({ kind: 'account', title: this.acctName(m, a), go: `ic:a:${a}`, status: `${new Set(m.asg.filter((x) => x.acct === a).map((x) => x.set)).size} permission sets` }))),
      ],
    };
  }

  private setLeaf(m: Model, s: PS): N {
    const n = m.asg.filter((a) => a.set === s.arn).length;
    return { kind: 'permission set', title: s.name, go: `ic:s:${s.arn}`, state: s.outdated.size ? 'warn' : 'ok', status: n ? `${this.T.nAccts(s.accts.length)} · ${n} assignments` : this.T.unused };
  }
  private groupLeaf(m: Model, g: G, extra: Partial<N> = {}): N {
    return { kind: 'group', title: g.name, go: `ic:g:${g.id}`, status: [this.T.nMembers(g.members.length), g.ext.length ? 'IdP' : 'local'].join(' · '), warn: this.warnsFor(m, `ic:g:${g.id}`), ...extra };
  }
  private userLeaf(m: Model, u: U, extra: Partial<N> = {}): N {
    return { kind: 'user', title: u.name, go: `ic:u:${u.id}`, state: this.uState(u), status: [u.status ?? '', u.display, u.ext.length ? 'IdP' : 'local'].filter(Boolean).join(' · '), ...extra };
  }

  private principalNode(m: Model, a: Asg): N {
    const T = this.T;
    const rm = this.act(T.a.unassign, 'delete', () => this.unassign(m, a));
    if (a.type === 'GROUP') {
      const g = m.groups.get(a.pid);
      if (!g) return { kind: 'group', title: a.pid, state: 'bad', status: T.unknown, acts: [rm] };
      return this.groupLeaf(m, g, { acts: [rm], kids: g.members.map((x) => { const u = m.users.get(x.uid); return u ? this.userLeaf(m, u) : { kind: 'user', title: x.uid, status: T.unknown }; }) });
    }
    const u = m.users.get(a.pid);
    if (!u) return { kind: 'user', title: a.pid, state: 'bad', status: T.unknown, acts: [rm] };
    return this.userLeaf(m, u, { acts: [rm], status: `${T.direct} · ${u.status ?? ''}` });
  }

  private setRoot(m: Model, arn: string): N {
    const T = this.T, s = m.sets.get(arn);
    if (!s) return { kind: 'permission set', title: arn, warn: [T.unknown] };
    const roles = (this.ctx.inv()?.res ?? []).filter((r) => r.kind === 'iam role' && r.name.startsWith(`AWSReservedSSO_${s.name}_`));
    const acctIds = [...new Set([...s.accts, ...m.asg.filter((a) => a.set === arn).map((a) => a.acct)])];
    const acts: Act[] = [this.act(T.a.assign, 'write', () => this.assign(m, s))];
    if (s.outdated.size) acts.push(this.act(T.a.provision, 'write', () => this.provision(m, s)));
    return {
      kind: 'permission set', title: s.name, state: s.outdated.size ? 'warn' : 'ok', warn: this.warnsFor(m, `ic:s:${arn}`), acts,
      lines: [[T.desc, s.desc], [T.session, s.session], [T.relay, s.relay], [T.created, s.created], ['ARN', arn]],
      kids: [
        { kind: T.policies, title: '', lazy: () => this.policies(m, s) },
        ...acctIds.map((a): N => ({
          kind: 'account', title: this.acctName(m, a), go: `ic:a:${a}`, open: true,
          state: s.outdated.has(a) ? 'warn' : s.accts.includes(a) ? 'ok' : undefined, status: s.outdated.has(a) ? T.outdated : s.accts.includes(a) ? T.provisioned : '',
          kids: [
            ...m.asg.filter((x) => x.set === arn && x.acct === a).map((x) => this.principalNode(m, x)),
            ...roles.filter((r) => r.account === a).map((r): N => ({ kind: T.role, title: r.name, key: r.key, state: r.state })),
          ],
        })),
      ],
    };
  }

  private async policies(m: Model, s: PS): Promise<N[]> {
    const at = { region: m.region, acct: m.inst.acct }, p = { InstanceArn: m.I, PermissionSetArn: s.arn }, T = this.T;
    const [man, cust, inl, bnd] = await Promise.all([
      this.g(at, 'sso-admin', 'ListManagedPoliciesInPermissionSet', p).then((r) => r.AttachedManagedPolicies ?? []).catch(() => []),
      this.g(at, 'sso-admin', 'ListCustomerManagedPolicyReferencesInPermissionSet', p).then((r) => r.CustomerManagedPolicyReferences ?? []).catch(() => []),
      this.g(at, 'sso-admin', 'GetInlinePolicyForPermissionSet', p).then((r) => r.InlinePolicy ?? '').catch(() => ''),
      this.g(at, 'sso-admin', 'GetPermissionsBoundaryForPermissionSet', p).then((r) => r.PermissionsBoundary ?? null).catch(() => null),
    ]);
    let doc = inl;
    try { doc = inl ? JSON.stringify(JSON.parse(inl), null, 2) : ''; } catch { /* as is */ }
    return [
      { kind: T.managed, title: '', status: String(man.length), lines: man.map((x: any) => ['', x.Arn ?? x.Name]) },
      { kind: T.customer, title: '', status: String(cust.length), lines: cust.map((x: any) => ['', `${x.Path ?? '/'}${x.Name}`]) },
      { kind: T.inline, title: '', status: inl ? '✓' : T.none, html: doc ? `<pre class="text-terminal-white whitespace-pre-wrap max-h-80 overflow-auto">${esc(doc)}</pre>` : '' },
      ...(bnd ? [{ kind: T.boundary, title: '', lines: [['', bnd.ManagedPolicyArn ?? `${bnd.CustomerManagedPolicyReference?.Path ?? '/'}${bnd.CustomerManagedPolicyReference?.Name ?? ''}`]] as [string, string][] }] : []),
    ];
  }

  private srcLines(x: { ext: Ext[] }): [string, string][] {
    return [[this.T.source, x.ext.length ? this.T.idp(x.ext.map((e) => e.Issuer).join(', ')) : this.T.local], ...x.ext.map((e): [string, string] => ['externalId', e.Id])];
  }

  private groupRoot(m: Model, id: string): N {
    const T = this.T, g = m.groups.get(id);
    if (!g) return { kind: 'group', title: id, warn: [T.unknown] };
    const grants = m.asg.filter((a) => a.type === 'GROUP' && a.pid === id);
    return {
      kind: 'group', title: g.name, warn: [...this.warnsFor(m, `ic:g:${id}`), ...(g.err ? [g.err] : [])],
      acts: [this.act(T.a.addMember, 'write', () => this.addMember(m, g))],
      lines: [[T.desc, g.desc], ...this.srcLines(g), [T.created, g.created], [T.updated, g.updated], ['GroupId', g.id]],
      kids: [
        { kind: T.members, title: '', status: String(g.members.length), open: true, kids: g.members.map((x) => {
          const u = m.users.get(x.uid);
          const rm = this.act(T.a.rmMember, 'delete', () => this.rmMember(m, g, x.mid, u?.name ?? x.uid));
          return u ? this.userLeaf(m, u, { acts: [rm], warn: this.warnsFor(m, `ic:u:${u.id}`).filter((w) => w.includes(g.name)) }) : { kind: 'user', title: x.uid, state: 'bad', status: T.unknown, acts: [rm] };
        }) },
        { kind: T.access, title: '', status: String(grants.length), open: true, kids: grants.map((a) => ({
          kind: 'account', title: this.acctName(m, a.acct), go: `ic:a:${a.acct}`,
          kids: [{ kind: 'permission set', title: this.setName(m, a.set), go: `ic:s:${a.set}`, acts: [this.act(T.a.unassign, 'delete', () => this.unassign(m, a))] }],
        })) },
      ],
    };
  }

  private userRoot(m: Model, id: string): N {
    const T = this.T, u = m.users.get(id);
    if (!u) return { kind: 'user', title: id, warn: [T.unknown] };
    const acc = this.access(m, id);
    const byAcct = new Map<string, [Asg, string][]>();
    for (const x of acc) byAcct.set(x[0].acct, [...(byAcct.get(x[0].acct) ?? []), x]);
    const warn = this.warnsFor(m, `ic:u:${id}`);
    if (!m.hasStatus) warn.unshift(T.noStatus);
    return {
      kind: 'user', title: u.name, state: this.uState(u), status: u.status ?? '', warn,
      lines: [['', u.display], [T.status, u.status ?? `${T.unknown} (boto3)`], [T.title, u.title], [T.emails, u.emails], ...this.srcLines(u),
        [T.created, [u.created, u.createdBy && `${T.by} ${u.createdBy}`].filter(Boolean).join(' ')], [T.updated, [u.updated, u.updatedBy && `${T.by} ${u.updatedBy}`].filter(Boolean).join(' ')], ['UserId', u.id]],
      kids: [
        { kind: T.groups, title: '', status: String((m.ofUser.get(id) ?? []).length), open: true, kids: (m.ofUser.get(id) ?? []).map((gid) => {
          const g = m.groups.get(gid)!, mid = g.members.find((x) => x.uid === id)?.mid ?? '';
          return this.groupLeaf(m, g, { warn: [], acts: [this.act(T.a.rmMember, 'delete', () => this.rmMember(m, g, mid, u.name))] });
        }) },
        { kind: T.effective, title: '', status: String(acc.length), open: true, kids: [...byAcct].map(([a, l]): N => ({
          kind: 'account', title: this.acctName(m, a), go: `ic:a:${a}`, open: true,
          kids: l.map(([x, g]): N => ({ kind: 'permission set', title: this.setName(m, x.set), go: `ic:s:${x.set}`, state: u.status === 'DISABLED' ? 'warn' : 'ok', status: g ? T.via(m.groups.get(g)!.name) : T.direct,
            acts: g ? [] : [this.act(T.a.unassign, 'delete', () => this.unassign(m, x))] })),
        })) },
      ],
    };
  }

  private acctRoot(m: Model, id: string): N {
    const T = this.T, a = m.accts.get(id);
    const l = m.asg.filter((x) => x.acct === id);
    const setIds = [...new Set(l.map((x) => x.set))];
    return {
      kind: 'account', title: this.acctName(m, id), state: a?.status && a.status !== 'ACTIVE' ? 'warn' : undefined, status: a?.status ?? '',
      lines: [['e-mail', a?.email ?? '']],
      warn: m.alerts.filter((x) => x.text.includes(`(${id})`) || x.text.includes(` ${id}`)).map((x) => x.text),
      kids: setIds.map((s): N => {
        const ps = l.filter((x) => x.set === s);
        const people = new Set(ps.flatMap((x) => (x.type === 'USER' ? [x.pid] : m.groups.get(x.pid)?.members.map((y) => y.uid) ?? [])));
        return { kind: 'permission set', title: this.setName(m, s), go: `ic:s:${s}`, open: true, status: `${people.size} ${T.users.toLowerCase()}`,
          state: m.sets.get(s)?.outdated.has(id) ? 'warn' : 'ok', kids: ps.map((x) => this.principalNode(m, x)) };
      }),
    };
  }

  // ── Changes ──
  private act(label: string, tone: Act['tone'], run: () => void): Act { return { label, tone, run }; }
  private async done(p: Promise<unknown>) { if (await p) { this.reset(); setTimeout(() => this.changed(), 1500); } }

  private resolve(m: Model, type: string, who: string) {
    const w = who.trim();
    if (type === 'GROUP') return [...m.groups.values()].find((g) => g.name === w)?.id ?? w;
    return [...m.users.values()].find((u) => u.name === w || u.emails.split(', ').includes(w))?.id ?? w;
  }

  private assign(m: Model, s: PS) {
    const f = this.T.f;
    this.done(confirmCall(this.ctx, {
      service: 'sso-admin', op: 'CreateAccountAssignment', region: m.region, title: `${s.name} → ?`,
      fields: [{ k: 'acct', label: f.acct, def: s.accts[0] ?? m.owner }, { k: 'type', label: f.type, def: 'GROUP' }, { k: 'who', label: f.who, def: [...m.groups.values()][0]?.name ?? '' }],
      build: (v) => { const type = v.type.trim().toUpperCase() === 'USER' ? 'USER' : 'GROUP'; return { InstanceArn: m.I, TargetId: v.acct.trim(), TargetType: 'AWS_ACCOUNT', PermissionSetArn: s.arn, PrincipalType: type, PrincipalId: this.resolve(m, type, v.who) }; },
    }));
  }
  private unassign(m: Model, a: Asg) {
    const name = this.pName(m, a) || a.pid;
    this.done(confirmCall(this.ctx, {
      service: 'sso-admin', op: 'DeleteAccountAssignment', region: m.region, del: true, retype: name,
      title: `${this.setName(m, a.set)} · ${this.acctName(m, a.acct)} · ${a.type} ${name}`,
      params: { InstanceArn: m.I, TargetId: a.acct, TargetType: 'AWS_ACCOUNT', PermissionSetArn: a.set, PrincipalType: a.type, PrincipalId: a.pid },
    }));
  }
  private provision(m: Model, s: PS) {
    this.done(confirmCall(this.ctx, {
      service: 'sso-admin', op: 'ProvisionPermissionSet', region: m.region, title: `${s.name} · ${[...s.outdated].map((a) => this.acctName(m, a)).join(', ')}`,
      params: { InstanceArn: m.I, PermissionSetArn: s.arn, TargetType: 'ALL_PROVISIONED_ACCOUNTS' },
    }));
  }
  private addMember(m: Model, g: G) {
    this.done(confirmCall(this.ctx, {
      service: 'identitystore', op: 'CreateGroupMembership', region: m.region, title: `${g.name}${g.ext.length ? ` — ${this.T.scim}` : ''}`,
      fields: [{ k: 'user', label: this.T.f.user, def: '' }],
      build: (v) => ({ IdentityStoreId: m.store, GroupId: g.id, MemberId: { UserId: this.resolve(m, 'USER', v.user) } }),
    }));
  }
  private rmMember(m: Model, g: G, mid: string, name: string) {
    this.done(confirmCall(this.ctx, {
      service: 'identitystore', op: 'DeleteGroupMembership', region: m.region, del: true, retype: name,
      title: `${g.name} − ${name}${g.ext.length ? ` — ${this.T.scim}` : ''}`,
      params: { IdentityStoreId: m.store, MembershipId: mid },
    }));
  }
}
