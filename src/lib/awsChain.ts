// /aws paths and dependencies: for an entry point (load balancer, CloudFront, hosted zone, certificate), the whole
// chain down to what answers: DNS records → load balancer (WAF, security groups, attributes) → listeners →
// certificates → rules (host, path…) → target groups → targets and their health → instance / ENI → ECS task →
// service → deployments → task definition → containers (image, logs, roles, secrets). From a backend (ECS service,
// task, instance, target group), the same chain upwards: which DNS name, rule and listener lead to it. EKS clusters
// get their own tree (endpoint, add-ons, node groups, Fargate, access entries, upgrade insights) and a way to /k8s.
// Any other resource: its dependency tree from the inventory relations (what it uses, what uses it), unfolded on
// demand. Every node opens the resource, its context menu (actions) or the reachability test; problems found on
// the way (unhealthy targets, expiring certificate, a host the certificate does not cover, a load balancer its
// targets' security groups do not let in, a failed rollout…) are listed at the top.

import { escapeHtml as esc, post, type AwsError, type Res, type State } from './aws';
import type { Ctx } from './awsWrite';
import { analyze, endpointsOf, type Endpoint } from './awsReach';
import { simpleMenu, type MenuItem } from './awsMenu';
import type { MapNode, ServiceMap } from './awsService';

type Lang = 'fr' | 'en' | 'es';
export interface N {
  kind: string; title: string; state?: State; status?: string;
  /** a key of a provider (Identity Center…): the title opens that tree */
  go?: string;
  /** label → value (plain text) */
  lines?: [string, string][];
  /** inventory key: the title opens it */
  key?: string;
  warn?: string[];
  kids?: N[];
  lazy?: () => Promise<N[]>;
  open?: boolean;
  /** ready-made HTML (already escaped) shown under the title */
  html?: string;
  /** buttons */
  acts?: Act[];
}
export interface Act { label: string; run: (ev: MouseEvent) => void; tone?: 'write' | 'delete' }

/** Trees that are not inventory resources (Identity Center…): listed under their own section, opened by key */
export interface ChainProvider {
  section: string;
  owns(key: string): boolean;
  entries(): Promise<{ key: string; title: string; sub?: string; state?: State }[]>;
  build(key: string): Promise<N>;
  reset(): void;
  /** an inventory resource this provider shows instead (Identity Center instance → its tree) */
  alias?(r: Res): string | undefined;
  /** right click on one of its nodes: what can be copied (label, value) */
  copies?(key: string): [string, string][];
}

const L = {
  fr: {
    title: 'Chemins et dépendances', intro: 'Choisissez un point d’entrée (ALB, CloudFront, zone DNS, certificat, EKS…) ou n’importe quelle ressource : tout ce qui y est rattaché, jusqu’à ce qui répond, avec l’état de chaque maillon.',
    entries: 'Points d’entrée', filter: 'filtrer…', reload: '↻ relire', expand: '⊞ tout ouvrir', collapse: '⊟ tout fermer', copy: '⧉ copier en texte', copied: 'copié', openTree: 'ouvrir son arbre', cycle: 'déjà affiché plus haut dans cette branche', elsewhere: 'déjà affiché ailleurs dans l’arbre', seeIt: 'y aller', maxDepth: 'profondeur maximale atteinte', copyName: 'copier le nom', back: '← retour',
    pick: '← choisissez un point d’entrée, ou « ⛓ chemin » sur n’importe quelle ressource', loading: 'lecture…', problems: (n: number) => `⚠ ${n} problème${n > 1 ? 's' : ''} sur ce chemin`, noProblem: '✔ aucun problème vu sur ce chemin',
    routes: 'Routes', host: 'hôte', path: 'chemin', cond: 'autres conditions', target: 'cible', health: 'santé', backend: 'derrière', listener: 'listener',
    inbound: 'Ce qui mène ici', dns: 'Enregistrements DNS', noDns: 'aucun enregistrement Route 53 du compte ne pointe ici', cf: 'Distributions CloudFront', waf: 'WAF', noWaf: 'aucun web ACL',
    details: 'Détails', sgs: 'Groupes de sécurité', enis: 'Interfaces réseau', attrs: 'Attributs', certs: 'Certificats', rules: 'Règles', def: 'par défaut', action: 'action',
    tasks: 'Tâches', deployments: 'Déploiements', events: 'Événements récents', td: 'Task definition', containers: 'Conteneurs', autoscaling: 'Auto scaling', services: 'Services ECS',
    targets: 'Cibles', noTarget: 'aucune cible enregistrée', relations: 'Toutes les relations (inventaire)', uses: 'Dépend de', usedBy: 'Utilisé par', net: 'Réseau',
    open: '↗', menu: '⋯', reach: '⇄ tester', logs: '≡ logs', k8s: '☸ ouvrir dans /k8s', readErr: 'lecture impossible', more: (n: number) => `… ${n} de plus`, none: 'aucun',
    eks: { endpoint: 'Endpoint API', addons: 'Add-ons', nodegroups: 'Node groups', fargate: 'Profils Fargate', access: 'Access entries', insights: 'Insights (mises à jour)', oidc: 'OIDC (IRSA)', k8sHow: 'Pour le voir dans /k8s :' },
    w: {
      unhealthy: (t: string, r: string) => `cible ${t} : ${r}`, noTarget: (tg: string) => `${tg} : aucune cible enregistrée`, svcShort: (s: string, r: number, d: number) => `service ${s} : ${r}/${d} tâches en cours`,
      rollout: (s: string, st: string) => `service ${s} : déploiement ${st}`, certExp: (d: string, n: number) => n < 0 ? `certificat ${d} expiré` : `certificat ${d} : expire dans ${n} j`, certStatus: (d: string, s: string) => `certificat ${d} : ${s}`,
      hostNoCert: (h: string, l: string) => `${l} : l’hôte ${h} n’est couvert par aucun certificat du listener (erreur TLS chez le client)`, blocked: (a: string, why: string) => `${a} bloqué : ${why}`,
      oldTls: (l: string, p: string) => `${l} : politique TLS ${p} (accepte TLS 1.0/1.1)`, lbState: (s: string) => `état du load balancer : ${s}`, taskBad: (t: string, s: string) => `tâche ${t} : ${s}`,
      pubCidr: 'endpoint API public ouvert à 0.0.0.0/0', noOidc: 'pas de fournisseur OIDC IAM pour ce cluster (IRSA impossible)', insight: (n: string, s: string) => `insight ${n} : ${s}`, addon: (n: string, s: string) => `add-on ${n} : ${s}`,
      ngHealth: (n: string, s: string) => `node group ${n} : ${s}`, stopped: (n: string) => `${n} n’est pas démarrée`, noRoute: (h: string) => `aucune règle ne mène à ${h}`, redirectLoop: 'redirection vers le même listener',
      httpOnly: 'listener HTTP sans redirection vers HTTPS', orphan: (tg: string) => `${tg} : rattaché à aucun load balancer (orphelin ?)`, ipGone: (ip: string) => `cible ${ip} : aucune interface réseau du compte n’a cette adresse (ressource supprimée ?)`,
    },
  },
  en: {
    title: 'Paths and dependencies', intro: 'Pick an entry point (ALB, CloudFront, DNS zone, certificate, EKS…) or any resource: everything attached to it, down to what answers, with the state of each link.',
    entries: 'Entry points', filter: 'filter…', reload: '↻ reload', expand: '⊞ open all', collapse: '⊟ close all', copy: '⧉ copy as text', copied: 'copied', openTree: 'open its tree', cycle: 'already shown higher in this branch', elsewhere: 'already shown elsewhere in the tree', seeIt: 'go to it', maxDepth: 'maximum depth reached', copyName: 'copy the name', back: '← back',
    pick: '← pick an entry point, or "⛓ path" on any resource', loading: 'reading…', problems: (n: number) => `⚠ ${n} problem${n > 1 ? 's' : ''} on this path`, noProblem: '✔ no problem seen on this path',
    routes: 'Routes', host: 'host', path: 'path', cond: 'other conditions', target: 'target', health: 'health', backend: 'behind', listener: 'listener',
    inbound: 'What leads here', dns: 'DNS records', noDns: 'no Route 53 record of the account points here', cf: 'CloudFront distributions', waf: 'WAF', noWaf: 'no web ACL',
    details: 'Details', sgs: 'Security groups', enis: 'Network interfaces', attrs: 'Attributes', certs: 'Certificates', rules: 'Rules', def: 'default', action: 'action',
    tasks: 'Tasks', deployments: 'Deployments', events: 'Recent events', td: 'Task definition', containers: 'Containers', autoscaling: 'Auto scaling', services: 'ECS services',
    targets: 'Targets', noTarget: 'no registered target', relations: 'All relations (inventory)', uses: 'Depends on', usedBy: 'Used by', net: 'Network',
    open: '↗', menu: '⋯', reach: '⇄ test', logs: '≡ logs', k8s: '☸ open in /k8s', readErr: 'cannot read', more: (n: number) => `… ${n} more`, none: 'none',
    eks: { endpoint: 'API endpoint', addons: 'Add-ons', nodegroups: 'Node groups', fargate: 'Fargate profiles', access: 'Access entries', insights: 'Insights (upgrades)', oidc: 'OIDC (IRSA)', k8sHow: 'To see it in /k8s:' },
    w: {
      unhealthy: (t: string, r: string) => `target ${t}: ${r}`, noTarget: (tg: string) => `${tg}: no registered target`, svcShort: (s: string, r: number, d: number) => `service ${s}: ${r}/${d} tasks running`,
      rollout: (s: string, st: string) => `service ${s}: rollout ${st}`, certExp: (d: string, n: number) => n < 0 ? `certificate ${d} expired` : `certificate ${d}: expires in ${n} days`, certStatus: (d: string, s: string) => `certificate ${d}: ${s}`,
      hostNoCert: (h: string, l: string) => `${l}: host ${h} is covered by no certificate of the listener (TLS error for clients)`, blocked: (a: string, why: string) => `${a} blocked: ${why}`,
      oldTls: (l: string, p: string) => `${l}: TLS policy ${p} (accepts TLS 1.0/1.1)`, lbState: (s: string) => `load balancer state: ${s}`, taskBad: (t: string, s: string) => `task ${t}: ${s}`,
      pubCidr: 'public API endpoint open to 0.0.0.0/0', noOidc: 'no IAM OIDC provider for this cluster (no IRSA)', insight: (n: string, s: string) => `insight ${n}: ${s}`, addon: (n: string, s: string) => `add-on ${n}: ${s}`,
      ngHealth: (n: string, s: string) => `node group ${n}: ${s}`, stopped: (n: string) => `${n} is not running`, noRoute: (h: string) => `no rule leads to ${h}`, redirectLoop: 'redirect to the same listener',
      httpOnly: 'HTTP listener without a redirect to HTTPS', orphan: (tg: string) => `${tg}: attached to no load balancer (orphan?)`, ipGone: (ip: string) => `target ${ip}: no network interface of the account has this address (deleted resource?)`,
    },
  },
  es: {
    title: 'Caminos y dependencias', intro: 'Elija un punto de entrada (ALB, CloudFront, zona DNS, certificado, EKS…) o cualquier recurso: todo lo que está vinculado, hasta lo que responde, con el estado de cada eslabón.',
    entries: 'Puntos de entrada', filter: 'filtrar…', reload: '↻ releer', expand: '⊞ abrir todo', collapse: '⊟ cerrar todo', copy: '⧉ copiar como texto', copied: 'copiado', openTree: 'abrir su árbol', cycle: 'ya mostrado más arriba en esta rama', elsewhere: 'ya mostrado en otro lugar del árbol', seeIt: 'ir allí', maxDepth: 'profundidad máxima alcanzada', copyName: 'copiar el nombre', back: '← volver',
    pick: '← elija un punto de entrada, o «⛓ camino» en cualquier recurso', loading: 'leyendo…', problems: (n: number) => `⚠ ${n} problema${n > 1 ? 's' : ''} en este camino`, noProblem: '✔ ningún problema visto en este camino',
    routes: 'Rutas', host: 'host', path: 'ruta', cond: 'otras condiciones', target: 'destino', health: 'salud', backend: 'detrás', listener: 'listener',
    inbound: 'Lo que lleva aquí', dns: 'Registros DNS', noDns: 'ningún registro Route 53 de la cuenta apunta aquí', cf: 'Distribuciones CloudFront', waf: 'WAF', noWaf: 'ningún web ACL',
    details: 'Detalles', sgs: 'Grupos de seguridad', enis: 'Interfaces de red', attrs: 'Atributos', certs: 'Certificados', rules: 'Reglas', def: 'por defecto', action: 'acción',
    tasks: 'Tareas', deployments: 'Despliegues', events: 'Eventos recientes', td: 'Task definition', containers: 'Contenedores', autoscaling: 'Auto scaling', services: 'Servicios ECS',
    targets: 'Destinos', noTarget: 'ningún destino registrado', relations: 'Todas las relaciones (inventario)', uses: 'Depende de', usedBy: 'Usado por', net: 'Red',
    open: '↗', menu: '⋯', reach: '⇄ probar', logs: '≡ logs', k8s: '☸ abrir en /k8s', readErr: 'lectura imposible', more: (n: number) => `… ${n} más`, none: 'ninguno',
    eks: { endpoint: 'Endpoint API', addons: 'Add-ons', nodegroups: 'Node groups', fargate: 'Perfiles Fargate', access: 'Access entries', insights: 'Insights (actualizaciones)', oidc: 'OIDC (IRSA)', k8sHow: 'Para verlo en /k8s:' },
    w: {
      unhealthy: (t: string, r: string) => `destino ${t}: ${r}`, noTarget: (tg: string) => `${tg}: ningún destino registrado`, svcShort: (s: string, r: number, d: number) => `servicio ${s}: ${r}/${d} tareas en curso`,
      rollout: (s: string, st: string) => `servicio ${s}: despliegue ${st}`, certExp: (d: string, n: number) => n < 0 ? `certificado ${d} caducado` : `certificado ${d}: caduca en ${n} días`, certStatus: (d: string, s: string) => `certificado ${d}: ${s}`,
      hostNoCert: (h: string, l: string) => `${l}: el host ${h} no está cubierto por ningún certificado del listener (error TLS en el cliente)`, blocked: (a: string, why: string) => `${a} bloqueado: ${why}`,
      oldTls: (l: string, p: string) => `${l}: política TLS ${p} (acepta TLS 1.0/1.1)`, lbState: (s: string) => `estado del balanceador: ${s}`, taskBad: (t: string, s: string) => `tarea ${t}: ${s}`,
      pubCidr: 'endpoint API público abierto a 0.0.0.0/0', noOidc: 'ningún proveedor OIDC IAM para este clúster (sin IRSA)', insight: (n: string, s: string) => `insight ${n}: ${s}`, addon: (n: string, s: string) => `add-on ${n}: ${s}`,
      ngHealth: (n: string, s: string) => `node group ${n}: ${s}`, stopped: (n: string) => `${n} no está en marcha`, noRoute: (h: string) => `ninguna regla lleva a ${h}`, redirectLoop: 'redirección al mismo listener',
      httpOnly: 'listener HTTP sin redirección a HTTPS', orphan: (tg: string) => `${tg}: vinculado a ningún balanceador (¿huérfano?)`, ipGone: (ip: string) => `destino ${ip}: ninguna interfaz de red de la cuenta tiene esta dirección (¿recurso eliminado?)`,
    },
  },
};

/** Kinds listed as entry points, in this order */
const ENTRY = ['load balancer', 'classic load balancer', 'cloudfront distribution', 'hosted zone', 'http api', 'rest api', 'graphql api', 'certificate', 'eks cluster', 'ecs service', 'app runner service', 'target group'];
/** relation levels unfolded at most under one resource */
const MAX_REL = 5;
const providerless = (n: number, none: string) => (n ? '' : `<p class="text-terminal-dim">${none}</p>`);
const STATE_RANK: Record<State, number> = { bad: 0, pending: 1, warn: 2, ok: 3, done: 4, term: 5 };

const btn = 'border border-terminal-green/40 text-terminal-green rounded px-2 hover:bg-terminal-green/10';
const field = 'bg-transparent border border-terminal-green/40 rounded px-1 text-terminal-white';
const tail = (s: string) => s.split(/[:/]/).pop() ?? s;
/** family:revision of a task definition ARN, name of a target group ARN */
const tdName = (arn: string) => String(arn ?? '').split('/').pop() ?? '';
const tgName = (arn: string) => String(arn ?? '').split('/').slice(-2, -1)[0] ?? tail(arn);
const PROTO: Record<string, string> = { '-1': 'all', '6': 'tcp', '17': 'udp', '1': 'icmp', '58': 'icmpv6' };
const dnsNorm = (s: string) => String(s ?? '').toLowerCase().replace(/\.$/, '').replace(/^dualstack\./, '');
const days = (iso: string) => Math.floor((Date.parse(iso) - Date.now()) / 864e5);

/** Does certificate name san cover host? (*.a.com covers x.a.com, one label) */
export function certCovers(san: string, host: string): boolean {
  const s = san.toLowerCase(), h = host.toLowerCase();
  if (s === h) return true;
  if (s.startsWith('*.')) {
    if (h.startsWith('*.')) return false;
    const i = h.indexOf('.');
    return i > 0 && h.slice(i + 1) === s.slice(2) && !/[*?]/.test(h.slice(0, i));
  }
  return false;
}
const OLD_TLS = /2016-08|TLS-1-0|TLS-1-1|2015-05|2015-03|2015-02|2014|2011|FS-2018-06$|FS-1-1/;

interface Ctl { menu: (r: Res, x: number, y: number) => void; logs: (groups: string[], region: string) => void; reach: (o: { src?: string; dst?: string; port?: number; srcInternet?: boolean }) => void }

interface LbModel {
  lb: Res;
  listeners: { l: Res | null; raw: any; certs: { arn: string; def: boolean }[]; rules: any[] }[];
  errs: string[];
}

export class ChainView {
  private T;
  private lang: Lang;
  private cache = new Map<string, Promise<any>>();
  private acts = new Map<string, (ev: MouseEvent) => void>();
  private lazies = new Map<string, () => Promise<N[]>>();
  private seq = 0;
  private cur = '';
  private hist: string[] = [];
  private root: N | null = null;
  private busy = 0;

  constructor(private el: HTMLElement, private ctx: Ctx, private ctl: Ctl) {
    this.lang = ctx.lang as Lang;
    const T = (this.T = L[this.lang]);
    el.innerHTML = `<div class="text-xs space-y-2">
      <div class="flex flex-wrap items-center gap-2"><b class="text-terminal-cyan text-sm">⛓ ${T.title}</b>
        <button type="button" data-i="back" class="${btn}" hidden>${T.back}</button>
        <button type="button" data-i="reload" class="${btn}">${T.reload}</button>
        <button type="button" data-i="expand" class="${btn}">${T.expand}</button>
        <button type="button" data-i="collapse" class="${btn}">${T.collapse}</button>
        <button type="button" data-i="copy" class="${btn}">${T.copy}</button>
        <span data-i="status" class="text-terminal-dim"></span></div>
      <p class="text-terminal-dim max-w-4xl">${T.intro}</p>
      <div class="grid gap-3 md:grid-cols-[17rem_1fr]">
        <div class="space-y-1"><input data-i="q" class="${field} w-full" placeholder="${T.filter}" autocomplete="off" spellcheck="false" />
          <div data-i="list" class="max-h-[70vh] overflow-auto"></div></div>
        <div data-i="tree" class="min-w-0"><p class="text-terminal-dim">${T.pick}</p></div>
      </div></div>`;
    el.addEventListener('click', (e) => this.click(e as MouseEvent));
    // Right click: an inventory resource gets the page's resource menu; any other node (Identity Center group,
    // person, permission set, account…) a menu with its tree, its own actions and what can be copied
    el.addEventListener('contextmenu', (e) => {
      const me = e as MouseEvent;
      const t = e.target as HTMLElement;
      const h = (t.closest('[data-n]') ?? t.closest('[data-key],[data-go]')) as HTMLElement | null;
      if (!h) return;
      const n = h.dataset.n ? this.nodes.get(h.dataset.n) : undefined;
      const r = this.res(n?.key ?? h.dataset.key ?? '');
      if (r) { e.preventDefault(); this.ctl.menu(r, me.clientX, me.clientY); return; }
      const go = n?.go ?? (h.dataset.go && this.providers.some((p) => p.owns(h.dataset.go!)) ? h.dataset.go : undefined);
      const items: MenuItem[] = [];
      if (go) items.push({ label: `⛓ ${this.T.openTree}`, run: () => this.goTo(go) });
      for (const a of n?.acts ?? []) items.push({ label: a.label, cls: a.tone === 'delete' ? 'text-terminal-red' : a.tone === 'write' ? 'text-terminal-yellow' : '', run: () => a.run(me) });
      const prov = go ? this.providers.find((p) => p.owns(go)) : undefined;
      for (const [label, v] of prov?.copies?.(go!) ?? []) if (v) items.push({ label: `⧉ ${label}`, title: v, run: () => { navigator.clipboard?.writeText(v); this.status(this.T.copied); } });
      if (n?.title) items.push({ label: `⧉ ${this.T.copyName}`, title: n.title, run: () => { navigator.clipboard?.writeText(n.title); this.status(this.T.copied); } });
      if (!items.length) return;
      e.preventDefault();
      simpleMenu(me.clientX, me.clientY, `${n?.kind ?? ''} · ${n?.title ?? go ?? ''}`, items);
    });
    el.addEventListener('toggle', (e) => this.toggled(e.target as HTMLDetailsElement), true);
    el.addEventListener('input', (e) => { if ((e.target as HTMLElement).dataset.i === 'q') this.renderList(); });
  }

  private nodes = new Map<string, N>();
  /** resources already given their own node in the relations of this tree: shown once, then as "↺" links */
  private unfolded = new Set<string>();
  private status(t: string) { this.q('status').textContent = t; setTimeout(() => { if (this.q('status').textContent === t) this.q('status').textContent = ''; }, 3000); }
  /** Re-roots the tree on a key (history kept for ← back) */
  private goTo(k: string) { if (k !== this.cur) { if (this.cur) this.hist.push(this.cur); this.show(k); } }
  private q = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-i="${s}"]`) as E;
  private inv = () => this.ctx.inv();
  private res = (k: string) => this.ctx.rel()?.byKey.get(k) ?? this.inv()?.res.find((x) => x.key === k);
  private all = (kind: string, near?: Res) => (this.inv()?.res ?? []).filter((x) => x.kind === kind && (!near || (x.acct === near.acct && (x.region === near.region || x.region === 'global' || near.region === 'global'))));

  /** Opens the view; with a key, the tree of that resource */
  open(key?: string) {
    this.renderList();
    if (key && key !== this.cur) { if (this.cur) this.hist.push(this.cur); this.show(key); }
    else if (!this.root && this.cur) this.show(this.cur);
  }

  /** The inventory changed: the list follows, the tree stays until reload */
  refreshList() { if (!this.el.hidden) this.renderList(); }

  private renderList() {
    const box = this.q('list');
    const inv = this.inv();
    if (!inv) { box.innerHTML = ''; return; }
    const f = this.q<HTMLInputElement>('q').value.trim().toLowerCase();
    const groups = ENTRY.map((k) => [k, inv.res.filter((r) => r.kind === k && (!f || `${r.name} ${r.id} ${r.info}`.toLowerCase().includes(f)))] as const).filter(([, l]) => l.length);
    const prov = this.providers.map((p) => `<div class="mb-1" data-prov="${esc(p.section)}"><b class="text-terminal-yellow">${esc(p.section)}</b> <span class="text-terminal-dim">…</span></div>`).join('');
    this.fillProviders(f);
    box.innerHTML = prov + (groups.length ? groups.map(([k, l]) => `<div class="mb-1"><b class="text-terminal-yellow">${esc(k)}</b> <span class="text-terminal-dim">${l.length}</span>
      ${l.slice(0, 200).map((r) => `<div class="rel flex gap-1 px-1 rounded cursor-pointer ${r.key === this.cur ? 'sel' : ''}" data-go="${esc(r.key)}" data-key="${esc(r.key)}"><span class="s-${r.state}">●</span><span class="text-terminal-white truncate">${esc(r.name)}</span><span class="text-terminal-dim truncate ml-auto pl-1">${esc(r.region)}</span></div>`).join('')}</div>`).join('')
      : providerless(this.providers.length, this.T.none));
  }

  private async fillProviders(f: string) {
    for (const p of this.providers) {
      let html = '';
      try {
        const l = (await p.entries()).filter((e) => !f || `${e.title} ${e.sub ?? ''}`.toLowerCase().includes(f));
        if (!l.length) html = '';
        else html = `<b class="text-terminal-yellow">${esc(p.section)}</b> <span class="text-terminal-dim">${l.length}</span>` + l.slice(0, 300).map((e) =>
          `<div class="rel flex gap-1 px-1 rounded cursor-pointer ${e.key === this.cur ? 'sel' : ''}" data-go="${esc(e.key)}">${e.state ? `<span class="s-${e.state}">●</span>` : '<span class="text-terminal-dim">○</span>'}<span class="text-terminal-white truncate">${esc(e.title)}</span><span class="text-terminal-dim truncate ml-auto pl-1">${esc(e.sub ?? '')}</span></div>`).join('');
      } catch (e) {
        html = `<b class="text-terminal-yellow">${esc(p.section)}</b> <span class="text-terminal-red">${esc((e as Error).message)}</span>`;
      }
      const el = this.q('list').querySelector(`[data-prov="${CSS.escape(p.section)}"]`);
      if (el) { el.innerHTML = html; (el as HTMLElement).hidden = !html; }
    }
  }

  private async show(key: string) {
    const ar = this.res(key);
    const alias = ar && this.providers.map((p) => p.alias?.(ar)).find(Boolean);
    if (alias) key = alias;
    const r = this.res(key);
    const prov = this.providers.find((p) => p.owns(key));
    this.cur = key;
    this.q('back').hidden = !this.hist.length;
    this.renderList();
    const tree = this.q('tree');
    if (prov) {
      this.acts.clear(); this.lazies.clear(); this.nodes.clear(); this.unfolded.clear();
      tree.innerHTML = `<p class="text-terminal-dim">${this.T.loading}</p>`;
      const my = ++this.busy;
      let root: N;
      try { root = await prov.build(key); } catch (e) { root = { kind: prov.section, title: key, warn: [`${this.T.readErr}: ${(e as Error).message}`] }; }
      if (my !== this.busy) return;
      this.paint(root);
      return;
    }
    if (!r) { tree.innerHTML = `<p class="text-terminal-dim">${this.T.pick}</p>`; return; }
    this.acts.clear(); this.lazies.clear(); this.nodes.clear(); this.unfolded.clear();
    tree.innerHTML = `<p class="text-terminal-dim">${this.T.loading} ${esc(r.kind)} · ${esc(r.name)}</p>`;
    const my = ++this.busy;
    let root: N;
    try {
      root = await this.build(r);
    } catch (e) {
      root = { kind: r.kind, title: r.name, key: r.key, state: r.state, warn: [`${this.T.readErr}: ${(e as Error).message}`] };
    }
    if (my !== this.busy) return;
    this.paint(root);
  }

  private paint(root: N) {
    const tree = this.q('tree');
    this.root = root;
    root.open = true;
    const probs = this.problems(root);
    this.revealTree(tree);
    tree.innerHTML = `<div class="mb-2">${probs.length ? `<details open><summary class="text-terminal-yellow cursor-pointer">${this.T.problems(probs.length)}</summary><ul class="pl-4">${probs.map((p) => `<li class="text-terminal-yellow">⚠ ${esc(p)}</li>`).join('')}</ul></details>` : `<p class="s-ok">${this.T.noProblem}</p>`}</div>` + this.html(root, 0);
  }

  /** After the tree is redrawn: back into view if scrolled past, its root's title flashed (the jump is seen) */
  private revealTree(tree: HTMLElement) {
    requestAnimationFrame(() => {
      const top = tree.getBoundingClientRect().top;
      if (top < 0 || top > innerHeight * 0.7) tree.scrollIntoView({ behavior: 'smooth', block: 'start' });
      tree.querySelector(':scope > details > summary')?.classList.add('flash');
    });
  }

  private problems(n: N, out: string[] = []): string[] {
    for (const w of n.warn ?? []) if (!out.includes(w)) out.push(w);
    for (const k of n.kids ?? []) this.problems(k, out);
    return out;
  }

  // ── Rendering ──

  private act(label: string, run: (ev: MouseEvent) => void): Act { return { label, run }; }
  private providers: ChainProvider[] = [];
  addProvider(p: ChainProvider) { this.providers.push(p); }
  /** Rebuilds the open tree after a change (provider caches dropped) */
  reload() { this.cache.clear(); for (const p of this.providers) p.reset(); this.renderList(); if (this.cur) this.show(this.cur); }

  private html(n: N, depth: number): string {
    const st = n.state ? `<span class="s-${n.state}">●</span>` : '<span class="text-terminal-dim">○</span>';
    const r = n.key ? this.res(n.key) : undefined;
    const goKey = r ? n.key! : n.go;
    const title = goKey ? `<button type="button" data-go="${esc(goKey)}" class="text-terminal-white hover:underline text-left" title="⛓">${esc(n.title)}</button>` : `<span class="text-terminal-white">${esc(n.title)}</span>`;
    const acts = [
      ...(r ? [`<button type="button" data-open="${esc(r.key)}" class="text-terminal-cyan px-1" title="inventory">${this.T.open}</button>`, `<button type="button" data-menu="${esc(r.key)}" class="text-terminal-yellow px-1" title="actions">${this.T.menu}</button>`] : []),
      ...(n.acts ?? []).map((a) => { const id = `a${++this.seq}`; this.acts.set(id, a.run); return `<button type="button" data-act="${id}" class="${a.tone === 'delete' ? 'text-terminal-red' : a.tone === 'write' ? 'text-terminal-yellow' : 'text-terminal-cyan'} underline px-1">${esc(a.label)}</button>`; }),
    ].join('');
    const warn = n.warn?.length ? `<span class="text-terminal-yellow" title="${esc(n.warn.join('\n'))}">⚠ ${n.warn.length}</span>` : '';
    const head = `${st} <span class="text-terminal-yellow">${esc(n.kind)}</span> ${title} ${n.status ? `<span class="text-terminal-dim">${esc(n.status)}</span>` : ''} ${warn} ${acts}`;
    const body = [
      n.lines?.some(([, v]) => v !== '') ? `<div class="grid grid-cols-[max-content_1fr] gap-x-3">${n.lines.filter(([, v]) => v !== '').map(([k, v]) => `<span class="text-terminal-dim">${esc(k)}</span><span class="text-terminal-white break-all">${esc(v)}</span>`).join('')}</div>` : '',
      n.warn?.length ? `<ul>${n.warn.map((w) => `<li class="text-terminal-yellow">⚠ ${esc(w)}</li>`).join('')}</ul>` : '',
      n.html ?? '',
      (n.kids ?? []).map((k) => this.html(k, depth + 1)).join(''),
    ].join('');
    let lazy = '';
    if (n.lazy) { lazy = `l${++this.seq}`; this.lazies.set(lazy, n.lazy); }
    const nid = `n${++this.seq}`;
    this.nodes.set(nid, n);
    const attrs = `data-n="${nid}" ${r ? `data-key="${esc(r.key)}"` : ''}`;
    if (!body && !n.lazy) return `<div class="py-0.5 pl-4" ${attrs}>${head}</div>`;
    return `<details class="pl-1" ${n.open ? 'open' : ''} ${lazy ? `data-lazy="${lazy}"` : ''} ${attrs}><summary class="py-0.5 cursor-pointer">${head}</summary>
      <div class="pl-3 ml-1 border-l border-terminal-green/20">${body}${lazy ? `<div data-lbody class="text-terminal-dim">${this.T.loading}</div>` : ''}</div></details>`;
  }

  private async toggled(d: HTMLDetailsElement) {
    if (!d.open || !d.dataset.lazy) return;
    const fn = this.lazies.get(d.dataset.lazy);
    d.removeAttribute('data-lazy');
    const box = d.querySelector(':scope > div > [data-lbody]') as HTMLElement | null;
    if (!fn || !box) return;
    try {
      const kids = await fn();
      box.outerHTML = kids.length ? kids.map((k) => this.html(k, 1)).join('') : `<p class="text-terminal-dim">${this.T.none}</p>`;
    } catch (e) {
      box.textContent = `${this.T.readErr}: ${(e as Error).message}`;
    }
  }

  private click(e: MouseEvent) {
    const t = e.target as HTMLElement;
    const b = t.closest('button') as HTMLButtonElement | null;
    const go = t.closest('[data-go]') as HTMLElement | null;
    if (b?.dataset.open) { e.preventDefault(); this.ctx.openRes(b.dataset.open); return; }
    if (b?.dataset.menu) { e.preventDefault(); const r = this.res(b.dataset.menu); const q = b.getBoundingClientRect(); if (r) this.ctl.menu(r, q.left, q.bottom + 2); return; }
    if (b?.dataset.act) { e.preventDefault(); this.acts.get(b.dataset.act)?.(e); return; }
    if (go) { e.preventDefault(); this.goTo(go.dataset.go!); return; }
    const i = b?.dataset.i;
    if (i === 'back') { const k = this.hist.pop(); if (k) this.show(k); }
    if (i === 'reload') this.reload();
    if (i === 'expand' || i === 'collapse') for (const d of this.q('tree').querySelectorAll('details')) (d as HTMLDetailsElement).open = i === 'expand';
    if (i === 'copy' && this.root) { navigator.clipboard?.writeText(this.text(this.root, 0)); this.q('status').textContent = this.T.copied; setTimeout(() => { this.q('status').textContent = ''; }, 3000); }
  }

  /** The tree as indented text (what is loaded) */
  private text(n: N, d: number): string {
    const pad = '  '.repeat(d);
    const dot = n.state ? ({ ok: '✔', warn: '!', bad: '✖', pending: '…', done: '·', term: '×' } as Record<State, string>)[n.state] : '-';
    let s = `${pad}${dot} ${n.kind} ${n.title}${n.status ? ` (${n.status})` : ''}\n`;
    for (const [k, v] of n.lines ?? []) if (v !== "") s += `${pad}    ${k ? k + ": " : ""}${v}\n`;
    for (const w of n.warn ?? []) s += `${pad}    ⚠ ${w}\n`;
    for (const k of n.kids ?? []) s += this.text(k, d + 1);
    return s;
  }

  // ── Reads (cached until "reload") ──

  private g(near: Res | { region: string; acct?: string }, service: string, op: string, params: Record<string, unknown> = {}, maxItems?: number): Promise<any> {
    const region = near.region === 'global' ? 'us-east-1' : near.region;
    const k = JSON.stringify([near.acct ?? '', region, service, op, params, maxItems]);
    let p = this.cache.get(k);
    if (!p) {
      p = post<any>(this.ctx.bridge()!, '/call', { service, op, region, params, maxItems, ...(near.acct ? { account: near.acct } : {}) }).then((r) => r.result);
      p.catch(() => this.cache.delete(k));
      this.cache.set(k, p);
    }
    return p;
  }
  private async tryG(warn: string[], near: Res | { region: string; acct?: string }, service: string, op: string, params: Record<string, unknown> = {}, maxItems?: number) {
    try { return await this.g(near, service, op, params, maxItems); } catch (e) { warn.push(`${this.T.readErr} ${service}:${op} · ${(e as AwsError).code || ''} ${(e as Error).message}`.slice(0, 220)); return null; }
  }

  // ── Builders ──

  private async build(r: Res): Promise<N> {
    let n: N;
    switch (r.kind) {
      case 'load balancer': n = await this.lbRoot(r); break;
      case 'listener': { const lb = this.all('load balancer', r).find((x) => x.id === r.raw.LoadBalancerArn); n = lb ? await this.lbRoot(lb) : this.generic(r); break; }
      case 'target group': n = await this.tgRoot(r); break;
      case 'ecs service': n = await this.svcRoot(r); break;
      case 'ecs task': { const s = this.svcOfTask(r); n = s ? await this.svcRoot(s, r.key) : await this.taskNode(r); break; }
      case 'ecs cluster': n = await this.clusterRoot(r); break;
      case 'ec2 instance': n = await this.instRoot(r); break;
      case 'cloudfront distribution': n = await this.cfRoot(r); break;
      case 'hosted zone': n = await this.zoneRoot(r); break;
      case 'certificate': n = await this.certRoot(r); break;
      case 'eks cluster': n = await this.eksRoot(r); break;
      case 'eks nodegroup': { const c = this.all('eks cluster', r).find((x) => r.name.startsWith(`${x.name}/`)); n = c ? await this.eksRoot(c) : this.generic(r); break; }
      default: return this.generic(r);
    }
    (n.kids ??= []).push(this.relNode(r));
    return n;
  }

  /** A resource as a node: state, status, the inventory's one-line info */
  private resNode(r: Res, extra: Partial<N> = {}): N {
    return { kind: r.kind, title: r.name, key: r.key, state: r.state, status: [r.status, r.info].filter(Boolean).join(' · '), ...extra };
  }

  // Relations from the inventory, unfolded on demand: the dependency view of any resource
  private relNode(r: Res): N {
    return { kind: this.T.relations, title: '', lazy: async () => this.relKids(r) };
  }
  /** path: the resources of this branch, from the root down to r. A relation back to one of them (A depends on B,
   *  B is used by A; security groups that reference each other…) is a one-line "↺ already shown" leaf that leads
   *  to it, never unfolded again; past MAX_REL levels nothing more unfolds. Groups open by themselves only near
   *  the root. */
  private relKids(r: Res, path: string[] = [r.key]): N[] {
    const rel = this.ctx.rel();
    if (!rel) return [];
    const edges = rel.edges(r.key).map((e) => ({ ...e, r: rel.byKey.get(e.key)! })).filter((e) => e.r && e.key !== r.key);
    const near = path.length <= 1;
    const node = (e: (typeof edges)[number]): N => {
      const loop = path.includes(e.key);
      if (loop || this.unfolded.has(e.key)) return { kind: '↺', title: `${e.r.kind} ${e.r.name}`, state: e.r.state, status: `${loop ? this.T.cycle : this.T.elsewhere} · via ${e.via}`, acts: [this.act(`↑ ${this.T.seeIt}`, () => this.focusKey(e.key))] };
      this.unfolded.add(e.key);
      const deep = path.length >= MAX_REL;
      return this.resNode(e.r, { lines: [['via', e.via]], ...(deep ? { status: `${e.r.status} · ${this.T.maxDepth}` } : { lazy: async () => this.relKids(e.r, [...path, e.key]) }) });
    };
    const part = (dir: 'out' | 'in'): N[] => {
      const by = new Map<string, typeof edges>();
      for (const e of edges.filter((x) => x.dir === dir)) (by.get(e.r.kind) ?? by.set(e.r.kind, []).get(e.r.kind)!).push(e);
      return [...by].sort((a, b) => a[0].localeCompare(b[0])).map(([k, l]) => ({
        kind: k, title: `${l.length}`, open: near && l.length <= 6,
        kids: l.slice(0, 100).map(node),
      }));
    };
    const out = part('out'), inc = part('in');
    return [
      ...(out.length ? [{ kind: '→', title: this.T.uses, kids: out, open: path.length <= 2 } as N] : []),
      ...(inc.length ? [{ kind: '←', title: this.T.usedBy, kids: inc, open: path.length <= 2 } as N] : []),
    ];
  }

  /** The first occurrence of a resource in the tree: its branches opened, scrolled to, flashed */
  private focusKey(key: string) {
    const el = this.q('tree').querySelector<HTMLElement>(`[data-key="${CSS.escape(key)}"]`);
    if (!el) return;
    for (let d = el.parentElement?.closest('details'); d; d = d.parentElement?.closest('details')) d.open = true;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    const h = el.querySelector(':scope > summary') ?? el;
    h.classList.remove('flash');
    void (h as HTMLElement).offsetWidth;
    h.classList.add('flash');
  }

  private generic(r: Res): N {
    const lines: [string, string][] = [['id', r.id], ['region', r.region]];
    if (r.vpc) lines.push(['vpc', r.vpc]);
    if (r.created) lines.push(['created', r.created]);
    if (r.tags) lines.push(['tags', Object.entries(r.tags).map(([k, v]) => `${k}=${v}`).join(' · ').slice(0, 400)]);
    const n = this.resNode(r, { lines, open: true, kids: [] });
    const eps = this.inv() ? endpointsOf(this.inv()!, r) : [];
    if (eps.length) n.kids!.push(this.netNode(eps, r));
    const rel = this.ctx.rel();
    if (rel) {
      const kids = this.relKids(r);
      for (const k of kids) k.open = true;
      n.kids!.push(...kids);
    }
    n.acts = [this.act(this.T.reach, () => this.ctl.reach({ dst: r.key }))].filter(() => eps.length > 0);
    return n;
  }

  /** Where a resource sits on the network: ENI, subnet, route table, network ACL, security groups (rules) */
  private netNode(eps: Endpoint[], near: Res): N {
    const inv = this.inv()!;
    const sg = (id: string) => inv.res.find((x) => x.kind === 'security group' && x.id === id && x.region === near.region);
    const kids: N[] = [];
    for (const ep of eps.slice(0, 6)) {
      const sub = inv.res.find((x) => x.kind === 'subnet' && x.id === ep.subnet);
      const eni = ep.eni ? inv.res.find((x) => x.kind === 'network interface' && x.id === ep.eni) : undefined;
      const rt = this.ctx.rel()?.edges(sub?.key ?? '').map((e) => this.res(e.key)).find((x) => x?.kind === 'route table') ?? inv.res.find((x) => x.kind === 'route table' && (x.raw.Associations ?? []).some((a: any) => a.SubnetId === ep.subnet));
      const acl = inv.res.find((x) => x.kind === 'network acl' && (x.raw.Associations ?? []).some((a: any) => a.SubnetId === ep.subnet));
      const k: N[] = [];
      if (sub) k.push(this.resNode(sub, { lines: [['cidr', sub.raw.CidrBlock ?? ''], ['az', sub.raw.AvailabilityZone ?? ''], ['public ip on launch', String(!!sub.raw.MapPublicIpOnLaunch)]] }));
      if (rt) k.push(this.resNode(rt, { lines: (rt.raw.Routes ?? []).map((x: any) => [x.DestinationCidrBlock ?? x.DestinationPrefixListId ?? x.DestinationIpv6CidrBlock ?? '?', `${x.GatewayId ?? x.NatGatewayId ?? x.VpcPeeringConnectionId ?? x.TransitGatewayId ?? x.NetworkInterfaceId ?? '?'}${x.State === 'blackhole' ? ' (blackhole)' : ''}`]) }));
      if (acl) k.push(this.resNode(acl, { lines: (acl.raw.Entries ?? []).filter((x: any) => x.CidrBlock).sort((a: any, b: any) => Number(a.Egress) - Number(b.Egress) || a.RuleNumber - b.RuleNumber).map((x: any) => [`${x.Egress ? 'out' : 'in'} ${x.RuleNumber === 32767 ? '*' : x.RuleNumber}`, `${x.RuleAction} ${PROTO[x.Protocol] ?? x.Protocol}${x.PortRange ? ` ${x.PortRange.From === x.PortRange.To ? x.PortRange.From : `${x.PortRange.From}-${x.PortRange.To}`}` : ''} ${x.CidrBlock}`]) }));
      for (const id of ep.sgs) {
        const g = sg(id);
        if (g) k.push(this.sgNode(g));
        else k.push({ kind: 'security group', title: id });
      }
      kids.push({ kind: 'eni', title: `${ep.eni ?? ''} ${ep.ip}${ep.pubIp ? ' · ' + ep.pubIp : ''}`.trim(), key: eni?.key, state: eni?.state, status: [ep.subnet, eni?.raw?.Description].filter(Boolean).join(' · '), kids: k });
    }
    return { kind: this.T.net, title: `${eps.length}`, kids, acts: [this.act(this.T.reach, () => this.ctl.reach({ dst: near.key }))] };
  }

  private sgNode(g: Res): N {
    const rule = (x: any, dir: string) => {
      const port = x.IpProtocol === '-1' ? 'all' : x.FromPort === undefined || x.FromPort === -1 ? x.IpProtocol : x.FromPort === x.ToPort ? `${x.IpProtocol}/${x.FromPort}` : `${x.IpProtocol}/${x.FromPort}-${x.ToPort}`;
      const peers = [...(x.IpRanges ?? []).map((c: any) => c.CidrIp), ...(x.Ipv6Ranges ?? []).map((c: any) => c.CidrIpv6), ...(x.UserIdGroupPairs ?? []).map((p: any) => {
        const o = this.inv()?.res.find((y) => y.kind === 'security group' && y.id === p.GroupId);
        return o ? `${o.name} (${p.GroupId})` : p.GroupId;
      }), ...(x.PrefixListIds ?? []).map((p: any) => p.PrefixListId)];
      return [`${dir} ${port}`, peers.join(', ')] as [string, string];
    };
    const lines = [...(g.raw.IpPermissions ?? []).map((x: any) => rule(x, 'in')), ...(g.raw.IpPermissionsEgress ?? []).map((x: any) => rule(x, 'out'))];
    const open = (g.raw.IpPermissions ?? []).filter((x: any) => (x.IpRanges ?? []).some((c: any) => c.CidrIp === '0.0.0.0/0') && ![80, 443].includes(x.FromPort));
    return this.resNode(g, { lines, warn: open.length ? open.map((x: any) => `${g.name}: ${x.IpProtocol === '-1' ? 'all' : x.FromPort} open to 0.0.0.0/0`) : undefined });
  }

  // ── Load balancers ──

  private async lbModel(lb: Res): Promise<LbModel> {
    const k = `lbm|${lb.key}`;
    let p = this.cache.get(k) as Promise<LbModel> | undefined;
    if (p) return p;
    p = (async () => {
      const errs: string[] = [];
      let ls = this.all('listener', lb).filter((x) => x.raw.LoadBalancerArn === lb.id);
      const raws: { l: Res | null; raw: any }[] = ls.map((l) => ({ l, raw: l.raw }));
      if (!ls.length) {
        const r = await this.tryG(errs, lb, 'elbv2', 'DescribeListeners', { LoadBalancerArn: lb.id });
        for (const x of r?.Listeners ?? []) raws.push({ l: null, raw: x });
      }
      const listeners = await Promise.all(raws.sort((a, b) => a.raw.Port - b.raw.Port).map(async ({ l, raw }) => {
        let rules: any[] = [];
        if (lb.raw.Type === 'application' || !lb.raw.Type) {
          const r = await this.tryG(errs, lb, 'elbv2', 'DescribeRules', { ListenerArn: raw.ListenerArn });
          rules = (r?.Rules ?? []).slice();
        }
        if (!rules.length) rules = [{ Priority: 'default', IsDefault: true, Actions: raw.DefaultActions ?? [], Conditions: [] }];
        rules.sort((a, b) => (a.IsDefault ? 1e9 : Number(a.Priority)) - (b.IsDefault ? 1e9 : Number(b.Priority)));
        const certs: { arn: string; def: boolean }[] = (raw.Certificates ?? []).map((c: any) => ({ arn: c.CertificateArn, def: true }));
        if (/HTTPS|TLS/.test(raw.Protocol)) {
          const r = await this.tryG(errs, lb, 'elbv2', 'DescribeListenerCertificates', { ListenerArn: raw.ListenerArn });
          for (const c of r?.Certificates ?? []) if (!certs.some((x) => x.arn === c.CertificateArn)) certs.push({ arn: c.CertificateArn, def: !!c.IsDefault });
        }
        return { l, raw, certs, rules };
      }));
      return { lb, listeners, errs };
    })();
    this.cache.set(k, p);
    return p;
  }

  private cond(c: any): [string, string] {
    const v = (x: any) => (x?.Values ?? []).join(', ');
    switch (c.Field) {
      case 'host-header': return ['host', (c.HostHeaderConfig?.Values ?? c.Values ?? []).join(', ')];
      case 'path-pattern': return ['path', (c.PathPatternConfig?.Values ?? c.Values ?? []).join(', ')];
      case 'http-header': return [`header ${c.HttpHeaderConfig?.HttpHeaderName}`, v(c.HttpHeaderConfig)];
      case 'http-request-method': return ['method', v(c.HttpRequestMethodConfig)];
      case 'query-string': return ['query', (c.QueryStringConfig?.Values ?? []).map((q: any) => `${q.Key ?? ''}=${q.Value}`).join(', ')];
      case 'source-ip': return ['source ip', v(c.SourceIpConfig)];
      default: return [c.Field, (c.Values ?? []).join(', ')];
    }
  }
  private actText(a: any): string {
    switch (a.Type) {
      case 'redirect': { const r = a.RedirectConfig ?? {}; return `↪ ${r.Protocol ?? '#{protocol}'}://${r.Host ?? '#{host}'}:${r.Port ?? '#{port}'}${r.Path ?? '/#{path}'}${r.Query ? '?' + r.Query : ''} ${r.StatusCode ?? ''}`; }
      case 'fixed-response': { const f = a.FixedResponseConfig ?? {}; return `▣ ${f.StatusCode ?? ''} ${f.ContentType ?? ''} ${(f.MessageBody ?? '').slice(0, 60)}`; }
      case 'authenticate-cognito': return `🔐 Cognito ${tail(a.AuthenticateCognitoConfig?.UserPoolArn ?? '')} · ${a.AuthenticateCognitoConfig?.UserPoolDomain ?? ''}`;
      case 'authenticate-oidc': return `🔐 OIDC ${a.AuthenticateOidcConfig?.Issuer ?? ''}`;
      case 'forward': return `→ ${this.fwdTgs(a).map((t) => tail(t.arn.replace(/\/[0-9a-f]+$/, '')) + (t.w !== undefined ? ` (${t.w})` : '')).join(', ')}`;
      default: return a.Type;
    }
  }
  private fwdTgs(a: any): { arn: string; w?: number }[] {
    const l = a.ForwardConfig?.TargetGroups;
    if (l?.length) return l.map((t: any) => ({ arn: t.TargetGroupArn, w: l.length > 1 ? t.Weight : undefined }));
    return a.TargetGroupArn ? [{ arn: a.TargetGroupArn }] : [];
  }

  /** Inventory target group by ARN */
  private tgByArn = (arn: string, near: Res) => this.all('target group', near).find((x) => x.id === arn);

  /** Health of a target group's targets (already read by the inventory, else read now) */
  private async health(tg: Res, warn: string[]): Promise<any[]> {
    if (Array.isArray(tg.raw.Targets)) return tg.raw.Targets;
    const r = await this.tryG(warn, tg, 'elbv2', 'DescribeTargetHealth', { TargetGroupArn: tg.id });
    return r?.TargetHealthDescriptions ?? [];
  }

  /** What is behind a target: instance, ENI (→ ECS task), Lambda, load balancer */
  private targetRes(tg: Res, t: any): { res?: Res; task?: Res; eni?: Res } {
    const id = String(t.Target?.Id ?? '');
    const near = tg;
    if (tg.raw.TargetType === 'instance' || id.startsWith('i-')) return { res: this.all('ec2 instance', near).find((x) => x.id === id) };
    if (tg.raw.TargetType === 'lambda') return { res: this.all('lambda function', near).find((x) => x.id === id || x.raw.FunctionArn === id) };
    if (tg.raw.TargetType === 'alb') return { res: this.all('load balancer', near).find((x) => x.id === id) };
    const eni = this.all('network interface', near).find((x) => (x.raw.PrivateIpAddresses ?? []).some((a: any) => a.PrivateIpAddress === id) && (!tg.vpc || x.vpc === tg.vpc || x.raw.VpcId === tg.raw.VpcId));
    const task = this.all('ecs task', near).find((x) => {
      const det = (x.raw.attachments ?? []).flatMap((a: any) => a.details ?? []);
      return det.some((d: any) => (d.name === 'privateIPv4Address' && d.value === id) || (eni && d.name === 'networkInterfaceId' && d.value === eni.id));
    });
    return { res: task ?? eni, task, eni };
  }

  private svcOfTask(t: Res): Res | undefined {
    const g = String(t.raw.group ?? '');
    return g.startsWith('service:') ? this.all('ecs service', t).find((s) => s.name === g.slice(8) && s.raw.clusterArn === t.raw.clusterArn) : undefined;
  }

  /** Summary of what is behind a target group (for the routes table) */
  private async tgSummary(tg: Res): Promise<{ health: string; state: State; behind: string }> {
    const h = await this.health(tg, []);
    const ok = h.filter((t) => t.TargetHealth?.State === 'healthy').length;
    const svcs = new Set<string>(), other: string[] = [];
    for (const s of this.all('ecs service', tg)) if ((s.raw.loadBalancers ?? []).some((x: any) => x.targetGroupArn === tg.id)) svcs.add(`ecs ${s.name} ${s.raw.runningCount}/${s.raw.desiredCount}`);
    for (const t of h) {
      const x = this.targetRes(tg, t);
      if (x.task) { const s = this.svcOfTask(x.task); if (s) continue; }
      if (x.res && x.res.kind !== 'network interface') other.push(x.res.name);
      else other.push(String(t.Target?.Id ?? ''));
    }
    const uniq = [...new Set(other)];
    const behind = [...svcs, ...(uniq.length > 3 ? [...uniq.slice(0, 3), `+${uniq.length - 3}`] : uniq)].join(', ');
    return { health: h.length ? `${ok}/${h.length}` : '0', state: !h.length ? 'warn' : ok === h.length ? 'ok' : ok ? 'warn' : 'bad', behind };
  }

  private async routesHtml(m: LbModel, only?: Set<string>): Promise<string> {
    const T = this.T;
    const rows: string[] = [];
    for (const ls of m.listeners) {
      for (const r of ls.rules) {
        const conds: [string, string][] = (r.Conditions ?? []).map((c: any) => this.cond(c));
        const host = conds.filter(([k]) => k === 'host').map(([, v]) => v).join(', ') || '*';
        const path = conds.filter(([k]) => k === 'path').map(([, v]) => v).join(', ') || '*';
        const other = conds.filter(([k]) => k !== 'host' && k !== 'path').map(([k, v]) => `${k}: ${v}`).join(' · ');
        const final = (r.Actions ?? []).filter((a: any) => !a.Type.startsWith('authenticate'));
        const auth = (r.Actions ?? []).some((a: any) => a.Type.startsWith('authenticate')) ? '🔐 ' : '';
        for (const a of final) {
          const tgs = a.Type === 'forward' ? this.fwdTgs(a) : [];
          if (only && !tgs.some((t) => only.has(t.arn))) continue;
          if (!tgs.length) {
            rows.push(`<tr><td>${esc(ls.raw.Protocol)}:${ls.raw.Port}</td><td>${esc(host)}</td><td>${esc(path)}</td><td class="text-terminal-dim">${esc(other)}</td><td colspan="3">${auth}${esc(this.actText(a))}</td></tr>`);
            continue;
          }
          for (const t of tgs) {
            const tg = this.tgByArn(t.arn, m.lb);
            const s = tg ? await this.tgSummary(tg) : { health: '?', state: 'warn' as State, behind: '' };
            rows.push(`<tr><td>${esc(ls.raw.Protocol)}:${ls.raw.Port}</td><td>${esc(host)}</td><td>${esc(path)}</td><td class="text-terminal-dim">${esc(other)}</td>
              <td>${auth}${tg ? `<button type="button" data-go="${esc(tg.key)}" class="hover:underline">${esc(tg.name)}</button>` : esc(tail(t.arn))}${t.w !== undefined ? ` <span class="text-terminal-dim">(${t.w})</span>` : ''}</td>
              <td class="s-${s.state}">${esc(s.health)}</td><td class="text-terminal-white">${esc(s.behind)}</td></tr>`);
          }
        }
      }
    }
    if (!rows.length) return '';
    return `<div class="overflow-auto my-1"><table class="w-full text-left"><thead class="text-terminal-dim"><tr><th>${T.listener}</th><th>${T.host}</th><th>${T.path}</th><th>${T.cond}</th><th>${T.target}</th><th>${T.health}</th><th>${T.backend}</th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
  }

  /** Route 53 records of the account that point at these DNS names (alias or CNAME), cached per zone */
  private async recordsTo(near: Res, names: string[], warn: string[]): Promise<N[]> {
    const want = new Set(names.map(dnsNorm).filter(Boolean));
    if (!want.size) return [];
    const zones = (this.inv()?.res ?? []).filter((x) => x.kind === 'hosted zone' && x.acct === near.acct).slice(0, 40);
    const out: N[] = [];
    const recs = await Promise.all(zones.map(async (z) => ({ z, r: (await this.tryG(warn, { region: 'us-east-1', acct: z.acct }, 'route53', 'ListResourceRecordSets', { HostedZoneId: z.raw?.Id ?? z.id }, 5000))?.ResourceRecordSets ?? [] })));
    // one level of CNAME / alias to those records too (www → shop → ALB)
    const hits = new Map<string, { z: Res; r: any }>();
    for (let pass = 0; pass < 2; pass++) {
      for (const { z, r } of recs) for (const x of r) {
        const to = x.AliasTarget?.DNSName ? [x.AliasTarget.DNSName] : (x.ResourceRecords ?? []).map((v: any) => v.Value);
        if (to.some((v: string) => want.has(dnsNorm(v))) && !hits.has(`${x.Name}|${x.Type}|${x.SetIdentifier ?? ''}`)) hits.set(`${x.Name}|${x.Type}|${x.SetIdentifier ?? ''}`, { z, r: x });
      }
      for (const h of hits.values()) want.add(dnsNorm(h.r.Name));
    }
    for (const { z, r: x } of hits.values()) {
      const to = x.AliasTarget?.DNSName ?? (x.ResourceRecords ?? []).map((v: any) => v.Value).join(', ');
      const pol = [x.Weight !== undefined && `weight ${x.Weight}`, x.Failover && `failover ${x.Failover}`, x.Region && `latency ${x.Region}`, x.GeoLocation && `geo ${Object.values(x.GeoLocation).join('/')}`, x.SetIdentifier && `id ${x.SetIdentifier}`].filter(Boolean).join(' · ');
      out.push({ kind: `dns ${x.Type}${x.AliasTarget ? ' alias' : ''}`, title: dnsNorm(x.Name), state: 'ok', status: `→ ${dnsNorm(to)}${pol ? ' · ' + pol : ''}`, lines: [['zone', `${z.name}${z.raw?.Config?.PrivateZone ? ' (private)' : ''}`], ...(x.AliasTarget ? [['evaluate target health', String(!!x.AliasTarget.EvaluateTargetHealth)] as [string, string]] : []), ...(x.HealthCheckId ? [['health check', x.HealthCheckId] as [string, string]] : [])] });
    }
    return out.sort((a, b) => a.title.localeCompare(b.title));
  }

  private async certNode(arn: string, near: Res | { region: string; acct?: string }, def: boolean, hosts: string[] = []): Promise<N> {
    const T = this.T;
    const warn: string[] = [];
    const region = arn.split(':')[3] || near.region;
    const c = (await this.tryG(warn, { region, acct: near.acct }, 'acm', 'DescribeCertificate', { CertificateArn: arn }))?.Certificate;
    const inv = (this.inv()?.res ?? []).find((x) => x.kind === 'certificate' && x.id === arn);
    if (!c) return { kind: 'certificate', title: tail(arn), key: inv?.key, state: 'warn', warn, status: def ? T.def : '' };
    const sans: string[] = c.SubjectAlternativeNames ?? [c.DomainName];
    const left = c.NotAfter ? days(c.NotAfter) : NaN;
    if (c.Status !== 'ISSUED') warn.push(T.w.certStatus(c.DomainName, c.Status));
    if (!Number.isNaN(left) && left < 30) warn.push(T.w.certExp(c.DomainName, left));
    for (const h of hosts) if (!sans.some((s) => certCovers(s, h))) warn.push(T.w.hostNoCert(h, tail(arn)));
    return {
      kind: 'certificate', title: c.DomainName, key: inv?.key, state: c.Status !== 'ISSUED' || left < 0 ? 'bad' : left < 30 ? 'warn' : 'ok',
      status: [def ? T.def : '', c.Status, Number.isNaN(left) ? '' : `${left} d`].filter(Boolean).join(' · '), warn,
      lines: [['SAN', sans.join(', ')], ['type', `${c.Type ?? ''} ${c.KeyAlgorithm ?? ''}`.trim()], ['issuer', c.Issuer ?? ''], ['not after', c.NotAfter ?? ''],
        ['renewal', `${c.RenewalEligibility ?? ''} ${c.RenewalSummary?.RenewalStatus ?? ''}`.trim()], ['in use by', String((c.InUseBy ?? []).length)], ['arn', arn]],
    };
  }

  private async lbRoot(lb: Res, only?: Set<string>): Promise<N> {
    const T = this.T;
    const warn: string[] = [];
    const m = await this.lbModel(lb);
    warn.push(...m.errs);
    if (lb.raw.State?.Code && lb.raw.State.Code !== 'active') warn.push(T.w.lbState(lb.raw.State.Code + (lb.raw.State.Reason ? ` (${lb.raw.State.Reason})` : '')));
    const [attrs, waf, dns] = await Promise.all([
      this.tryG(warn, lb, 'elbv2', 'DescribeLoadBalancerAttributes', { LoadBalancerArn: lb.id }),
      lb.raw.Type === 'application' ? this.tryG([], lb, 'wafv2', 'GetWebACLForResource', { ResourceArn: lb.id }) : Promise.resolve(null),
      this.recordsTo(lb, [lb.raw.DNSName], warn),
    ]);
    const cfs = this.all('cloudfront distribution').filter((d) => d.acct === lb.acct && (d.raw.Origins?.Items ?? []).some((o: any) => dnsNorm(o.DomainName) === dnsNorm(lb.raw.DNSName)));
    const inbound: N = {
      kind: '⇢', title: T.inbound, open: true, kids: [
        { kind: T.dns, title: String(dns.length), kids: dns, open: true, lines: dns.length ? undefined : [['', T.noDns]] },
        ...(cfs.length ? [{ kind: T.cf, title: String(cfs.length), open: true, kids: cfs.map((d) => this.resNode(d, { lines: [['aliases', (d.raw.Aliases?.Items ?? []).join(', ')]] })) }] : []),
        ...(lb.raw.Type === 'application' ? [{ kind: T.waf, title: waf?.WebACL ? waf.WebACL.Name : T.noWaf, state: waf?.WebACL ? 'ok' as State : undefined, key: (this.inv()?.res ?? []).find((x) => x.kind === 'web acl' && x.raw?.ARN === waf?.WebACL?.ARN)?.key,
          lines: waf?.WebACL ? [['rules', String((waf.WebACL.Rules ?? []).length)], ['default', Object.keys(waf.WebACL.DefaultAction ?? {})[0] ?? '']] as [string, string][] : undefined }] : []),
      ],
    };
    const attr = Object.fromEntries((attrs?.Attributes ?? []).map((a: any) => [a.Key, a.Value]));
    const eps = this.inv() ? endpointsOf(this.inv()!, lb) : [];
    const sgs = (lb.raw.SecurityGroups ?? []).map((id: string) => (this.inv()?.res ?? []).find((x) => x.kind === 'security group' && x.id === id)).filter(Boolean) as Res[];
    const details: N = {
      kind: T.details, title: '', lines: [
        ['dns', lb.raw.DNSName ?? ''], ['type', `${lb.raw.Type ?? ''} · ${lb.raw.Scheme ?? ''} · ${lb.raw.IpAddressType ?? ''}`], ['vpc', lb.raw.VpcId ?? ''],
        ['az', (lb.raw.AvailabilityZones ?? []).map((z: any) => `${z.ZoneName} ${z.SubnetId}${(z.LoadBalancerAddresses ?? []).map((a: any) => ' ' + (a.IpAddress ?? '')).join('')}`).join(' · ')],
        ...(attrs ? [['access logs', attr['access_logs.s3.enabled'] === 'true' ? `s3://${attr['access_logs.s3.bucket']}/${attr['access_logs.s3.prefix'] ?? ''}` : 'off'], ['deletion protection', attr['deletion_protection.enabled'] ?? ''],
          ['idle timeout', attr['idle_timeout.timeout_seconds'] ?? ''], ['cross-zone', attr['load_balancing.cross_zone.enabled'] ?? ''], ['drop invalid headers', attr['routing.http.drop_invalid_header_fields.enabled'] ?? '']].filter(([, v]) => v !== '') as [string, string][] : []),
      ],
      kids: [
        ...(sgs.length ? [{ kind: T.sgs, title: String(sgs.length), kids: sgs.map((g) => this.sgNode(g)) }] : []),
        ...(eps.length ? [this.netNode(eps, lb)] : []),
      ],
    };
    const listeners: N[] = [];
    for (const L of m.listeners) {
      const lw: string[] = [];
      const hosts = [...new Set(L.rules.filter((r) => !only || (r.Actions ?? []).some((a: any) => a.Type === 'forward' && this.fwdTgs(a).some((t) => only.has(t.arn)))).flatMap((r) => (r.Conditions ?? []).filter((c: any) => c.Field === 'host-header').flatMap((c: any) => c.HostHeaderConfig?.Values ?? c.Values ?? [])))].filter((h) => !/[?]/.test(h as string)) as string[];
      const name = `${L.raw.Protocol}:${L.raw.Port}`;
      if (L.raw.SslPolicy && OLD_TLS.test(L.raw.SslPolicy)) lw.push(T.w.oldTls(name, L.raw.SslPolicy));
      if (L.raw.Protocol === 'HTTP' && lb.raw.Scheme === 'internet-facing' && !(L.raw.DefaultActions ?? []).some((a: any) => a.Type === 'redirect') && m.listeners.some((x) => x.raw.Protocol === 'HTTPS')) lw.push(T.w.httpOnly);
      const certs = await Promise.all(L.certs.map((c) => this.certNode(c.arn, lb, c.def)));
      // a host is fine if one certificate of the listener covers it
      if (L.certs.length) {
        const sans = certs.flatMap((c) => (c.lines?.find(([k]) => k === 'SAN')?.[1] ?? c.title).split(', '));
        for (const h of hosts) if (!sans.some((s) => certCovers(s, h))) lw.push(T.w.hostNoCert(h, name));
      }
      const rules: N[] = [];
      let first = true;
      for (const r of L.rules) {
        const conds: [string, string][] = (r.Conditions ?? []).map((c: any) => this.cond(c));
        const tgArns = (r.Actions ?? []).flatMap((a: any) => (a.Type === 'forward' ? this.fwdTgs(a).map((t) => t.arn) : []));
        if (only && !tgArns.some((a: string) => only.has(a))) continue;
        const kids: N[] = [];
        for (const a of r.Actions ?? []) {
          if (a.Type === 'forward') {
            for (const t of this.fwdTgs(a)) {
              const tg = this.tgByArn(t.arn, lb);
              if (only && !only.has(t.arn)) continue;
              if (tg) { const n = await this.tgNode(tg, lb); n.open = first && (!only || only.has(t.arn)); first = false; if (t.w !== undefined) n.status = `${n.status} · weight ${t.w}`; kids.push(n); }
              else kids.push({ kind: 'target group', title: tail(t.arn), state: 'warn' });
            }
            if (a.ForwardConfig?.TargetGroupStickinessConfig?.Enabled) kids.push({ kind: 'stickiness', title: `${a.ForwardConfig.TargetGroupStickinessConfig.DurationSeconds} s` });
          } else {
            const rw: string[] = [];
            if (a.Type === 'redirect' && String(a.RedirectConfig?.Port ?? '') === String(L.raw.Port) && (a.RedirectConfig?.Protocol ?? '#{protocol}') === '#{protocol}' && !a.RedirectConfig?.Host && !a.RedirectConfig?.Path) rw.push(T.w.redirectLoop);
            kids.push({ kind: T.action, title: this.actText(a), state: a.Type === 'fixed-response' && /^5/.test(a.FixedResponseConfig?.StatusCode ?? '') ? 'warn' : 'ok', warn: rw });
          }
        }
        rules.push({
          kind: r.IsDefault ? T.def : `#${r.Priority}`, title: conds.map(([k, v]: [string, string]) => `${k}: ${v}`).join(' · ') || '*', status: (r.Actions ?? []).map((a: any) => this.actText(a)).join(' · '),
          state: kids.some((k) => k.state === 'bad') ? 'bad' : kids.some((k) => k.state === 'warn') ? 'warn' : 'ok', kids, open: !!only || L.rules.length <= 4,
        });
      }
      if (only && !rules.length) continue;
      listeners.push({
        kind: T.listener, title: name, key: L.l?.key, state: rules.some((x) => x.state === 'bad') ? 'bad' : lw.length || rules.some((x) => x.state === 'warn') ? 'warn' : 'ok', open: true, warn: lw,
        status: [L.raw.SslPolicy, L.raw.MutualAuthentication?.Mode && L.raw.MutualAuthentication.Mode !== 'off' ? `mTLS ${L.raw.MutualAuthentication.Mode}` : '', (L.raw.AlpnPolicy ?? []).join(',')].filter(Boolean).join(' · '),
        kids: [...(certs.length ? [{ kind: T.certs, title: String(certs.length), kids: certs, open: certs.some((c) => c.warn?.length) }] : []), { kind: T.rules, title: String(rules.length), kids: rules, open: true }],
      });
    }
    const routes = await this.routesHtml(m, only);
    return this.resNode(lb, {
      open: true, warn, status: `${lb.raw.Type ?? ''} · ${lb.raw.Scheme ?? ''} · ${lb.raw.State?.Code ?? ''}`,
      html: routes ? `<div class="mt-1"><b class="text-terminal-yellow">${T.routes}</b>${routes}</div>` : '',
      kids: [inbound, details, ...listeners],
      acts: [this.act(this.T.reach, () => this.ctl.reach({ srcInternet: lb.raw.Scheme === 'internet-facing', dst: lb.key, port: m.listeners[0]?.raw.Port ?? 443 }))],
    });
  }

  private async tgNode(tg: Res, lb?: Res): Promise<N> {
    const T = this.T;
    const warn: string[] = [];
    const h = await this.health(tg, warn);
    const r = tg.raw;
    const port = Number(r.HealthCheckPort && r.HealthCheckPort !== 'traffic-port' ? r.HealthCheckPort : r.Port) || r.Port;
    const lines: [string, string][] = [
      ['target', `${r.Protocol ?? ''}:${r.Port ?? ''} · ${r.TargetType ?? ''}${r.ProtocolVersion ? ' · ' + r.ProtocolVersion : ''}`],
      ['health check', [`${r.HealthCheckProtocol ?? r.Protocol ?? ''} ${r.HealthCheckPath ?? ''} port ${r.HealthCheckPort ?? 'traffic-port'}`, r.Matcher?.HttpCode && `codes ${r.Matcher.HttpCode}`, r.HealthCheckIntervalSeconds && `every ${r.HealthCheckIntervalSeconds} s`,
        r.HealthyThresholdCount && `healthy ${r.HealthyThresholdCount} · unhealthy ${r.UnhealthyThresholdCount}`, r.HealthCheckTimeoutSeconds && `timeout ${r.HealthCheckTimeoutSeconds} s`].filter(Boolean).join(' · ')],
    ];
    if (!h.length) warn.push(T.w.noTarget(tg.name));
    if (!(r.LoadBalancerArns ?? []).length) warn.push(T.w.orphan(tg.name));
    const bySvc = new Map<string, { svc: Res; health: Map<string, any> }>();
    for (const s of this.all('ecs service', tg)) if ((s.raw.loadBalancers ?? []).some((x: any) => x.targetGroupArn === tg.id)) bySvc.set(s.key, { svc: s, health: new Map() });
    const loose: N[] = [];
    for (const t of h) {
      const st = t.TargetHealth?.State ?? '';
      const id = `${t.Target?.Id}:${t.Target?.Port ?? ''}`;
      if (!['healthy', 'unused', 'draining', 'initial'].includes(st)) warn.push(T.w.unhealthy(id, [st, t.TargetHealth?.Reason, t.TargetHealth?.Description].filter(Boolean).join(' · ')));
      const x = this.targetRes(tg, t);
      const svc = x.task ? this.svcOfTask(x.task) : undefined;
      if (svc) {
        const e = bySvc.get(svc.key) ?? bySvc.set(svc.key, { svc, health: new Map() }).get(svc.key)!;
        e.health.set(x.task!.key, t);
        continue;
      }
      const hs: State = st === 'healthy' ? 'ok' : st === 'unhealthy' ? 'bad' : st === 'initial' || st === 'draining' ? 'pending' : 'warn';
      if (!x.res && (r.TargetType === 'ip' || /^\d+\.\d+\.\d+\.\d+$/.test(String(t.Target?.Id ?? ''))) && this.inv()?.res.some((y) => y.kind === 'network interface')) warn.push(T.w.ipGone(String(t.Target?.Id ?? '')));
      const n: N = x.res?.kind === 'ec2 instance' ? await this.instNode(x.res) : x.task ? await this.taskNode(x.task) : x.res ? this.resNode(x.res) : { kind: 'ip', title: String(t.Target?.Id ?? '') };
      n.state = hs;
      n.status = [`${id} · ${st}`, t.TargetHealth?.Reason, t.TargetHealth?.Description].filter(Boolean).join(' · ');
      loose.push(n);
    }
    const kids: N[] = [];
    for (const { svc, health } of bySvc.values()) kids.push(await this.svcNode(svc, health));
    kids.push(...loose);
    // can the load balancer reach the first target on the health check port?
    const acts = [];
    if (lb && this.inv()) {
      const first = h[0] ? this.targetRes(tg, h[0]) : null;
      const dst = first?.res;
      const se = endpointsOf(this.inv()!, lb), de = dst ? endpointsOf(this.inv()!, dst) : [];
      if (se.length && de.length) {
        const v = analyze(this.inv()!, se[0], de[0], 'tcp', port);
        if (v.ok === false) warn.push(T.w.blocked(`${lb.name} → ${dst!.name}:${port}`, v.summary));
        acts.push(this.act(T.reach, () => this.ctl.reach({ src: lb.key, dst: dst!.key, port })));
      }
    }
    const ok = h.filter((t) => t.TargetHealth?.State === 'healthy').length;
    return this.resNode(tg, {
      status: `${ok}/${h.length} healthy · ${r.Protocol ?? ''}:${r.Port ?? ''} ${r.TargetType ?? ''}`, state: !h.length ? 'warn' : ok === h.length ? 'ok' : ok ? 'warn' : 'bad',
      lines, warn, kids: [{ kind: T.targets, title: `${h.length}`, kids, open: true, lines: h.length ? undefined : [['', T.noTarget]] }], acts, open: true,
    });
  }

  private async tgRoot(tg: Res): Promise<N> {
    const lbs = (tg.raw.LoadBalancerArns ?? []).map((a: string) => this.all('load balancer', tg).find((x) => x.id === a)).filter(Boolean) as Res[];
    if (!lbs.length) return this.tgNode(tg);
    const kids = await Promise.all(lbs.map((lb) => this.lbRoot(lb, new Set([tg.id]))));
    return { kind: 'target group', title: tg.name, key: tg.key, state: tg.state, status: tg.status, open: true, kids };
  }

  // ── ECS ──

  private async svcNode(s: Res, health?: Map<string, any>): Promise<N> {
    const T = this.T;
    const x = s.raw;
    const warn: string[] = [];
    if (x.runningCount < x.desiredCount) warn.push(T.w.svcShort(s.name, x.runningCount, x.desiredCount));
    const deps: N[] = (x.deployments ?? []).map((d: any) => {
      const st: State = d.rolloutState === 'FAILED' ? 'bad' : d.rolloutState === 'IN_PROGRESS' ? 'pending' : d.status === 'PRIMARY' ? 'ok' : 'done';
      if (d.rolloutState === 'FAILED') warn.push(T.w.rollout(s.name, `${d.rolloutState} ${d.rolloutStateReason ?? ''}`));
      return {
        kind: d.status, title: tdName(d.taskDefinition ?? ''), state: st, status: `${d.rolloutState ?? ''} · ${d.runningCount}/${d.desiredCount}${d.pendingCount ? ` · ${d.pendingCount} pending` : ''}${d.failedTasks ? ` · ${d.failedTasks} failed` : ''}`,
        lines: [['created', d.createdAt ?? ''], ['updated', d.updatedAt ?? ''], ...(d.rolloutStateReason ? [['reason', d.rolloutStateReason] as [string, string]] : []), ['id', d.id ?? '']],
        lazy: d.taskDefinition ? async () => [await this.tdNode(d.taskDefinition, s)] : undefined,
      };
    });
    const evs: [string, string][] = (x.events ?? []).slice(0, 8).map((e: any) => [String(e.createdAt ?? '').replace('T', ' ').slice(0, 19), e.message]);
    const tasks = this.all('ecs task', s).filter((t) => t.raw.group === `service:${s.name}` && t.raw.clusterArn === x.clusterArn);
    const tk = await Promise.all(tasks.slice(0, 60).map(async (t) => {
      const n = await this.taskNode(t);
      const th = health?.get(t.key);
      if (th) { n.status = `${th.TargetHealth?.State}${th.TargetHealth?.Reason ? ' · ' + th.TargetHealth.Reason : ''} · ${n.status}`; if (th.TargetHealth?.State === 'unhealthy') n.state = 'bad'; }
      return n;
    }));
    const net = x.networkConfiguration?.awsvpcConfiguration;
    const dc = x.deploymentConfiguration ?? {};
    const lgs = await this.logGroupsOf(x.taskDefinition, s);
    const acts = [this.act(T.logs, () => this.ctl.logs(lgs, s.region))].filter(() => lgs.length > 0);
    return this.resNode(s, {
      open: true, warn, acts,
      status: `${x.runningCount}/${x.desiredCount}${x.pendingCount ? ` · ${x.pendingCount} pending` : ''} · ${x.launchType ?? x.capacityProviderStrategy?.map((c: any) => c.capacityProvider).join(',') ?? ''} · ${tdName(x.taskDefinition ?? '')}`,
      lines: [['cluster', tail(x.clusterArn ?? '')], ['status', x.status ?? ''], ...(x.platformVersion ? [['platform', x.platformVersion] as [string, string]] : []),
        ['deployment', [x.deploymentController?.type ?? 'ECS', dc.minimumHealthyPercent !== undefined && `min ${dc.minimumHealthyPercent}% max ${dc.maximumPercent}%`, `circuit breaker ${dc.deploymentCircuitBreaker?.enable ? `on${dc.deploymentCircuitBreaker.rollback ? ' + rollback' : ''}` : 'off'}`].filter(Boolean).join(' · ')],
        ...(net ? [['network', `${(net.subnets ?? []).join(', ')} · sg ${(net.securityGroups ?? []).join(', ')} · public ip ${net.assignPublicIp ?? ''}`] as [string, string]] : []),
        ...(x.healthCheckGracePeriodSeconds !== undefined ? [['grace', `${x.healthCheckGracePeriodSeconds} s`] as [string, string]] : []),
        ['exec', String(!!x.enableExecuteCommand)], ['load balancers', (x.loadBalancers ?? []).map((l: any) => `${l.targetGroupArn ? tgName(l.targetGroupArn) : l.loadBalancerName ?? ''} → ${l.containerName}:${l.containerPort}`).join(', ')]],
      kids: [
        { kind: T.deployments, title: String(deps.length), kids: deps, open: true },
        { kind: T.td, title: tdName(x.taskDefinition ?? ''), lazy: async () => [await this.tdNode(x.taskDefinition, s)] },
        { kind: T.tasks, title: String(tasks.length), kids: tk, open: tasks.length <= 6 },
        { kind: T.events, title: String(evs.length), lines: evs },
        { kind: T.autoscaling, title: '', lazy: async () => this.ecsScaling(s) },
      ],
    });
  }

  /** An ECS service as a map: DNS names whose rule leads to it, load balancer, what else that load balancer serves,
   *  then the stores whose security groups let it in and the secrets its task definition names. Only what the
   *  inventory and the free Describe* calls say: nothing here is measured traffic. */
  async serviceMap(s: Res): Promise<ServiceMap> {
    const x = s.raw;
    const cols: MapNode[][] = [[], [], [], []];
    const links: ServiceMap['links'] = [];
    const node = (r: Res, more: Partial<MapNode> = {}): MapNode => ({ id: r.key, key: r.key, name: r.name, kind: r.kind, state: r.state, status: r.status, ...more });
    const tgsOf = (v: Res) => (v.raw.loadBalancers ?? []).map((l: any) => this.tgByArn(l.targetGroupArn, v)).filter(Boolean) as Res[];
    const lbOf = (tg: Res) => (tg.raw.LoadBalancerArns ?? []).map((a: string) => this.all('load balancer', tg).find((l) => l.id === a)).filter(Boolean) as Res[];
    const mine = tgsOf(s), ids = new Set(mine.map((t) => t.id));
    const lbs = [...new Set(mine.flatMap(lbOf))];
    const me = node(s, { on: true, status: `${x.runningCount}/${x.desiredCount}` });
    const others: MapNode[] = [];
    for (const lb of lbs) {
      cols[1].push(node(lb, { status: String((lb.raw.AvailabilityZones ?? []).length || '') }));
      links.push([lb.key, me.id, true]);
      const m = await this.lbModel(lb);
      const hosts = m.listeners.flatMap((l) => l.rules).filter((r) => (r.Actions ?? []).some((a: any) => a.Type === 'forward' && this.fwdTgs(a).some((t) => ids.has(t.arn))))
        .flatMap((r) => (r.Conditions ?? []).filter((c: any) => c.Field === 'host-header').flatMap((c: any) => c.HostHeaderConfig?.Values ?? c.Values ?? [])) as string[];
      const recs = await this.recordsTo(lb, [lb.raw.DNSName], []);
      const lead = hosts.length ? recs.filter((r) => hosts.some((h) => certCovers(h, r.title))) : recs;
      for (const r of (lead.length ? lead : recs).slice(0, 2)) { const id = `dns|${r.title}`; if (!cols[0].some((n) => n.id === id)) cols[0].push({ id, name: r.title, kind: 'dns', state: 'ok' }); links.push([id, lb.key, true]); }
      // what else this load balancer serves: services, or bare target groups
      for (const tg of this.all('target group', lb).filter((t) => !ids.has(t.id) && lbOf(t).includes(lb))) {
        const v = this.all('ecs service', lb).find((z) => tgsOf(z).includes(tg));
        const n = v ? node(v, { status: `${v.raw.runningCount}/${v.raw.desiredCount}` }) : node(tg);
        if (!others.some((o) => o.id === n.id)) others.push(n);
        links.push([lb.key, n.id, false]);
      }
    }
    const kept = others.slice(0, 3);
    cols[2] = [...kept.slice(0, Math.ceil(kept.length / 2)), me, ...kept.slice(Math.ceil(kept.length / 2))];
    // stores: the security group of the store admits the one of the service, on this port
    const sgs = (v: Res): string[] => v.raw.networkConfiguration?.awsvpcConfiguration?.securityGroups ?? [];
    const rel = this.ctx.rel();
    for (const r of this.inv()?.res ?? []) {
      if (cols[3].length > 4) break;
      if (r.acct !== s.acct || r.region !== s.region || !/^(rds|elasticache|memorydb|docdb|opensearch|redshift|msk|efs)/.test(r.kind)) continue;
      const perms = (rel?.edges(r.key) ?? []).filter((e) => e.dir === 'out').map((e) => this.res(e.key)).filter((g) => g?.kind === 'security group').flatMap((g) => g!.raw.IpPermissions ?? []);
      const port = (v: Res) => perms.find((p: any) => (p.UserIdGroupPairs ?? []).some((g: any) => sgs(v).includes(g.GroupId)));
      const p = port(s);
      if (!p) continue;
      cols[3].push(node(r, { port: p.FromPort }));
      links.push([me.id, r.key, true]);
      for (const o of kept) { const v = o.kind === 'ecs service' ? this.res(o.key!) : undefined; if (v && port(v)) links.push([o.id, r.key, false]); }
    }
    const td = x.taskDefinition ? (await this.g(s, 'ecs', 'DescribeTaskDefinition', { taskDefinition: x.taskDefinition }).catch(() => null))?.taskDefinition : null;
    const secrets = [...new Set((td?.containerDefinitions ?? []).flatMap((c: any) => (c.secrets ?? []).map((v: any) => String(v.valueFrom ?? ''))))] as string[];
    for (const ref of secrets.slice(0, 2)) {
      const r = (this.inv()?.res ?? []).find((z) => (z.kind === 'secret' || z.kind === 'ssm parameter') && z.acct === s.acct && (ref.startsWith(z.id) || z.id.startsWith(ref) || ref.endsWith(`parameter${z.name}`)));
      const n: MapNode = r ? node(r) : { id: ref, name: (ref.split(/:secret:|parameter/)[1] ?? tail(ref)).replace(/-[A-Za-z0-9]{6}$/, ''), kind: 'secret' };
      cols[3].push(n);
      links.push([me.id, n.id, false]);
    }
    const dep = (x.deployments ?? []).find((d: any) => d.status === 'PRIMARY') ?? x.deployments?.[0];
    const refs = new Set([s.key, ...mine.map((t) => t.key)]);
    const alarms = (this.inv()?.res ?? []).filter((a) => a.kind === 'cloudwatch alarm' && (rel?.edges(a.key) ?? []).some((e) => refs.has(e.key)));
    const targets = (await Promise.all(mine.map((t) => this.health(t, [])))).flat();
    const role = td?.taskRoleArn ? (this.inv()?.res ?? []).find((z) => z.kind === 'iam role' && (z.id === td.taskRoleArn || z.raw?.Arn === td.taskRoleArn)) : undefined;
    return {
      cols: cols.filter((c) => c.length), links: links.filter(([a, b]) => cols.some((c) => c.some((n) => n.id === a)) && cols.some((c) => c.some((n) => n.id === b))),
      facts: {
        rollout: dep?.rolloutState, running: x.runningCount, desired: x.desiredCount, image: String(td?.containerDefinitions?.[0]?.image ?? '').split('/').pop() ?? '', td: tdName(x.taskDefinition ?? ''),
        cpu: td?.cpu, memory: td?.memory, launch: x.launchType, cluster: tail(x.clusterArn ?? ''), role: td?.taskRoleArn ? { name: tail(td.taskRoleArn), key: role?.key } : undefined, deployed: dep?.createdAt,
        healthy: targets.filter((t) => t.TargetHealth?.State === 'healthy').length, targets: targets.length, reason: targets.find((t) => t.TargetHealth?.State === 'unhealthy')?.TargetHealth?.Description,
        alarms: alarms.map((a) => ({ name: a.name, key: a.key, state: a.state, status: a.status })),
      },
      logs: [...new Set((td?.containerDefinitions ?? []).map((c: any) => c.logConfiguration?.options?.['awslogs-group']).filter(Boolean) as string[])],
    };
  }

  /** The last lines of a log group (FilterLogEvents, not billed): the last two minutes, else the last half hour */
  async lastLines(near: Res, group: string, n = 5): Promise<{ t: number; m: string }[]> {
    for (const min of [2, 30]) {
      const r = await this.g(near, 'logs', 'FilterLogEvents', { logGroupName: group, startTime: Date.now() - min * 60e3 }, 1000);
      const ev = (r?.events ?? []) as any[];
      if (ev.length) return ev.slice(-n).map((e) => ({ t: Number(e.timestamp), m: String(e.message ?? '').trim() }));
    }
    return [];
  }

  private async ecsScaling(s: Res): Promise<N[]> {
    const id = `service/${tail(s.raw.clusterArn ?? '')}/${s.name}`;
    const w: string[] = [];
    const t = await this.tryG(w, s, 'application-autoscaling', 'DescribeScalableTargets', { ServiceNamespace: 'ecs', ResourceIds: [id] });
    const p = await this.tryG(w, s, 'application-autoscaling', 'DescribeScalingPolicies', { ServiceNamespace: 'ecs', ResourceId: id });
    const out: N[] = (t?.ScalableTargets ?? []).map((x: any) => ({ kind: 'scalable target', title: `min ${x.MinCapacity} · max ${x.MaxCapacity}`, state: 'ok' as State, lines: x.SuspendedState && Object.values(x.SuspendedState).some(Boolean) ? [['suspended', JSON.stringify(x.SuspendedState)]] as [string, string][] : undefined }));
    for (const x of p?.ScalingPolicies ?? []) {
      const c = x.TargetTrackingScalingPolicyConfiguration;
      out.push({ kind: 'policy', title: x.PolicyName, status: c ? `${c.PredefinedMetricSpecification?.PredefinedMetricType ?? c.CustomizedMetricSpecification?.MetricName ?? ''} → ${c.TargetValue}` : x.PolicyType, lines: (x.Alarms ?? []).map((a: any) => ['alarm', a.AlarmName]) });
    }
    if (w.length && !out.length) out.push({ kind: '', title: w[0], state: 'warn' });
    return out;
  }

  private async logGroupsOf(tdArn: string | undefined, near: Res): Promise<string[]> {
    if (!tdArn) return [];
    try {
      const td = (await this.g(near, 'ecs', 'DescribeTaskDefinition', { taskDefinition: tdArn }))?.taskDefinition;
      return [...new Set((td?.containerDefinitions ?? []).map((c: any) => c.logConfiguration?.options?.['awslogs-group']).filter(Boolean) as string[])];
    } catch { return []; }
  }

  private async tdNode(arn: string, near: Res): Promise<N> {
    const warn: string[] = [];
    const td = (await this.tryG(warn, near, 'ecs', 'DescribeTaskDefinition', { taskDefinition: arn }))?.taskDefinition;
    if (!td) return { kind: this.T.td, title: tdName(arn), state: 'warn', warn };
    const find = (kind: string, test: (r: Res) => boolean) => (this.inv()?.res ?? []).find((x) => x.kind === kind && x.acct === near.acct && test(x));
    const roleN = (label: string, a?: string): N[] => {
      if (!a) return [];
      const r = find('iam role', (x) => x.id === a || x.raw?.Arn === a || x.name === tail(a));
      return [r ? this.resNode(r, { kind: `iam role · ${label}` }) : { kind: `iam role · ${label}`, title: tail(a) }];
    };
    const cs: N[] = (td.containerDefinitions ?? []).map((c: any) => {
      const img = String(c.image ?? '');
      const repo = find('ecr repository', (x) => img.startsWith(String(x.raw?.repositoryUri ?? '\u0000')));
      const lg = c.logConfiguration?.options?.['awslogs-group'];
      const lgr = lg ? find('log group', (x) => x.name === lg) : undefined;
      const secrets: N[] = (c.secrets ?? []).map((s: any) => {
        const ref = String(s.valueFrom ?? '');
        const r = find('secret', (x) => ref.startsWith(x.id) || x.id.startsWith(ref)) ?? find('ssm parameter', (x) => ref.endsWith(`parameter${x.name}`) || ref === x.name);
        return r ? this.resNode(r, { kind: `secret · ${s.name}` }) : { kind: `secret · ${s.name}`, title: tail(ref) };
      });
      const kids: N[] = [
        ...(repo ? [this.resNode(repo, { kind: 'ecr repository' })] : []),
        ...(lgr ? [this.resNode(lgr, { kind: 'log group' })] : []),
        ...secrets,
      ];
      return {
        kind: 'container', title: c.name, state: 'ok' as State, status: img,
        lines: [['image', img], ['cpu / mem', `${c.cpu ?? '-'} / ${c.memory ?? c.memoryReservation ?? '-'}`], ['ports', (c.portMappings ?? []).map((p: any) => `${p.containerPort}/${p.protocol ?? 'tcp'}${p.name ? ' ' + p.name : ''}`).join(', ')],
          ['essential', String(c.essential !== false)], ...(c.healthCheck ? [['health check', (c.healthCheck.command ?? []).join(' ')] as [string, string]] : []),
          ...(lg ? [['logs', `${c.logConfiguration?.logDriver} ${lg}`] as [string, string]] : []),
          ...((c.environment ?? []).length ? [['env', (c.environment ?? []).map((e: any) => e.name).join(', ')] as [string, string]] : []),
          ...((c.dependsOn ?? []).length ? [['depends on', c.dependsOn.map((d: any) => `${d.containerName} ${d.condition}`).join(', ')] as [string, string]] : [])],
        kids,
      };
    });
    const tdr = find('ecs task definition', (x) => x.id === td.taskDefinitionArn);
    return {
      kind: this.T.td, title: `${td.family}:${td.revision}`, key: tdr?.key, state: td.status === 'ACTIVE' ? 'ok' : 'done', status: `${td.status ?? ''} · ${td.cpu ?? '-'} cpu · ${td.memory ?? '-'} MB · ${td.networkMode ?? ''} · ${(td.requiresCompatibilities ?? []).join(',')}`,
      lines: [['registered', `${td.registeredAt ?? ''} ${td.registeredBy ? '· ' + tail(td.registeredBy) : ''}`], ...(td.runtimePlatform ? [['platform', `${td.runtimePlatform.cpuArchitecture ?? ''} ${td.runtimePlatform.operatingSystemFamily ?? ''}`] as [string, string]] : [])],
      kids: [...roleN('execution', td.executionRoleArn), ...roleN('task', td.taskRoleArn), { kind: this.T.containers, title: String(cs.length), kids: cs, open: true }],
      open: true, warn,
    };
  }

  private async taskNode(t: Res): Promise<N> {
    const T = this.T;
    const x = t.raw;
    const warn: string[] = [];
    if (x.healthStatus === 'UNHEALTHY') warn.push(T.w.taskBad(tail(x.taskArn).slice(0, 8), 'UNHEALTHY'));
    if (x.stoppedReason) warn.push(T.w.taskBad(tail(x.taskArn).slice(0, 8), x.stoppedReason));
    const eps = this.inv() ? endpointsOf(this.inv()!, t) : [];
    const cs: [string, string][] = (x.containers ?? []).map((c: any) => [c.name, [c.lastStatus, c.healthStatus && c.healthStatus !== 'UNKNOWN' ? c.healthStatus : '', c.exitCode !== undefined ? `exit ${c.exitCode}` : '', c.reason, c.image].filter(Boolean).join(' · ')]);
    return this.resNode(t, {
      title: tail(x.taskArn), warn,
      lines: [['status', `${x.lastStatus} → ${x.desiredStatus}${x.healthStatus ? ' · ' + x.healthStatus : ''}`], ['started', x.startedAt ?? x.createdAt ?? ''], ['az', x.availabilityZone ?? ''],
        ['task definition', tdName(x.taskDefinitionArn ?? '')], ...(x.stoppedReason ? [['stopped', x.stoppedReason] as [string, string]] : []), ...cs],
      kids: eps.length ? [this.netNode(eps, t)] : [],
      acts: eps.length ? [this.act(T.reach, () => this.ctl.reach({ dst: t.key }))] : [],
    });
  }

  private async svcRoot(s: Res, focusTask?: string): Promise<N> {
    const tgs = (s.raw.loadBalancers ?? []).map((l: any) => this.tgByArn(l.targetGroupArn, s)).filter(Boolean) as Res[];
    const lbs = new Map<string, Res>();
    for (const tg of tgs) for (const a of tg.raw.LoadBalancerArns ?? []) { const lb = this.all('load balancer', s).find((x) => x.id === a); if (lb) lbs.set(lb.key, lb); }
    const up = await Promise.all([...lbs.values()].map((lb) => this.lbRoot(lb, new Set(tgs.map((t) => t.id)))));
    for (const u of up) u.open = true;
    const n = up.length ? { kind: 'ecs service', title: s.name, key: s.key, state: s.state, status: s.status, open: true, kids: up } as N : await this.svcNode(s);
    if (focusTask) n.status = `${n.status ?? ''} · task ${tail(this.res(focusTask)?.id ?? '')}`;
    return n;
  }

  private async clusterRoot(c: Res): Promise<N> {
    const svcs = this.all('ecs service', c).filter((s) => s.raw.clusterArn === c.id);
    const cis = this.all('ecs container instance', c).filter((x) => x.id.includes(`/${c.name}/`));
    return this.resNode(c, {
      open: true, lines: [['capacity providers', (c.raw.capacityProviders ?? []).join(', ')], ['tasks', `${c.raw.runningTasksCount ?? '?'} running · ${c.raw.pendingTasksCount ?? 0} pending`]],
      kids: [
        { kind: this.T.services, title: String(svcs.length), open: true, kids: svcs.map((s) => this.resNode(s, { lazy: async () => [await this.svcNode(s)] })) },
        ...(cis.length ? [{ kind: 'ecs container instance', title: String(cis.length), kids: cis.map((x) => this.resNode(x)) }] : []),
      ],
    });
  }

  // ── EC2 ──

  private async instNode(i: Res): Promise<N> {
    const x = i.raw;
    const warn: string[] = [];
    if (x.State?.Name && x.State.Name !== 'running') warn.push(this.T.w.stopped(i.name));
    const eps = this.inv() ? endpointsOf(this.inv()!, i) : [];
    const asgName = (x.Tags ?? []).find((t: any) => t.Key === 'aws:autoscaling:groupName')?.Value;
    const asg = asgName ? this.all('auto scaling group', i).find((a) => a.name === asgName) : undefined;
    const ci = this.all('ecs container instance', i).find((c) => c.raw.ec2InstanceId === i.id);
    const tasks = ci ? this.all('ecs task', i).filter((t) => t.raw.containerInstanceArn === ci.id) : [];
    return this.resNode(i, {
      warn,
      lines: [['type', x.InstanceType ?? ''], ['az', x.Placement?.AvailabilityZone ?? ''], ['ip', [x.PrivateIpAddress, x.PublicIpAddress].filter(Boolean).join(' · ')], ['launched', x.LaunchTime ?? ''],
        ...(x.IamInstanceProfile ? [['profile', tail(x.IamInstanceProfile.Arn)] as [string, string]] : []), ['ami', x.ImageId ?? '']],
      kids: [
        ...(asg ? [this.resNode(asg)] : []),
        ...(ci ? [this.resNode(ci, { kids: await Promise.all(tasks.slice(0, 30).map((t) => this.taskNode(t))) })] : []),
        ...(eps.length ? [this.netNode(eps, i)] : []),
      ],
      acts: eps.length ? [this.act(this.T.reach, () => this.ctl.reach({ dst: i.key }))] : [],
    });
  }

  private async instRoot(i: Res): Promise<N> {
    const tgs = this.all('target group', i).filter((tg) => (tg.raw.Targets ?? []).some((t: any) => t.Target?.Id === i.id));
    const ups: N[] = [];
    for (const tg of tgs) for (const a of tg.raw.LoadBalancerArns ?? []) { const lb = this.all('load balancer', i).find((x) => x.id === a); if (lb) ups.push(await this.lbRoot(lb, new Set([tg.id]))); }
    const me = await this.instNode(i);
    me.open = true;
    return ups.length ? { kind: 'ec2 instance', title: i.name, key: i.key, state: i.state, status: i.status, open: true, kids: [...ups, me] } : me;
  }

  // ── CloudFront, Route 53, certificates ──

  private async cfRoot(d: Res): Promise<N> {
    const T = this.T;
    const x = d.raw;
    const warn: string[] = [];
    const aliases: string[] = x.Aliases?.Items ?? [];
    const dns = await this.recordsTo(d, [x.DomainName, ...aliases], warn);
    const vc = x.ViewerCertificate ?? {};
    const cert = vc.ACMCertificateArn ? await this.certNode(vc.ACMCertificateArn, { region: 'us-east-1', acct: d.acct }, true, aliases) : { kind: 'certificate', title: vc.CloudFrontDefaultCertificate ? '*.cloudfront.net' : vc.IAMCertificateId ?? '?' } as N;
    const origins: N[] = [];
    for (const o of x.Origins?.Items ?? []) {
      const dn = dnsNorm(o.DomainName);
      const lb = this.all('load balancer').find((l) => l.acct === d.acct && dnsNorm(l.raw.DNSName) === dn) ?? this.all('classic load balancer').find((l) => l.acct === d.acct && dnsNorm(l.raw.DNSName) === dn);
      const b = this.all('s3 bucket').find((s) => s.acct === d.acct && (dn === `${s.name}.s3.amazonaws.com` || dn.startsWith(`${s.name}.s3.`) || dn.startsWith(`${s.name}.s3-website`)));
      const st = o.S3OriginConfig ? `S3${o.OriginAccessControlId ? ' · OAC' : o.S3OriginConfig.OriginAccessIdentity ? ' · OAI' : ''}` : o.CustomOriginConfig ? `${o.CustomOriginConfig.OriginProtocolPolicy} · ${o.CustomOriginConfig.HTTPPort}/${o.CustomOriginConfig.HTTPSPort}` : '';
      const base: N = { kind: 'origin', title: `${o.Id} → ${o.DomainName}${o.OriginPath ?? ''}`, status: st, state: 'ok' };
      const api = [...this.all('http api'), ...this.all('rest api')].find((a) => a.acct === d.acct && dn.startsWith(`${String(a.raw?.ApiId ?? a.raw?.id ?? a.id).toLowerCase()}.execute-api.`));
      if (lb) base.lazy = async () => [await this.lbRoot(lb)];
      else if (api) base.kids = [this.resNode(api, { lazy: async () => this.relKids(api, [d.key, api.key]) })];
      else if (b) base.kids = [this.resNode(b, { lazy: async () => this.relKids(b, [d.key, b.key]) })];
      origins.push(base);
    }
    const beh = [x.DefaultCacheBehavior ? { PathPattern: '*', ...x.DefaultCacheBehavior } : null, ...(x.CacheBehaviors?.Items ?? [])].filter(Boolean).map((b: any) => [b.PathPattern,
      `→ ${b.TargetOriginId} · ${b.ViewerProtocolPolicy ?? ''}${(b.FunctionAssociations?.Items ?? []).length ? ' · fn ' + b.FunctionAssociations.Items.map((f: any) => tail(f.FunctionARN)).join(',') : ''}${(b.LambdaFunctionAssociations?.Items ?? []).length ? ' · λ@edge' : ''}`] as [string, string]);
    if (!x.Enabled) warn.push(this.T.w.stopped(d.name));
    return this.resNode(d, {
      open: true, warn, lines: [['domain', x.DomainName ?? ''], ['aliases', aliases.join(', ')], ['price class', x.PriceClass ?? ''], ['http', x.HttpVersion ?? ''], ['waf', x.WebACLId || '-'], ['tls', `${vc.MinimumProtocolVersion ?? ''} ${vc.SSLSupportMethod ?? ''}`.trim()]],
      kids: [
        { kind: '⇢', title: T.inbound, open: true, kids: [{ kind: T.dns, title: String(dns.length), kids: dns, open: true, lines: dns.length ? undefined : [['', T.noDns]] }] },
        cert,
        { kind: 'behaviors', title: String(beh.length), lines: beh, open: true },
        { kind: 'origins', title: String(origins.length), kids: origins, open: true },
      ],
    });
  }

  private async zoneRoot(z: Res): Promise<N> {
    const warn: string[] = [];
    const recs = (await this.tryG(warn, { region: 'us-east-1', acct: z.acct }, 'route53', 'ListResourceRecordSets', { HostedZoneId: z.raw?.Id ?? z.id }, 5000))?.ResourceRecordSets ?? [];
    const kids: N[] = recs.filter((r: any) => !['SOA', 'NS'].includes(r.Type) || dnsNorm(r.Name) !== dnsNorm(z.name)).slice(0, 400).map((r: any) => {
      const to: string[] = r.AliasTarget ? [r.AliasTarget.DNSName] : (r.ResourceRecords ?? []).map((v: any) => v.Value);
      const n: N = { kind: `${r.Type}${r.AliasTarget ? ' alias' : ''}`, title: dnsNorm(r.Name), status: to.map(dnsNorm).join(', ').slice(0, 200), state: 'ok' };
      const lb = this.all('load balancer').find((l) => l.acct === z.acct && to.some((v) => dnsNorm(v) === dnsNorm(l.raw.DNSName)));
      const cf = this.all('cloudfront distribution').find((d) => d.acct === z.acct && to.some((v) => dnsNorm(v) === dnsNorm(d.raw.DomainName)));
      if (lb) { n.kind += ' → ALB'; n.lazy = async () => [await this.lbRoot(lb)]; }
      else if (cf) { n.kind += ' → CloudFront'; n.lazy = async () => [await this.cfRoot(cf)]; }
      else {
        const ips = to.filter((v) => /^\d+\.\d+\.\d+\.\d+$/.test(v));
        const hit = ips.length ? (this.inv()?.res ?? []).find((x) => x.acct === z.acct && (x.kind === 'ec2 instance' || x.kind === 'elastic ip') && ips.includes(x.raw?.PublicIpAddress ?? x.raw?.PublicIp)) : undefined;
        if (hit) n.kids = [this.resNode(hit)];
      }
      return n;
    });
    return this.resNode(z, { open: true, warn, lines: [['private', String(!!z.raw?.Config?.PrivateZone)], ['records', String(recs.length)]], kids });
  }

  private async certRoot(c: Res): Promise<N> {
    const n = await this.certNode(c.id, c, false);
    n.key = c.key; n.open = true;
    const desc = (await this.g(c, 'acm', 'DescribeCertificate', { CertificateArn: c.id }).catch(() => null))?.Certificate;
    const uses: string[] = desc?.InUseBy ?? [];
    n.kids = uses.map((a) => {
      const lb = this.all('load balancer').find((x) => x.id === a);
      const cf = this.all('cloudfront distribution').find((x) => x.id === a || x.raw?.ARN === a);
      const any = lb ?? cf ?? (this.inv()?.res ?? []).find((x) => x.id === a);
      if (lb) return this.resNode(lb, { lazy: async () => [await this.lbRoot(lb)] });
      if (cf) return this.resNode(cf, { lazy: async () => [await this.cfRoot(cf)] });
      return any ? this.resNode(any) : { kind: 'in use by', title: a };
    });
    return n;
  }

  // ── EKS ──

  private async eksRoot(c: Res): Promise<N> {
    const T = this.T;
    const x = c.raw;
    const warn: string[] = [];
    const name = c.name;
    const vc = x.resourcesVpcConfig ?? {};
    if (vc.endpointPublicAccess && (vc.publicAccessCidrs ?? ['0.0.0.0/0']).includes('0.0.0.0/0')) warn.push(T.w.pubCidr);
    const issuer = String(x.identity?.oidc?.issuer ?? '').replace(/^https:\/\//, '');
    const oidc = issuer ? (this.inv()?.res ?? []).find((r) => r.kind === 'oidc provider' && r.acct === c.acct && r.id.endsWith(issuer)) : undefined;
    if (issuer && !oidc && (this.inv()?.res ?? []).some((r) => r.kind === 'oidc provider')) warn.push(T.w.noOidc);
    const [ins, adds, fps, aes] = await Promise.all([
      this.tryG([], c, 'eks', 'ListInsights', { clusterName: name }),
      this.tryG(warn, c, 'eks', 'ListAddons', { clusterName: name }),
      this.tryG([], c, 'eks', 'ListFargateProfiles', { clusterName: name }),
      this.tryG([], c, 'eks', 'ListAccessEntries', { clusterName: name }),
    ]);
    const insights: N[] = (ins?.insights ?? []).map((i: any) => {
      const st = i.insightStatus?.status ?? '';
      if (st && st !== 'PASSING') warn.push(T.w.insight(i.name, `${st} ${i.insightStatus?.reason ?? ''}`.trim()));
      return { kind: i.category ?? 'insight', title: i.name, state: st === 'PASSING' ? 'ok' : st === 'ERROR' ? 'bad' : st === 'WARNING' ? 'warn' : undefined, status: `${st}${i.kubernetesVersion ? ' · k8s ' + i.kubernetesVersion : ''}`, lines: [['', i.insightStatus?.reason ?? i.description ?? '']] } as N;
    });
    const addons: N[] = await Promise.all((adds?.addons ?? []).slice(0, 30).map(async (a: string) => {
      const d = (await this.tryG([], c, 'eks', 'DescribeAddon', { clusterName: name, addonName: a }))?.addon;
      const issues = d?.health?.issues ?? [];
      if (d && (d.status !== 'ACTIVE' || issues.length)) warn.push(T.w.addon(a, `${d.status}${issues.length ? ' · ' + issues.map((i: any) => i.code).join(',') : ''}`));
      return { kind: 'add-on', title: a, state: !d ? undefined : d.status === 'ACTIVE' && !issues.length ? 'ok' : d.status === 'DEGRADED' || issues.length ? 'bad' : 'pending', status: `${d?.addonVersion ?? ''} · ${d?.status ?? ''}`,
        lines: [...(d?.serviceAccountRoleArn ? [['role', tail(d.serviceAccountRoleArn)] as [string, string]] : []), ...issues.map((i: any) => [i.code, i.message] as [string, string])] } as N;
    }));
    const ngs = this.all('eks nodegroup', c).filter((g) => g.name.startsWith(`${name}/`));
    const ngN: N[] = ngs.map((g) => {
      const r = g.raw;
      const issues = r.health?.issues ?? [];
      if (issues.length) warn.push(T.w.ngHealth(g.name, issues.map((i: any) => `${i.code} ${i.message ?? ''}`).join(' · ')));
      const asgs = (r.resources?.autoScalingGroups ?? []).map((a: any) => this.all('auto scaling group', c).find((x) => x.name === a.name)).filter(Boolean) as Res[];
      return this.resNode(g, {
        lines: [['scaling', `min ${r.scalingConfig?.minSize} · desired ${r.scalingConfig?.desiredSize} · max ${r.scalingConfig?.maxSize}`], ['ami', `${r.amiType ?? ''} ${r.releaseVersion ?? ''}`], ['version', r.version ?? ''], ['capacity', r.capacityType ?? ''],
          ['subnets', (r.subnets ?? []).join(', ')], ...(r.nodeRole ? [['node role', tail(r.nodeRole)] as [string, string]] : []), ...issues.map((i: any) => [i.code, i.message] as [string, string])],
        kids: asgs.map((a) => this.resNode(a, { kids: (a.raw.Instances ?? []).map((i: any) => { const e = this.all('ec2 instance', c).find((y) => y.id === i.InstanceId); return e ? this.resNode(e) : { kind: 'ec2 instance', title: i.InstanceId, status: i.LifecycleState } as N; }) })),
      });
    });
    const fargate: N[] = await Promise.all((fps?.fargateProfileNames ?? []).slice(0, 20).map(async (p: string) => {
      const d = (await this.tryG([], c, 'eks', 'DescribeFargateProfile', { clusterName: name, fargateProfileName: p }))?.fargateProfile;
      return { kind: 'fargate', title: p, state: d?.status === 'ACTIVE' ? 'ok' : 'pending', status: d?.status ?? '', lines: (d?.selectors ?? []).map((s: any) => ['selector', `${s.namespace}${s.labels ? ' ' + Object.entries(s.labels).map(([k, v]) => `${k}=${v}`).join(',') : ''}`]) } as N;
    }));
    const access: N[] = (aes?.accessEntries ?? []).slice(0, 60).map((a: string) => {
      const r = (this.inv()?.res ?? []).find((y) => (y.kind === 'iam role' || y.kind === 'iam user') && (y.id === a || y.raw?.Arn === a));
      return r ? this.resNode(r) : { kind: 'principal', title: a };
    });
    const sgs = [vc.clusterSecurityGroupId, ...(vc.securityGroupIds ?? [])].filter(Boolean).map((id: string) => (this.inv()?.res ?? []).find((y) => y.kind === 'security group' && y.id === id)).filter(Boolean) as Res[];
    const profile = (this.ctx.info()?.accounts ?? []).find((a) => a.key === c.acct)?.profile ?? (this.ctx.info() as any)?.profile ?? '';
    const k8sPath = this.lang === 'fr' ? '/k8s' : `/${this.lang}/k8s`;
    const cmd = `aws eks update-kubeconfig --name ${name} --region ${c.region}${profile ? ` --profile ${profile}` : ''} --alias ${name}\npython3 k8s-bridge.py --context ${name}`;
    const k8s = `<div class="mt-1 border border-terminal-green/20 rounded p-1"><p class="text-terminal-dim">${T.eks.k8sHow}</p><pre class="text-terminal-white whitespace-pre-wrap select-all">${esc(cmd)}</pre>
      <a class="text-terminal-cyan underline" href="${k8sPath}" target="_blank" rel="noopener">${T.k8s}</a></div>`;
    return this.resNode(c, {
      open: true, warn, html: k8s,
      lines: [['version', `${x.version ?? ''} · ${x.platformVersion ?? ''}`], ['status', x.status ?? ''], [T.eks.endpoint, `${x.endpoint ?? ''}`],
        ['access', `public ${!!vc.endpointPublicAccess}${vc.endpointPublicAccess ? ` (${(vc.publicAccessCidrs ?? []).join(', ')})` : ''} · private ${!!vc.endpointPrivateAccess}`],
        ['auth', x.accessConfig?.authenticationMode ?? ''], ['vpc', `${vc.vpcId ?? ''} · ${(vc.subnetIds ?? []).length} subnets`], ['network', `${x.kubernetesNetworkConfig?.serviceIpv4Cidr ?? ''} ${x.kubernetesNetworkConfig?.ipFamily ?? ''}`.trim()],
        ['logging', (x.logging?.clusterLogging ?? []).filter((l: any) => l.enabled).flatMap((l: any) => l.types).join(', ') || 'off'], ['secrets encryption', (x.encryptionConfig ?? []).length ? 'KMS' : 'off'],
        [T.eks.oidc, issuer ? `${issuer}${oidc ? ' ✔' : ''}` : '-'], ['upgrade policy', x.upgradePolicy?.supportType ?? '']],
      kids: [
        { kind: T.eks.insights, title: String(insights.length), kids: insights, open: insights.some((i) => i.state && i.state !== 'ok') },
        { kind: T.eks.addons, title: String(addons.length), kids: addons, open: true },
        { kind: T.eks.nodegroups, title: String(ngN.length), kids: ngN, open: true },
        ...(fargate.length ? [{ kind: T.eks.fargate, title: String(fargate.length), kids: fargate }] : []),
        ...(access.length ? [{ kind: T.eks.access, title: String(access.length), kids: access }] : []),
        ...(sgs.length ? [{ kind: T.sgs, title: String(sgs.length), kids: sgs.map((g) => this.sgNode(g)) }] : []),
        ...(oidc ? [this.resNode(oidc)] : []),
      ],
    });
  }
}
