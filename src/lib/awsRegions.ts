// /aws: which regions are used, to know where to look. A light scan per enabled region: the Resource Groups
// Tagging API (every tagged resource, all services) and a dozen free List/Describe calls (EC2 instances, VPCs other
// than the default one, Lambda, ECS, EKS, RDS, DynamoDB, CloudFormation, load balancers, API Gateway, SNS). Default
// network plumbing (default VPC, its subnets, security groups, ACLs, route tables, DHCP options, internet gateway)
// does not count as use. Nothing billed is called by the scan; the month's cost per region (Cost Explorer,
// $0.01 a call) only on request. Kept per account in the browser (localStorage) until rescanned.
// Several accounts (--all-profiles, --assume-role): one column per account.
// A region where the first calls are refused (an SCP or IAM policy denying it, aws:RequestedRegion) is "blocked by a
// policy": the scan stops there after two calls, shows it apart, and the region selector leaves it out.

import { escapeHtml as esc, post } from './aws';
import type { Ctx } from './awsWrite';

type Lang = 'fr' | 'en' | 'es';
export interface RegionUse { region: string; count: number; more: boolean; services: Record<string, number>; errors: number; cost?: number; blocked?: string }
export interface RegionScan { at: number; account: string; regions: RegionUse[]; costAt?: number; currency?: string }

const L = {
  fr: {
    title: 'Régions utilisées', none: 'aucune ressource trouvée', scanning: (d: number, n: number) => `balayage des régions… ${d}/${n}`, rescan: '↻ rebalayer',
    cost: '€ coût du mois par région', costConfirm: 'confirmer : Cost Explorer, 0,01 $', costErr: 'coût indisponible', showAll: 'afficher les régions vides dans le sélecteur',
    empty: (n: number) => `${n} vide${n > 1 ? 's' : ''}`, region: 'région', res: 'ressources', svcs: 'services', month: 'coût du mois', def: 'région par défaut', at: 'balayé',
    how: 'Balayage gratuit : API de tags (toute ressource taguée) et quelques List/Describe (EC2, VPC hors défaut, Lambda, ECS, EKS, RDS, DynamoDB, CloudFormation, load balancers, API Gateway, SNS). Le VPC par défaut et ses ressources ne comptent pas. Une ressource non taguée d’un autre service peut manquer : « toutes les régions activées » reste proposé.',
    errs: (n: number) => `${n} appel${n > 1 ? 's' : ''} refusé${n > 1 ? 's' : ''}`, pick: 'choisir cette région', acct: 'compte', blocked: 'bloquée par une politique', blockedN: (n: number) => `${n} bloquée${n > 1 ? 's' : ''} par une politique`, blockedHow: 'Les appels y sont refusés (SCP ou politique IAM qui restreint les régions) : le balayage s’arrête après deux appels et le sélecteur ne la propose pas.',
  },
  en: {
    title: 'Regions in use', none: 'no resource found', scanning: (d: number, n: number) => `scanning regions… ${d}/${n}`, rescan: '↻ rescan',
    cost: '$ month’s cost per region', costConfirm: 'confirm: Cost Explorer, $0.01', costErr: 'cost unavailable', showAll: 'show empty regions in the selector',
    empty: (n: number) => `${n} empty`, region: 'region', res: 'resources', svcs: 'services', month: 'month’s cost', def: 'default region', at: 'scanned',
    how: 'Free scan: the tagging API (any tagged resource) and a few List/Describe calls (EC2, non-default VPCs, Lambda, ECS, EKS, RDS, DynamoDB, CloudFormation, load balancers, API Gateway, SNS). The default VPC and its resources do not count. An untagged resource of another service may be missed: "all enabled regions" stays available.',
    errs: (n: number) => `${n} call${n > 1 ? 's' : ''} denied`, pick: 'pick this region', acct: 'account', blocked: 'blocked by a policy', blockedN: (n: number) => `${n} blocked by a policy`, blockedHow: 'Calls there are refused (an SCP or IAM policy restricting regions): the scan stops after two calls and the selector leaves it out.',
  },
  es: {
    title: 'Regiones en uso', none: 'ningún recurso encontrado', scanning: (d: number, n: number) => `recorriendo regiones… ${d}/${n}`, rescan: '↻ volver a recorrer',
    cost: '€ coste del mes por región', costConfirm: 'confirmar: Cost Explorer, 0,01 $', costErr: 'coste no disponible', showAll: 'mostrar las regiones vacías en el selector',
    empty: (n: number) => `${n} vacía${n > 1 ? 's' : ''}`, region: 'región', res: 'recursos', svcs: 'servicios', month: 'coste del mes', def: 'región por defecto', at: 'recorrido',
    how: 'Recorrido gratuito: API de etiquetas (todo recurso etiquetado) y algunos List/Describe (EC2, VPC no predeterminadas, Lambda, ECS, EKS, RDS, DynamoDB, CloudFormation, balanceadores, API Gateway, SNS). La VPC predeterminada y sus recursos no cuentan. Puede faltar un recurso sin etiquetas de otro servicio: «todas las regiones activadas» sigue disponible.',
    errs: (n: number) => `${n} llamada${n > 1 ? 's' : ''} denegada${n > 1 ? 's' : ''}`, pick: 'elegir esta región', acct: 'cuenta', blocked: 'bloqueada por una política', blockedN: (n: number) => `${n} bloqueada${n > 1 ? 's' : ''} por una política`, blockedHow: 'Allí se rechazan las llamadas (SCP o política IAM que restringe las regiones): el recorrido se detiene tras dos llamadas y el selector no la propone.',
  },
};

/** Free probes: service (as in ARNs), call, how many items the answer holds */
const CAP = 50;
const PROBES: { svc: string; service: string; op: string; params?: Record<string, unknown>; n: (r: any) => number }[] = [
  { svc: 'ec2', service: 'ec2', op: 'DescribeInstances', params: { Filters: [{ Name: 'instance-state-name', Values: ['pending', 'running', 'stopping', 'stopped'] }] }, n: (r) => (r.Reservations ?? []).reduce((a: number, x: any) => a + (x.Instances ?? []).length, 0) },
  { svc: 'ec2', service: 'ec2', op: 'DescribeVpcs', params: { Filters: [{ Name: 'is-default', Values: ['false'] }] }, n: (r) => (r.Vpcs ?? []).length },
  { svc: 'lambda', service: 'lambda', op: 'ListFunctions', n: (r) => (r.Functions ?? []).length },
  { svc: 'ecs', service: 'ecs', op: 'ListClusters', n: (r) => (r.clusterArns ?? []).length },
  { svc: 'eks', service: 'eks', op: 'ListClusters', n: (r) => (r.clusters ?? []).length },
  { svc: 'rds', service: 'rds', op: 'DescribeDBInstances', n: (r) => (r.DBInstances ?? []).length },
  { svc: 'dynamodb', service: 'dynamodb', op: 'ListTables', n: (r) => (r.TableNames ?? []).length },
  { svc: 'cloudformation', service: 'cloudformation', op: 'ListStacks', params: { StackStatusFilter: ['CREATE_COMPLETE', 'UPDATE_COMPLETE', 'UPDATE_ROLLBACK_COMPLETE', 'ROLLBACK_COMPLETE', 'CREATE_FAILED', 'UPDATE_ROLLBACK_FAILED', 'DELETE_FAILED', 'IMPORT_COMPLETE'] }, n: (r) => (r.StackSummaries ?? []).length },
  { svc: 'elasticloadbalancing', service: 'elbv2', op: 'DescribeLoadBalancers', n: (r) => (r.LoadBalancers ?? []).length },
  { svc: 'apigateway', service: 'apigatewayv2', op: 'GetApis', n: (r) => (r.Items ?? []).length },
  { svc: 'apigateway', service: 'apigateway', op: 'GetRestApis', n: (r) => (r.items ?? []).length },
  { svc: 'sns', service: 'sns', op: 'ListTopics', n: (r) => (r.Topics ?? []).length },
];
/** Default network plumbing, not "use" (a non-default VPC is counted by its own probe) */
const PLUMBING = /^arn:aws[^:]*:ec2:[^:]*:[^:]*:(vpc|subnet|security-group|security-group-rule|network-acl|route-table|dhcp-options|internet-gateway)\//;

async function pool<T>(items: T[], n: number, fn: (x: T) => Promise<void>) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) await fn(items[i++]); }));
}

export class RegionsPanel {
  private T;
  private scans = new Map<string, RegionScan>();
  private busy = new Set<string>();
  private costArmed = false;

  /** acct: the bridge account keys to show (one, or all of them); def: the default region; pick: select a region */
  constructor(private el: HTMLElement, private ctx: Ctx, private o: {
    accounts: () => { key: string; label: string; account: string }[]; regions: () => string[]; def: () => string;
    pick: (region: string) => void; changed: () => void;
  }) {
    this.T = L[ctx.lang as Lang];
    el.addEventListener('click', (e) => this.click(e as MouseEvent));
    el.addEventListener('change', (e) => { if ((e.target as HTMLElement).dataset.i === 'all') { localStorage.setItem('aws.regions.showAll', (e.target as HTMLInputElement).checked ? '1' : ''); this.o.changed(); } });
  }

  get showAll() { return localStorage.getItem('aws.regions.showAll') === '1'; }

  private key = (a: { key: string; account: string }) => `aws.regions.v1:${a.account || a.key}`;

  /** The regions with at least one resource, in any shown account (null: no scan yet) */
  used(): string[] | null {
    const l = this.o.accounts().map((a) => this.scan(a)).filter((s): s is RegionScan => !!s);
    if (!l.length) return null;
    // a region with a cost but nothing found holds resources the scan does not see: it counts as used
    return [...new Set(l.flatMap((s) => s.regions.filter((r) => r.count > 0 || (r.cost ?? 0) > 0.005).map((r) => r.region)))];
  }

  /** Regions refused by a policy in every shown account that was scanned (left out of the selector) */
  blocked(): string[] {
    const l = this.o.accounts().map((a) => this.scan(a)).filter((s): s is RegionScan => !!s);
    if (!l.length) return [];
    const b = l.map((s) => new Set(s.regions.filter((r) => r.blocked).map((r) => r.region)));
    return [...b[0]].filter((r) => b.every((x) => x.has(r)));
  }

  private scan(a: { key: string; account: string }): RegionScan | null {
    let s = this.scans.get(a.key);
    if (!s) {
      try { const j = JSON.parse(localStorage.getItem(this.key(a)) ?? 'null'); if (j?.regions) { s = j; this.scans.set(a.key, j); } } catch { /* none */ }
    }
    return s ?? null;
  }

  /** Scans the accounts not scanned yet (force: all of them again) */
  async ensure(force = false) {
    const todo = this.o.accounts().filter((a) => force || !this.scan(a));
    for (const a of todo) await this.run(a);
    this.render();
  }

  private async run(a: { key: string; label: string; account: string }) {
    if (this.busy.has(a.key)) return;
    this.busy.add(a.key);
    this.render();
    const regions = this.o.regions();
    const out = new Map<string, RegionUse>(regions.map((r) => [r, { region: r, count: 0, more: false, services: {}, errors: 0 }]));
    const probe = new Map<string, Record<string, number>>(regions.map((r) => [r, {}]));
    const tagged = new Map<string, Record<string, number>>(regions.map((r) => [r, {}]));
    let done = 0;
    const total = regions.length * (PROBES.length + 1);
    const call = (service: string, op: string, region: string, params: Record<string, unknown> = {}) =>
      post<any>(this.ctx.bridge()!, '/call', { service, op, region, params, maxItems: CAP, account: a.key }).then((x) => ({ result: x.result, truncated: !!x.truncated }));
    const denied = (e: unknown) => {
      const x = e as { code?: string; message?: string };
      return /AccessDenied|UnauthorizedOperation|UnauthorizedAccess|not authorized|explicit deny/i.test(`${x?.code ?? ''} ${x?.message ?? ''}`) ? String(x?.message ?? x?.code ?? '') : '';
    };
    const tick = (n = 1) => { done += n; if (done % 8 < n) this.progress(a.label, done, total); };
    const job = async (r: string, p: (typeof PROBES)[number] | null) => {
      const u = out.get(r)!;
      if (p) {
        const x = await call(p.service, p.op, r, p.params);
        const n = p.n(x.result ?? {});
        if (n) { const m = probe.get(r)!; m[p.svc] = (m[p.svc] ?? 0) + n; }
        if (x.truncated) u.more = true;
      } else {
        const x = await call('resourcegroupstaggingapi', 'GetResources', r, { ResourcesPerPage: 100 });
        for (const t of x.result?.ResourceTagMappingList ?? []) {
          const arn = String(t.ResourceARN ?? '');
          if (PLUMBING.test(arn)) continue;
          const sv = arn.split(':')[2] ?? '?';
          const m = tagged.get(r)!; m[sv] = (m[sv] ?? 0) + 1;
        }
        if (x.truncated) u.more = true;
      }
    };
    // region by region: two gate calls first; both refused = the region is blocked by a policy, no more calls there
    await pool(regions, 4, async (r) => {
      const u = out.get(r)!;
      const gate = await Promise.all([job(r, PROBES[0]).then(() => ''), job(r, null).then(() => '')].map((x) => x.catch((e) => denied(e) || (u.errors++, ''))));
      tick(2);
      if (gate.every(Boolean)) { u.blocked = gate[0]; u.errors = 0; tick(PROBES.length - 1); return; }
      gate.forEach((g) => { if (g) u.errors++; });
      await pool(PROBES.slice(1), 4, async (p) => { try { await job(r, p); } catch { u.errors++; } tick(); });
    });
    for (const u of out.values()) {
      const p = probe.get(u.region)!, t = tagged.get(u.region)!;
      for (const s of new Set([...Object.keys(p), ...Object.keys(t)])) u.services[s] = Math.max(p[s] ?? 0, t[s] ?? 0);
      u.count = Object.values(u.services).reduce((x, y) => x + y, 0);
    }
    const prev = this.scan(a);
    const s: RegionScan = { at: Date.now(), account: a.account, regions: [...out.values()] };
    if (prev?.costAt) { s.costAt = prev.costAt; s.currency = prev.currency; for (const u of s.regions) u.cost = prev.regions.find((x) => x.region === u.region)?.cost; }
    this.scans.set(a.key, s);
    localStorage.setItem(this.key(a), JSON.stringify(s));
    this.busy.delete(a.key);
    this.o.changed();
  }

  private progress(label: string, d: number, n: number) {
    const p = this.el.querySelector('[data-i="sum"]');
    if (p) p.textContent = `🌍 ${label} · ${this.T.scanning(d, n)}`;
  }

  /** Month to date cost per region (Cost Explorer: billed $0.01, asked for) */
  private async costs() {
    for (const a of this.o.accounts()) {
      const s = this.scan(a);
      if (!s) continue;
      const now = new Date();
      const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)).toISOString().slice(0, 10);
      const end = new Date(Date.now() + 864e5).toISOString().slice(0, 10);
      try {
        const r = await post<any>(this.ctx.bridge()!, '/call', { service: 'ce', op: 'GetCostAndUsage', region: 'us-east-1', account: a.key,
          params: { TimePeriod: { Start: start, End: end }, Granularity: 'MONTHLY', Metrics: ['UnblendedCost'], GroupBy: [{ Type: 'DIMENSION', Key: 'REGION' }] } });
        const by = new Map<string, number>();
        let cur = 'USD';
        for (const t of r.result?.ResultsByTime ?? []) for (const g of t.Groups ?? []) {
          const m = g.Metrics?.UnblendedCost;
          by.set(g.Keys?.[0] ?? '', (by.get(g.Keys?.[0] ?? '') ?? 0) + Number(m?.Amount ?? 0));
          cur = m?.Unit ?? cur;
        }
        for (const u of s.regions) u.cost = by.get(u.region) ?? 0;
        const glob = by.get('global') ?? by.get('NoRegion') ?? 0;
        if (glob && !s.regions.some((u) => u.region === 'global')) s.regions.push({ region: 'global', count: 0, more: false, services: {}, errors: 0, cost: glob });
        s.costAt = Date.now(); s.currency = cur;
        localStorage.setItem(this.key(a), JSON.stringify(s));
      } catch (e) {
        this.ctx.msg(`${this.T.costErr}: ${(e as Error).message}`);
      }
    }
    this.render();
  }

  private click(e: MouseEvent) {
    const t = e.target as HTMLElement;
    const r = (t.closest('[data-region]') as HTMLElement | null)?.dataset.region;
    if (r && r !== 'global') { e.preventDefault(); this.o.pick(r); return; }
    const i = (t.closest('button[data-i]') as HTMLElement | null)?.dataset.i;
    if (i === 'rescan') this.ensure(true);
    if (i === 'cost') {
      if (!this.costArmed) { this.costArmed = true; (t.closest('button') as HTMLElement).textContent = this.T.costConfirm; return; }
      this.costArmed = false;
      this.costs();
    }
  }

  render() {
    const T = this.T;
    const accts = this.o.accounts();
    const scans = accts.map((a) => ({ a, s: this.scan(a) }));
    const def = this.o.def();
    const cur = this.ctx.region();
    const all = new Set<string>(this.o.regions());
    for (const { s } of scans) for (const u of s?.regions ?? []) all.add(u.region);
    const blocked = new Set(this.blocked());
    const total = (r: string) => scans.reduce((n, { s }) => n + (s?.regions.find((u) => u.region === r)?.count ?? 0), 0);
    const order = [...all].sort((a, b) => (a === def ? -1 : b === def ? 1 : total(b) - total(a) || a.localeCompare(b)));
    const used = order.filter((r) => total(r) > 0 || scans.some(({ s }) => (s?.regions.find((u) => u.region === r)?.cost ?? 0) > 0.005));
    const empty = order.filter((r) => !used.includes(r) && !blocked.has(r));
    const bl = order.filter((r) => blocked.has(r) && !used.includes(r));
    const anyScan = scans.some(({ s }) => s);
    const scanning = accts.some((a) => this.busy.has(a.key));
    const fmtN = (u?: RegionUse) => (u ? `${u.count}${u.more ? '+' : ''}` : '–');
    const money = (s: RegionScan | null, u?: RegionUse) => (s?.costAt && u?.cost !== undefined ? new Intl.NumberFormat(this.ctx.lang, { style: 'currency', currency: s.currency || 'USD', maximumFractionDigits: 2 }).format(u.cost) : '');
    const summary = !anyScan ? (scanning ? T.scanning(0, 1) : T.title)
      : `${used.length ? used.map((r) => `${r} (${total(r)})`).slice(0, 6).join(' · ') + (used.length > 6 ? ' …' : '') : T.none}${empty.length || !bl.length ? ` · ${T.empty(empty.length)}` : ''}${bl.length ? ` · ${T.blockedN(bl.length)}` : ''}`;
    const multi = accts.length > 1;
    const row = (r: string, dim: boolean) => {
      const cells = scans.map(({ s }) => {
        const u = s?.regions.find((x) => x.region === r);
        if (u?.blocked) return multi ? `<td class="pr-3 text-right text-terminal-dim" title="${esc(u.blocked)}">⛔</td>`
          : `<td class="pr-3 text-right text-terminal-dim">⛔</td><td class="pr-3 text-terminal-dim" title="${esc(u.blocked)}">${T.blocked}</td>${s?.costAt ? '<td></td>' : ''}`;
        const svcs = u ? Object.entries(u.services).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${k} ${n}`).join(' · ') : '';
        const c = money(s, u);
        return multi ? `<td class="pr-3 text-right" title="${esc(svcs)}">${fmtN(u)}${c ? ` <span class="text-terminal-dim">${esc(c)}</span>` : ''}${u?.errors ? ' <span class="text-terminal-yellow">⚠</span>' : ''}</td>`
          : `<td class="pr-3 text-right">${fmtN(u)}</td><td class="pr-3 text-terminal-dim">${esc(svcs)}${u?.errors ? ` <span class="text-terminal-yellow">⚠ ${T.errs(u.errors)}</span>` : ''}</td>${s?.costAt ? `<td class="pr-3 text-right">${esc(c)}</td>` : ''}`;
      }).join('');
      if (blocked.has(r)) return `<tr class="opacity-50" title="${esc(T.blockedHow)}"><td class="pr-3 whitespace-nowrap">${esc(r)}</td>${cells}</tr>`;
      return `<tr data-region="${esc(r)}" class="${r === 'global' ? '' : 'cursor-pointer hover:bg-terminal-green/10'} ${dim ? 'opacity-50' : ''} ${r === cur ? 'text-terminal-cyan' : ''}" title="${r === 'global' ? '' : T.pick}"><td class="pr-3 whitespace-nowrap">${esc(r)}${r === def ? ` <span class="text-terminal-dim">· ${T.def}</span>` : ''}</td>${cells}</tr>`;
    };
    const head = multi ? `<tr class="text-terminal-dim text-left"><th class="pr-3">${T.region}</th>${accts.map((a) => `<th class="pr-3 text-right">${esc(a.label)}</th>`).join('')}</tr>`
      : `<tr class="text-terminal-dim text-left"><th class="pr-3">${T.region}</th><th class="pr-3 text-right">${T.res}</th><th class="pr-3">${T.svcs}</th>${scans[0]?.s?.costAt ? `<th class="pr-3 text-right">${T.month}</th>` : ''}</tr>`;
    const at = scans.map(({ s }) => s?.at ?? 0).filter(Boolean);
    const open = (this.el.querySelector('details') as HTMLDetailsElement | null)?.open ?? false;
    this.el.innerHTML = `<details ${open ? 'open' : ''}><summary class="cursor-pointer text-xs"><span data-i="sum" class="text-terminal-dim">🌍 ${esc(summary)}</span></summary>
      <div class="text-xs mt-1 space-y-1">
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" data-i="rescan" class="border border-terminal-green/40 text-terminal-green rounded px-2 hover:bg-terminal-green/10" ${scanning ? 'disabled' : ''}>${T.rescan}</button>
          <button type="button" data-i="cost" class="border border-terminal-yellow/50 text-terminal-yellow rounded px-2 hover:bg-terminal-yellow/10">${T.cost}</button>
          <label class="flex items-center gap-1 text-terminal-dim"><input type="checkbox" data-i="all" ${this.showAll ? 'checked' : ''} /> ${T.showAll}</label>
          ${at.length ? `<span class="text-terminal-dim">${T.at} ${new Date(Math.min(...at)).toLocaleString(this.ctx.lang)}</span>` : ''}
        </div>
        <p class="text-terminal-dim max-w-4xl">${T.how}</p>
        ${anyScan ? `<div class="overflow-auto max-h-[40vh]"><table class="text-xs">${head}${used.map((r) => row(r, false)).join('')}${empty.map((r) => row(r, true)).join('')}${bl.map((r) => row(r, true)).join('')}</table></div>` : ''}
      </div></details>`;
  }
}
