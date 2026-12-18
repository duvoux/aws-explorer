// /aws billing: what the account costs and who spends it. Month to date, last month, end of month forecast, the
// daily trend over two months, then the biggest spenders ranked by service, region, account (Organizations) and
// usage type, by cost allocation tag on request, and by resource (14 days, when resource-level data is enabled
// in Cost Explorer). Budgets and Free Tier usage (free APIs) are read when the view opens; Cost Explorer bills
// $0.01 per call, so it is only called on a button, after confirmation, and its answers are kept per account in
// the browser with their time. Rows lead to the inventory (service, region, account, resource; right click: the
// usual menu). A refused call names the permission that is missing.

import { escapeHtml as esc, post, AwsError, type Res } from './aws';
import type { Ctx } from './awsWrite';

type Lang = 'fr' | 'en' | 'es';
interface Grp { key: string; cur: number; prev: number }
interface Data {
  at: number; unit: string; mtd: number; prevMonth: number; prevSameDays: number; forecast?: number; forecastErr?: string;
  days: { d: string; v: number }[]; services: Grp[]; regions: Grp[]; accounts: Grp[]; usage: Grp[]; errors: string[];
}
interface Extra { tags?: { key: string; at: number; rows: Grp[] }; res?: { svc: string; at: number; rows: { id: string; v: number }[]; err?: string }; anomalies?: { at: number; rows: any[] } }

const L = {
  fr: {
    title: 'Facturation', intro: 'Ce que coûte le compte et qui dépense. Cost Explorer facture 0,01 $ par appel : rien n’est lu sans votre clic, et les réponses restent dans votre navigateur (par compte) jusqu’à la prochaine lecture. Budgets et Free Tier sont gratuits et lus à l’ouverture.',
    load: (n: number) => `€ lire les coûts (${n} appels Cost Explorer ≈ ${(n * 0.01).toFixed(2).replace('.', ',')} $)`, confirm: (n: number) => `confirmer : ${n} appels facturés ≈ ${(n * 0.01).toFixed(2).replace('.', ',')} $`,
    reading: 'lecture…', at: 'lu le', billed: (n: number) => `${n} appel${n > 1 ? 's' : ''} facturé${n > 1 ? 's' : ''} dans cette session (≈ ${(n * 0.01).toFixed(2).replace('.', ',')} $)`,
    mtd: 'mois en cours', prev: 'mois précédent', forecast: 'prévision fin de mois', samePeriod: (v: string) => `même période le mois dernier : ${v}`, trend: 'Coût par jour (deux mois)',
    top: 'Plus gros consommateurs', service: 'service', region: 'région', account: 'compte', usage: 'type d’usage', tag: 'tag', resource: 'ressource', amount: 'mois en cours', share: 'part', delta: 'vs mois précédent (au prorata)', resShort: '▸ ressources', days14: '14 derniers jours', read1: 'lire (0,01 $)',
    byRes: 'par ressource (14 j, 0,01 $)', byTag: 'par tag (2 appels, 0,02 $)', tagKey: 'clé de tag', anomalies: 'anomalies (0,01 $)', none: 'rien', noTags: 'aucun tag de répartition des coûts activé (Billing → Cost allocation tags)',
    resOff: 'Les données par ressource ne sont pas activées : Cost Explorer → Préférences → « Granularité horaire et au niveau ressource » (option payante côté AWS, données des 14 derniers jours).',
    budgets: 'Budgets', noBudget: 'aucun budget', limit: 'limite', actual: 'réel', forecasted: 'prévu', freeTier: 'Free Tier (offre gratuite)', noFree: 'rien d’utilisé dans l’offre gratuite (ou compte hors offre)',
    used: 'utilisé', of: 'sur', missing: (p: string) => `droit manquant : ${p}`, err: 'erreur', open: 'ouvrir dans l’inventaire', pick: 'choisir cette région', useAcct: 'travailler avec ce compte',
    over: (n: string) => `dépassé (${n})`, near: 'proche de la limite', impact: 'impact', since: 'depuis', root: 'cause probable',
    multi: 'Plusieurs comptes : la vue lit le compte actif ; depuis le compte de gestion d’une Organization, la répartition par compte couvre toute l’Organization.',
  },
  en: {
    title: 'Billing', intro: 'What the account costs and who spends it. Cost Explorer bills $0.01 per call: nothing is read without your click, and the answers stay in your browser (per account) until the next read. Budgets and Free Tier are free and read when the view opens.',
    load: (n: number) => `€ read costs (${n} Cost Explorer calls ≈ $${(n * 0.01).toFixed(2)})`, confirm: (n: number) => `confirm: ${n} billed calls ≈ $${(n * 0.01).toFixed(2)}`,
    reading: 'reading…', at: 'read on', billed: (n: number) => `${n} billed call${n > 1 ? 's' : ''} in this session (≈ $${(n * 0.01).toFixed(2)})`,
    mtd: 'month to date', prev: 'last month', forecast: 'end of month forecast', samePeriod: (v: string) => `same period last month: ${v}`, trend: 'Cost per day (two months)',
    top: 'Biggest spenders', service: 'service', region: 'region', account: 'account', usage: 'usage type', tag: 'tag', resource: 'resource', amount: 'month to date', share: 'share', delta: 'vs last month (prorated)', resShort: '▸ resources', days14: 'last 14 days', read1: 'read ($0.01)',
    byRes: 'by resource (14 d, $0.01)', byTag: 'by tag (2 calls, $0.02)', tagKey: 'tag key', anomalies: 'anomalies ($0.01)', none: 'none', noTags: 'no cost allocation tag activated (Billing → Cost allocation tags)',
    resOff: 'Resource-level data is not enabled: Cost Explorer → Preferences → "Hourly and resource level granularity" (a paid AWS option, last 14 days of data).',
    budgets: 'Budgets', noBudget: 'no budget', limit: 'limit', actual: 'actual', forecasted: 'forecast', freeTier: 'Free Tier', noFree: 'nothing used in the Free Tier (or account outside it)',
    used: 'used', of: 'of', missing: (p: string) => `missing permission: ${p}`, err: 'error', open: 'open in the inventory', pick: 'pick this region', useAcct: 'work with this account',
    over: (n: string) => `exceeded (${n})`, near: 'near the limit', impact: 'impact', since: 'since', root: 'likely cause',
    multi: 'Several accounts: the view reads the active account; from an Organization’s management account, the split by account covers the whole Organization.',
  },
  es: {
    title: 'Facturación', intro: 'Lo que cuesta la cuenta y quién gasta. Cost Explorer factura 0,01 $ por llamada: nada se lee sin su clic, y las respuestas quedan en su navegador (por cuenta) hasta la próxima lectura. Budgets y Free Tier son gratuitos y se leen al abrir.',
    load: (n: number) => `€ leer los costes (${n} llamadas a Cost Explorer ≈ ${(n * 0.01).toFixed(2).replace('.', ',')} $)`, confirm: (n: number) => `confirmar: ${n} llamadas facturadas ≈ ${(n * 0.01).toFixed(2).replace('.', ',')} $`,
    reading: 'leyendo…', at: 'leído el', billed: (n: number) => `${n} llamada${n > 1 ? 's' : ''} facturada${n > 1 ? 's' : ''} en esta sesión (≈ ${(n * 0.01).toFixed(2).replace('.', ',')} $)`,
    mtd: 'mes en curso', prev: 'mes anterior', forecast: 'previsión a fin de mes', samePeriod: (v: string) => `mismo periodo el mes pasado: ${v}`, trend: 'Coste por día (dos meses)',
    top: 'Mayores consumidores', service: 'servicio', region: 'región', account: 'cuenta', usage: 'tipo de uso', tag: 'etiqueta', resource: 'recurso', amount: 'mes en curso', share: 'parte', delta: 'vs mes anterior (prorrateado)', resShort: '▸ recursos', days14: 'últimos 14 días', read1: 'leer (0,01 $)',
    byRes: 'por recurso (14 d, 0,01 $)', byTag: 'por etiqueta (2 llamadas, 0,02 $)', tagKey: 'clave de etiqueta', anomalies: 'anomalías (0,01 $)', none: 'nada', noTags: 'ninguna etiqueta de asignación de costes activada (Billing → Cost allocation tags)',
    resOff: 'Los datos por recurso no están activados: Cost Explorer → Preferencias → «Granularidad horaria y por recurso» (opción de pago en AWS, datos de los últimos 14 días).',
    budgets: 'Presupuestos', noBudget: 'ningún presupuesto', limit: 'límite', actual: 'real', forecasted: 'previsto', freeTier: 'Free Tier (capa gratuita)', noFree: 'nada usado en la capa gratuita (o cuenta fuera de ella)',
    used: 'usado', of: 'de', missing: (p: string) => `permiso que falta: ${p}`, err: 'error', open: 'abrir en el inventario', pick: 'elegir esta región', useAcct: 'trabajar con esta cuenta',
    over: (n: string) => `superado (${n})`, near: 'cerca del límite', impact: 'impacto', since: 'desde', root: 'causa probable',
    multi: 'Varias cuentas: la vista lee la cuenta activa; desde la cuenta de administración de una Organization, el reparto por cuenta cubre toda la Organization.',
  },
};

/** Cost Explorer service names → the inventory's service (filter service=…) */
const SVC: [RegExp, string][] = [
  [/Elastic Compute Cloud|^EC2 - Other|Virtual Private Cloud|Elastic Block Store/i, 'ec2'], [/Simple Storage Service/i, 's3'], [/^AWS Lambda/i, 'lambda'],
  [/Relational Database/i, 'rds'], [/DynamoDB/i, 'dynamodb'], [/CloudFront/i, 'cloudfront'], [/Route 53/i, 'route53'], [/CloudWatch/i, 'cloudwatch'],
  [/Kubernetes/i, 'eks'], [/Elastic Container Service/i, 'ecs'], [/Container Registry/i, 'ecr'], [/Elastic Load Balancing/i, 'elbv2'], [/Simple Notification/i, 'sns'],
  [/Simple Queue/i, 'sqs'], [/Key Management/i, 'kms'], [/Secrets Manager/i, 'secretsmanager'], [/API Gateway/i, 'apigateway'], [/WAF/i, 'wafv2'],
  [/Simple Email/i, 'ses'], [/Athena/i, 'athena'], [/Glue/i, 'glue'], [/Cognito/i, 'cognito-idp'], [/Step Functions/i, 'stepfunctions'],
  [/Elastic File System/i, 'efs'], [/ElastiCache/i, 'elasticache'], [/AWS Config/i, 'config'], [/CloudTrail/i, 'cloudtrail'], [/Systems Manager/i, 'ssm'],
  [/EventBridge|CloudWatch Events/i, 'events'], [/CloudFormation/i, 'cloudformation'], [/App Runner/i, 'apprunner'], [/OpenSearch|Elasticsearch/i, 'opensearch'],
];
export const svcOf = (ceName: string) => SVC.find(([re]) => re.test(ceName))?.[1] ?? '';
/** Cost Explorer dimensions → the IAM action that reads them (a refused call names it) */
const PERM: Record<string, string> = { GetCostAndUsage: 'ce:GetCostAndUsage', GetCostForecast: 'ce:GetCostForecast', GetCostAndUsageWithResources: 'ce:GetCostAndUsageWithResources', GetTags: 'ce:GetTags', GetAnomalies: 'ce:GetAnomalies', DescribeBudgets: 'budgets:ViewBudget', GetFreeTierUsage: 'freetier:GetFreeTierUsage' };

const iso = (d: Date) => d.toISOString().slice(0, 10);
const btn = 'border border-terminal-green/40 text-terminal-green rounded px-2 hover:bg-terminal-green/10';
const bill = 'border border-terminal-yellow/60 text-terminal-yellow rounded px-2 hover:bg-terminal-yellow/10';

export class BillingView {
  private T;
  private data: Data | null = null;
  private extra: Extra = {};
  private budgets: any[] | null = null;
  private free: any[] | null = null;
  private freeErr = '';
  private budgetErr = '';
  private armed = '';
  private busy = '';
  private billed = 0;
  private acct = '';

  constructor(private el: HTMLElement, private ctx: Ctx, private o: {
    menu: (r: Res, x: number, y: number) => void; filter: (q: string) => void; pickRegion: (r: string) => void;
    useAccount?: (accountId: string) => boolean; resById: (id: string) => Res | undefined; multi: () => boolean;
  }) {
    this.T = L[ctx.lang as Lang];
    el.addEventListener('click', (e) => this.click(e as MouseEvent));
    el.addEventListener('contextmenu', (e) => {
      const k = ((e.target as HTMLElement).closest('[data-res]') as HTMLElement | null)?.dataset.res;
      const r = k ? this.o.resById(k) : undefined;
      if (r) { e.preventDefault(); this.o.menu(r, (e as MouseEvent).clientX, (e as MouseEvent).clientY); }
    });
    el.addEventListener('change', (e) => { const t = e.target as HTMLSelectElement; if (t.dataset.i === 'tagkey' && t.value) this.tagCosts(t.value); });
  }

  private key = () => `aws.billing.v1:${this.ctx.info()?.account ?? ''}`;

  /** The view opens: cached costs of this account, budgets and Free Tier (free) */
  open() {
    const a = `${this.ctx.bridge()?.base ?? ''}|${this.ctx.info()?.account ?? ''}`;
    if (a !== this.acct) {
      this.acct = a;
      this.data = null; this.extra = {}; this.budgets = null; this.free = null;
      try { const j = JSON.parse(localStorage.getItem(this.key()) ?? 'null'); if (j?.data) { this.data = j.data; this.extra = j.extra ?? {}; } } catch { /* none */ }
    }
    this.render();
    if (this.budgets === null && this.ctx.bridge() && this.ctx.info()) this.readFree();
  }

  private save() { localStorage.setItem(this.key(), JSON.stringify({ data: this.data, extra: this.extra })); }

  private async call(service: string, op: string, params: Record<string, unknown>, region = 'us-east-1') {
    const r = await post<any>(this.ctx.bridge()!, '/call', { service, op, region, params, maxItems: 5000 });
    if (service === 'ce') this.billed++;
    return r.result ?? {};
  }
  private why(op: string, e: unknown) {
    const x = e as AwsError;
    if (/AccessDenied|UnauthorizedOperation|not authorized/i.test(`${x.code} ${x.message}`)) return this.T.missing(PERM[op] ?? op);
    return `${x.code || this.T.err}: ${String(x.message ?? e).slice(0, 200)}`;
  }

  private async readFree() {
    const id = this.ctx.info()?.account ?? '';
    this.budgets = []; this.free = [];
    await Promise.all([
      this.call('budgets', 'DescribeBudgets', { AccountId: id }).then((r) => { this.budgets = r.Budgets ?? []; this.budgetErr = ''; }).catch((e) => { this.budgetErr = this.why('DescribeBudgets', e); }),
      this.call('freetier', 'GetFreeTierUsage', {}).then((r) => { this.free = r.freeTierUsages ?? []; this.freeErr = ''; }).catch((e) => { this.freeErr = this.why('GetFreeTierUsage', e); }),
    ]);
    this.render();
  }

  // ── Cost Explorer (billed) ──
  private async load() {
    this.busy = 'load'; this.render();
    const now = new Date();
    const y = now.getUTCFullYear(), m = now.getUTCMonth();
    const first = new Date(Date.UTC(y, m, 1)), prevFirst = new Date(Date.UTC(y, m - 1, 1)), next = new Date(Date.UTC(y, m + 1, 1));
    const tomorrow = new Date(Date.UTC(y, m, now.getUTCDate() + 1));
    const errors: string[] = [];
    const daily = { TimePeriod: { Start: iso(prevFirst), End: iso(tomorrow) }, Granularity: 'DAILY', Metrics: ['UnblendedCost'] };
    const month = (key: string) => ({ TimePeriod: { Start: iso(prevFirst), End: iso(tomorrow) }, Granularity: 'MONTHLY', Metrics: ['UnblendedCost'], GroupBy: [{ Type: 'DIMENSION', Key: key }] });
    const grp = (r: any): Grp[] => {
      const by = new Map<string, Grp>();
      const cutoff = iso(first);
      for (const t of r?.ResultsByTime ?? []) for (const g of t.Groups ?? []) {
        const k = g.Keys?.[0] ?? '?';
        const v = Number(g.Metrics?.UnblendedCost?.Amount ?? 0);
        const x = by.get(k) ?? by.set(k, { key: k, cur: 0, prev: 0 }).get(k)!;
        if (t.TimePeriod.Start >= cutoff) x.cur += v; else x.prev += v;
      }
      return [...by.values()].filter((x) => Math.abs(x.cur) > 0.0005 || Math.abs(x.prev) > 0.0005).sort((a, b) => b.cur - a.cur || b.prev - a.prev);
    };
    const safe = <T>(op: string, p: Promise<T>) => p.catch((e) => { errors.push(this.why(op, e)); return null; });
    const [d, svc, reg, acc, use, fc] = await Promise.all([
      safe('GetCostAndUsage', this.call('ce', 'GetCostAndUsage', daily)),
      safe('GetCostAndUsage', this.call('ce', 'GetCostAndUsage', month('SERVICE'))),
      safe('GetCostAndUsage', this.call('ce', 'GetCostAndUsage', month('REGION'))),
      safe('GetCostAndUsage', this.call('ce', 'GetCostAndUsage', month('LINKED_ACCOUNT'))),
      safe('GetCostAndUsage', this.call('ce', 'GetCostAndUsage', month('USAGE_TYPE'))),
      iso(tomorrow) < iso(next) ? this.call('ce', 'GetCostForecast', { TimePeriod: { Start: iso(tomorrow), End: iso(next) }, Metric: 'UNBLENDED_COST', Granularity: 'MONTHLY' }).catch((e) => ({ err: this.why('GetCostForecast', e) })) : Promise.resolve(null),
    ]);
    const days = (d?.ResultsByTime ?? []).map((t: any) => ({ d: t.TimePeriod.Start, v: Number(t.Total?.UnblendedCost?.Amount ?? 0) }));
    const unit = d?.ResultsByTime?.[0]?.Total?.UnblendedCost?.Unit ?? 'USD';
    const cut = iso(first);
    const mtd = days.filter((x: any) => x.d >= cut).reduce((a: number, x: any) => a + x.v, 0);
    const prevMonth = days.filter((x: any) => x.d < cut).reduce((a: number, x: any) => a + x.v, 0);
    const today = now.getUTCDate();
    const prevSameDays = days.filter((x: any) => x.d < cut && Number(x.d.slice(8, 10)) < today).reduce((a: number, x: any) => a + x.v, 0);
    const f = fc as any;
    this.data = {
      at: Date.now(), unit, mtd, prevMonth, prevSameDays, days,
      forecast: f && !f.err && f.Total ? mtd + Number(f.Total.Amount ?? 0) : undefined, forecastErr: f?.err,
      services: grp(svc), regions: grp(reg), accounts: grp(acc), usage: grp(use), errors: [...new Set(errors)],
    };
    this.busy = '';
    this.save();
    this.render();
    this.ctx.reloadInfo?.();
  }

  private async resCosts(service: string) {
    this.busy = `res:${service}`; this.render();
    const end = new Date(), start = new Date(Date.now() - 13 * 864e5);
    try {
      const r = await this.call('ce', 'GetCostAndUsageWithResources', { TimePeriod: { Start: iso(start), End: iso(new Date(end.getTime() + 864e5)) }, Granularity: 'DAILY', Metrics: ['UnblendedCost'],
        Filter: { Dimensions: { Key: 'SERVICE', Values: [service] } }, GroupBy: [{ Type: 'DIMENSION', Key: 'RESOURCE_ID' }] });
      const by = new Map<string, number>();
      for (const t of r.ResultsByTime ?? []) for (const g of t.Groups ?? []) by.set(g.Keys?.[0] ?? '?', (by.get(g.Keys?.[0] ?? '?') ?? 0) + Number(g.Metrics?.UnblendedCost?.Amount ?? 0));
      this.extra.res = { svc: service, at: Date.now(), rows: [...by].map(([id, v]) => ({ id, v })).filter((x) => Math.abs(x.v) > 0.0005).sort((a, b) => b.v - a.v) };
    } catch (e) {
      const x = e as AwsError;
      this.extra.res = { svc: service, at: Date.now(), rows: [], err: /opt.?in|not enabled|resource.level|granularity|DataUnavailable/i.test(String(x.message)) ? `${this.T.resOff} (${x.code}: ${String(x.message).slice(0, 160)})` : this.why('GetCostAndUsageWithResources', e) };
    }
    this.busy = '';
    this.save();
    this.render();
    this.ctx.reloadInfo?.();
  }

  private async tagKeys() {
    this.busy = 'tags'; this.render();
    const now = new Date();
    try {
      const r = await this.call('ce', 'GetTags', { TimePeriod: { Start: iso(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1))), End: iso(new Date(Date.now() + 864e5)) } });
      this.tagList = r.Tags ?? [];
    } catch (e) { this.tagList = []; this.ctx.msg(this.why('GetTags', e)); }
    this.busy = '';
    this.render();
  }
  private tagList: string[] | null = null;

  private async tagCosts(key: string) {
    this.busy = 'tag'; this.render();
    const now = new Date();
    const first = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
    try {
      const r = await this.call('ce', 'GetCostAndUsage', { TimePeriod: { Start: iso(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1))), End: iso(new Date(Date.now() + 864e5)) }, Granularity: 'MONTHLY', Metrics: ['UnblendedCost'], GroupBy: [{ Type: 'TAG', Key: key }] });
      const by = new Map<string, Grp>();
      for (const t of r.ResultsByTime ?? []) for (const g of t.Groups ?? []) {
        const k = String(g.Keys?.[0] ?? '').replace(/^[^$]*\$/, '') || `(${this.T.none})`;
        const x = by.get(k) ?? by.set(k, { key: k, cur: 0, prev: 0 }).get(k)!;
        const v = Number(g.Metrics?.UnblendedCost?.Amount ?? 0);
        if (t.TimePeriod.Start >= iso(first)) x.cur += v; else x.prev += v;
      }
      this.extra.tags = { key, at: Date.now(), rows: [...by.values()].sort((a, b) => b.cur - a.cur) };
      this.save();
    } catch (e) { this.ctx.msg(this.why('GetCostAndUsage', e)); }
    this.busy = '';
    this.render();
    this.ctx.reloadInfo?.();
  }

  private async anomalies() {
    this.busy = 'anom'; this.render();
    try {
      const r = await this.call('ce', 'GetAnomalies', { DateInterval: { StartDate: iso(new Date(Date.now() - 60 * 864e5)), EndDate: iso(new Date()) }, MaxResults: 50 });
      this.extra.anomalies = { at: Date.now(), rows: r.Anomalies ?? [] };
      this.save();
    } catch (e) { this.ctx.msg(this.why('GetAnomalies', e)); }
    this.busy = '';
    this.render();
  }

  // ── Interaction ──
  private click(e: MouseEvent) {
    const t = e.target as HTMLElement;
    const b = t.closest('button[data-i]') as HTMLButtonElement | null;
    const i = b?.dataset.i;
    if (i) {
      e.preventDefault();
      // billed buttons: a first click arms, the second runs
      if (b!.dataset.billed && this.armed !== i + (b!.dataset.arg ?? '')) { this.armed = i + (b!.dataset.arg ?? ''); this.render(); return; }
      this.armed = '';
      if (i === 'load') this.load();
      if (i === 'res') this.resCosts(b!.dataset.arg!);
      if (i === 'tags') this.tagKeys();
      if (i === 'anom') this.anomalies();
      if (i === 'free') this.readFree();
      return;
    }
    const row = t.closest('[data-go]') as HTMLElement | null;
    if (!row) return;
    const [kind, ...v] = row.dataset.go!.split(':');
    const val = v.join(':');
    if (kind === 'svc' && val) this.o.filter(`service=${val}`);
    if (kind === 'reg' && val && val !== 'global' && val !== 'NoRegion') this.o.pickRegion(val);
    if (kind === 'acct' && val) this.o.useAccount?.(val);
    if (kind === 'tag' && val) this.o.filter(`tag:${val}`);
    if (kind === 'res') { const r = this.o.resById(val); if (r) this.ctx.openRes(r.key); else this.o.filter(val.split(/[:/]/).pop() ?? val); }
  }

  // ── Rendering ──
  private money(v: number, unit = this.data?.unit ?? 'USD') {
    return new Intl.NumberFormat(this.ctx.lang, { style: 'currency', currency: unit, maximumFractionDigits: v < 10 ? 2 : 0 }).format(v);
  }

  /** share of last month the month to date stands for (days elapsed / days of last month), to compare like with like */
  private ratio() {
    const n = new Date(this.data?.at ?? Date.now());
    const prevDays = new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), 0)).getUTCDate();
    return (n.getUTCDate() - 1 + (n.getUTCHours() * 60 + n.getUTCMinutes()) / 1440) / prevDays;
  }

  private table(title: string, rows: Grp[], go: (k: string) => string, extra?: (g: Grp) => string, limit = 15, amount = this.T.amount) {
    const T = this.T;
    if (!rows.length) return '';
    const tot = rows.reduce((a, x) => a + Math.max(0, x.cur), 0) || 1;
    const max = Math.max(...rows.map((x) => x.cur), 0.0001);
    return `<div class="min-w-0 max-w-4xl"><b class="text-terminal-yellow">${esc(title)}</b>
      <table class="w-full text-xs mt-1"><tr class="text-terminal-dim text-left"><th></th><th class="text-right pr-2">${esc(amount)}</th><th class="text-right pr-2">${T.share}</th><th class="text-right pr-2">${T.delta}</th><th></th></tr>
      ${rows.slice(0, limit).map((g) => {
        const pp = g.prev * this.ratio();
        const d = pp > 0.005 ? (g.cur - pp) / pp : NaN;
        const link = go(g.key);
        return `<tr class="${link ? 'cursor-pointer hover:bg-terminal-green/10' : ''}" ${link ? `data-go="${esc(link)}"` : ''} ${link.startsWith('res:') ? `data-res="${esc(link.slice(4))}"` : ''}>
          <td class="pr-2 max-w-[22rem]"><div class="truncate text-terminal-white" title="${esc(g.key)}">${esc(g.key)}</div><div class="h-0.5 rounded" style="background:var(--t-yellow);opacity:.6;width:${Math.max(1, (g.cur / max) * 100).toFixed(1)}%"></div></td>
          <td class="text-right pr-2 whitespace-nowrap">${this.money(g.cur)}</td><td class="text-right pr-2 text-terminal-dim">${((Math.max(0, g.cur) / tot) * 100).toFixed(0)} %</td>
          <td class="text-right pr-2 whitespace-nowrap ${d > 0.2 ? 'text-terminal-red' : d < -0.2 ? 'text-terminal-green' : 'text-terminal-dim'}" title="${esc(this.T.prev)} : ${this.money(g.prev)}">${Number.isNaN(d) ? '' : `${Math.round(d * 100) > 0 ? '+' : ''}${Math.round(d * 100) || 0} %`}</td>
          <td class="whitespace-nowrap">${extra ? extra(g) : ''}</td></tr>`;
      }).join('')}${rows.length > limit ? `<tr><td class="text-terminal-dim">… ${rows.length - limit}</td></tr>` : ''}</table></div>`;
  }

  private chart(days: { d: string; v: number }[], cut: string) {
    if (!days.length) return '';
    const W = 720, H = 120, n = days.length, bw = W / n, max = Math.max(...days.map((x) => x.v), 0.01);
    const bars = days.map((x, i) => {
      const h = (x.v / max) * (H - 14);
      return `<rect x="${(i * bw + 1).toFixed(1)}" y="${(H - h).toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${h.toFixed(1)}" fill="${x.d >= cut ? 'var(--t-yellow)' : 'var(--t-dim)'}" opacity="${x.d >= cut ? 0.9 : 0.5}"><title>${x.d} · ${this.money(x.v)}</title></rect>`;
    }).join('');
    return `<svg viewBox="0 0 ${W} ${H}" class="w-full max-w-4xl h-32" preserveAspectRatio="none" role="img" aria-label="${esc(this.T.trend)}">${bars}<text x="2" y="10" font-size="10" fill="var(--t-dim)">${this.money(max)}</text></svg>`;
  }

  render() {
    const T = this.T, D = this.data, X = this.extra;
    const num = (v: number) => new Intl.NumberFormat(this.ctx.lang, { maximumFractionDigits: 2 }).format(Number(v));
    const armed = (i: string, arg = '') => this.armed === i + arg;
    const billBtn = (i: string, label: string, n: number, arg = '') => `<button type="button" data-i="${i}" data-billed="1" ${arg ? `data-arg="${esc(arg)}"` : ''} class="${bill}" ${this.busy ? 'disabled' : ''}>${armed(i, arg) ? `⚠ ${T.confirm(n)}` : label}</button>`;
    const cut = (() => { const n = new Date(); return iso(new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), 1))); })();
    const card = (label: string, v?: number, sub = '') => `<div class="border border-terminal-green/30 rounded px-3 py-2 min-w-[11rem]"><div class="text-terminal-dim">${esc(label)}</div><div class="text-terminal-white text-lg font-bold">${v === undefined ? '–' : this.money(v)}</div>${sub ? `<div class="text-terminal-dim">${esc(sub)}</div>` : ''}</div>`;
    const budgets = this.budgets === null ? `<p class="text-terminal-dim">${T.reading}</p>` : this.budgetErr ? `<p class="text-terminal-yellow">⚠ ${esc(this.budgetErr)}</p>` : !this.budgets.length ? `<p class="text-terminal-dim">${T.noBudget}</p>`
      : `<table class="text-xs"><tr class="text-terminal-dim text-left"><th class="pr-3"></th><th class="pr-3 text-right">${T.limit}</th><th class="pr-3 text-right">${T.actual}</th><th class="pr-3 text-right">${T.forecasted}</th><th></th></tr>${this.budgets.map((b) => {
        const lim = Number(b.BudgetLimit?.Amount ?? 0), act = Number(b.CalculatedSpend?.ActualSpend?.Amount ?? 0), fc = Number(b.CalculatedSpend?.ForecastedSpend?.Amount ?? 0), u = b.BudgetLimit?.Unit ?? 'USD';
        const pct = lim ? act / lim : 0;
        return `<tr><td class="pr-3 text-terminal-white">${esc(b.BudgetName)} <span class="text-terminal-dim">${esc(b.TimeUnit ?? '')} · ${esc(b.BudgetType ?? '')}</span></td><td class="pr-3 text-right">${u === 'USD' || u === 'EUR' ? this.money(lim, u) : `${lim} ${esc(u)}`}</td>
          <td class="pr-3 text-right ${pct > 1 ? 'text-terminal-red' : pct > 0.8 ? 'text-terminal-yellow' : ''}">${u === 'USD' || u === 'EUR' ? this.money(act, u) : act}</td><td class="pr-3 text-right ${lim && fc > lim ? 'text-terminal-yellow' : ''}">${fc ? (u === 'USD' || u === 'EUR' ? this.money(fc, u) : fc) : ''}</td>
          <td>${pct > 1 ? `<span class="text-terminal-red">⚠ ${T.over(`${(pct * 100).toFixed(0)} %`)}</span>` : pct > 0.8 ? `<span class="text-terminal-yellow">⚠ ${T.near}</span>` : ''}</td></tr>`;
      }).join('')}</table>`;
    const free = this.free === null ? `<p class="text-terminal-dim">${T.reading}</p>` : this.freeErr ? `<p class="text-terminal-yellow">⚠ ${esc(this.freeErr)}</p>` : !this.free.length ? `<p class="text-terminal-dim">${T.noFree}</p>`
      : `<table class="text-xs">${[...this.free].sort((a, b) => (b.actualUsageAmount / (b.limit || 1)) - (a.actualUsageAmount / (a.limit || 1))).slice(0, 15).map((f) => {
        const p = f.limit ? f.actualUsageAmount / f.limit : 0, pf = f.limit ? (f.forecastedUsageAmount ?? 0) / f.limit : 0;
        return `<tr><td class="pr-3 text-terminal-white">${esc(f.service ?? '')} <span class="text-terminal-dim">${esc(f.description ?? f.usageType ?? '')}</span></td><td class="pr-3 text-right whitespace-nowrap ${p >= 1 ? 'text-terminal-red' : p >= 0.8 || pf >= 1 ? 'text-terminal-yellow' : ''}">${(p * 100).toFixed(0)} %</td><td class="text-terminal-dim whitespace-nowrap">${esc(`${num(f.actualUsageAmount ?? 0)} ${T.of} ${num(f.limit ?? 0)} ${f.unit ?? ''}`)}${pf >= 1 ? ` · ${T.forecasted} ${(pf * 100).toFixed(0)} %` : ''}</td></tr>`;
      }).join('')}</table>`;
    const svcExtra = (g: Grp) => g.key === 'Tax' ? '' : billBtn('res', T.resShort, 1, g.key).replace('<button ', `<button title="${esc(T.byRes)}" `);
    const res = X.res ? `<div class="mt-2"><b class="text-terminal-yellow">${esc(T.resource)} · ${esc(X.res.svc)}</b> <span class="text-terminal-dim">${T.at} ${new Date(X.res.at).toLocaleString(this.ctx.lang)}</span>
      ${X.res.err ? `<p class="text-terminal-yellow">⚠ ${esc(X.res.err)}</p>` : this.table('', X.res.rows.map((r) => ({ key: r.id, cur: r.v, prev: 0 })), (k) => `res:${k}`, undefined, 30, T.days14)}</div>` : '';
    const tags = `<div class="flex flex-wrap items-center gap-2 mt-2">${this.tagList === null ? billBtn('tags', T.byTag, 1) : this.tagList.length
      ? `<label class="text-terminal-dim">${T.tagKey} <select data-i="tagkey" class="bg-transparent border border-terminal-green/40 rounded px-1 text-terminal-white"><option value=""></option>${this.tagList.map((k) => `<option ${X.tags?.key === k ? 'selected' : ''}>${esc(k)}</option>`).join('')}</select></label>`
      : `<span class="text-terminal-dim">${T.noTags}</span>`}</div>${X.tags ? this.table(`${T.tag} ${X.tags.key}`, X.tags.rows, (k) => (k.startsWith('(') ? '' : `tag:${X.tags!.key}=${k}`)) : ''}`;
    const anom = X.anomalies ? (X.anomalies.rows.length ? `<table class="text-xs mt-1">${X.anomalies.rows.map((a) => {
      const rc = a.RootCauses?.[0];
      return `<tr><td class="pr-3 whitespace-nowrap">${esc(String(a.AnomalyStartDate ?? '').slice(0, 10))}</td><td class="pr-3 text-right text-terminal-red">${this.money(Number(a.Impact?.TotalImpact ?? a.Impact?.MaxImpact ?? 0))}</td><td class="text-terminal-dim">${rc ? esc([rc.Service, rc.Region, rc.UsageType, rc.LinkedAccountName ?? rc.LinkedAccount].filter(Boolean).join(' · ')) : ''}</td></tr>`;
    }).join('')}</table>` : `<p class="text-terminal-dim">${T.none}</p>`) : '';
    this.el.innerHTML = `<div class="text-xs space-y-3">
      <div class="flex flex-wrap items-center gap-2"><b class="text-terminal-cyan text-sm">€ ${T.title}</b>
        ${billBtn('load', T.load(6), 6)}
        ${D ? `<span class="text-terminal-dim">${T.at} ${new Date(D.at).toLocaleString(this.ctx.lang)}</span>` : ''}
        ${this.busy ? `<span class="text-terminal-dim">${T.reading}</span>` : ''}
        ${this.billed ? `<span class="text-terminal-yellow">${T.billed(this.billed)}</span>` : ''}</div>
      <p class="text-terminal-dim max-w-4xl">${T.intro}${this.o.multi() ? ' ' + T.multi : ''}</p>
      ${D ? `
        ${D.errors.length ? `<ul>${D.errors.map((x) => `<li class="text-terminal-yellow">⚠ ${esc(x)}</li>`).join('')}</ul>` : ''}
        <div class="flex flex-wrap gap-2">${card(T.mtd, D.mtd, T.samePeriod(this.money(D.prevSameDays)))}${card(T.prev, D.prevMonth)}${card(T.forecast, D.forecast, D.forecastErr ?? '')}</div>
        <div><b class="text-terminal-yellow">${T.trend}</b>${this.chart(D.days, cut)}</div>
        <b class="text-terminal-cyan">${T.top}</b>
        <div class="grid gap-4 xl:grid-cols-2">
          ${this.table(T.service, D.services, (k) => (svcOf(k) ? `svc:${svcOf(k)}` : ''), svcExtra)}
          ${this.table(T.region, D.regions, (k) => `reg:${k}`)}
          ${D.accounts.length > 1 ? this.table(T.account, D.accounts, (k) => `acct:${k}`) : ''}
          ${this.table(T.usage, D.usage, () => '')}
        </div>
        ${res}
        ${tags}
        <div><b class="text-terminal-yellow">${T.anomalies.replace(/ \(.*\)/, '')}</b> ${billBtn('anom', T.read1, 1)}${anom}</div>` : ''}
      <div class="grid gap-4 xl:grid-cols-2">
        <div><b class="text-terminal-yellow">${T.budgets}</b> <button type="button" data-i="free" class="${btn} ml-1">↻</button>${budgets}</div>
        <div><b class="text-terminal-yellow">${T.freeTier}</b>${free}</div>
      </div></div>`;
  }
}
