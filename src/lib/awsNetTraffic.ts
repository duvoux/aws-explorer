// /aws network view, the traffic: what crosses each transit gateway attachment, NAT gateway and firewall endpoint,
// per minute, from CloudWatch. Unlike the map, this is billed ($0.01 per 1,000 metrics asked for): it runs only on
// request, asks only for the metrics that exist (ListMetrics), and no more than MAX_METRICS per reading. A reading
// brings the last WINDOW minutes: CloudWatch bills the metric, not the points.

import { post, type AwsError, type Bridge, type CallResult } from './aws';
import { priceOf } from './awsCost';
import type { Net, NetError, Scope } from './awsNetModel';

export const MAX_METRICS = 500; // also what one GetMetricData call takes
export const WINDOW = 30;
/** The newest minute asked for ended at least this long ago: the last one is often still being counted */
const LAG = 60_000;
const DISCOVER_TTL = 900;

export type Kind = 'up' | 'down' | 'drop' | 'ports';
/** One metric: node = "a:attachment", "n:NAT gateway" or "f:firewall ARN|zone" */
export interface Series { node: string; kind: Kind; scope: Scope; metric: { Namespace: string; MetricName: string; Dimensions: { Name: string; Value: string }[] } }
/** up: from the VPC (or NAT gateway, or into the firewall); bits per second. drop and ports: count in the minute */
export interface Flow { up: number | null; down: number | null; drop: number; ports: number; hist: number[]; dropHist: number[] }
export interface Traffic { minute: number; flows: Map<string, Flow>; metrics: number; billed: number; errors: NetError[] }

type M = Series['metric'];
const dim = (m: M, name: string) => m.Dimensions.find((d) => d.Name === name)?.Value ?? '';
const only = (m: M, names: string[]) => m.Dimensions.every((d) => names.includes(d.Name));

const ASK: [string, string[]][] = [
  ['AWS/TransitGateway', ['BytesIn', 'BytesOut', 'PacketDropCountBlackhole', 'PacketDropCountNoRoute']],
  ['AWS/NATGateway', ['BytesOutToDestination', 'BytesInFromDestination', 'ErrorPortAllocation']],
  ['AWS/NetworkFirewall', ['ReceivedBytes', 'DroppedPackets', 'RejectedPackets', 'InvalidDroppedPackets', 'OtherDroppedPackets']],
];
const KIND: Record<string, Kind> = {
  BytesIn: 'up', BytesOut: 'down', PacketDropCountBlackhole: 'drop', PacketDropCountNoRoute: 'drop',
  BytesOutToDestination: 'up', BytesInFromDestination: 'down', ErrorPortAllocation: 'ports',
  ReceivedBytes: 'up', DroppedPackets: 'drop', RejectedPackets: 'drop', InvalidDroppedPackets: 'drop', OtherDroppedPackets: 'drop',
};
/** The engine that sees every byte once: a classic firewall runs the stateless engine first, then the stateful one */
const ENGINES = ['System', 'Stateless', 'Firewall', 'Stateful', 'IPS', ''];

/** Dollars per hour, reading n metrics every `period` seconds */
export const hourly = (n: number, period: number) => (n * priceOf('cloudwatch', 'GetMetricData').usd * 3600) / period;
/** At most this many metrics for this network: shown before anything is asked */
export function guess(n: Net): number {
  const eps = [...n.fws.values()].reduce((s, f) => s + f.endpoints.length, 0);
  return Math.min(MAX_METRICS, n.atts.size * 4 + n.nats.size * 3 + eps * 3);
}

/** Which of the listed metrics are worth asking for. Pure: the same metric seen from two accounts (the transit
 *  gateway's owner and the attachment's) is kept once; per zone copies of a total are left out. */
export function pick(n: Net, listed: { scope: Scope; metrics: M[] }[]): Series[] {
  const out = new Map<string, Series>();
  const rank = (m: M) => [m.Dimensions.some((d) => d.Name === 'AvailabilityZone') ? 1 : 0, -m.Dimensions.length] as const;
  for (const { scope, metrics } of listed) {
    // A regional NAT gateway only has figures per zone (added up); the others have the total
    const natTotals = new Set(metrics.filter((m) => m.Namespace === 'AWS/NATGateway' && !dim(m, 'AvailabilityZone')).map((m) => dim(m, 'NatGatewayId')));
    for (const m of [...metrics].sort((a, b) => rank(a)[0] - rank(b)[0] || rank(a)[1] - rank(b)[1])) {
      const kind = KIND[m.MetricName];
      if (!kind) continue;
      let node = '', k = '';
      if (m.Namespace === 'AWS/TransitGateway') {
        const a = dim(m, 'TransitGatewayAttachment');
        if (!n.atts.has(a) || !only(m, ['TransitGateway', 'TransitGatewayAttachment'])) continue;
        node = k = `a:${a}`;
      } else if (m.Namespace === 'AWS/NATGateway') {
        const g = dim(m, 'NatGatewayId'), az = dim(m, 'AvailabilityZone');
        if (!n.nats.has(g) || !only(m, ['NatGatewayId', 'AvailabilityZone']) || (az && natTotals.has(g))) continue;
        node = `n:${g}`; k = `${node}|${az}`;
      } else if (m.Namespace === 'AWS/NetworkFirewall') {
        const name = dim(m, 'FirewallName'), az = dim(m, 'AvailabilityZone'), engine = dim(m, 'Engine');
        if (!az || !only(m, ['FirewallName', 'AvailabilityZone', 'Engine'])) continue;
        const same = [...n.fws.values()].filter((f) => f.name === name && f.arn.split(':')[3] === scope.region);
        const f = same.find((x) => x.arn.split(':')[4] === scope.account) ?? (same.length === 1 ? same[0] : undefined);
        if (!f) continue;
        node = `f:${f.arn}|${az}`;
        // A packet is dropped by one engine: drops add up. Bytes received do not: one engine only
        if (kind === 'up') {
          k = node;
          const old = out.get(`${k}|${m.MetricName}`);
          if (old && ENGINES.indexOf(dim(old.metric, 'Engine')) <= ENGINES.indexOf(engine)) continue;
          out.set(`${k}|${m.MetricName}`, { node, kind, scope, metric: m });
          continue;
        }
        k = `${node}|${engine}`;
      } else continue;
      k += `|${m.MetricName}`;
      if (!out.has(k)) out.set(k, { node, kind, scope, metric: m });
    }
  }
  // Over the limit, the volumes come before the drops
  const order: Record<Kind, number> = { up: 0, down: 1, drop: 2, ports: 3 };
  return [...out.values()].sort((a, b) => order[a.kind] - order[b.kind]);
}

const note = (src: string, s: Scope, e: unknown): NetError => {
  const err = e as AwsError;
  return { src, where: [s.key || s.account, s.region].filter(Boolean).join(' · '), code: err.code || String(err.status ?? ''), message: err.message };
};

/** The metrics that exist for this network. One billed ListMetrics request per name ($0.01 per 1,000), kept by the bridge */
export async function discover(b: Bridge, n: Net, scopes: Scope[], signal?: AbortSignal): Promise<{ series: Series[]; left: number; asked: number; errors: NetError[] }> {
  const errors: NetError[] = [];
  // Only the regions where there is something to measure: each name asked for is a billed request
  const vr = (id: string) => n.vpcs.get(id)?.region ?? '';
  const where: Record<string, Set<string>> = {
    'AWS/TransitGateway': new Set([...n.atts.values()].flatMap((x) => [n.tgws.get(x.tgw)?.region ?? '', vr(x.resource)])),
    'AWS/NATGateway': new Set([...n.nats.values()].map((x) => vr(x.vpc))),
    'AWS/NetworkFirewall': new Set([...n.fws.values()].map((x) => x.arn.split(':')[3])),
  };
  const jobs = scopes.flatMap((scope) => ASK.filter(([ns]) => where[ns].has(scope.region)).flatMap(([Namespace, names]) => names.map((MetricName) => ({ scope, Namespace, MetricName }))));
  const listed: { scope: Scope; metrics: M[] }[] = [];
  let i = 0, asked = 0;
  await Promise.all(Array.from({ length: Math.min(4, jobs.length) }, async () => {
    while (i < jobs.length) {
      const { scope, Namespace, MetricName } = jobs[i++];
      try {
        const r = await post<CallResult>(b, '/call', { service: 'cloudwatch', op: 'ListMetrics', region: scope.region, params: { Namespace, MetricName }, account: scope.key || undefined, maxItems: 5000, cache: DISCOVER_TTL }, signal);
        if (r.cached === undefined) asked++;
        listed.push({ scope, metrics: ((r.result as any)?.Metrics ?? []).map((m: any) => ({ Namespace: m.Namespace, MetricName: m.MetricName, Dimensions: m.Dimensions ?? [] })) });
      } catch (e) {
        if (signal?.aborted) throw e;
        if (!errors.some((x) => x.where === note('', scope, e).where)) errors.push(note('cloudwatch:ListMetrics', scope, e));
      }
    }
  }));
  // Same choice whatever the order of the answers
  listed.sort((x, y) => scopes.indexOf(x.scope) - scopes.indexOf(y.scope) || (x.metrics[0]?.MetricName ?? '').localeCompare(y.metrics[0]?.MetricName ?? ''));
  const all = pick(n, merge(listed));
  return { series: all.slice(0, MAX_METRICS), left: Math.max(0, all.length - MAX_METRICS), asked, errors };
}
/** One list per scope: pick() compares the metrics of an account with each other */
function merge(l: { scope: Scope; metrics: M[] }[]) {
  const by = new Map<Scope, M[]>();
  for (const x of l) by.set(x.scope, [...(by.get(x.scope) ?? []), ...x.metrics]);
  return [...by].map(([scope, metrics]) => ({ scope, metrics }));
}

/** The minutes a reading covers, aligned: two tabs reading in the same minute ask the same thing, answered once by the bridge */
export function span(now: number): { start: number; end: number } {
  const end = Math.floor((now - LAG) / 60_000) * 60_000;
  return { start: end - WINDOW * 60_000, end };
}

/** Points of every metric → what crosses each node. Pure. */
export function combine(series: Series[], points: Map<number, number>[], end: number): { minute: number; flows: Map<string, Flow> } {
  // The minute shown: the newest one most volumes have (CloudWatch delivers some later than others)
  const vols = series.map((s, i) => ({ s, p: points[i] })).filter((x) => (x.s.kind === 'up' || x.s.kind === 'down') && x.p.size);
  const minutes = Array.from({ length: WINDOW }, (_, i) => end - (i + 1) * 60_000);
  const minute = minutes.find((t) => vols.filter((x) => x.p.has(t)).length * 2 > vols.length) ?? 0;
  const flows = new Map<string, Flow>();
  if (!minute) return { minute, flows };
  const asc = minutes.filter((t) => t <= minute).reverse();
  series.forEach((s, i) => {
    let f = flows.get(s.node);
    if (!f) flows.set(s.node, (f = { up: null, down: null, drop: 0, ports: 0, hist: asc.map(() => 0), dropHist: asc.map(() => 0) }));
    const p = points[i], rate = (v: number) => (v * 8) / 60;
    if (s.kind === 'drop' || s.kind === 'ports') {
      // Firewalls only publish these when there are some: no point = none
      f[s.kind] += p.get(minute) ?? 0;
      if (s.kind === 'drop') asc.forEach((t, j) => { f!.dropHist[j] += p.get(t) ?? 0; });
      return;
    }
    if (!p.size) return;
    // A late point: the previous one, if recent
    const v = p.get(minute) ?? p.get(minute - 60_000) ?? 0;
    f[s.kind] = (f[s.kind] ?? 0) + rate(v);
    asc.forEach((t, j) => { f!.hist[j] += rate(p.get(t) ?? 0); });
  });
  return { minute, flows };
}

export async function readTraffic(b: Bridge, series: Series[], o: { ttl: number; signal?: AbortSignal; now?: number }): Promise<Traffic> {
  const { start, end } = span(o.now ?? Date.now());
  const points = series.map(() => new Map<number, number>());
  const errors: NetError[] = [];
  let billed = 0;
  const by = new Map<Scope, number[]>();
  series.forEach((s, i) => (by.get(s.scope) ?? by.set(s.scope, []).get(s.scope)!).push(i));
  await Promise.all([...by].map(async ([scope, idx]) => {
    const params = {
      StartTime: new Date(start).toISOString(), EndTime: new Date(end).toISOString(), ScanBy: 'TimestampDescending',
      MetricDataQueries: idx.map((i) => ({ Id: `m${i}`, MetricStat: { Metric: series[i].metric, Period: 60, Stat: 'Sum' } })),
    };
    try {
      const r = await post<CallResult>(b, '/call', { service: 'cloudwatch', op: 'GetMetricData', region: scope.region, params, account: scope.key || undefined, maxItems: 5000, cache: o.ttl }, o.signal);
      if (r.cached === undefined) billed += idx.length;
      // The same metric may come back in several parts
      for (const x of (r.result as any)?.MetricDataResults ?? []) {
        const p = points[Number(String(x.Id).slice(1))];
        (x.Timestamps ?? []).forEach((t: string | number, j: number) => p?.set(typeof t === 'number' ? t * 1000 : Date.parse(t), Number(x.Values?.[j] ?? 0)));
      }
    } catch (e) {
      if (o.signal?.aborted) throw e;
      errors.push(note('cloudwatch:GetMetricData', scope, e));
    }
  }));
  return { ...combine(series, points, end), metrics: series.length, billed, errors };
}

/** 1234567 → "1.23 Mb/s" */
export function bps(v: number, lang: string): string {
  const u = ['b/s', 'kb/s', 'Mb/s', 'Gb/s', 'Tb/s'];
  let i = 0;
  while (v >= 999.5 && i < u.length - 1) { v /= 1000; i++; }
  return `${v.toLocaleString(lang, { maximumFractionDigits: v < 10 && i ? 1 : 0 })} ${u[i]}`;
}
