// /aws network architecture, the part without display: reads the network of one or several accounts (free List /
// Describe / Search calls, answered from the bridge's cache when recent), normalises it, follows a packet from table
// to table (VPC route tables, transit gateway route tables, Network Firewall endpoints, NAT and internet gateways,
// peering), there and back, and points at what looks wrong. Routing only: security groups, network ACLs and the
// firewall's own rules are not evaluated (the reachability view does the first two inside a VPC).

import { post, type AwsError, type Bridge, type CallResult } from './aws';
import { inCidr, isIp } from './awsReach';

export type Target = 'local' | 'igw' | 'eigw' | 'nat' | 'tgw' | 'vpce' | 'pcx' | 'vgw' | 'eni' | 'other';
export interface Route { dst: string; kind: Target; target: string; blackhole: boolean; propagated: boolean }
export interface Rtb { id: string; name: string; vpc: string; main: boolean; subnets: string[]; routes: Route[] }
export type Tier = 'firewall' | 'tgw' | 'public' | 'private' | 'isolated';
export interface Subnet { id: string; name: string; vpc: string; cidr: string; az: string; rtb: string; tier: Tier }
export interface Nat { id: string; name: string; vpc: string; subnet: string; ips: string[]; public: boolean; state: string }
export interface Vpc { id: string; name: string; account: string; region: string; cidrs: string[]; env: string; igw: string; hub: boolean; known: boolean }
export interface Att { id: string; name: string; tgw: string; type: string; resource: string; owner: string; rtb: string; state: string; subnets: string[]; appliance: boolean | null }
export interface TgwRoute { dst: string; blackhole: boolean; propagated: boolean; atts: string[] }
export interface TgwRtb { id: string; name: string; tgw: string; routes: TgwRoute[]; partial: boolean }
export interface Tgw { id: string; name: string; account: string; region: string }
export interface Firewall { arn: string; name: string; vpc: string; endpoints: { id: string; subnet: string; az: string; state: string }[]; policy: string; order: string; defaults: string[] }
export interface Peering { id: string; a: string; b: string; active: boolean }
export interface NetError { src: string; where: string; code: string; message: string }
export interface Net {
  at: number; calls: number; cached: number; oldest: number; errors: NetError[];
  vpcs: Map<string, Vpc>; subnets: Map<string, Subnet>; rtbs: Map<string, Rtb>; nats: Map<string, Nat>;
  tgws: Map<string, Tgw>; tgwRtbs: Map<string, TgwRtb>; atts: Map<string, Att>; fws: Map<string, Firewall>; pcx: Map<string, Peering>;
}
export interface Scope { key: string; account: string; region: string }

const tags = (x: any): Record<string, string> => Object.fromEntries((x?.Tags ?? []).map((t: any) => [t.Key, t.Value]));
const nameOf = (x: any, id: string) => tags(x).Name || id;
const envOf = (x: any) => { const t = tags(x); for (const [k, v] of Object.entries(t)) if (/^(env|environment|stage|zone)$/i.test(k)) return v; return ''; };
const bits = (cidr: string) => Number(cidr.split('/')[1] ?? 32);

function routeOf(r: any): Route {
  const gw = String(r.GatewayId ?? '');
  const [kind, target]: [Target, string] = r.TransitGatewayId ? ['tgw', r.TransitGatewayId] : r.NatGatewayId ? ['nat', r.NatGatewayId]
    : r.VpcPeeringConnectionId ? ['pcx', r.VpcPeeringConnectionId] : r.EgressOnlyInternetGatewayId ? ['eigw', r.EgressOnlyInternetGatewayId]
      : gw === 'local' ? ['local', 'local'] : gw.startsWith('igw-') ? ['igw', gw] : gw.startsWith('vpce-') ? ['vpce', gw] : gw.startsWith('vgw-') ? ['vgw', gw]
        : r.NetworkInterfaceId ? ['eni', r.NetworkInterfaceId] : ['other', gw || r.CoreNetworkArn || r.LocalGatewayId || r.CarrierGatewayId || '?'];
  return { dst: r.DestinationCidrBlock ?? r.DestinationIpv6CidrBlock ?? r.DestinationPrefixListId ?? '?', kind, target, blackhole: r.State === 'blackhole', propagated: r.Origin === 'EnableVgwRoutePropagation' };
}

/** What AWS answers for one account and region: operation → answer (a list of them for the follow-up calls) */
export interface RawNet { scope: Scope; raw: Record<string, any>; routes: { rtb: string; tgw: string; answer: any }[]; firewalls: { fw: any; policy: any }[] }

/** From the API answers to one network (accounts merged: a transit gateway or a subnet shared with RAM is seen from both sides) */
export function buildNet(parts: RawNet[]): Net {
  const n: Net = { at: Date.now(), calls: 0, cached: 0, oldest: 0, errors: [], vpcs: new Map(), subnets: new Map(), rtbs: new Map(), nats: new Map(), tgws: new Map(), tgwRtbs: new Map(), atts: new Map(), fws: new Map(), pcx: new Map() };
  const mainOf = new Map<string, string>(), rtbOf = new Map<string, string>();
  for (const { scope, raw } of parts) {
    for (const v of raw.DescribeVpcs?.Vpcs ?? []) {
      if (n.vpcs.has(v.VpcId) && v.OwnerId && v.OwnerId !== scope.account) continue; // the owner sees the tags
      n.vpcs.set(v.VpcId, { id: v.VpcId, name: nameOf(v, v.VpcId), account: v.OwnerId ?? scope.account, region: scope.region, env: envOf(v), igw: '', hub: false, known: true,
        cidrs: [...new Set<string>([v.CidrBlock, ...(v.CidrBlockAssociationSet ?? []).filter((c: any) => (c.CidrBlockState?.State ?? 'associated') === 'associated').map((c: any) => c.CidrBlock)].filter(Boolean))] });
    }
    for (const t of raw.DescribeRouteTables?.RouteTables ?? []) {
      const as = (t.Associations ?? []).filter((a: any) => (a.AssociationState?.State ?? 'associated') === 'associated');
      const main = as.some((a: any) => a.Main);
      if (main) mainOf.set(t.VpcId, t.RouteTableId);
      const subs = as.map((a: any) => a.SubnetId).filter(Boolean);
      for (const x of subs) rtbOf.set(x, t.RouteTableId);
      n.rtbs.set(t.RouteTableId, { id: t.RouteTableId, name: nameOf(t, t.RouteTableId), vpc: t.VpcId, main, subnets: subs, routes: (t.Routes ?? []).map(routeOf) });
    }
    for (const g of raw.DescribeNatGateways?.NatGateways ?? []) {
      if (['deleted', 'deleting', 'failed'].includes(g.State)) continue;
      n.nats.set(g.NatGatewayId, { id: g.NatGatewayId, name: nameOf(g, g.NatGatewayId), vpc: g.VpcId, subnet: g.SubnetId, state: g.State, public: g.ConnectivityType !== 'private', ips: (g.NatGatewayAddresses ?? []).map((a: any) => a.PublicIp).filter(Boolean) });
    }
    for (const g of raw.DescribeTransitGateways?.TransitGateways ?? []) n.tgws.set(g.TransitGatewayId, { id: g.TransitGatewayId, name: nameOf(g, n.tgws.get(g.TransitGatewayId)?.name ?? g.TransitGatewayId), account: g.OwnerId ?? scope.account, region: scope.region });
    for (const t of raw.DescribeTransitGatewayRouteTables?.TransitGatewayRouteTables ?? []) if (t.State !== 'deleted') n.tgwRtbs.set(t.TransitGatewayRouteTableId, { id: t.TransitGatewayRouteTableId, name: nameOf(t, t.TransitGatewayRouteTableId), tgw: t.TransitGatewayId, routes: [], partial: true });
    for (const a of raw.DescribeTransitGatewayAttachments?.TransitGatewayAttachments ?? []) {
      if (['deleted', 'deleting', 'failed', 'rejected'].includes(a.State)) continue;
      const o = n.atts.get(a.TransitGatewayAttachmentId);
      n.atts.set(a.TransitGatewayAttachmentId, { id: a.TransitGatewayAttachmentId, name: tags(a).Name || o?.name || a.TransitGatewayAttachmentId, tgw: a.TransitGatewayId, type: a.ResourceType, resource: a.ResourceId ?? '', owner: a.ResourceOwnerId ?? '', state: a.State,
        rtb: a.Association?.TransitGatewayRouteTableId ?? o?.rtb ?? '', subnets: o?.subnets ?? [], appliance: o?.appliance ?? null });
    }
  }
  // Second pass: what completes the first, whatever the order of the accounts
  for (const { raw, routes, firewalls } of parts) {
    for (const s of raw.DescribeSubnets?.Subnets ?? []) if (!n.subnets.has(s.SubnetId) || tags(s).Name) n.subnets.set(s.SubnetId, { id: s.SubnetId, name: nameOf(s, s.SubnetId), vpc: s.VpcId, cidr: s.CidrBlock, az: s.AvailabilityZone, rtb: rtbOf.get(s.SubnetId) ?? mainOf.get(s.VpcId) ?? '', tier: 'isolated' });
    for (const g of raw.DescribeInternetGateways?.InternetGateways ?? []) for (const a of g.Attachments ?? []) { const v = n.vpcs.get(a.VpcId); if (v) v.igw = g.InternetGatewayId; }
    for (const a of raw.DescribeTransitGatewayVpcAttachments?.TransitGatewayVpcAttachments ?? []) {
      const o = n.atts.get(a.TransitGatewayAttachmentId);
      if (!o) continue;
      o.subnets = a.SubnetIds ?? o.subnets;
      o.appliance = a.Options?.ApplianceModeSupport ? a.Options.ApplianceModeSupport === 'enable' : o.appliance;
    }
    for (const p of raw.DescribeVpcPeeringConnections?.VpcPeeringConnections ?? []) if (p.Status?.Code !== 'deleted') n.pcx.set(p.VpcPeeringConnectionId, { id: p.VpcPeeringConnectionId, a: p.RequesterVpcInfo?.VpcId ?? '', b: p.AccepterVpcInfo?.VpcId ?? '', active: p.Status?.Code === 'active' });
    for (const { rtb, tgw, answer } of routes) {
      const t = n.tgwRtbs.get(rtb) ?? { id: rtb, name: rtb, tgw, routes: [], partial: true };
      t.partial = !!answer.AdditionalRoutesAvailable;
      t.routes = (answer.Routes ?? []).filter((r: any) => r.DestinationCidrBlock).map((r: any): TgwRoute => ({ dst: r.DestinationCidrBlock, blackhole: r.State === 'blackhole', propagated: r.Type === 'propagated', atts: (r.TransitGatewayAttachments ?? []).map((a: any) => a.TransitGatewayAttachmentId) }));
      n.tgwRtbs.set(rtb, t);
    }
    for (const { fw, policy } of firewalls) {
      const f = fw.Firewall ?? {}, sync = fw.FirewallStatus?.SyncStates ?? {};
      const endpoints = Object.entries<any>(sync).map(([az, x]) => ({ id: x.Attachment?.EndpointId ?? '', subnet: x.Attachment?.SubnetId ?? '', az, state: x.Attachment?.Status ?? '' })).filter((e) => e.id);
      const p = policy?.FirewallPolicy ?? {};
      n.fws.set(f.FirewallArn, { arn: f.FirewallArn, name: f.FirewallName, vpc: f.VpcId, endpoints, policy: String(f.FirewallPolicyArn ?? '').split('/').pop() ?? '', order: p.StatefulEngineOptions?.RuleOrder ?? '', defaults: p.StatefulDefaultActions ?? [] });
    }
  }
  return finish(n);
}

/** What follows from the rest: the role of each subnet, the VPCs known by their attachment only, the hubs. Also run
 *  on a network changed by a simulated Terraform plan (awsTfNet.ts) */
export function finish(n: Net): Net {
  const attSubnets = new Set([...n.atts.values()].flatMap((a) => a.subnets)), fwSubnets = new Set([...n.fws.values()].flatMap((f) => f.endpoints.map((e) => e.subnet)));
  for (const v of n.vpcs.values()) v.hub = false;
  for (const s of n.subnets.values()) {
    const def = n.rtbs.get(s.rtb)?.routes.find((r) => r.dst === '0.0.0.0/0');
    s.tier = fwSubnets.has(s.id) ? 'firewall' : attSubnets.has(s.id) ? 'tgw' : def?.kind === 'igw' ? 'public' : def || n.rtbs.get(s.rtb)?.routes.some((r) => r.kind === 'tgw' || r.kind === 'pcx') ? 'private' : 'isolated';
  }
  // A VPC attached to the transit gateway from an account the bridge does not read: known by its attachment and its routes only
  for (const a of n.atts.values()) {
    if (a.type !== 'vpc' || !a.resource || n.vpcs.has(a.resource)) continue;
    const cidrs = [...new Set([...n.tgwRtbs.values()].flatMap((t) => t.routes.filter((r) => r.propagated && r.atts.includes(a.id)).map((r) => r.dst)))];
    n.vpcs.set(a.resource, { id: a.resource, name: a.name !== a.id ? a.name : a.resource, account: a.owner, region: n.tgws.get(a.tgw)?.region ?? '', cidrs, env: '', igw: '', hub: false, known: false });
  }
  // Hub: holds a firewall, or gets the default route of a transit gateway table (inspection, egress)
  for (const f of n.fws.values()) { const v = n.vpcs.get(f.vpc); if (v) v.hub = true; }
  for (const t of n.tgwRtbs.values()) for (const r of t.routes) if (r.dst === '0.0.0.0/0' && !r.blackhole) for (const id of r.atts) { const v = n.vpcs.get(n.atts.get(id)?.resource ?? ''); if (v) v.hub = true; }
  return n;
}

const OPS = ['DescribeVpcs', 'DescribeSubnets', 'DescribeRouteTables', 'DescribeNatGateways', 'DescribeInternetGateways', 'DescribeVpcPeeringConnections',
  'DescribeTransitGateways', 'DescribeTransitGatewayAttachments', 'DescribeTransitGatewayVpcAttachments', 'DescribeTransitGatewayRouteTables'];

async function pool<T>(items: T[], n: number, fn: (x: T) => Promise<void>) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) await fn(items[i++]); }));
}

/** Reads the network. ttl: accept answers of the bridge's cache up to this age (seconds); fresh: ask AWS again.
 *  A few calls at once only: the account's API rate is shared with everything else that uses it (Terraform, CI). */
export async function loadNet(b: Bridge, scopes: Scope[], o: { ttl: number; fresh?: boolean; signal?: AbortSignal; onProgress?: (done: number, total: number) => void }): Promise<Net> {
  let calls = 0, cached = 0, oldest = 0, done = 0, total = scopes.length * (OPS.length + 1);
  const errors: NetError[] = [];
  const get = async (s: Scope, service: string, op: string, params: Record<string, unknown> = {}) => {
    try {
      const r = await post<CallResult>(b, '/call', { service, op, region: s.region, params, account: s.key || undefined, maxItems: 5000, cache: o.ttl, fresh: o.fresh || undefined }, o.signal);
      if (r.cached === undefined) calls++; else { cached++; oldest = Math.max(oldest, r.cached); }
      return r.result;
    } catch (e) {
      if (o.signal?.aborted) throw e;
      calls++;
      const err = e as AwsError;
      errors.push({ src: `${service}:${op}`, where: [s.key || s.account, s.region].filter(Boolean).join(' · '), code: err.code || String(err.status ?? ''), message: err.message });
      return null;
    } finally { o.onProgress?.(++done, total); }
  };
  const parts: RawNet[] = scopes.map((scope) => ({ scope, raw: {}, routes: [], firewalls: [] }));
  await pool(parts.flatMap((p) => OPS.map((op) => ({ p, op }))), 6, async ({ p, op }) => { p.raw[op] = (await get(p.scope, 'ec2', op)) ?? {}; });
  const tables = parts.flatMap((p) => (p.raw.DescribeTransitGatewayRouteTables?.TransitGatewayRouteTables ?? []).filter((t: any) => t.State === 'available').map((t: any) => ({ p, t })));
  total += tables.length;
  await pool(tables, 4, async ({ p, t }) => {
    const answer = await get(p.scope, 'ec2', 'SearchTransitGatewayRoutes', { TransitGatewayRouteTableId: t.TransitGatewayRouteTableId, Filters: [{ Name: 'state', Values: ['active', 'blackhole'] }], MaxResults: 1000 });
    if (answer) p.routes.push({ rtb: t.TransitGatewayRouteTableId, tgw: t.TransitGatewayId, answer });
  });
  await pool(parts, 4, async (p) => {
    const list = (await get(p.scope, 'network-firewall', 'ListFirewalls'))?.Firewalls ?? [];
    total += list.length * 2;
    for (const x of list) {
      const fw = await get(p.scope, 'network-firewall', 'DescribeFirewall', { FirewallArn: x.FirewallArn });
      const arn = fw?.Firewall?.FirewallPolicyArn;
      const policy = arn ? await get(p.scope, 'network-firewall', 'DescribeFirewallPolicy', { FirewallPolicyArn: arn }) : null;
      if (fw) p.firewalls.push({ fw, policy });
    }
  });
  const n = buildNet(parts);
  return Object.assign(n, { calls, cached, oldest, errors });
}

// ── Following a packet ──

/** Addresses the internet does not route: a default route takes the packet out, and it goes nowhere */
const PRIVATE = /^(10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;

export type Verdict = 'delivered' | 'internet' | 'outside' | 'blocked' | 'unknown';
/** Why it stops, or what happens at this hop (translated by the view) */
export type Note = '' | 'blackhole' | 'noroute' | 'noaz' | 'nosubnet' | 'notable' | 'hidden' | 'loop' | 'appliance' | 'crossaz' | 'publicip' | 'privateip' | 'peerinactive' | 'eni' | 'vpn' | 'partial';
export interface Hop { kind: 'src' | 'table' | 'tgw' | 'fw' | 'nat' | 'igw' | 'pcx' | 'dst' | 'stop'; id: string; name: string; az?: string; vpc?: string; rule?: string; note?: Note }
export interface Path { hops: Hop[]; verdict: Verdict; why: Note; fws: string[]; nat: string; subnet: string }
/** The zone each appliance-mode attachment gave this flow: the same both ways */
export type Pins = Map<string, string>;

/** Longest prefix, then static before propagated */
export function best<R extends { dst: string; propagated: boolean }>(routes: R[], ip: string): R | undefined {
  return routes.filter((r) => /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(r.dst) && inCidr(ip, r.dst)).sort((a, b) => bits(b.dst) - bits(a.dst) || Number(a.propagated) - Number(b.propagated))[0];
}
export const subnetOfIp = (n: Net, ip: string, vpc?: string) => [...n.subnets.values()].filter((s) => (!vpc || s.vpc === vpc) && inCidr(ip, s.cidr));
/** An address of the subnet AWS does not reserve */
export function sampleIp(cidr: string) {
  const p = cidr.split('/')[0].split('.').map(Number);
  p[3] += bits(cidr) >= 28 ? 5 : 10;
  return p.join('.');
}

export function trace(n: Net, from: string, dst: string, pins: Pins = new Map(), src = false): Path {
  const out: Path = { hops: [], verdict: 'unknown', why: '', fws: [], nat: '', subnet: '' };
  const end = (verdict: Verdict, why: Note = ''): Path => { out.verdict = verdict; out.why = why; if (verdict === 'blocked' || verdict === 'unknown') out.hops.push({ kind: 'stop', id: '', name: '', note: why }); return out; };
  const seen = new Set<string>();
  let s = n.subnets.get(from);
  if (!s) return end('unknown', 'hidden');
  if (src) out.hops.push({ kind: 'src', id: s.id, name: s.name, az: s.az, vpc: s.vpc });
  for (;;) {
    if (seen.has(s.id)) return end('blocked', 'loop');
    seen.add(s.id);
    const t = n.rtbs.get(s.rtb);
    if (!t) return end('unknown', 'notable');
    const r = best(t.routes, dst);
    out.hops.push({ kind: 'table', id: t.id, name: t.name, az: s.az, vpc: s.vpc, rule: r ? `${r.dst} → ${r.target}` : '' });
    if (!r) return end('blocked', 'noroute');
    if (r.blackhole) return end('blocked', 'blackhole');
    if (r.kind === 'local') {
      const d = subnetOfIp(n, dst, s.vpc)[0];
      if (!d) return end('blocked', 'nosubnet');
      out.subnet = d.id;
      out.hops.push({ kind: 'dst', id: d.id, name: d.name, az: d.az, vpc: d.vpc });
      return end('delivered');
    }
    if (r.kind === 'igw' || r.kind === 'eigw') { out.hops.push({ kind: 'igw', id: r.target, name: r.target, vpc: s.vpc, note: out.nat || PRIVATE.test(dst) ? '' : 'publicip' }); return PRIVATE.test(dst) ? end('blocked', 'privateip') : end('internet'); }
    if (r.kind === 'nat') {
      const g = n.nats.get(r.target), next = g && n.subnets.get(g.subnet);
      out.hops.push({ kind: 'nat', id: r.target, name: g?.name ?? r.target, az: next?.az, vpc: s.vpc, rule: g?.ips.join(', '), note: next && next.az !== s.az ? 'crossaz' : '' });
      if (!g || !next) return end('unknown', 'hidden');
      out.nat = g.id;
      s = next;
      continue;
    }
    if (r.kind === 'vpce') {
      const f = [...n.fws.values()].flatMap((x) => x.endpoints.map((e) => ({ x, e }))).find(({ e }) => e.id === r.target);
      if (!f) { out.hops.push({ kind: 'fw', id: r.target, name: r.target, vpc: s.vpc }); return end('unknown', 'hidden'); }
      out.fws.push(f.e.id);
      out.hops.push({ kind: 'fw', id: f.x.arn, name: f.x.name, az: f.e.az, vpc: s.vpc, rule: f.e.id, note: f.e.az !== s.az ? 'crossaz' : '' });
      const next = n.subnets.get(f.e.subnet);
      if (!next) return end('unknown', 'hidden');
      s = next;
      continue;
    }
    if (r.kind === 'pcx') {
      const p = n.pcx.get(r.target), other = p && (p.a === s.vpc ? p.b : p.a);
      out.hops.push({ kind: 'pcx', id: r.target, name: r.target });
      if (!p || !other) return end('unknown', 'hidden');
      if (!p.active) return end('blocked', 'peerinactive');
      const v = n.vpcs.get(other);
      if (!v) return end('unknown', 'hidden');
      // Peering is not transitive: only the addresses of the other VPC
      const d = subnetOfIp(n, dst, other)[0];
      if (!d) return v.cidrs.some((c) => inCidr(dst, c)) ? end(v.known ? 'blocked' : 'unknown', v.known ? 'nosubnet' : 'hidden') : end('blocked', 'noroute');
      out.subnet = d.id;
      out.hops.push({ kind: 'dst', id: d.id, name: d.name, az: d.az, vpc: d.vpc });
      return end('delivered');
    }
    if (r.kind !== 'tgw') return end(r.kind === 'vgw' ? 'outside' : 'unknown', r.kind === 'vgw' ? 'vpn' : r.kind === 'eni' ? 'eni' : 'hidden');

    // Transit gateway: the table associated with the attachment the packet comes from decides
    const inAtt = [...n.atts.values()].find((a) => a.tgw === r.target && a.resource === s!.vpc);
    if (!inAtt) return end('unknown', 'hidden');
    if (inAtt.subnets.length && !inAtt.subnets.some((x) => n.subnets.get(x)?.az === s!.az)) return end('blocked', 'noaz');
    const tt = n.tgwRtbs.get(inAtt.rtb);
    const g = n.tgws.get(r.target);
    if (seen.has(inAtt.id)) return end('blocked', 'loop');
    seen.add(inAtt.id);
    const tr = tt && best(tt.routes, dst);
    out.hops.push({ kind: 'tgw', id: tt?.id ?? r.target, name: tt?.name ?? g?.name ?? r.target, rule: tr ? `${tr.dst} → ${tr.blackhole ? 'blackhole' : tr.atts.map((x) => { const a = n.atts.get(x); return a ? n.vpcs.get(a.resource)?.name ?? a.name : x; }).join(' / ')}` : '' });
    if (!tt) return end(inAtt.rtb ? 'unknown' : 'blocked', inAtt.rtb ? 'hidden' : 'noroute');
    if (!tr) return end(tt.partial ? 'unknown' : 'blocked', tt.partial ? 'partial' : 'noroute');
    if (tr.blackhole) return end('blocked', 'blackhole');
    const outAtt = n.atts.get(tr.atts[0]);
    if (!outAtt) return end('unknown', 'hidden');
    if (outAtt.type !== 'vpc') return end('outside', 'vpn');
    const v = n.vpcs.get(outAtt.resource);
    if (!v?.known || !outAtt.subnets.length) return end('unknown', 'hidden');
    // The packet leaves the transit gateway in the zone it came from; in appliance mode, in the zone given to the flow
    const az = outAtt.appliance ? pins.get(outAtt.id) ?? s.az : s.az;
    if (outAtt.appliance) pins.set(outAtt.id, az);
    const ins = outAtt.subnets.map((x) => n.subnets.get(x)).filter((x): x is Subnet => !!x);
    const next = ins.find((x) => x.az === az) ?? ins[0];
    if (!next) return end('unknown', 'hidden');
    if (outAtt.appliance) out.hops[out.hops.length - 1].note = 'appliance';
    else if (next.az !== az) out.hops[out.hops.length - 1].note = 'crossaz';
    s = next;
  }
}

export interface RoundTrip { go: Path; back: Path | null; /** the return goes through the same firewall endpoints; null: no return to check */ symmetric: boolean | null }
/** From a subnet to an address, and the answer's way back */
export function roundTrip(n: Net, from: string, dst: string): RoundTrip {
  const pins: Pins = new Map();
  const go = trace(n, from, dst, pins, true);
  const src = n.subnets.get(from);
  // From the internet, the answer reaches the NAT gateway and starts again from its subnet
  const start = go.verdict === 'delivered' ? go.subnet : go.verdict === 'internet' && go.nat ? n.nats.get(go.nat)?.subnet : '';
  if (!src || !start) return { go, back: null, symmetric: null };
  const back = trace(n, start, sampleIp(src.cidr), pins);
  return { go, back, symmetric: back.verdict === 'delivered' ? go.fws.join() === [...back.fws].reverse().join() : back.verdict === 'unknown' ? null : false };
}

// ── Checks ──

export type CheckId = 'appliance' | 'blackhole' | 'fwaz' | 'overlap' | 'asym' | 'noreturn' | 'natshared' | 'notaz';
export interface Check { id: CheckId; level: 'bad' | 'warn'; where: string; ref: string; detail: string }

/** The subnet a VPC is best represented by: private first, else anything that is not plumbing */
export const mainSubnet = (n: Net, vpc: string) => {
  const list = [...n.subnets.values()].filter((s) => s.vpc === vpc).sort((a, b) => a.az.localeCompare(b.az) || a.name.localeCompare(b.name));
  return list.find((s) => s.tier === 'private') ?? list.find((s) => s.tier === 'public') ?? list.find((s) => s.tier === 'isolated') ?? list[0];
};
const overlaps = (a: string, b: string) => inCidr(a.split('/')[0], b) || inCidr(b.split('/')[0], a);

export function checks(n: Net, cells: Cell[] = []): Check[] {
  const out: Check[] = [];
  const vn = (id: string) => n.vpcs.get(id)?.name ?? id;
  for (const f of n.fws.values()) {
    const att = [...n.atts.values()].find((a) => a.resource === f.vpc);
    if (att?.appliance === false && f.endpoints.length > 1) out.push({ id: 'appliance', level: 'bad', where: vn(f.vpc), ref: att.id, detail: att.name });
    const azs = new Set(f.endpoints.map((e) => e.az));
    for (const s of n.subnets.values()) if (s.vpc === f.vpc && s.tier === 'tgw' && !azs.has(s.az)) out.push({ id: 'fwaz', level: 'warn', where: vn(f.vpc), ref: s.id, detail: s.az });
  }
  for (const t of n.rtbs.values()) for (const r of t.routes) if (r.blackhole) out.push({ id: 'blackhole', level: 'warn', where: `${vn(t.vpc)} · ${t.name}`, ref: t.id, detail: `${r.dst} → ${r.target}` });
  for (const v of n.vpcs.values()) {
    const nats = [...n.nats.values()].filter((g) => g.vpc === v.id);
    const users = new Set([...n.subnets.values()].filter((s) => s.vpc === v.id && n.rtbs.get(s.rtb)?.routes.some((r) => r.kind === 'nat')).map((s) => s.az));
    if (nats.length === 1 && users.size > 1) out.push({ id: 'natshared', level: 'warn', where: v.name, ref: nats[0].id, detail: `${nats[0].name} · ${[...users].join(', ')}` });
    const att = [...n.atts.values()].find((a) => a.resource === v.id && a.subnets.length);
    if (att) {
      const has = new Set(att.subnets.map((x) => n.subnets.get(x)?.az));
      for (const az of new Set([...n.subnets.values()].filter((s) => s.vpc === v.id && n.rtbs.get(s.rtb)?.routes.some((r) => r.kind === 'tgw')).map((s) => s.az))) if (!has.has(az)) out.push({ id: 'notaz', level: 'bad', where: v.name, ref: att.id, detail: az });
    }
  }
  for (const g of n.tgws.values()) {
    const vs = [...n.atts.values()].filter((a) => a.tgw === g.id && a.type === 'vpc').map((a) => n.vpcs.get(a.resource)).filter((v): v is Vpc => !!v);
    vs.forEach((a, i) => vs.slice(i + 1).forEach((b) => { const c = a.cidrs.find((x) => b.cidrs.some((y) => overlaps(x, y))); if (c) out.push({ id: 'overlap', level: 'warn', where: `${a.name} ↔ ${b.name}`, ref: a.id, detail: c }); }));
  }
  for (const c of cells) {
    const { go, back, symmetric } = c.trip;
    if (symmetric !== false) continue;
    out.push({ id: back?.verdict === 'delivered' ? 'asym' : 'noreturn', level: 'bad', where: `${vn(c.from)} → ${c.to === 'internet' ? 'Internet' : vn(c.to)}`, ref: c.from, detail: back?.verdict === 'delivered' ? `${go.fws.join(', ') || '–'} ≠ ${back.fws.join(', ') || '–'}` : '' });
  }
  return out.sort((a, b) => Number(a.level === 'warn') - Number(b.level === 'warn'));
}

// ── Who reaches whom ──

export interface Cell { from: string; to: string; src: string; ip: string; trip: RoundTrip }
export const MATRIX_MAX = 24;
/** Every VPC to every other and to the internet. A VPC with subnets in several zones is tried between different zones
 *  too: that is where a firewall sees only one half of the conversation. */
export function matrix(n: Net): Cell[] {
  const vs = [...n.vpcs.values()].filter((v) => v.known && !v.hub && mainSubnet(n, v.id));
  if (vs.length > MATRIX_MAX) return [];
  const ends = (v: Vpc) => { const m = mainSubnet(n, v.id); return [m, ...[...n.subnets.values()].filter((s) => s.vpc === v.id && s.tier === m.tier && s.az !== m.az)]; };
  const out: Cell[] = [];
  for (const a of vs) {
    const s = mainSubnet(n, a.id);
    for (const b of vs) {
      if (a === b) continue;
      const tries = ends(b).map((d) => { const ip = sampleIp(d.cidr); return { from: a.id, to: b.id, src: s.id, ip, trip: roundTrip(n, s.id, ip) }; });
      out.push(tries.find((t) => t.trip.symmetric === false) ?? tries[0]);
    }
    out.push({ from: a.id, to: 'internet', src: s.id, ip: '1.1.1.1', trip: roundTrip(n, s.id, '1.1.1.1') });
  }
  return out;
}

// ── What changed between two readings ──

/** The network as lines of text: two readings are compared line by line */
export function facts(n: Net): Map<string, string> {
  const m = new Map<string, string>();
  const vn = (id: string) => n.vpcs.get(id)?.name ?? id;
  for (const v of n.vpcs.values()) m.set(`v|${v.id}`, `VPC ${v.name} · ${v.cidrs.join(', ')}${v.igw ? ` · ${v.igw}` : ''}`);
  for (const s of n.subnets.values()) m.set(`s|${s.id}`, `${vn(s.vpc)} · ${s.name} · ${s.cidr} · ${n.rtbs.get(s.rtb)?.name ?? s.rtb}`);
  for (const t of n.rtbs.values()) for (const r of t.routes) m.set(`r|${t.id}|${r.dst}`, `${vn(t.vpc)} · ${t.name}: ${r.dst} → ${r.target}${r.blackhole ? ' ✕' : ''}`);
  for (const g of n.nats.values()) m.set(`n|${g.id}`, `${vn(g.vpc)} · NAT ${g.name} · ${g.state} · ${g.ips.join(', ')}`);
  for (const a of n.atts.values()) m.set(`a|${a.id}`, `TGW · ${vn(a.resource)} · ${n.tgwRtbs.get(a.rtb)?.name ?? a.rtb} · ${a.state}${a.appliance === null ? '' : ` · appliance mode ${a.appliance ? 'on' : 'off'}`}`);
  for (const t of n.tgwRtbs.values()) for (const r of t.routes) m.set(`t|${t.id}|${r.dst}`, `${t.name}: ${r.dst} → ${r.blackhole ? 'blackhole' : r.atts.map((x) => vn(n.atts.get(x)?.resource ?? x)).join(' / ')}`);
  for (const f of n.fws.values()) m.set(`f|${f.arn}`, `${f.name} · ${f.policy} · ${f.endpoints.map((e) => `${e.az} ${e.state}`).sort().join(', ')}`);
  for (const p of n.pcx.values()) m.set(`p|${p.id}`, `${vn(p.a)} ↔ ${vn(p.b)} · ${p.active ? 'active' : 'inactive'}`);
  return m;
}
export interface Change { sign: '+' | '−' | '~'; text: string }
export function diff(a: Net, b: Net): Change[] {
  // A reading with failed calls would show their resources as removed
  if (a.errors.length || b.errors.length) return [];
  const x = facts(a), y = facts(b), out: Change[] = [];
  for (const [k, t] of y) if (!x.has(k)) out.push({ sign: '+', text: t }); else if (x.get(k) !== t) out.push({ sign: '~', text: `${x.get(k)}  ⇒  ${t}` });
  for (const [k, t] of x) if (!y.has(k)) out.push({ sign: '−', text: t });
  return out;
}

export const validTarget = (ip: string) => isIp(ip);
