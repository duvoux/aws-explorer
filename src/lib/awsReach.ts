// /aws reachability: can A reach B on this port, and if not, where does it stop? Worked out in the page from the
// inventory (security groups, network ACLs both ways, route tables, internet / NAT gateways, VPC peering), hop by
// hop, with the rule that lets the packet through or stops it. Free and instant. For what the inventory cannot tell
// (transit gateway route tables, firewalls, prefix lists), AWS's own Reachability Analyzer can be run from here
// (bridge --write: it creates a "network insights path", then an analysis billed about $0.10).

import { escapeHtml as esc, post, write, type AwsError, type Inventory, type Res } from './aws';
import type { Ctx } from './awsWrite';

// ── Addresses ──

const ip2n = (ip: string) => {
  const p = ip.split('.').map(Number);
  return p.length === 4 && p.every((x) => Number.isInteger(x) && x >= 0 && x < 256) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : NaN;
};
export const isIp = (s: string) => !Number.isNaN(ip2n(s));
export function inCidr(ip: string, cidr: string): boolean {
  const [base, bits] = cidr.split('/');
  const n = ip2n(ip), b = ip2n(base), m = Number(bits ?? 32);
  if (Number.isNaN(n) || Number.isNaN(b)) return false;
  if (m === 0) return true;
  const mask = (~0 << (32 - m)) >>> 0;
  return ((n & mask) >>> 0) === ((b & mask) >>> 0);
}
const prefixLen = (cidr: string) => Number(cidr.split('/')[1] ?? 32);
const isPrivate = (ip: string) => ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'].some((c) => inCidr(ip, c));

// ── Endpoints: what a resource is on the network ──

export interface Endpoint {
  label: string;
  kind: 'aws' | 'internet' | 'ip';
  res?: Res;
  ip: string;
  pubIp?: string;
  subnet?: string;
  vpc?: string;
  sgs: string[];
  eni?: string;
  region?: string;
  /** an internet-facing load balancer: reachable from the Internet without a public IP of its own in the inventory */
  publicLb?: boolean;
}

const eniEp = (e: Res, label: string, owner?: Res): Endpoint => ({
  label, kind: 'aws', res: owner ?? e, eni: e.id, ip: e.raw.PrivateIpAddress ?? '', pubIp: e.raw.Association?.PublicIp, subnet: e.raw.SubnetId, vpc: e.raw.VpcId ?? e.vpc,
  sgs: (e.raw.Groups ?? []).map((g: any) => g.GroupId), region: e.region,
});

/** Network endpoints of a resource (one per ENI); empty when it has none the inventory knows */
export function endpointsOf(inv: Inventory, r: Res): Endpoint[] {
  const same = (x: Res) => x.region === r.region && x.acct === r.acct;
  const enis = inv.res.filter((x) => x.kind === 'network interface' && same(x));
  const byId = (id: string) => enis.find((e) => e.id === id);
  const lab = (extra = '') => `${r.kind} · ${r.name}${extra}`;
  switch (r.kind) {
    case 'network interface': return [eniEp(r, lab())];
    case 'ec2 instance': {
      const nics: any[] = r.raw.NetworkInterfaces ?? [];
      if (nics.length) return nics.map((n) => {
        const e = byId(n.NetworkInterfaceId);
        return e ? { ...eniEp(e, lab(nics.length > 1 ? ` · ${n.NetworkInterfaceId}` : ''), r), pubIp: n.Association?.PublicIp ?? r.raw.PublicIpAddress }
          : { label: lab(), kind: 'aws' as const, res: r, eni: n.NetworkInterfaceId, ip: n.PrivateIpAddress, pubIp: n.Association?.PublicIp, subnet: n.SubnetId, vpc: n.VpcId, sgs: (n.Groups ?? []).map((g: any) => g.GroupId), region: r.region };
      });
      const e = enis.find((x) => x.raw.Attachment?.InstanceId === r.id);
      if (e) return [{ ...eniEp(e, lab(), r), pubIp: r.raw.PublicIpAddress }];
      return r.raw.PrivateIpAddress ? [{ label: lab(), kind: 'aws', res: r, ip: r.raw.PrivateIpAddress, pubIp: r.raw.PublicIpAddress, subnet: r.raw.SubnetId, vpc: r.raw.VpcId, sgs: (r.raw.SecurityGroups ?? []).map((g: any) => g.GroupId), region: r.region }] : [];
    }
    case 'ecs task': {
      const det = (r.raw.attachments ?? []).flatMap((a: any) => a.details ?? []);
      const v = (n: string) => det.find((d: any) => d.name === n)?.value;
      const e = byId(v('networkInterfaceId') ?? '') ?? enis.find((x) => x.raw.PrivateIpAddress && x.raw.PrivateIpAddress === v('privateIPv4Address'));
      if (e) return [eniEp(e, lab(), r)];
      return [];
    }
    case 'load balancer': {
      const tag = `ELB ${r.id.split(':loadbalancer/')[1] ?? ''}`;
      const l = enis.filter((e) => e.raw.Description === tag);
      const pub = r.raw.Scheme === 'internet-facing';
      if (l.length) return l.map((e) => ({ ...eniEp(e, lab(` · ${e.raw.AvailabilityZone ?? e.raw.SubnetId}`), r), sgs: r.raw.SecurityGroups ?? eniEp(e, '').sgs, publicLb: pub }));
      return (r.raw.AvailabilityZones ?? []).map((z: any) => ({ label: lab(` · ${z.ZoneName}`), kind: 'aws' as const, res: r, ip: '', subnet: z.SubnetId, vpc: r.raw.VpcId, sgs: r.raw.SecurityGroups ?? [], region: r.region, publicLb: pub }));
    }
    case 'classic load balancer': {
      const l = enis.filter((e) => e.raw.Description === `ELB ${r.name}`);
      return l.map((e) => ({ ...eniEp(e, lab(), r), publicLb: r.raw.Scheme === 'internet-facing' }));
    }
    case 'lambda function': {
      const l = enis.filter((e) => String(e.raw.Description ?? '').startsWith(`AWS Lambda VPC ENI-${r.name}-`));
      return l.map((e) => eniEp(e, lab(` · ${e.raw.SubnetId}`), r));
    }
    case 'nat gateway': return (r.raw.NatGatewayAddresses ?? []).map((a: any) => { const e = byId(a.NetworkInterfaceId); return e ? { ...eniEp(e, lab(), r), pubIp: a.PublicIp } : null; }).filter(Boolean) as Endpoint[];
    case 'vpc endpoint': return (r.raw.NetworkInterfaceIds ?? []).map((id: string) => byId(id)).filter(Boolean).map((e: Res) => eniEp(e, lab(), r));
    case 'efs mount target': { const e = byId(r.raw.NetworkInterfaceId); return e ? [eniEp(e, lab(), r)] : []; }
    case 'rds instance': {
      const sg = (r.raw.VpcSecurityGroups ?? []).map((g: any) => g.VpcSecurityGroupId);
      const l = enis.filter((e) => (e.raw.RequesterId === 'amazon-rds' || e.raw.Description === 'RDSNetworkInterface') && (e.raw.Groups ?? []).some((g: any) => sg.includes(g.GroupId)));
      if (l.length) return l.map((e) => eniEp(e, lab(), r));
      const sn = r.raw.DBSubnetGroup?.Subnets?.[0]?.SubnetIdentifier;
      return sn ? [{ label: lab(), kind: 'aws', res: r, ip: '', subnet: sn, vpc: r.raw.DBSubnetGroup?.VpcId, sgs: sg, region: r.region }] : [];
    }
    default: {
      // anything else: the ENIs it is linked to (relations), else its VPC config
      const vc = r.raw?.VpcConfig ?? r.raw?.vpcConfig;
      if (vc?.SubnetIds?.length || vc?.subnetIds?.length) {
        return [{ label: lab(), kind: 'aws', res: r, ip: '', subnet: (vc.SubnetIds ?? vc.subnetIds)[0], vpc: vc.VpcId ?? r.vpc, sgs: vc.SecurityGroupIds ?? vc.securityGroupIds ?? [], region: r.region }];
      }
      return [];
    }
  }
}

/** Kinds worth offering as a source or a destination */
export const NET_KINDS = new Set(['ec2 instance', 'network interface', 'ecs task', 'load balancer', 'classic load balancer', 'lambda function', 'rds instance', 'nat gateway', 'vpc endpoint', 'efs mount target', 'cache cluster', 'eks cluster', 'opensearch domain', 'mq broker', 'msk cluster', 'redshift cluster']);

// ── Rules ──

export type Proto = 'tcp' | 'udp' | 'icmp' | '-1';
const PROTO_NUM: Record<string, string> = { tcp: '6', udp: '17', icmp: '1', '-1': '-1' };
const protoOk = (ruleProto: string, p: Proto) => ruleProto === '-1' || ruleProto === 'all' || ruleProto === p || ruleProto === PROTO_NUM[p] || p === '-1';
const portOk = (from: number | undefined, to: number | undefined, port: number, p: Proto) =>
  p === 'icmp' || p === '-1' || from === undefined || from === -1 || (port >= (from ?? 0) && port <= (to ?? from ?? 65535));
const portTxt = (x: any) => (x.IpProtocol === '-1' ? 'all' : x.FromPort === undefined || x.FromPort === -1 ? x.IpProtocol : x.FromPort === x.ToPort ? `${x.IpProtocol}/${x.FromPort}` : `${x.IpProtocol}/${x.FromPort}-${x.ToPort}`);

interface SgHit { ok: boolean | null; text: string; sg?: string }
/** Does one of these security groups let this peer in (ingress) or out (egress)? */
function sgCheck(inv: Inventory, sgIds: string[], dir: 'in' | 'out', peerIp: string, peerSgs: string[], p: Proto, port: number, region?: string): SgHit {
  const groups = sgIds.map((id) => inv.res.find((x) => x.kind === 'security group' && x.id === id && (!region || x.region === region)));
  if (!sgIds.length) return { ok: null, text: 'no security group known' };
  if (groups.some((g) => !g)) return { ok: null, text: `security group not in the inventory: ${sgIds.filter((_, i) => !groups[i]).join(', ')}` };
  let unknown = '';
  for (const g of groups as Res[]) {
    for (const rule of (dir === 'in' ? g.raw.IpPermissions : g.raw.IpPermissionsEgress) ?? []) {
      if (!protoOk(String(rule.IpProtocol), p) || !portOk(rule.FromPort, rule.ToPort, port, p)) continue;
      for (const c of rule.IpRanges ?? []) if (peerIp ? inCidr(peerIp, c.CidrIp) : c.CidrIp === '0.0.0.0/0' && !peerSgs.length) return { ok: true, sg: g.id, text: `${g.name} (${g.id}) ${dir === 'in' ? 'from' : 'to'} ${c.CidrIp} ${portTxt(rule)}${c.Description ? ` · ${c.Description}` : ''}` };
      for (const pair of rule.UserIdGroupPairs ?? []) if (peerSgs.includes(pair.GroupId)) return { ok: true, sg: g.id, text: `${g.name} (${g.id}) ${dir === 'in' ? 'from' : 'to'} ${pair.GroupId} ${portTxt(rule)}${pair.Description ? ` · ${pair.Description}` : ''}` };
      if ((rule.PrefixListIds ?? []).length) unknown = `${g.name}: prefix list ${rule.PrefixListIds.map((x: any) => x.PrefixListId).join(', ')} (contents not read)`;
    }
  }
  if (unknown) return { ok: null, text: unknown };
  return { ok: false, text: `${(groups as Res[]).map((g) => `${g.name} (${g.id})`).join(', ')}: no ${dir === 'in' ? 'inbound' : 'outbound'} rule for ${p === '-1' ? 'all traffic' : `${p}${p === 'icmp' ? '' : '/' + port}`} ${dir === 'in' ? 'from' : 'to'} ${peerIp || peerSgs.join(',') || '?'}` };
}

function naclOf(inv: Inventory, subnet: string, vpc: string | undefined, region?: string): Res | undefined {
  const acls = inv.res.filter((x) => x.kind === 'network acl' && (!region || x.region === region));
  return acls.find((a) => (a.raw.Associations ?? []).some((s: any) => s.SubnetId === subnet)) ?? acls.find((a) => a.raw.IsDefault && (a.raw.VpcId ?? a.vpc) === vpc);
}
interface AclHit { ok: boolean | null; text: string; acl?: Res }
function aclCheck(inv: Inventory, subnet: string | undefined, vpc: string | undefined, egress: boolean, peerIp: string, p: Proto, ports: [number, number], region?: string): AclHit {
  if (!subnet) return { ok: null, text: 'subnet unknown' };
  const acl = naclOf(inv, subnet, vpc, region);
  if (!acl) return { ok: null, text: inv.res.some((x) => x.kind === 'network acl') ? 'network ACL of the subnet not found' : 'network ACLs not in the inventory' };
  const entries = (acl.raw.Entries ?? []).filter((e: any) => !!e.Egress === egress && e.CidrBlock).sort((a: any, b: any) => a.RuleNumber - b.RuleNumber);
  for (const e of entries) {
    if (peerIp && !inCidr(peerIp, e.CidrBlock)) continue;
    if (!peerIp && e.CidrBlock !== '0.0.0.0/0') continue;
    if (!protoOk(String(e.Protocol), p)) continue;
    const r = e.PortRange;
    if (r && p !== 'icmp' && p !== '-1' && (ports[1] < r.From || ports[0] > r.To)) continue;
    const range = ports[0] === ports[1] ? String(ports[0]) : `${ports[0]}-${ports[1]}`;
    const partial = r && p !== 'icmp' && p !== '-1' && (ports[0] < r.From || ports[1] > r.To);
    const what = `${acl.name} (${acl.id}) rule ${e.RuleNumber === 32767 ? '*' : e.RuleNumber}: ${e.RuleAction} ${e.Protocol === '-1' ? 'all' : ({ '6': 'tcp', '17': 'udp', '1': 'icmp' } as Record<string, string>)[e.Protocol] ?? e.Protocol}${r ? ` ${r.From}-${r.To}` : ''} ${egress ? 'to' : 'from'} ${e.CidrBlock}`;
    if (e.RuleAction === 'allow' && partial) return { ok: null, acl, text: `${what} (only part of ${range})` };
    return { ok: e.RuleAction === 'allow', acl, text: what };
  }
  return { ok: false, acl, text: `${acl.name} (${acl.id}): no rule matches, denied by default` };
}

interface RouteHit { rt?: Res; route?: any; target: string; type: 'local' | 'igw' | 'nat' | 'pcx' | 'tgw' | 'vgw' | 'eni' | 'vpce' | 'blackhole' | 'none' | 'unknown'; text: string }
function routeTableOf(inv: Inventory, subnet: string, vpc: string | undefined, region?: string): Res | undefined {
  const rts = inv.res.filter((x) => x.kind === 'route table' && (!region || x.region === region));
  return rts.find((t) => (t.raw.Associations ?? []).some((a: any) => a.SubnetId === subnet)) ?? rts.find((t) => (t.raw.VpcId ?? t.vpc) === vpc && (t.raw.Associations ?? []).some((a: any) => a.Main));
}
function routeFor(inv: Inventory, subnet: string | undefined, vpc: string | undefined, ip: string, region?: string): RouteHit {
  if (!subnet) return { target: '', type: 'unknown', text: 'subnet unknown' };
  const rt = routeTableOf(inv, subnet, vpc, region);
  if (!rt) return { target: '', type: 'unknown', text: inv.res.some((x) => x.kind === 'route table') ? 'route table of the subnet not found' : 'route tables not in the inventory' };
  const best = (rt.raw.Routes ?? []).filter((r: any) => r.DestinationCidrBlock && inCidr(ip || '0.0.0.0', r.DestinationCidrBlock))
    .sort((a: any, b: any) => prefixLen(b.DestinationCidrBlock) - prefixLen(a.DestinationCidrBlock))[0];
  if (!best) return { rt, target: '', type: 'none', text: `${rt.name} (${rt.id}): no route to ${ip}` };
  const target = best.GatewayId ?? best.NatGatewayId ?? best.VpcPeeringConnectionId ?? best.TransitGatewayId ?? best.NetworkInterfaceId ?? best.InstanceId ?? best.LocalGatewayId ?? best.CarrierGatewayId ?? best.EgressOnlyInternetGatewayId ?? '';
  const type: RouteHit['type'] = best.State === 'blackhole' ? 'blackhole' : target === 'local' ? 'local' : target.startsWith('igw-') ? 'igw' : target.startsWith('nat-') ? 'nat'
    : target.startsWith('pcx-') ? 'pcx' : target.startsWith('tgw-') ? 'tgw' : target.startsWith('vgw-') ? 'vgw' : target.startsWith('eni-') || target.startsWith('i-') ? 'eni' : target.startsWith('vpce-') ? 'vpce' : 'unknown';
  return { rt, route: best, target, type, text: `${rt.name} (${rt.id}): ${best.DestinationCidrBlock} → ${target}${best.State === 'blackhole' ? ' (blackhole)' : ''}` };
}

// ── Analysis ──

export interface Hop { step: string; ok: boolean | null; text: string; key?: string }
export interface Verdict { ok: boolean | null; hops: Hop[]; summary: string }

const EPH: [number, number] = [1024, 65535];

/** Can src reach dst with this protocol and port? Hop by hop; ok null = cannot tell from the inventory */
export function analyze(inv: Inventory, src: Endpoint, dst: Endpoint, p: Proto, port: number): Verdict {
  const hops: Hop[] = [];
  const add = (step: string, ok: boolean | null, text: string, key?: string) => { hops.push({ step, ok, text, key }); return ok; };
  const done = (): Verdict => {
    const bad = hops.find((h) => h.ok === false);
    const unk = hops.find((h) => h.ok === null);
    return { ok: bad ? false : unk ? null : true, hops, summary: bad ? `${bad.step}: ${bad.text}` : unk ? `${unk.step}: ${unk.text}` : '' };
  };
  const ports: [number, number] = [port, port];
  const ret: Proto = p === 'icmp' ? 'icmp' : p;

  // ── From the Internet (or an outside address) to an AWS endpoint ──
  if (src.kind !== 'aws') {
    if (dst.kind !== 'aws') { add('route', null, 'both ends are outside AWS'); return done(); }
    const from = src.ip;
    if (!dst.pubIp && !dst.publicLb) {
      if (from && isPrivate(from)) { add('address', null, `${from} is a private address: only through a VPN, Direct Connect or peering (not analysed)`); return done(); }
      add('public address', false, `${dst.label} has no public IP (and is not an internet-facing load balancer)`);
      return done();
    }
    add('public address', true, dst.publicLb ? 'internet-facing load balancer' : `public IP ${dst.pubIp}`);
    const rt = routeFor(inv, dst.subnet, dst.vpc, from || '0.0.0.0', dst.region);
    add('return route', rt.type === 'igw' ? true : rt.type === 'unknown' ? null : false, rt.type === 'igw' ? rt.text : `${rt.text}: the answer does not go back through an internet gateway`, rt.rt?.key);
    const igw = inv.res.find((x) => x.kind === 'internet gateway' && (x.raw.Attachments ?? []).some((a: any) => a.VpcId === dst.vpc));
    add('internet gateway', igw ? true : inv.res.some((x) => x.kind === 'internet gateway') ? false : null, igw ? `${igw.name} (${igw.id}) attached to ${dst.vpc}` : `no internet gateway attached to ${dst.vpc}`, igw?.key);
    const ain = aclCheck(inv, dst.subnet, dst.vpc, false, from, p, ports, dst.region);
    add('network ACL in', ain.ok, ain.text, ain.acl?.key);
    const sin = sgCheck(inv, dst.sgs, 'in', from, [], p, port, dst.region);
    if (!from && sin.ok === false) sin.text += ' (no source address given: a rule for 0.0.0.0/0 is needed)';
    add('security group in', sin.ok, sin.text, sgKey(inv, sin.sg));
    const aout = aclCheck(inv, dst.subnet, dst.vpc, true, from, ret, EPH, dst.region);
    add('network ACL out (answer)', aout.ok, aout.text, aout.acl?.key);
    return done();
  }

  // ── From an AWS endpoint ──
  const sAddr = src.ip;
  let dAddr = dst.ip;
  let path: 'vpc' | 'peering' | 'internet' | 'tgw' = 'vpc';
  if (dst.kind === 'aws') {
    if (dst.vpc && dst.vpc === src.vpc) path = 'vpc';
    else {
      const r = routeFor(inv, src.subnet, src.vpc, dst.ip || '0.0.0.0', src.region);
      if (dst.ip && (r.type === 'pcx' || r.type === 'tgw' || r.type === 'vgw') && r.route?.DestinationCidrBlock !== '0.0.0.0/0') path = r.type === 'pcx' ? 'peering' : 'tgw';
      else if (dst.pubIp || dst.publicLb) { path = 'internet'; dAddr = dst.pubIp ?? ''; }
      else path = dst.ip ? (r.type === 'pcx' ? 'peering' : 'tgw') : 'vpc';
    }
  } else path = dst.ip && isPrivate(dst.ip) ? 'tgw' : 'internet';

  // source side: security group out, network ACL out, route
  const sout = sgCheck(inv, src.sgs, 'out', dAddr || dst.ip, path === 'vpc' || path === 'peering' ? dst.sgs : [], p, port, src.region);
  add('security group out', sout.ok, sout.text, sgKey(inv, sout.sg));
  const aout = aclCheck(inv, src.subnet, src.vpc, true, dAddr || dst.ip, p, ports, src.region);
  add('network ACL out', aout.ok, aout.text, aout.acl?.key);
  const rt = routeFor(inv, src.subnet, src.vpc, dAddr || dst.ip || '0.0.0.0', src.region);
  let natPub = '';
  if (path === 'vpc') add('route', rt.type === 'local' ? true : rt.type === 'unknown' ? null : false, rt.text, rt.rt?.key);
  else if (path === 'peering') {
    const pcx = inv.res.find((x) => x.kind === 'vpc peering' && x.id === rt.target);
    add('route', rt.type === 'pcx', rt.text, rt.rt?.key);
    if (pcx) add('peering', pcx.raw.Status?.Code === 'active', `${pcx.name} (${pcx.id}) ${pcx.raw.Status?.Code ?? ''}`, pcx.key);
    if (dst.kind === 'aws') {
      const back = routeFor(inv, dst.subnet, dst.vpc, sAddr, dst.region);
      add('return route', back.type === 'pcx' && back.target === rt.target ? true : back.type === 'unknown' ? null : false, back.text, back.rt?.key);
    }
  } else if (path === 'tgw') {
    add('route', rt.type === 'tgw' || rt.type === 'vgw' ? null : rt.type === 'unknown' ? null : false,
      rt.type === 'tgw' || rt.type === 'vgw' ? `${rt.text}: the transit gateway / VPN route tables are not analysed here (AWS Reachability Analyzer does)` : rt.text, rt.rt?.key);
  } else {
    // to the Internet: straight through an internet gateway (needs a public IP) or through a NAT gateway
    if (rt.type === 'igw') {
      add('route', true, rt.text, rt.rt?.key);
      add('public address', src.pubIp ? true : false, src.pubIp ? `${src.label} goes out with ${src.pubIp}` : `${src.label} has no public IP: through an internet gateway, nothing goes out (a NAT gateway is needed)`);
      natPub = src.pubIp ?? '';
    } else if (rt.type === 'nat') {
      add('route', true, rt.text, rt.rt?.key);
      const nat = inv.res.find((x) => x.kind === 'nat gateway' && x.id === rt.target);
      if (nat) {
        add('NAT gateway', nat.raw.State === 'available', `${nat.name} (${nat.id}) ${nat.raw.State}`, nat.key);
        const nrt = routeFor(inv, nat.raw.SubnetId, nat.raw.VpcId ?? nat.vpc, dAddr || '8.8.8.8', nat.region);
        add('NAT gateway route', nat.raw.ConnectivityType === 'private' ? null : nrt.type === 'igw' ? true : nrt.type === 'unknown' ? null : false, nrt.text, nrt.rt?.key);
        natPub = nat.raw.NatGatewayAddresses?.[0]?.PublicIp ?? '';
      } else add('NAT gateway', null, `${rt.target} not in the inventory`);
    } else add('route', rt.type === 'unknown' ? null : false, rt.type === 'none' ? rt.text : `${rt.text}: not an internet or NAT gateway`, rt.rt?.key);
  }

  // destination side
  if (dst.kind === 'aws') {
    const from = path === 'internet' ? natPub : sAddr;
    if (path === 'internet') {
      if (!dst.pubIp && !dst.publicLb) add('public address', false, `${dst.label} has no public IP`);
      const back = routeFor(inv, dst.subnet, dst.vpc, from || '0.0.0.0', dst.region);
      add('return route', back.type === 'igw' ? true : back.type === 'unknown' ? null : false, back.text, back.rt?.key);
    }
    const ain = aclCheck(inv, dst.subnet, dst.vpc, false, from, p, ports, dst.region);
    add('network ACL in', ain.ok, ain.text, ain.acl?.key);
    const sin = sgCheck(inv, dst.sgs, 'in', from, path === 'vpc' || path === 'peering' ? src.sgs : [], p, port, dst.region);
    add('security group in', sin.ok, sin.text, sgKey(inv, sin.sg));
    const aback = aclCheck(inv, dst.subnet, dst.vpc, true, from, ret, EPH, dst.region);
    add('network ACL out (answer)', aback.ok, aback.text, aback.acl?.key);
  }
  // the answer back into the source subnet (network ACLs are stateless)
  const ain2 = aclCheck(inv, src.subnet, src.vpc, false, dAddr || dst.ip, ret, EPH, src.region);
  add('network ACL in (answer)', ain2.ok, ain2.text, ain2.acl?.key);
  return done();
}
const sgKey = (inv: Inventory, id?: string) => (id ? inv.res.find((x) => x.kind === 'security group' && x.id === id)?.key : undefined);

// ── View ──

const L = {
  fr: {
    title: 'Joignabilité réseau', intro: 'Est-ce que A joint B sur ce port, et sinon, où ça bloque ? Calculé dans la page depuis l’inventaire : groupes de sécurité, ACL réseau (aller et retour), tables de routage, passerelles internet et NAT, peering. Gratuit, rien n’est appelé.',
    src: 'Source', dst: 'Destination', proto: 'protocole', port: 'port', run: '▶ analyser', swap: '⇅ inverser', internet: '🌐 Internet', ipAddr: 'adresse IP…', search: 'ressource (nom, id, IP)…',
    pick: 'choisissez', ok: '✔ joignable', bad: '✖ bloqué', unk: '? impossible à dire depuis l’inventaire', noEp: 'aucune interface réseau connue pour cette ressource', many: (n: number) => `${n} interfaces : la première est analysée, choisissez-en une autre ci-dessous`,
    aws: 'AWS Reachability Analyzer', awsNote: 'Analyse faite par AWS (transit gateways, pare-feux, listes de préfixes compris). Crée un « network insights path » (gratuit) puis une analyse facturée environ 0,10 $. Pont lancé avec --write.',
    awsRun: '▶ lancer l’analyse AWS (≈ 0,10 $)', awsConfirm: 'confirmer : analyse facturée ≈ 0,10 $', noWrite: 'pont en lecture seule : relancez-le avec --write', running: 'analyse AWS en cours…',
    found: 'chemin trouvé', notFound: 'pas de chemin', past: 'Analyses déjà faites (lecture gratuite)', loadPast: 'lire', none: 'aucune', needEni: 'AWS a besoin d’une interface réseau, d’une instance ou d’une passerelle internet de chaque côté',
    from: 'depuis', step: 'étape', open: 'ouvrir', hint: 'Astuce : depuis la vue ⛓ chemins, « tester » préremplit l’ALB vers ses cibles.',
  },
  en: {
    title: 'Network reachability', intro: 'Can A reach B on this port, and if not, where does it stop? Worked out in the page from the inventory: security groups, network ACLs (both ways), route tables, internet and NAT gateways, peering. Free, nothing is called.',
    src: 'Source', dst: 'Destination', proto: 'protocol', port: 'port', run: '▶ analyze', swap: '⇅ swap', internet: '🌐 Internet', ipAddr: 'IP address…', search: 'resource (name, id, IP)…',
    pick: 'pick one', ok: '✔ reachable', bad: '✖ blocked', unk: '? cannot tell from the inventory', noEp: 'no network interface known for this resource', many: (n: number) => `${n} interfaces: the first one is analysed, pick another one below`,
    aws: 'AWS Reachability Analyzer', awsNote: 'Analysis done by AWS (transit gateways, firewalls, prefix lists included). Creates a "network insights path" (free) then an analysis billed about $0.10. Bridge started with --write.',
    awsRun: '▶ run the AWS analysis (≈ $0.10)', awsConfirm: 'confirm: analysis billed ≈ $0.10', noWrite: 'read-only bridge: start it again with --write', running: 'AWS analysis running…',
    found: 'path found', notFound: 'no path', past: 'Analyses already made (free to read)', loadPast: 'read', none: 'none', needEni: 'AWS needs a network interface, an instance or an internet gateway on each side',
    from: 'from', step: 'step', open: 'open', hint: 'Tip: from the ⛓ paths view, "test" fills in the load balancer to its targets.',
  },
  es: {
    title: 'Accesibilidad de red', intro: '¿Llega A a B en este puerto y, si no, dónde se bloquea? Calculado en la página a partir del inventario: grupos de seguridad, ACL de red (ida y vuelta), tablas de rutas, gateways de internet y NAT, peering. Gratis, no se llama a nada.',
    src: 'Origen', dst: 'Destino', proto: 'protocolo', port: 'puerto', run: '▶ analizar', swap: '⇅ invertir', internet: '🌐 Internet', ipAddr: 'dirección IP…', search: 'recurso (nombre, id, IP)…',
    pick: 'elija', ok: '✔ accesible', bad: '✖ bloqueado', unk: '? imposible de saber con el inventario', noEp: 'ninguna interfaz de red conocida para este recurso', many: (n: number) => `${n} interfaces: se analiza la primera, elija otra abajo`,
    aws: 'AWS Reachability Analyzer', awsNote: 'Análisis hecho por AWS (transit gateways, firewalls, listas de prefijos incluidos). Crea un «network insights path» (gratis) y luego un análisis facturado unos 0,10 $. Puente lanzado con --write.',
    awsRun: '▶ lanzar el análisis AWS (≈ 0,10 $)', awsConfirm: 'confirmar: análisis facturado ≈ 0,10 $', noWrite: 'puente en solo lectura: relánzelo con --write', running: 'análisis AWS en curso…',
    found: 'camino encontrado', notFound: 'sin camino', past: 'Análisis ya hechos (lectura gratuita)', loadPast: 'leer', none: 'ninguno', needEni: 'AWS necesita una interfaz de red, una instancia o un gateway de internet en cada lado',
    from: 'desde', step: 'etapa', open: 'abrir', hint: 'Consejo: desde la vista ⛓ caminos, «probar» rellena el balanceador hacia sus destinos.',
  },
};

const STEPS: Record<string, [string, string]> = {
  'route': ['route', 'ruta'], 'return route': ['route de retour', 'ruta de vuelta'], 'public address': ['adresse publique', 'dirección pública'], 'address': ['adresse', 'dirección'],
  'internet gateway': ['passerelle internet', 'gateway de internet'], 'network ACL in': ['ACL réseau entrée', 'ACL de red entrada'], 'network ACL out': ['ACL réseau sortie', 'ACL de red salida'],
  'network ACL out (answer)': ['ACL réseau sortie (réponse)', 'ACL de red salida (respuesta)'], 'network ACL in (answer)': ['ACL réseau entrée (réponse)', 'ACL de red entrada (respuesta)'],
  'security group in': ['groupe de sécurité entrée', 'grupo de seguridad entrada'], 'security group out': ['groupe de sécurité sortie', 'grupo de seguridad salida'],
  'peering': ['peering', 'peering'], 'NAT gateway': ['passerelle NAT', 'gateway NAT'], 'NAT gateway route': ['route de la passerelle NAT', 'ruta del gateway NAT'],
};

const btn = 'border border-terminal-green/40 text-terminal-green rounded px-2 hover:bg-terminal-green/10';
const field = 'bg-transparent border border-terminal-green/40 rounded px-1 text-terminal-white';

interface Side { mode: 'res' | 'internet' | 'ip'; key: string; ip: string; idx: number }

export class ReachView {
  private T;
  private s: Side = { mode: 'res', key: '', ip: '', idx: 0 };
  private d: Side = { mode: 'res', key: '', ip: '', idx: 0 };
  private proto: Proto = 'tcp';
  private port = 443;
  private armed = false;

  constructor(private el: HTMLElement, private ctx: Ctx) {
    const T = (this.T = L[ctx.lang]);
    el.innerHTML = `<div class="text-xs space-y-2">
      <div class="flex flex-wrap items-center gap-2"><b class="text-terminal-cyan text-sm">⇄ ${T.title}</b></div>
      <p class="text-terminal-dim max-w-4xl">${T.intro}</p>
      <div class="grid md:grid-cols-2 gap-3">${(['s', 'd'] as const).map((w) => `<div class="border border-terminal-green/20 rounded p-2 space-y-1" data-side="${w}">
        <b class="text-terminal-yellow">${w === 's' ? T.src : T.dst}</b>
        <div class="flex flex-wrap gap-1">
          <input data-i="${w}q" class="${field} flex-1 min-w-[12rem]" placeholder="${T.search}" list="aws-reach-list" autocomplete="off" spellcheck="false" />
          <button type="button" data-i="${w}net" class="${btn}">${T.internet}</button>
          <input data-i="${w}ip" class="${field} w-36" placeholder="${T.ipAddr}" autocomplete="off" spellcheck="false" />
        </div>
        <div data-i="${w}eps" class="text-terminal-dim"></div></div>`).join('')}</div>
      <datalist id="aws-reach-list"></datalist>
      <div class="flex flex-wrap items-center gap-2">
        <label class="text-terminal-dim">${T.proto} <select data-i="proto" class="${field}"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="-1">all</option></select></label>
        <label class="text-terminal-dim">${T.port} <input data-i="port" class="${field} w-20" value="443" inputmode="numeric" /></label>
        <span class="flex gap-1">${[22, 80, 443, 3306, 5432, 6379, 8080].map((p) => `<button type="button" data-port="${p}" class="chip ${btn}">${p}</button>`).join('')}</span>
        <button type="button" data-i="swap" class="${btn}">${T.swap}</button>
        <button type="button" data-i="run" class="${btn} text-terminal-cyan">${T.run}</button>
      </div>
      <div data-i="out"></div>
      <div class="border-t border-terminal-green/20 pt-2 space-y-1">
        <b class="text-terminal-yellow">${T.aws}</b><p class="text-terminal-dim max-w-4xl">${T.awsNote}</p>
        <div class="flex flex-wrap gap-2 items-center"><button type="button" data-i="awsrun" class="border border-terminal-yellow/50 text-terminal-yellow rounded px-2 hover:bg-terminal-yellow/10">${T.awsRun}</button>
        <button type="button" data-i="past" class="${btn}">${T.past} · ${T.loadPast}</button><span data-i="awsmsg" class="text-terminal-dim"></span></div>
        <div data-i="awsout"></div>
      </div>
      <p class="text-terminal-dim">${T.hint}</p></div>`;
    el.addEventListener('click', (e) => this.click(e as MouseEvent));
    el.addEventListener('change', (e) => this.change(e));
    el.addEventListener('keydown', (e) => { if ((e as KeyboardEvent).key === 'Enter' && (e.target as HTMLElement).tagName === 'INPUT') { this.change(e); this.run(); } });
  }

  private q = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-i="${s}"]`) as E;
  private inv = () => this.ctx.inv();
  private candidates(): Res[] {
    const inv = this.inv();
    return inv ? inv.res.filter((r) => NET_KINDS.has(r.kind) && r.state !== 'term') : [];
  }
  private label = (r: Res) => `${r.name} · ${r.kind} · ${r.region}${r.acct ? ' · ' + r.acct : ''} ⟨${r.key}⟩`;

  /** Fills the form (from the paths view: a load balancer to a target, or a resource alone) */
  open(o?: { src?: string; dst?: string; port?: number; proto?: Proto; srcInternet?: boolean }) {
    this.refreshList();
    if (o) {
      if (o.srcInternet) this.s = { mode: 'internet', key: '', ip: '', idx: 0 };
      else if (o.src) this.s = { mode: 'res', key: o.src, ip: '', idx: 0 };
      if (o.dst) this.d = { mode: 'res', key: o.dst, ip: '', idx: 0 };
      if (o.port) this.port = o.port;
      if (o.proto) this.proto = o.proto;
    }
    this.syncForm();
    if (o && (this.s.key || this.s.mode !== 'res') && (this.d.key || this.d.mode !== 'res')) this.run();
  }

  /** The inventory changed: the resources offered follow */
  refreshList() {
    const list = this.el.querySelector('#aws-reach-list');
    if (list) list.innerHTML = this.candidates().slice(0, 3000).map((r) => `<option value="${esc(this.label(r))}"></option>`).join('');
  }

  private syncForm() {
    for (const w of ['s', 'd'] as const) {
      const side = this[w];
      const r = side.key ? this.inv()?.res.find((x) => x.key === side.key) : undefined;
      this.q<HTMLInputElement>(`${w}q`).value = side.mode === 'res' && r ? this.label(r) : '';
      this.q<HTMLInputElement>(`${w}ip`).value = side.mode === 'ip' ? side.ip : '';
      this.q(`${w}net`).setAttribute('aria-pressed', String(side.mode === 'internet'));
      this.renderEps(w);
    }
    this.q<HTMLSelectElement>('proto').value = this.proto;
    this.q<HTMLInputElement>('port').value = String(this.port);
  }

  private eps(w: 's' | 'd'): Endpoint[] {
    const side = this[w];
    const inv = this.inv();
    if (side.mode === 'internet') return [{ label: this.T.internet, kind: 'internet', ip: side.ip, sgs: [] }];
    if (side.mode === 'ip') {
      // an address of the inventory (ENI) is that ENI; anything else is outside
      const e = inv?.res.find((x) => x.kind === 'network interface' && ((x.raw.PrivateIpAddresses ?? []).some((a: any) => a.PrivateIpAddress === side.ip) || x.raw.Association?.PublicIp === side.ip));
      if (e && inv) return [eniEp(e, `${side.ip} · ${e.id}`)];
      return [{ label: side.ip, kind: isPrivate(side.ip) ? 'ip' : 'internet', ip: side.ip, sgs: [] }];
    }
    const r = inv?.res.find((x) => x.key === side.key);
    return r && inv ? endpointsOf(inv, r) : [];
  }

  private renderEps(w: 's' | 'd') {
    const side = this[w];
    const box = this.q(`${w}eps`);
    if (side.mode !== 'res' || !side.key) { box.innerHTML = side.mode === 'internet' ? `${this.T.internet}${w === 's' ? ` · ${this.T.ipAddr} <input data-i="${w}netip" class="${field} w-36" value="${esc(side.ip)}" />` : ''}` : ''; return; }
    const eps = this.eps(w);
    if (!eps.length) { box.innerHTML = `<span class="text-terminal-yellow">${this.T.noEp}</span>`; return; }
    box.innerHTML = (eps.length > 1 ? `<div>${this.T.many(eps.length)}</div>` : '') + eps.slice(0, 20).map((e, i) =>
      `<label class="flex gap-1 items-center"><input type="radio" name="aws-reach-${w}" data-ep="${w}" value="${i}" ${i === side.idx ? 'checked' : ''} />
        <span class="text-terminal-white">${esc(e.eni ?? '')}</span> ${esc(e.ip)}${e.pubIp ? ` · ${esc(e.pubIp)}` : ''} · ${esc(e.subnet ?? '?')} · ${esc(e.sgs.join(', ') || '—')}</label>`).join('');
  }

  private change(e: Event) {
    const t = e.target as HTMLInputElement;
    const i = t.dataset.i ?? '';
    const w = i[0] as 's' | 'd';
    if (i === 'sq' || i === 'dq') {
      const m = t.value.match(/⟨(.+)⟩$/);
      const inv = this.inv();
      let key = m?.[1] ?? '';
      if (!key && t.value.trim() && inv) {
        const v = t.value.trim().toLowerCase();
        key = this.candidates().find((r) => r.id.toLowerCase() === v || r.name.toLowerCase() === v)?.key ?? '';
        if (!key && isIp(t.value.trim())) { this[w] = { mode: 'ip', key: '', ip: t.value.trim(), idx: 0 }; this.syncForm(); return; }
      }
      if (key) { this[w] = { mode: 'res', key, ip: '', idx: 0 }; this.syncForm(); }
    } else if (i === 'sip' || i === 'dip') {
      const v = t.value.trim();
      if (v) { this[w] = { mode: 'ip', key: '', ip: v, idx: 0 }; this.syncForm(); }
    } else if (i === 'snetip') this.s.ip = t.value.trim();
    else if (i === 'proto') this.proto = t.value as Proto;
    else if (i === 'port') this.port = Number(t.value) || 0;
    else if (t.dataset.ep) this[t.dataset.ep as 's' | 'd'].idx = Number(t.value);
  }

  private click(e: MouseEvent) {
    const t = e.target as HTMLElement;
    const b = t.closest('button') as HTMLButtonElement | null;
    const open = t.closest('[data-open]') as HTMLElement | null;
    if (open) { this.ctx.openRes(open.dataset.open!); return; }
    if (!b) return;
    if (b.dataset.port) { this.port = Number(b.dataset.port); this.q<HTMLInputElement>('port').value = b.dataset.port; if (this.proto === 'icmp' || this.proto === '-1') { this.proto = 'tcp'; this.q<HTMLSelectElement>('proto').value = 'tcp'; } this.run(); return; }
    const i = b.dataset.i;
    if (i === 'snet' || i === 'dnet') { const w = i[0] as 's' | 'd'; this[w] = { mode: 'internet', key: '', ip: '', idx: 0 }; this.syncForm(); }
    if (i === 'swap') { [this.s, this.d] = [this.d, this.s]; this.syncForm(); this.run(); }
    if (i === 'run') this.run();
    if (i === 'awsrun') this.awsRun(b);
    if (i === 'past') this.awsPast();
  }

  run() {
    const inv = this.inv();
    const out = this.q('out');
    this.armed = false;
    if (!inv) return;
    const se = this.eps('s'), de = this.eps('d');
    const src = se[Math.min(this.s.idx, se.length - 1)], dst = de[Math.min(this.d.idx, de.length - 1)];
    if (!src || !dst) { out.innerHTML = `<p class="text-terminal-dim">${!src ? this.T.src : this.T.dst} : ${this.T.pick}</p>`; return; }
    const v = analyze(inv, src, dst, this.proto, this.port);
    const head = v.ok === true ? `<span class="s-ok">${this.T.ok}</span>` : v.ok === false ? `<span class="s-bad">${this.T.bad}</span>` : `<span class="s-warn">${this.T.unk}</span>`;
    out.innerHTML = `<div class="border border-terminal-green/20 rounded p-2">
      <p class="text-sm">${head} <span class="text-terminal-white">${esc(src.label)}</span> → <span class="text-terminal-white">${esc(dst.label)}</span> · ${esc(this.proto === '-1' ? 'all' : this.proto)}${this.proto === 'tcp' || this.proto === 'udp' ? '/' + this.port : ''}</p>
      ${v.summary ? `<p class="${v.ok === false ? 'text-terminal-red' : 'text-terminal-yellow'}">${esc(this.ctx.lang === 'en' ? v.summary : v.summary.replace(/^[^:]+/, (x) => STEPS[x]?.[this.ctx.lang === 'fr' ? 0 : 1] ?? x))}</p>` : ''}
      <ol class="mt-1 space-y-0.5">${v.hops.map((h, n) => `<li class="flex gap-2"><span class="w-4 text-right text-terminal-dim">${n + 1}</span><span class="${h.ok === true ? 's-ok' : h.ok === false ? 's-bad' : 's-warn'}">${h.ok === true ? '✔' : h.ok === false ? '✖' : '?'}</span>
        <span class="text-terminal-yellow w-52 shrink-0">${esc(this.ctx.lang === 'en' ? h.step : STEPS[h.step]?.[this.ctx.lang === 'fr' ? 0 : 1] ?? h.step)}</span><span class="text-terminal-white">${esc(h.text)}</span>${h.key ? `<button type="button" data-open="${esc(h.key)}" class="text-terminal-cyan underline">${this.T.open}</button>` : ''}</li>`).join('')}</ol></div>`;
  }

  // ── AWS Reachability Analyzer ──

  private awsId(ep: Endpoint): string {
    if (ep.kind === 'internet') {
      return '';
    }
    if (ep.res?.kind === 'ec2 instance') return ep.res.id;
    return ep.eni ?? '';
  }

  private async awsRun(b: HTMLButtonElement) {
    const T = this.T;
    const m = this.q('awsmsg');
    const bridge = this.ctx.bridge();
    const info = this.ctx.info();
    if (!bridge) return;
    if (!info?.write) { m.textContent = T.noWrite; return; }
    const se = this.eps('s'), de = this.eps('d');
    const src = se[Math.min(this.s.idx, se.length - 1)], dst = de[Math.min(this.d.idx, de.length - 1)];
    if (!src || !dst) return;
    const inv = this.inv()!;
    const igwOf = (ep: Endpoint) => inv.res.find((x) => x.kind === 'internet gateway' && (x.raw.Attachments ?? []).some((a: any) => a.VpcId === ep.vpc))?.id ?? '';
    const other = src.kind === 'aws' ? src : dst;
    const source = src.kind === 'aws' ? this.awsId(src) : igwOf(other);
    const dest = dst.kind === 'aws' ? this.awsId(dst) : igwOf(other);
    if (!source || !dest) { m.textContent = T.needEni; return; }
    if (!this.armed) { this.armed = true; b.textContent = T.awsConfirm; setTimeout(() => { this.armed = false; b.textContent = T.awsRun; }, 8000); return; }
    this.armed = false; b.textContent = T.awsRun;
    const region = other.region ?? this.ctx.region();
    const params: Record<string, unknown> = { Source: source, Destination: dest, Protocol: this.proto === 'udp' ? 'udp' : 'tcp', TagSpecifications: [{ ResourceType: 'network-insights-path', Tags: [{ Key: 'Name', Value: `duvoux.net/aws ${src.label} → ${dst.label}`.slice(0, 250) }] }] };
    if (this.proto === 'tcp' || this.proto === 'udp') params.DestinationPort = this.port;
    if (dst.kind !== 'aws' && dst.ip) params.DestinationIp = dst.ip;
    if (src.kind !== 'aws' && src.ip) params.SourceIp = src.ip;
    try {
      m.textContent = T.running;
      const path = (await write(bridge, 'ec2', 'CreateNetworkInsightsPath', region, params)).result.NetworkInsightsPath;
      const an = (await write(bridge, 'ec2', 'StartNetworkInsightsAnalysis', region, { NetworkInsightsPathId: path.NetworkInsightsPathId })).result.NetworkInsightsAnalysis;
      let a = an;
      for (let i = 0; i < 60 && a?.Status === 'running'; i++) {
        await new Promise((r) => setTimeout(r, 3000));
        a = (await post<any>(bridge, '/call', { service: 'ec2', op: 'DescribeNetworkInsightsAnalyses', region, params: { NetworkInsightsAnalysisIds: [an.NetworkInsightsAnalysisId] } })).result.NetworkInsightsAnalyses?.[0] ?? a;
      }
      m.textContent = '';
      this.q('awsout').innerHTML = this.analysisHtml(a, `${src.label} → ${dst.label}`);
    } catch (e) {
      m.textContent = `${(e as AwsError).code ?? ''} ${(e as Error).message}`;
    }
  }

  private analysisHtml(a: any, title: string): string {
    const T = this.T;
    if (!a) return '';
    const comp = (c: any) => [c?.Id, c?.Name].filter(Boolean).join(' ');
    const found = a.NetworkPathFound;
    const expl = (a.Explanations ?? []).map((x: any) => {
      const parts = [x.ExplanationCode, comp(x.Component), x.SecurityGroup && `SG ${comp(x.SecurityGroup)}`, x.Acl && `ACL ${comp(x.Acl)}`, x.AclRule && `rule ${x.AclRule.RuleNumber} ${x.AclRule.RuleAction}`,
        x.RouteTable && `RT ${comp(x.RouteTable)}`, x.Direction, x.Port && `port ${x.Port}`, x.Protocols?.join(','), x.Address].filter(Boolean);
      return `<li class="text-terminal-red">✖ ${esc(parts.join(' · '))}</li>`;
    }).join('');
    const fwd = (a.ForwardPathComponents ?? []).map((c: any) => `<li>${esc(String(c.SequenceNumber ?? ''))} · ${esc(comp(c.Component))}${c.AclRule ? ` · ACL ${c.AclRule.RuleNumber} ${c.AclRule.RuleAction}` : ''}${c.SecurityGroupRule ? ` · SG ${esc(c.SecurityGroupRule.Direction ?? '')} ${esc(c.SecurityGroupRule.Cidr ?? c.SecurityGroupRule.SecurityGroupId ?? '')}` : ''}${c.RouteTableRoute ? ` · ${esc(c.RouteTableRoute.DestinationCidr ?? '')} → ${esc(c.RouteTableRoute.GatewayId ?? c.RouteTableRoute.NatGatewayId ?? c.RouteTableRoute.TransitGatewayId ?? '')}` : ''}</li>`).join('');
    return `<div class="border border-terminal-yellow/30 rounded p-2 mt-1"><p>${found === true ? `<span class="s-ok">✔ ${T.found}</span>` : found === false ? `<span class="s-bad">✖ ${T.notFound}</span>` : esc(a.Status ?? '')} · ${esc(title)} · <span class="text-terminal-dim">${esc(a.NetworkInsightsAnalysisId ?? '')} ${esc(a.StartDate ?? '')}</span></p>
      ${a.StatusMessage ? `<p class="text-terminal-yellow">${esc(a.StatusMessage)}</p>` : ''}${expl ? `<ul>${expl}</ul>` : ''}${fwd ? `<ol class="text-terminal-dim">${fwd}</ol>` : ''}</div>`;
  }

  private async awsPast() {
    const bridge = this.ctx.bridge();
    if (!bridge) return;
    const region = this.ctx.region();
    const m = this.q('awsmsg');
    try {
      const paths = (await post<any>(bridge, '/call', { service: 'ec2', op: 'DescribeNetworkInsightsPaths', region, params: {} })).result.NetworkInsightsPaths ?? [];
      const ans = (await post<any>(bridge, '/call', { service: 'ec2', op: 'DescribeNetworkInsightsAnalyses', region, params: {}, maxItems: 50 })).result.NetworkInsightsAnalyses ?? [];
      const name = (id: string) => { const p = paths.find((x: any) => x.NetworkInsightsPathId === id); return p ? `${p.Source} → ${p.Destination}${p.DestinationPort ? ':' + p.DestinationPort : ''} (${p.Protocol})` : id; };
      m.textContent = '';
      this.q('awsout').innerHTML = ans.length ? ans.sort((a: any, b: any) => String(b.StartDate).localeCompare(String(a.StartDate))).slice(0, 20).map((a: any) => this.analysisHtml(a, name(a.NetworkInsightsPathId))).join('') : `<p class="text-terminal-dim">${this.T.none} (${esc(region)})</p>`;
    } catch (e) {
      m.textContent = `${(e as AwsError).code ?? ''} ${(e as Error).message}`;
    }
  }
}
