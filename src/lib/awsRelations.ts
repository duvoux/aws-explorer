// /aws relations: what each resource is linked to, in both directions. Generic first: every ID or ARN found anywhere
// in a resource's JSON (InstanceId, SubnetId, VpcConfig.SecurityGroupIds, Tags…) that names another resource of the
// inventory is a link; then a few rules for links the JSON only implies (main route table of a subnet, ENI of a
// Lambda or of a load balancer, ECS task → service, target group IP → ENI, CloudFront → S3 / ELB origin…).
// Also: the neighbourhood graph drawn in the detail panel.

import type { Inventory, Res, State } from './aws';
import { LOOK, stateColors } from './awsLook';

/** EC2-style IDs (i-…, vpc-…, subnet-…): a link even when the resource is not in the inventory */
const ID_RE = /^(i|vol|vpc|subnet|sg|eni|rtb|igw|eigw|nat|eipalloc|acl|vpce|pcx|tgw|tgw-attach|lt|ami|snap|key|vgw|cgw|vpn|fl|fs|fsmt|sir|dopt|elbv2|lb)-[0-9a-f]{8,17}$/;
/** Kinds whose name is used as a reference elsewhere (CloudWatch dimensions, log configs, origins…) */
const NAMED = new Set(['log group', 's3 bucket', 'auto scaling group', 'eks cluster', 'lambda function', 'dynamodb table', 'sqs queue',
  'rds instance', 'rds cluster', 'iam role', 'ecs cluster', 'kinesis stream', 'firehose stream', 'state machine', 'sns topic', 'codebuild project', 'glue job', 'classic load balancer']);
const SKIP_KEYS = new Set(['OwnerId', 'RequesterId', 'AccountId', 'ownerId', 'Owner']);

export interface Edge { key: string; via: string; dir: 'out' | 'in' }

export class Relations {
  readonly byKey = new Map<string, Res>();
  private byRef = new Map<string, Res[]>();
  private out = new Map<string, Map<string, string>>();
  private inc = new Map<string, Map<string, string>>();
  private unknown = new Map<string, Map<string, string>>();

  constructor(inv: Inventory) {
    const ref = (k: string, r: Res) => {
      if (!k || k.length < 3) return;
      const l = this.byRef.get(k);
      if (!l) this.byRef.set(k, [r]);
      else if (!l.includes(r)) l.push(r);
    };
    for (const r of inv.res) {
      this.byKey.set(r.key, r);
      ref(r.id, r);
      if (NAMED.has(r.kind) && r.name !== r.id) ref(r.name, r);
      if (r.id.startsWith('arn:')) {
        const resPart = r.id.split(':').slice(5).join(':');
        if (r.kind === 'load balancer') { ref(resPart, r); ref(resPart.replace(/^loadbalancer\//, ''), r); }
        if (r.kind === 'target group') ref(resPart, r);
      }
      if (r.raw?.AutoScalingGroupName && r.kind === 'auto scaling group') ref(r.raw.AutoScalingGroupName, r);
      if (r.raw?.DNSName && (r.kind === 'load balancer' || r.kind === 'classic load balancer')) ref(String(r.raw.DNSName).toLowerCase(), r);
      if (r.kind === 'sqs queue') ref(`queue:${r.name}`, r);
      if (r.kind === 'kms key' && r.raw?.AliasArn) ref(r.raw.AliasArn, r);
      if (r.kind === 'ecs task definition' || r.kind === 'iam policy') ref(r.id, r);
    }
    for (const r of inv.res) this.scan(r);
    this.rules(inv);
  }

  private find(v: string): Res[] {
    let l = this.byRef.get(v);
    if (l) return l;
    if (v.startsWith('arn:')) {
      l = this.byRef.get(v.replace(/:\*$/, '')) ?? this.byRef.get(v.replace(/:[^:/]+$/, '')) ?? this.byRef.get(v.split(/[:/]/).pop() ?? '');
      if (l && ID_RE.test(v.split(/[:/]/).pop() ?? '') || (l && v.includes(':sqs:'))) return l;
      if (l && /:(function|log-group|table|stateMachine|role|cluster|stream|deliverystream):/.test(v.replace(/\//g, ':'))) return l;
      return this.byRef.get(v.replace(/:\*$/, '')) ?? this.byRef.get(v.replace(/:[^:/]+$/, '')) ?? [];
    }
    return [];
  }

  link(from: Res, to: Res, via: string) {
    if (from.key === to.key) return;
    // several accounts: the same account seen through two profiles is two copies, never linked to each other
    if (from.acct !== to.acct && from.account === to.account) return;
    const o = this.out.get(from.key) ?? this.out.set(from.key, new Map()).get(from.key)!;
    if (!o.has(to.key)) o.set(to.key, via);
    const i = this.inc.get(to.key) ?? this.inc.set(to.key, new Map()).get(to.key)!;
    if (!i.has(from.key)) i.set(from.key, via);
  }

  private scan(r: Res) {
    const seen = new Set<string>();
    const visit = (v: any, path: string, depth: number) => {
      if (depth > 9 || v === null || v === undefined) return;
      if (typeof v === 'string') {
        if (v.length > 2048) return;
        for (const raw of v.includes(',') && !v.includes('{') ? v.split(',') : [v]) {
          const c = raw.trim();
          if (!c || c === r.id || seen.has(c)) continue;
          seen.add(c);
          // another account's resource only through an ARN naming that account (names and bare ids stay in one account)
          const hit = this.find(c).filter((x) => x.key !== r.key && !(x.id === r.id && x.kind === r.kind) &&
            (x.acct === r.acct || (c.startsWith('arn:') && c.split(':')[4] === x.account)));
          if (hit.length) for (const h of hit) this.link(r, h, path || 'id');
          else if (ID_RE.test(c) || /^arn:aws[\w-]*:[\w-]+:/.test(c)) {
            const u = this.unknown.get(r.key) ?? this.unknown.set(r.key, new Map()).get(r.key)!;
            if (!u.has(c)) u.set(c, path);
          }
        }
        return;
      }
      if (Array.isArray(v)) {
        for (const x of v.slice(0, 500)) visit(x, path, depth + 1);
        return;
      }
      if (typeof v === 'object') {
        // CloudWatch dimensions: [{Name, Value}]
        if (typeof v.Name === 'string' && typeof v.Value === 'string' && Object.keys(v).length <= 3) { visit(v.Value, `${path}.${v.Name}`, depth + 1); return; }
        for (const [k, x] of Object.entries(v)) if (!SKIP_KEYS.has(k)) visit(x, path ? `${path}.${k}` : k, depth + 1);
      }
    };
    // ECS tasks and SSM instances share IDs with EC2: the bare id of an ec2 instance is a link from the SSM side only
    visit(r.raw, '', 0);
  }

  /** Links the JSON implies without naming them */
  private rules(inv: Inventory) {
    const kind = (k: string) => inv.res.filter((r) => r.kind === k);
    // Subnets without an explicit route table use the main one of their VPC
    const explicit = new Set<string>();
    const mainOf = new Map<string, Res>();
    for (const rt of kind('route table')) {
      for (const a of rt.raw.Associations ?? []) {
        if (a.SubnetId) explicit.add(a.SubnetId);
        if (a.Main) mainOf.set(rt.vpc, rt);
      }
    }
    for (const s of kind('subnet')) {
      const rt = mainOf.get(s.vpc);
      if (rt && !explicit.has(s.id)) this.link(s, rt, 'main route table');
    }
    // ENIs: owner told by the description
    const fns = kind('lambda function');
    const lbs = new Map<string, Res>();
    for (const lb of [...kind('load balancer'), ...kind('classic load balancer')]) lbs.set(lb.kind === 'load balancer' ? lb.id.split(':loadbalancer/')[1] ?? '' : lb.name, lb);
    const enis = kind('network interface');
    const byIp = new Map<string, Res>();
    for (const e of enis) {
      for (const ip of e.raw.PrivateIpAddresses ?? []) if (ip.PrivateIpAddress) byIp.set(`${e.vpc}|${ip.PrivateIpAddress}`, e);
      const d: string = e.raw.Description ?? '';
      if (d.startsWith('AWS Lambda VPC ENI-')) {
        const f = fns.filter((x) => d.startsWith(`AWS Lambda VPC ENI-${x.name}-`)).sort((a, b) => b.name.length - a.name.length)[0];
        if (f) this.link(e, f, 'Description (Lambda)');
      }
      if (d.startsWith('ELB ')) {
        const lb = lbs.get(d.slice(4));
        if (lb) this.link(e, lb, 'Description (ELB)');
      }
      if (e.raw.RequesterId === 'amazon-rds' || d === 'RDSNetworkInterface') {
        for (const db of kind('rds instance')) if (db.vpc === e.vpc && (db.raw.VpcSecurityGroups ?? []).some((g: any) => (e.raw.Groups ?? []).some((x: any) => x.GroupId === g.VpcSecurityGroupId))) this.link(e, db, 'security group (RDS)');
      }
    }
    // Target group targets given by IP: the ENI that holds the IP
    for (const tg of kind('target group')) {
      for (const t of tg.raw.Targets ?? []) {
        const e = byIp.get(`${tg.vpc}|${t.Target?.Id}`);
        if (e) this.link(tg, e, `Targets (${t.TargetHealth?.State ?? '?'})`);
      }
    }
    // ECS task → its service (group = service:NAME, same cluster)
    const svcs = kind('ecs service');
    for (const t of kind('ecs task')) {
      const g: string = t.raw.group ?? '';
      if (!g.startsWith('service:')) continue;
      const s = svcs.find((x) => x.name === g.slice(8) && x.raw.clusterArn === t.raw.clusterArn);
      if (s) this.link(t, s, 'group');
    }
    // Lambda → its log group (default name)
    const lgs = new Map(kind('log group').map((l) => [l.name, l] as const));
    for (const f of fns) {
      const lg = lgs.get(f.raw.LoggingConfig?.LogGroup ?? `/aws/lambda/${f.name}`);
      if (lg) this.link(f, lg, 'logs');
    }
    for (const sm of kind('state machine')) { /* logs are in DescribeStateMachine, not listed: nothing to do */ void sm; }
    // CloudFront origins: S3 buckets and load balancers by domain name
    const buckets = new Map(kind('s3 bucket').map((b) => [b.name, b] as const));
    for (const d of kind('cloudfront distribution')) {
      for (const o of d.raw.Origins?.Items ?? []) {
        const dn = String(o.DomainName ?? '').toLowerCase();
        const b = buckets.get(dn.replace(/\.s3([.-][a-z0-9-]+)?\.amazonaws\.com$/, '').replace(/\.s3-website[.-][a-z0-9-]+\.amazonaws\.com$/, ''));
        if (b && dn !== b.name) this.link(d, b, `Origins (${o.Id})`);
        for (const lb of this.byRef.get(dn) ?? []) this.link(d, lb, `Origins (${o.Id})`);
      }
    }
    // API Gateway / Route 53 / others: what their list answer carries is already scanned
  }

  edges(key: string): Edge[] {
    const out = [...(this.out.get(key) ?? [])].map(([k, via]) => ({ key: k, via, dir: 'out' as const }));
    const seen = new Set(out.map((e) => e.key));
    const inc = [...(this.inc.get(key) ?? [])].filter(([k]) => !seen.has(k)).map(([k, via]) => ({ key: k, via, dir: 'in' as const }));
    return [...out, ...inc];
  }

  /** IDs and ARNs a resource names that are not in the inventory (other region, other account, type not listed…) */
  unknownRefs(key: string): { ref: string; via: string }[] {
    return [...(this.unknown.get(key) ?? [])].map(([ref, via]) => ({ ref, via }));
  }

  degree(key: string) { return (this.out.get(key)?.size ?? 0) + (this.inc.get(key)?.size ?? 0); }

  /** Resources within `depth` links of key (breadth first, at most max) */
  around(key: string, depth: number, max = 90): { key: string; level: number; parent: string | null }[] {
    const out = [{ key, level: 0, parent: null as string | null }];
    const seen = new Set([key]);
    let front = [key];
    for (let lv = 1; lv <= depth && out.length < max; lv++) {
      const next: string[] = [];
      for (const k of front) {
        // big hubs (a VPC with 300 members) are not expanded beyond the first level
        if (lv > 1 && this.degree(k) > 40) continue;
        for (const e of this.edges(k)) {
          if (seen.has(e.key) || out.length >= max) continue;
          seen.add(e.key);
          out.push({ key: e.key, level: lv, parent: k });
          next.push(e.key);
        }
      }
      front = next;
    }
    return out;
  }
}

// ── Neighbourhood graph (canvas): the resource in the middle, its links on a ring, theirs on an outer ring ──

const TERM_COLOR: Record<State, string> = { ok: '#22c55e', warn: '#eab308', bad: '#ef4444', pending: '#f97316', done: '#6b7280', term: '#9ca3af' };

export function drawGraph(canvas: HTMLCanvasElement, rel: Relations, key: string, depth: number, onOpen: (key: string) => void, onHover?: (r: Res | null, x: number, y: number) => void): () => void {
  const nodes = rel.around(key, depth);
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  const W = canvas.clientWidth || 600, H = canvas.clientHeight || 360;
  canvas.width = W * dpr; canvas.height = H * dpr;
  const ctx = canvas.getContext('2d')!;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const cx = W / 2, cy = H / 2;
  const R1 = Math.min(W, H) * 0.3, R2 = Math.min(W, H) * 0.46;
  const pos = new Map<string, { x: number; y: number; a: number; r: Res; level: number }>();
  const center = rel.byKey.get(key)!;
  pos.set(key, { x: cx, y: cy, a: 0, r: center, level: 0 });
  const l1 = nodes.filter((n) => n.level === 1).sort((a, b) => (rel.byKey.get(a.key)!.kind).localeCompare(rel.byKey.get(b.key)!.kind));
  l1.forEach((n, i) => {
    const a = (i / Math.max(1, l1.length)) * Math.PI * 2 - Math.PI / 2;
    pos.set(n.key, { x: cx + Math.cos(a) * R1 * (W / Math.min(W, H)) * 0.9, y: cy + Math.sin(a) * R1, a, r: rel.byKey.get(n.key)!, level: 1 });
  });
  // outer ring: children spread around their parent's angle
  const byParent = new Map<string, typeof nodes>();
  for (const n of nodes.filter((x) => x.level >= 2)) (byParent.get(n.parent!) ?? byParent.set(n.parent!, []).get(n.parent!)!).push(n);
  const span = (Math.PI * 2) / Math.max(1, l1.length);
  for (const [p, kids] of byParent) {
    const pa = pos.get(p)?.a ?? 0;
    kids.forEach((n, i) => {
      const a = pa + (kids.length === 1 ? 0 : (i / (kids.length - 1) - 0.5) * span * 0.9);
      pos.set(n.key, { x: cx + Math.cos(a) * R2 * (W / Math.min(W, H)) * 0.9, y: cy + Math.sin(a) * R2, a, r: rel.byKey.get(n.key)!, level: n.level });
    });
  }
  const css = getComputedStyle(document.documentElement);
  const fg = css.getPropertyValue('--t-white').trim() || '#ddd', dim = css.getPropertyValue('--t-dim').trim() || '#888', cyan = css.getPropertyValue('--t-cyan').trim() || '#0ff';
  const COLOR = stateColors(TERM_COLOR);
  let hover: string | null = null;
  const draw = () => {
    ctx.clearRect(0, 0, W, H);
    ctx.lineWidth = 1;
    for (const n of nodes) {
      if (!n.parent) continue;
      const a = pos.get(n.parent), b = pos.get(n.key);
      if (!a || !b) continue;
      ctx.strokeStyle = hover && (hover === n.key || hover === n.parent) ? cyan : 'rgba(150,150,150,0.35)';
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
    }
    ctx.font = LOOK ? `12px ${css.getPropertyValue('--lk-font') || 'sans-serif'}` : '11px ui-monospace, monospace';
    ctx.textAlign = 'center';
    const many = nodes.length > 18;
    // where a label is already written: in this look the next one goes lower, or is left out
    const taken: [number, number, number][] = [];
    const free = (text: string, x: number, y: number) => {
      const w = ctx.measureText(text).width / 2 + 3;
      if (taken.some(([a, b, c]) => Math.abs(b - y) < 12 && Math.abs(a - x) < c + w)) return false;
      taken.push([x, y, w]);
      return true;
    };
    for (const [k, p] of pos) {
      const rad = p.level === 0 ? 9 : p.level === 1 ? 6 : 4;
      ctx.fillStyle = COLOR[p.r.state];
      ctx.beginPath(); ctx.arc(p.x, p.y, rad, 0, Math.PI * 2); ctx.fill();
      if (k === hover || p.level === 0) { ctx.strokeStyle = cyan; ctx.lineWidth = 2; ctx.stroke(); ctx.lineWidth = 1; }
      if (p.level <= 1 || !many || k === hover) {
        ctx.fillStyle = p.level === 0 ? cyan : p.level === 1 ? fg : dim;
        const label = p.r.name.length > 26 ? p.r.name.slice(0, 25) + '…' : p.r.name;
        if (!LOOK) ctx.fillText(label, p.x, p.y + rad + 11);
        else { const y = [11, 24, 37].map((d) => p.y + rad + d).find((v) => free(label, p.x, v)); if (y || k === hover) ctx.fillText(label, p.x, y ?? p.y + rad + 11); }
        if (p.level <= 1 && (!LOOK || free(p.r.kind, p.x, p.y - rad - 4))) { ctx.fillStyle = dim; ctx.fillText(p.r.kind, p.x, p.y - rad - 4); }
      }
    }
  };
  draw();
  const at = (e: MouseEvent) => {
    const b = canvas.getBoundingClientRect();
    const x = e.clientX - b.left, y = e.clientY - b.top;
    let best: string | null = null, bd = 144;
    for (const [k, p] of pos) { const d = (p.x - x) ** 2 + (p.y - y) ** 2; if (d < bd) { bd = d; best = k; } }
    return { k: best, x, y };
  };
  const move = (e: MouseEvent) => {
    const { k, x, y } = at(e);
    if (k !== hover) { hover = k; draw(); }
    canvas.style.cursor = k && k !== key ? 'pointer' : 'default';
    onHover?.(k ? pos.get(k)!.r : null, x, y);
  };
  const click = (e: MouseEvent) => { const { k } = at(e); if (k && k !== key) onOpen(k); };
  const leave = () => { hover = null; draw(); onHover?.(null, 0, 0); };
  canvas.addEventListener('mousemove', move);
  canvas.addEventListener('click', click);
  canvas.addEventListener('mouseleave', leave);
  return () => { canvas.removeEventListener('mousemove', move); canvas.removeEventListener('click', click); canvas.removeEventListener('mouseleave', leave); };
}
