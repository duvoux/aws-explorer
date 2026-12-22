// /aws demo (#demo): a fictitious AWS account simulated in the page, in place of the local bridge. Nothing is real
// and nothing leaves the browser. It answers the bridge's own API (/bridge, /services, /op, /call, /write, /tail,
// /ssm/*) with the shapes boto3 gives, for the services the page reads, and applies the changes made from the page
// (start the database, revoke a rule, delete a volume…). Every write also lands in CloudTrail, under the user "demo".
//
// What to find (the banner lists it): the payments service fails because its database was stopped during the night
// (ECS 1/3, unhealthy targets, a 5xx alarm, "connection refused" in the logs, StopDBInstance in CloudTrail); SSH open
// to the world; an unencrypted volume attached to nothing; a CloudFormation stack rolled back; an instance forgotten in
// another region; a load balancer host (admin.example.org) its certificate does not cover; a degraded EKS add-on and
// no IAM OIDC provider for the cluster; and on the identity side, a console user without MFA, a 400-day-old access key, a role anyone can
// assume and a "*:*" policy.

import { demoNet } from './awsDemoNet';
import { isBilled, type OpCount } from './awsCost';

type J = any;
const ACCOUNT = '123456789012';
const REGION = 'eu-west-3';
const OTHER = 'eu-west-1';
const REGIONS = [REGION, OTHER, 'us-east-1'];
const ME = `arn:aws:iam::${ACCOUNT}:user/demo`;
const T0 = Date.now();
const S = 1e3, MIN = 60e3, H = 3600e3, D = 86400e3;
const iso = (t: number) => new Date(t).toISOString();
const ago = (ms: number) => iso(T0 - ms);
const arn = (svc: string, res: string, region = REGION) => `arn:aws:${svc}:${region}:${ACCOUNT}:${res}`;
const tagList = (o: Record<string, string>) => Object.entries(o).map(([Key, Value]) => ({ Key, Value }));
const tail = (s: string) => s.split(/[:/]/).pop() ?? s;

class DemoError extends Error {
  constructor(public status: number, public code: string, message: string) { super(message); }
}

// ── Network ──
const VPC = 'vpc-0a1b2c3d4e5f60001', VPC_DEF = 'vpc-0d3f4a5b6c7d80002';
const AZ = ['eu-west-3a', 'eu-west-3b'];
const SUBNETS = [
  { id: 'subnet-0pub0000000000a01', name: 'prod-public-a', az: AZ[0], cidr: '10.0.0.0/24', pub: true, free: 245 },
  { id: 'subnet-0pub0000000000b02', name: 'prod-public-b', az: AZ[1], cidr: '10.0.1.0/24', pub: true, free: 248 },
  { id: 'subnet-0prv0000000000a03', name: 'prod-private-a', az: AZ[0], cidr: '10.0.10.0/24', pub: false, free: 236 },
  { id: 'subnet-0prv0000000000b04', name: 'prod-private-b', az: AZ[1], cidr: '10.0.11.0/24', pub: false, free: 239 },
];
// More VPCs, transit gateway, network firewall (awsDemoNet.ts)
const IGW = 'igw-0c1d2e3f4a5b60003', NAT = 'nat-0e1f2a3b4c5d60004';
const NET = demoNet(ACCOUNT, VPC, NAT);
const PUB = SUBNETS.filter((s) => s.pub), PRV = SUBNETS.filter((s) => !s.pub);
const SG = { alb: 'sg-0a11b22c33d44e501', web: 'sg-0a11b22c33d44e502', app: 'sg-0a11b22c33d44e503', db: 'sg-0a11b22c33d44e504', bastion: 'sg-0a11b22c33d44e505', def: 'sg-0a11b22c33d44e506' };

const rule = (proto: string, from: number, to: number, cidrs: string[], groups: string[] = [], desc = '') => ({
  IpProtocol: proto, FromPort: from, ToPort: to, IpRanges: cidrs.map((c) => ({ CidrIp: c, ...(desc ? { Description: desc } : {}) })), Ipv6Ranges: [], PrefixListIds: [],
  UserIdGroupPairs: groups.map((g) => ({ GroupId: g, UserId: ACCOUNT })),
});
const ALL_OUT = [{ IpProtocol: '-1', IpRanges: [{ CidrIp: '0.0.0.0/0' }], Ipv6Ranges: [], PrefixListIds: [], UserIdGroupPairs: [] }];
const sgs: J[] = [
  { GroupId: SG.alb, GroupName: 'shop-alb', Description: 'public load balancer', VpcId: VPC, IpPermissions: [rule('tcp', 443, 443, ['0.0.0.0/0']), rule('tcp', 80, 80, ['0.0.0.0/0'])], IpPermissionsEgress: ALL_OUT },
  { GroupId: SG.web, GroupName: 'shop-web', Description: 'web servers', VpcId: VPC, IpPermissions: [rule('tcp', 80, 80, [], [SG.alb]), rule('tcp', 22, 22, [], [SG.bastion])], IpPermissionsEgress: ALL_OUT },
  { GroupId: SG.app, GroupName: 'shop-app', Description: 'ECS services', VpcId: VPC, IpPermissions: [rule('tcp', 8080, 8080, [], [SG.alb])], IpPermissionsEgress: ALL_OUT },
  { GroupId: SG.db, GroupName: 'shop-db', Description: 'PostgreSQL', VpcId: VPC, IpPermissions: [rule('tcp', 5432, 5432, [], [SG.app, SG.bastion])], IpPermissionsEgress: ALL_OUT },
  // problem: SSH open to the world
  { GroupId: SG.bastion, GroupName: 'legacy-bastion', Description: 'bastion', VpcId: VPC, IpPermissions: [rule('tcp', 22, 22, ['0.0.0.0/0'], [], 'temporary, for the debug')], IpPermissionsEgress: ALL_OUT },
  { GroupId: SG.def, GroupName: 'default', Description: 'default VPC security group', VpcId: VPC, IpPermissions: [], IpPermissionsEgress: ALL_OUT },
];

// ── Compute ──
interface Inst { id: string; name: string; type: string; az: string; subnet: string; ip: string; pub?: string; sgs: string[]; state: string; launch: number; region: string; asg?: string; role?: string; vol: string; volGiB: number; until?: number; next?: string }
const insts: Inst[] = [
  { id: 'i-0a1b2c3d4e5f60101', name: 'web-1', type: 't3.small', az: AZ[0], subnet: PRV[0].id, ip: '10.0.10.21', sgs: [SG.web], state: 'running', launch: T0 - 9 * D, region: REGION, asg: 'shop-web', role: 'shop-web', vol: 'vol-0a1b2c3d4e5f60201', volGiB: 20 },
  { id: 'i-0a1b2c3d4e5f60102', name: 'web-2', type: 't3.small', az: AZ[1], subnet: PRV[1].id, ip: '10.0.11.37', sgs: [SG.web], state: 'running', launch: T0 - 9 * D, region: REGION, asg: 'shop-web', role: 'shop-web', vol: 'vol-0a1b2c3d4e5f60202', volGiB: 20 },
  { id: 'i-0a1b2c3d4e5f60103', name: 'bastion', type: 't2.micro', az: AZ[0], subnet: PUB[0].id, ip: '10.0.0.12', pub: '15.237.88.41', sgs: [SG.bastion], state: 'running', launch: T0 - 412 * D, region: REGION, role: 'shop-web', vol: 'vol-0a1b2c3d4e5f60203', volGiB: 8 },
  { id: 'i-0a1b2c3d4e5f60104', name: 'batch-worker', type: 'c6i.large', az: AZ[1], subnet: PRV[1].id, ip: '10.0.11.80', sgs: [SG.app], state: 'stopped', launch: T0 - 40 * D, region: REGION, vol: 'vol-0a1b2c3d4e5f60204', volGiB: 50 },
  // terminated 50 minutes ago by someone (CloudTrail says who: the history of the detail panel)
  { id: 'i-0c4a7e19b2d3f60106', name: 'canary-3', type: 't3.micro', az: AZ[0], subnet: PRV[0].id, ip: '10.0.10.66', sgs: [SG.web], state: 'terminated', launch: T0 - 2 * H - 10 * MIN, region: REGION, vol: 'vol-0c4a7e19b2d3f60206', volGiB: 8 },
  // problem: forgotten in another region, running for months
  { id: 'i-0f9e8d7c6b5a40105', name: 'perf-test-old', type: 'm5.2xlarge', az: 'eu-west-1b', subnet: 'subnet-0de1000000000f01', ip: '172.31.20.5', pub: '34.243.17.92', sgs: ['sg-0d1e2f3a4b5c6d707'], state: 'running', launch: T0 - 214 * D, region: OTHER, vol: 'vol-0f9e8d7c6b5a40205', volGiB: 100 },
];
interface Vol { VolumeId: string; Size: number; VolumeType: string; State: string; Encrypted: boolean; CreateTime: string; AvailabilityZone: string; Attachments: J[]; Tags: J[]; region: string }
const vols: Vol[] = insts.filter((i) => i.state !== 'terminated').map((i) => ({
  VolumeId: i.vol, Size: i.volGiB, VolumeType: 'gp3', State: 'in-use', Encrypted: i.region === REGION, CreateTime: iso(i.launch), AvailabilityZone: i.az,
  Attachments: [{ InstanceId: i.id, Device: '/dev/xvda', State: 'attached', DeleteOnTermination: true, VolumeId: i.vol }], Tags: tagList({ Name: `${i.name}-root` }), region: i.region,
}));
// problem: 500 GiB, not encrypted, attached to nothing
vols.push({ VolumeId: 'vol-0bad0d15c0ffee206', Size: 500, VolumeType: 'gp2', State: 'available', Encrypted: false, CreateTime: ago(388 * D), AvailabilityZone: AZ[0], Attachments: [], Tags: tagList({ Name: 'old-data-export' }), region: REGION });

const ALB = arn('elasticloadbalancing', 'loadbalancer/app/shop-alb/50dc6c495c0c9188');
const TG_WEB = arn('elasticloadbalancing', 'targetgroup/shop-web/73e2d6bc24d8a067');
const TG_PAY = arn('elasticloadbalancing', 'targetgroup/payments-api/9683b2d02a6cabee');
const TG_CART = arn('elasticloadbalancing', 'targetgroup/cart-api/1e2a3b4c5d6e7f80');
const CERT = arn('acm', 'certificate/3c1d6a42-7f0b-4b5e-9d1e-6f2a8c4b7e10');
const CERT_CF = arn('acm', 'certificate/9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d', 'us-east-1');

// ── Database: the cause of the payments failure ──
const db = { status: 'stopped', since: T0 - 7 * H - 49 * MIN, ready: 0 };
const DB_HOST = `orders-db.c9akciq32xyz.${REGION}.rds.amazonaws.com`;
function dbStatus() {
  if (db.status === 'starting' && Date.now() >= db.ready) { db.status = 'available'; db.since = db.ready; }
  if (db.status === 'stopping' && Date.now() >= db.ready) { db.status = 'stopped'; db.since = db.ready; }
  if (db.status === 'rebooting' && Date.now() >= db.ready) { db.status = 'available'; }
  return db.status;
}
/** payments works again once its database has been up for a little while */
const OUTAGE = T0 - 7 * H - 48 * MIN;
const payUpAt = (t: number) => t < OUTAGE || (dbStatus() === 'available' && t - db.since > 12 * S);
const payOk = () => payUpAt(Date.now());

// ── ECS ──
const CLUSTER = arn('ecs', 'cluster/shop');
interface Svc { name: string; desired: number; port: number; tg: string; td: string; created: number }
const svcs: Svc[] = [
  { name: 'payments-api', desired: 3, port: 8080, tg: TG_PAY, td: 'payments-api:42', created: T0 - 120 * D },
  { name: 'cart-api', desired: 2, port: 8080, tg: TG_CART, td: 'cart-api:57', created: T0 - 120 * D },
];
const taskIp = (s: string, i: number) => `10.0.${10 + (i % 2)}.${s === 'payments-api' ? 140 + i : 170 + i}`;
const taskId = (s: string, i: number) => `${s === 'payments-api' ? 'a3f9' : 'c7e2'}${'0b1c2d3e4f5a6b7c8d9e0f1a2b'.slice(i, i + 26)}`.slice(0, 32);
function running(s: Svc) {
  if (s.name !== 'payments-api') return s.desired;
  return payOk() ? s.desired : Math.min(1, s.desired);
}

// ── Logs: a few lines a minute per group, generated on demand from the time ──
interface Group { name: string; created: number; retention?: number; bytes: number; line: (t: number, n: number) => string | null; stream: (t: number) => string }
const pick = <T>(a: T[], n: number) => a[Math.abs(n) % a.length];
const reqId = (t: number) => (Math.floor(t / 997) * 2654435761 % 2 ** 32).toString(16).padStart(8, '0');
const GROUPS: Group[] = [
  {
    name: '/ecs/payments-api', created: T0 - 120 * D, retention: 30, bytes: 2.1 * 2 ** 30,
    stream: (t) => `ecs/payments-api/${taskId('payments-api', Math.floor(t / 7e3) % 3)}`,
    line: (t, n) => {
      if (payUpAt(t)) {
        return pick([
          `{"level":"info","msg":"POST /v1/payments 201","ms":${40 + (n % 90)},"req":"${reqId(t)}"}`,
          `{"level":"info","msg":"GET /v1/payments/${reqId(t)} 200","ms":${8 + (n % 20)},"req":"${reqId(t)}"}`,
          `{"level":"info","msg":"stripe webhook payment_intent.succeeded","req":"${reqId(t)}"}`,
          `{"level":"info","msg":"health 200"}`,
        ], n);
      }
      return pick([
        `{"level":"error","msg":"POST /v1/payments 503","error":"dial tcp 10.0.10.55:5432: connect: connection refused","req":"${reqId(t)}"}`,
        `{"level":"warn","msg":"database not reachable, retrying","host":"${DB_HOST}","attempt":${1 + (n % 5)}}`,
        `{"level":"error","msg":"health 503","check":"postgres","error":"connection refused"}`,
        `{"level":"error","msg":"pool: no connection available after 5000 ms","host":"${DB_HOST}"}`,
      ], n);
    },
  },
  {
    name: '/ecs/cart-api', created: T0 - 120 * D, retention: 30, bytes: 1.4 * 2 ** 30,
    stream: (t) => `ecs/cart-api/${taskId('cart-api', Math.floor(t / 9e3) % 2)}`,
    line: (t, n) => {
      if (!payUpAt(t) && n % 4 === 0) return `{"level":"warn","msg":"checkout: payments-api answered 503","req":"${reqId(t)}"}`;
      return pick([`{"level":"info","msg":"GET /v1/cart 200","ms":${6 + (n % 15)}}`, `{"level":"info","msg":"PUT /v1/cart/items 200","ms":${12 + (n % 30)}}`, `{"level":"info","msg":"health 200"}`], n);
    },
  },
  {
    name: '/aws/lambda/thumbnailer', created: T0 - 300 * D, retention: 14, bytes: 310 * 2 ** 20,
    stream: (t) => `${new Date(t).toISOString().slice(0, 10).replace(/-/g, '/')}/[$LATEST]5f2c1a9e0b7d4e3f`,
    line: (t, n) => (n % 3 ? null : pick([`START RequestId: ${reqId(t)}-77aa Version: $LATEST`, `resized products/${1000 + (n % 800)}.jpg to 3 sizes in ${180 + (n % 200)} ms`, `END RequestId: ${reqId(t)}-77aa`, `REPORT RequestId: ${reqId(t)}-77aa Duration: ${210 + (n % 300)}.12 ms Billed Duration: ${211 + (n % 300)} ms Memory Size: 1024 MB Max Memory Used: ${380 + (n % 90)} MB`], n)),
  },
  {
    name: '/aws/lambda/legacy-report', created: T0 - 900 * D, bytes: 5.7 * 2 ** 30,
    stream: (t) => `${new Date(t).toISOString().slice(0, 10).replace(/-/g, '/')}/[$LATEST]0c9b8a7d6e5f4a3b`,
    line: (t, n) => (n % 20 ? null : pick(['START RequestId: 1f2e3d4c Version: $LATEST', 'report: 0 rows exported (table orders_2019 is empty)', 'END RequestId: 1f2e3d4c'], n)),
  },
  { name: '/aws/rds/instance/orders-db/postgresql', created: T0 - 400 * D, retention: 7, bytes: 180 * 2 ** 20, stream: () => 'orders-db.0', line: (t, n) => (dbStatus() === 'available' && t > db.since ? (n % 5 ? null : 'LOG:  checkpoint complete: wrote 412 buffers (2.5%)') : null) },
];
const STEP = 4e3; // one possible line every 4 s per group
function linesOf(g: Group, from: number, to: number, max = 10000): J[] {
  const out: J[] = [];
  for (let t = Math.ceil(from / STEP) * STEP; t <= to && out.length < max; t += STEP) {
    const n = Math.floor(t / STEP);
    const m = g.line(t, n);
    if (m) out.push({ timestamp: t, ingestionTime: t + 400, message: m, logStreamName: g.stream(t), eventId: `${n}${g.name.length}`, logGroupName: g.name });
  }
  return out;
}
function matches(msg: string, pattern = '') {
  const p = pattern.trim();
  if (!p) return true;
  if (p.startsWith('{')) { // JSON pattern: { $.level = "error" } (&& and ||, = and !=)
    let o: J;
    try { o = JSON.parse(msg); } catch { return false; }
    const one = (c: string) => {
      const m = /\$\.([\w.]+)\s*(!?=)\s*"?([^"]*)"?/.exec(c);
      if (!m) return true;
      const v = String(m[1].split('.').reduce((x: J, k) => x?.[k], o) ?? '');
      const eq = m[3].includes('*') ? new RegExp(`^${m[3].replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`).test(v) : v === m[3];
      return m[2] === '=' ? eq : !eq;
    };
    const body = p.replace(/^\{|\}$/g, '');
    return body.split('||').some((alt) => alt.split('&&').every(one));
  }
  const terms = p.replace(/^["']|["']$/g, '').split(/\s+/).filter((x) => x && !x.startsWith('-'));
  const not = p.split(/\s+/).filter((x) => x.startsWith('-') && x.length > 1).map((x) => x.slice(1));
  const low = msg.toLowerCase();
  return terms.every((x) => low.includes(x.replace(/^\?/, '').toLowerCase())) && !not.some((x) => low.includes(x.toLowerCase()));
}

// ── CloudTrail ──
interface Ev { name: string; source: string; user: string; at: number; res: { type: string; name: string }[]; ro?: boolean; ip?: string; err?: string; req?: J; region?: string }
const trail: Ev[] = [
  { name: 'StopDBInstance', source: 'rds', user: 'jdoe', at: T0 - 7 * H - 49 * MIN, res: [{ type: 'AWS::RDS::DBInstance', name: 'orders-db' }], ip: '81.250.130.7', req: { dBInstanceIdentifier: 'orders-db' } },
  { name: 'ConsoleLogin', source: 'signin', user: 'jdoe', at: T0 - 7 * H - 58 * MIN, res: [], ip: '81.250.130.7' },
  { name: 'DescribeDBInstances', source: 'rds', user: 'jdoe', at: T0 - 7 * H - 52 * MIN, res: [], ro: true, ip: '81.250.130.7' },
  { name: 'AuthorizeSecurityGroupIngress', source: 'ec2', user: 'ops-bot', at: T0 - 23 * D - 4 * H, res: [{ type: 'AWS::EC2::SecurityGroup', name: SG.bastion }], ip: '52.47.11.200', req: { groupId: SG.bastion, ipPermissions: { items: [{ ipProtocol: 'tcp', fromPort: 22, toPort: 22, ipRanges: { items: [{ cidrIp: '0.0.0.0/0' }] } }] } } },
  { name: 'UpdateStack', source: 'cloudformation', user: 'ci-deploy', at: T0 - 2 * D - 3 * H, res: [{ type: 'AWS::CloudFormation::Stack', name: 'shop-reporting' }], ip: '13.38.2.91' },
  { name: 'CreateBucket', source: 's3', user: 'ci-deploy', at: T0 - 2 * D - 3 * H + 40 * S, res: [{ type: 'AWS::S3::Bucket', name: 'acme-shop-reports' }], ip: '13.38.2.91', err: 'BucketAlreadyExists' },
  { name: 'UpdateService', source: 'ecs', user: 'ci-deploy', at: T0 - 3 * D, res: [{ type: 'AWS::ECS::Service', name: 'payments-api' }], ip: '13.38.2.91' },
  { name: 'StopInstances', source: 'ec2', user: 'alice', at: T0 - 61 * D, res: [{ type: 'AWS::EC2::Instance', name: 'i-0f9e8d7c6b5a40105' }], ip: '81.250.130.9', region: OTHER, err: 'UnauthorizedOperation' },
  { name: 'RunInstances', source: 'ec2', user: 'ci-deploy', at: T0 - 2 * H - 10 * MIN, res: [{ type: 'AWS::EC2::Instance', name: 'i-0c4a7e19b2d3f60106' }], ip: '13.38.2.91', req: { instanceType: 't3.micro', minCount: 1, maxCount: 1 } },
  { name: 'CreateTags', source: 'ec2', user: 'ci-deploy', at: T0 - 2 * H - 9 * MIN, res: [{ type: 'AWS::EC2::Instance', name: 'i-0c4a7e19b2d3f60106' }], ip: '13.38.2.91', req: { tags: { Name: 'canary-3' } } },
  { name: 'TerminateInstances', source: 'ec2', user: 'jdoe', at: T0 - 50 * MIN, res: [{ type: 'AWS::EC2::Instance', name: 'i-0c4a7e19b2d3f60106' }], ip: '81.250.130.7', req: { instancesSet: { items: [{ instanceId: 'i-0c4a7e19b2d3f60106' }] } } },
  { name: 'RunInstances', source: 'ec2', user: 'ci-deploy', at: T0 - 9 * D, res: [{ type: 'AWS::EC2::Instance', name: 'i-0a1b2c3d4e5f60101' }, { type: 'AWS::EC2::Instance', name: 'i-0a1b2c3d4e5f60102' }], ip: '13.38.2.91', req: { instanceType: 't3.small', minCount: 2, maxCount: 2 } },
  { name: 'GetCallerIdentity', source: 'sts', user: 'demo', at: T0 - 2 * MIN, res: [], ro: true, ip: '127.0.0.1' },
];
const CT_SRC = (s: string) => (s === 'signin' ? 'signin.amazonaws.com' : `${s}.amazonaws.com`);
function record(name: string, source: string, res: { type: string; name: string }[], req: J, region: string, err?: string) {
  trail.push({ name, source, user: 'demo', at: Date.now(), res, ip: '127.0.0.1', req, region, err });
}

// ── IAM ──
const iamArn = (res: string) => `arn:aws:iam::${ACCOUNT}:${res}`;
const ADMIN = 'arn:aws:iam::aws:policy/AdministratorAccess';
const RO = 'arn:aws:iam::aws:policy/ReadOnlyAccess';
const doc = (o: J) => encodeURIComponent(JSON.stringify(o));
const trustSvc = (svc: string) => ({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: svc }, Action: 'sts:AssumeRole' }] });
const keys: J[] = [
  { UserName: 'ci-deploy', AccessKeyId: 'AKIADEMO0CIDEPLOY001', Status: 'Active', CreateDate: ago(403 * D), last: T0 - 2 * D - 3 * H, svc: 'cloudformation' },
  { UserName: 'backup-script', AccessKeyId: 'AKIADEMO0BACKUPSCR02', Status: 'Active', CreateDate: ago(611 * D), last: T0 - 190 * D, svc: 's3' },
];
const users: J[] = [
  { UserName: 'jdoe', created: 700 * D, console: 7 * H + 58 * MIN, mfa: true, groups: ['ops'], pol: [] },
  { UserName: 'alice', created: 500 * D, console: 3 * D, mfa: false, groups: ['developers'], pol: [] }, // problem: console without MFA
  { UserName: 'ci-deploy', created: 403 * D, groups: [], pol: [{ PolicyName: 'ops-full', PolicyArn: iamArn('policy/ops-full') }] },
  { UserName: 'backup-script', created: 611 * D, groups: [], pol: [{ PolicyName: 'AmazonS3FullAccess', PolicyArn: 'arn:aws:iam::aws:policy/AmazonS3FullAccess' }] },
  { UserName: 'demo', created: 30 * D, console: 0, mfa: true, groups: ['ops'], pol: [] },
];
const roles: J[] = [
  { RoleName: 'shop-web', trust: trustSvc('ec2.amazonaws.com'), att: [{ PolicyName: 'AmazonSSMManagedInstanceCore', PolicyArn: 'arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore' }], used: 5 * MIN, created: 400 * D },
  { RoleName: 'ecsTaskExecutionRole', trust: trustSvc('ecs-tasks.amazonaws.com'), att: [{ PolicyName: 'AmazonECSTaskExecutionRolePolicy', PolicyArn: 'arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy' }], used: 3 * MIN, created: 120 * D },
  { RoleName: 'payments-task', trust: trustSvc('ecs-tasks.amazonaws.com'), att: [], inl: [{ PolicyName: 'secrets', PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'secretsmanager:GetSecretValue', Resource: arn('secretsmanager', 'secret:orders-db/app-*') }] } }], used: 3 * MIN, created: 120 * D },
  { RoleName: 'lambda-thumbnailer', trust: trustSvc('lambda.amazonaws.com'), att: [{ PolicyName: 'AWSLambdaBasicExecutionRole', PolicyArn: 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole' }], used: 20 * MIN, created: 300 * D },
  // problem: anyone (any AWS account) may assume it, no condition
  { RoleName: 'partner-readonly', trust: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: '*' }, Action: 'sts:AssumeRole' }] }, att: [{ PolicyName: 'ReadOnlyAccess', PolicyArn: RO }], used: null, created: 380 * D },
  { RoleName: 'audit-vendor', trust: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::999988887777:root' }, Action: 'sts:AssumeRole', Condition: { StringEquals: { 'sts:ExternalId': 'acme-7731' } } }] }, att: [{ PolicyName: 'SecurityAudit', PolicyArn: 'arn:aws:iam::aws:policy/SecurityAudit' }], used: 30 * D, created: 200 * D },
  { RoleName: 'AWSReservedSSO_AdministratorAccess_3f1c2a9b8d7e6f50', path: '/aws-reserved/sso.amazonaws.com/eu-west-3/', trust: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Federated: iamArn('saml-provider/AWSSSO_5e1f0c2d3b4a6978_DO_NOT_DELETE') }, Action: ['sts:AssumeRoleWithSAML', 'sts:TagSession'], Condition: { StringEquals: { 'SAML:aud': 'https://signin.aws.amazon.com/saml' } } }] }, att: [{ PolicyName: 'AdministratorAccess', PolicyArn: ADMIN }], used: 2 * D, created: 500 * D },
  { RoleName: 'AWSReservedSSO_DeveloperAccess_9a8b7c6d5e4f3a21', path: '/aws-reserved/sso.amazonaws.com/eu-west-3/', trust: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Federated: iamArn('saml-provider/AWSSSO_5e1f0c2d3b4a6978_DO_NOT_DELETE') }, Action: ['sts:AssumeRoleWithSAML', 'sts:TagSession'] }] }, att: [{ PolicyName: 'PowerUserAccess', PolicyArn: 'arn:aws:iam::aws:policy/PowerUserAccess' }], used: 3 * 3600 * S, created: 500 * D },
  { RoleName: 'AWSServiceRoleForECS', path: '/aws-service-role/ecs.amazonaws.com/', trust: trustSvc('ecs.amazonaws.com'), att: [{ PolicyName: 'AmazonECSServiceRolePolicy', PolicyArn: 'arn:aws:iam::aws:policy/aws-service-role/AmazonECSServiceRolePolicy' }], used: 2 * MIN, created: 120 * D },
];
const groups: J[] = [
  { GroupName: 'ops', att: [{ PolicyName: 'AdministratorAccess', PolicyArn: ADMIN }] },
  { GroupName: 'developers', att: [{ PolicyName: 'ReadOnlyAccess', PolicyArn: RO }, { PolicyName: 'shop-deploy', PolicyArn: iamArn('policy/shop-deploy') }] },
];
const policies: J[] = [
  // problem: *:* in a customer policy, attached to a user
  { PolicyName: 'ops-full', doc: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }, n: 1, created: 403 * D },
  { PolicyName: 'shop-deploy', doc: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: ['ecs:UpdateService', 'ecs:Describe*', 'ecr:*', 'logs:Get*', 'logs:FilterLogEvents'], Resource: '*' }] }, n: 1, created: 120 * D },
  { PolicyName: 'old-s3-export', doc: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: ['arn:aws:s3:::acme-legacy-exports', 'arn:aws:s3:::acme-legacy-exports/*'] }] }, n: 0, created: 700 * D },
];
const userArn = (u: string) => iamArn(`user/${u}`);
const roleArn = (r: J) => iamArn(`role${r.path ?? '/'}${r.RoleName}`);
const polArn = (p: J) => iamArn(`policy/${p.PolicyName}`);

function credReport() {
  const head = 'user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated';
  const na = 'N/A';
  const rows = [`<root_account>,arn:aws:iam::${ACCOUNT}:root,${ago(900 * D)},not_supported,${ago(160 * D)},not_supported,not_supported,true,false,${na},${na},${na},${na},false,${na},${na},${na},${na},false,${na},false,${na}`];
  for (const u of users) {
    const k = keys.find((x) => x.UserName === u.UserName && x.Status === 'Active');
    const pw = u.console !== undefined;
    rows.push([u.UserName, userArn(u.UserName), ago(u.created), pw, pw ? ago(u.console) : na, pw ? ago(u.created) : na, na, u.mfa ? 'true' : 'false',
      k ? 'true' : 'false', k ? k.CreateDate : na, k ? iso(k.last) : na, k ? REGION : na, k ? k.svc : na, 'false', na, na, na, na, 'false', na, 'false', na].join(','));
  }
  return btoa(`${head}\n${rows.join('\n')}\n`);
}

function authDetails() {
  return {
    UserDetailList: users.map((u) => ({ UserName: u.UserName, UserId: `AIDADEMO${u.UserName.toUpperCase().replace(/-/g, '').padEnd(12, '0').slice(0, 12)}`, Arn: userArn(u.UserName), Path: '/', CreateDate: ago(u.created), GroupList: u.groups, AttachedManagedPolicies: u.pol, UserPolicyList: [], Tags: [] })),
    GroupDetailList: groups.map((g) => ({ GroupName: g.GroupName, Arn: iamArn(`group/${g.GroupName}`), Path: '/', CreateDate: ago(700 * D), AttachedManagedPolicies: g.att, GroupPolicyList: [] })),
    RoleDetailList: roles.map((r) => ({
      RoleName: r.RoleName, Arn: roleArn(r), Path: r.path ?? '/', CreateDate: ago(r.created), AssumeRolePolicyDocument: doc(r.trust), AttachedManagedPolicies: r.att,
      RolePolicyList: (r.inl ?? []).map((p: J) => ({ PolicyName: p.PolicyName, PolicyDocument: doc(p.PolicyDocument) })), RoleLastUsed: r.used === null ? {} : { LastUsedDate: ago(r.used), Region: REGION },
      InstanceProfileList: r.RoleName === 'shop-web' ? [{ InstanceProfileName: 'shop-web', Arn: iamArn('instance-profile/shop-web'), Roles: [] }] : [], Tags: [],
    })),
    Policies: policies.map((p) => ({ PolicyName: p.PolicyName, Arn: polArn(p), Path: '/', DefaultVersionId: 'v1', AttachmentCount: p.n, IsAttachable: true, CreateDate: ago(p.created), UpdateDate: ago(p.created), PolicyVersionList: [{ VersionId: 'v1', IsDefaultVersion: true, Document: doc(p.doc), CreateDate: ago(p.created) }] })),
  };
}

// ── The answers, by service:operation ──
type Handler = (p: J, region: string) => J;
const regional = (region: string) => region === REGION;

function instance(i: Inst) {
  stepInstance(i);
  return {
    InstanceId: i.id, InstanceType: i.type, ImageId: 'ami-0e5c4b8a2f1d3e6a7', State: { Name: i.state, Code: { pending: 0, running: 16, 'shutting-down': 32, terminated: 48, stopping: 64, stopped: 80 }[i.state] ?? 0 },
    Placement: { AvailabilityZone: i.az, Tenancy: 'default' }, PrivateIpAddress: i.ip, ...(i.pub && i.state === 'running' ? { PublicIpAddress: i.pub } : {}),
    VpcId: i.region === REGION ? VPC : 'vpc-0de1f2a3b4c5d6e70', SubnetId: i.subnet, LaunchTime: iso(i.launch), Architecture: 'x86_64', PlatformDetails: 'Linux/UNIX', KeyName: i.name === 'bastion' ? 'legacy-key' : undefined,
    SecurityGroups: i.sgs.map((g) => ({ GroupId: g, GroupName: sgs.find((x) => x.GroupId === g)?.GroupName ?? 'default' })),
    IamInstanceProfile: i.role ? { Arn: iamArn(`instance-profile/${i.role}`), Id: 'AIPADEMO000000000001' } : undefined,
    BlockDeviceMappings: [{ DeviceName: '/dev/xvda', Ebs: { VolumeId: i.vol, Status: 'attached', DeleteOnTermination: true, AttachTime: iso(i.launch) } }],
    NetworkInterfaces: [{ NetworkInterfaceId: `eni-${i.id.slice(2)}`, PrivateIpAddress: i.ip, SubnetId: i.subnet, Groups: i.sgs.map((g) => ({ GroupId: g })) }],
    MetadataOptions: { HttpTokens: i.name === 'bastion' ? 'optional' : 'required' },
    Tags: tagList({ Name: i.name, ...(i.asg ? { 'aws:autoscaling:groupName': i.asg, app: 'shop' } : i.name === 'perf-test-old' ? { owner: 'alice' } : { app: 'shop' }) }),
  };
}
function stepInstance(i: Inst) {
  if (i.until && Date.now() >= i.until) { i.state = i.next!; i.until = undefined; if (i.state === 'running') i.launch = Date.now(); }
}
function setInst(ids: string[], from: string[], mid: string, to: string) {
  const out: J[] = [];
  for (const id of ids) {
    const i = insts.find((x) => x.id === id);
    if (!i) throw new DemoError(400, 'InvalidInstanceID.NotFound', `The instance ID '${id}' does not exist`);
    stepInstance(i);
    const prev = i.state;
    if (from.includes(i.state)) { i.state = mid; i.until = Date.now() + 6 * S; i.next = to; }
    out.push({ InstanceId: id, PreviousState: { Name: prev }, CurrentState: { Name: i.state } });
  }
  return out;
}
const enis = () => [
  ...insts.filter((i) => i.region === REGION && i.state !== 'terminated').map((i) => ({ NetworkInterfaceId: `eni-${i.id.slice(2)}`, InterfaceType: 'interface', Description: 'Primary network interface', Status: 'in-use', PrivateIpAddress: i.ip, PrivateIpAddresses: [{ PrivateIpAddress: i.ip, Primary: true }], SubnetId: i.subnet, VpcId: VPC, AvailabilityZone: i.az, Groups: i.sgs.map((g) => ({ GroupId: g, GroupName: sgs.find((x) => x.GroupId === g)?.GroupName })), Attachment: { InstanceId: i.id, Status: 'attached' }, ...(i.pub ? { Association: { PublicIp: i.pub } } : {}), TagSet: [] })),
  ...svcs.flatMap((s) => Array.from({ length: s.desired }, (_, k) => ({ NetworkInterfaceId: `eni-0${taskId(s.name, k).slice(0, 16)}`, InterfaceType: 'interface', Description: `arn:aws:ecs:${REGION}:${ACCOUNT}:attachment/${taskId(s.name, k)}`, RequesterId: '578734482556', Status: 'in-use', PrivateIpAddress: taskIp(s.name, k), PrivateIpAddresses: [{ PrivateIpAddress: taskIp(s.name, k), Primary: true }], SubnetId: PRV[k % 2].id, VpcId: VPC, AvailabilityZone: AZ[k % 2], Groups: [{ GroupId: SG.app, GroupName: 'shop-app' }], TagSet: [] }))),
  ...PUB.map((s, k) => ({ NetworkInterfaceId: `eni-0a1b000000000${k}alb`, InterfaceType: 'interface', Description: 'ELB app/shop-alb/50dc6c495c0c9188', RequesterId: 'amazon-elb', Status: 'in-use', PrivateIpAddress: `10.0.${k}.200`, PrivateIpAddresses: [{ PrivateIpAddress: `10.0.${k}.200`, Primary: true }], SubnetId: s.id, VpcId: VPC, AvailabilityZone: s.az, Groups: [{ GroupId: SG.alb, GroupName: 'shop-alb' }], TagSet: [] })),
  { NetworkInterfaceId: 'eni-0d1b0000000000rds', InterfaceType: 'interface', Description: 'RDSNetworkInterface', RequesterId: 'amazon-rds', Status: 'in-use', PrivateIpAddress: '10.0.10.55', PrivateIpAddresses: [{ PrivateIpAddress: '10.0.10.55', Primary: true }], SubnetId: PRV[0].id, VpcId: VPC, AvailabilityZone: AZ[0], Groups: [{ GroupId: SG.db, GroupName: 'shop-db' }], TagSet: [] },
  { NetworkInterfaceId: 'eni-0e1f0000000000nat', InterfaceType: 'nat_gateway', Description: `Interface for NAT Gateway ${NAT}`, RequesterId: 'AWS', Status: 'in-use', PrivateIpAddress: '10.0.0.100', PrivateIpAddresses: [{ PrivateIpAddress: '10.0.0.100', Primary: true }], SubnetId: PUB[0].id, VpcId: VPC, AvailabilityZone: AZ[0], Groups: [], Association: { PublicIp: '13.36.144.7' }, TagSet: [] },
];

function rdsInstance() {
  const st = dbStatus();
  return {
    DBInstanceIdentifier: 'orders-db', DBInstanceArn: arn('rds', 'db:orders-db'), Engine: 'postgres', EngineVersion: '16.4', DBInstanceClass: 'db.t4g.medium', DBInstanceStatus: st,
    MultiAZ: false, StorageEncrypted: true, AllocatedStorage: 100, StorageType: 'gp3', Endpoint: { Address: DB_HOST, Port: 5432 }, AvailabilityZone: AZ[0], PubliclyAccessible: false,
    DBSubnetGroup: { DBSubnetGroupName: 'shop-db', VpcId: VPC, SubnetGroupStatus: 'Complete', Subnets: PRV.map((s) => ({ SubnetIdentifier: s.id, SubnetAvailabilityZone: { Name: s.az }, SubnetStatus: 'Active' })) },
    VpcSecurityGroups: [{ VpcSecurityGroupId: SG.db, Status: 'active' }], InstanceCreateTime: ago(400 * D), BackupRetentionPeriod: 7, DeletionProtection: true,
    MasterUsername: 'orders', MasterUserSecret: { SecretArn: arn('secretsmanager', 'secret:rds!db-3c1d6a42-orders-AbCdEf'), SecretStatus: 'active' }, TagList: tagList({ app: 'shop' }),
  };
}
const analyticsDb = { DBInstanceIdentifier: 'analytics-db', DBInstanceArn: arn('rds', 'db:analytics-db'), Engine: 'mysql', EngineVersion: '8.0.39', DBInstanceClass: 'db.t3.medium', DBInstanceStatus: 'available', MultiAZ: false, StorageEncrypted: false, AllocatedStorage: 200, StorageType: 'gp2', Endpoint: { Address: `analytics-db.c9akciq32xyz.${REGION}.rds.amazonaws.com`, Port: 3306 }, AvailabilityZone: AZ[1], PubliclyAccessible: false, DBSubnetGroup: { DBSubnetGroupName: 'shop-db', VpcId: VPC, SubnetGroupStatus: 'Complete', Subnets: [] }, VpcSecurityGroups: [{ VpcSecurityGroupId: SG.db, Status: 'active' }], InstanceCreateTime: ago(820 * D), BackupRetentionPeriod: 1, TagList: tagList({ app: 'reporting' }) };

function service(s: Svc) {
  const run = running(s), bad = run < s.desired;
  const ev = bad
    ? [{ id: 'e3', createdAt: ago(2 * MIN), message: `(service ${s.name}) has started 1 tasks: (task ${taskId(s.name, 1 + (Math.floor(Date.now() / 60e3) % 2))}).` },
       { id: 'e2', createdAt: ago(3 * MIN), message: `(service ${s.name}) (port ${s.port}) is unhealthy in (target-group ${TG_PAY}) due to (reason Health checks failed with these codes: [503]).` },
       { id: 'e1', createdAt: ago(7 * H + 46 * MIN), message: `(service ${s.name}) has stopped 2 running tasks: (task ${taskId(s.name, 1)}) (task ${taskId(s.name, 2)}).` }]
    : [{ id: 'e0', createdAt: ago(5 * MIN), message: `(service ${s.name}) has reached a steady state.` }];
  return {
    serviceArn: arn('ecs', `service/shop/${s.name}`), serviceName: s.name, clusterArn: CLUSTER, status: 'ACTIVE', desiredCount: s.desired, runningCount: run, pendingCount: bad ? 1 : 0,
    launchType: 'FARGATE', platformVersion: '1.4.0', taskDefinition: arn('ecs', `task-definition/${s.td}`), createdAt: iso(s.created),
    deployments: [{ id: `ecs-svc/${s.name.length}0247`, status: 'PRIMARY', taskDefinition: arn('ecs', `task-definition/${s.td}`), desiredCount: s.desired, runningCount: run, pendingCount: bad ? 1 : 0, failedTasks: bad ? 37 : 0, rolloutState: 'COMPLETED', createdAt: ago(3 * D), updatedAt: ago(bad ? 2 * MIN : 3 * D) }],
    loadBalancers: [{ targetGroupArn: s.tg, containerName: s.name, containerPort: s.port }],
    networkConfiguration: { awsvpcConfiguration: { subnets: PRV.map((x) => x.id), securityGroups: [SG.app], assignPublicIp: 'DISABLED' } },
    healthCheckGracePeriodSeconds: 30, events: ev,
  };
}
function tasks(s: Svc) {
  const run = running(s);
  return Array.from({ length: s.desired }, (_, k) => {
    const up = k < run;
    return {
      taskArn: arn('ecs', `task/shop/${taskId(s.name, k)}`), clusterArn: CLUSTER, group: `service:${s.name}`, taskDefinitionArn: arn('ecs', `task-definition/${s.td}`),
      lastStatus: up ? 'RUNNING' : 'PROVISIONING', desiredStatus: 'RUNNING', healthStatus: up ? (s.name === 'payments-api' && !payOk() ? 'UNHEALTHY' : 'HEALTHY') : 'UNKNOWN', launchType: 'FARGATE',
      cpu: '512', memory: '1024', createdAt: ago(up ? (s.name === 'payments-api' && !payOk() ? 2 * MIN : 3 * D) : 20 * S), startedAt: up ? ago(s.name === 'payments-api' && !payOk() ? 90 * S : 3 * D) : undefined,
      availabilityZone: AZ[k % 2],
      attachments: [{ type: 'ElasticNetworkInterface', status: 'ATTACHED', details: [{ name: 'subnetId', value: PRV[k % 2].id }, { name: 'networkInterfaceId', value: `eni-0${taskId(s.name, k).slice(0, 16)}` }, { name: 'privateIPv4Address', value: taskIp(s.name, k) }] }],
      containers: [{ name: s.name, lastStatus: up ? 'RUNNING' : 'PENDING', healthStatus: up ? (s.name === 'payments-api' && !payOk() ? 'UNHEALTHY' : 'HEALTHY') : 'UNKNOWN', image: `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${s.name}:${s.td.split(':')[1]}`, networkInterfaces: [{ privateIpv4Address: taskIp(s.name, k) }] }],
      tags: [{ key: 'app', value: 'shop' }],
    };
  });
}
function targetHealth(tg: string) {
  if (tg === TG_WEB) return insts.filter((i) => i.asg).map((i) => ({ Target: { Id: i.id, Port: 80 }, HealthCheckPort: '80', TargetHealth: (stepInstance(i), i.state === 'running' ? { State: 'healthy' } : { State: 'unused', Reason: 'Target.InvalidState', Description: 'Target is in the stopped state' }) }));
  const s = svcs.find((x) => x.tg === tg);
  if (!s) return [];
  const run = running(s);
  return Array.from({ length: run }, (_, k) => ({
    Target: { Id: taskIp(s.name, k), Port: s.port, AvailabilityZone: AZ[k % 2] }, HealthCheckPort: String(s.port),
    TargetHealth: s.name === 'payments-api' && !payOk() ? { State: 'unhealthy', Reason: 'Target.ResponseCodeMismatch', Description: 'Health checks failed with these codes: [503]' } : { State: 'healthy' },
  }));
}
const alarm = (n: string, metric: string, ns: string, op: string, thr: number, state: string, reason: string, since: number, dims: J[], extra: J = {}) => ({
  AlarmName: n, AlarmArn: arn('cloudwatch', `alarm:${n}`), StateValue: state, StateReason: reason, StateUpdatedTimestamp: iso(since), MetricName: metric, Namespace: ns, ComparisonOperator: op, Threshold: thr,
  Statistic: 'Sum', Period: 60, EvaluationPeriods: 3, ActionsEnabled: true, AlarmActions: [arn('sns', 'shop-alerts')], OKActions: [], Dimensions: dims, ...extra,
});
const alarms = () => [
  payOk()
    ? alarm('payments-5xx', 'HTTPCode_Target_5XX_Count', 'AWS/ApplicationELB', 'GreaterThanThreshold', 10, 'OK', 'Threshold Crossed: 3 datapoints [0.0, 0.0, 0.0] were not greater than the threshold (10.0).', db.since + 60 * S, [{ Name: 'TargetGroup', Value: 'targetgroup/payments-api/9683b2d02a6cabee' }])
    : alarm('payments-5xx', 'HTTPCode_Target_5XX_Count', 'AWS/ApplicationELB', 'GreaterThanThreshold', 10, 'ALARM', 'Threshold Crossed: 3 datapoints [412.0, 398.0, 405.0] were greater than the threshold (10.0).', T0 - 7 * H - 45 * MIN, [{ Name: 'TargetGroup', Value: 'targetgroup/payments-api/9683b2d02a6cabee' }]),
  alarm('web-cpu-high', 'CPUUtilization', 'AWS/EC2', 'GreaterThanThreshold', 80, 'OK', 'Threshold Crossed: 3 datapoints were not greater than the threshold (80.0).', T0 - 2 * D, [{ Name: 'AutoScalingGroupName', Value: 'shop-web' }], { Statistic: 'Average' }),
  alarm('orders-dlq-not-empty', 'ApproximateNumberOfMessagesVisible', 'AWS/SQS', 'GreaterThanThreshold', 0, 'OK', 'Threshold Crossed: 1 datapoint [0.0] was not greater than the threshold (0.0).', T0 - 9 * D, [{ Name: 'QueueName', Value: 'orders-dlq' }], { Statistic: 'Maximum' }),
  alarm('orders-db-cpu', 'CPUUtilization', 'AWS/RDS', 'GreaterThanThreshold', 85, dbStatus() === 'available' ? 'OK' : 'INSUFFICIENT_DATA', dbStatus() === 'available' ? 'Threshold Crossed: 1 datapoint was not greater than the threshold (85.0).' : 'Insufficient Data: 3 datapoints were unknown.', dbStatus() === 'available' ? db.since : T0 - 7 * H - 40 * MIN, [{ Name: 'DBInstanceIdentifier', Value: 'orders-db' }], { Statistic: 'Average' }),
];
const sqsUrl = (n: string) => `https://sqs.${REGION}.amazonaws.com/${ACCOUNT}/${n}`;
const fn = (n: string, rt: string, mem: number, to: number, mod: number, extra: J = {}) => ({
  FunctionName: n, FunctionArn: arn('lambda', `function:${n}`), Runtime: rt, Handler: 'app.handler', MemorySize: mem, Timeout: to, LastModified: ago(mod).replace('Z', '+0000'), CodeSize: 4_812_331,
  Role: iamArn(`role/${n === 'thumbnailer' ? 'lambda-thumbnailer' : 'lambda-basic'}`), State: 'Active', LastUpdateStatus: 'Successful', PackageType: 'Zip', Architectures: ['arm64'],
  Environment: { Variables: { STAGE: '<redacted>', BUCKET: '<redacted>' } }, LoggingConfig: { LogFormat: 'Text', LogGroup: `/aws/lambda/${n}` }, ...extra,
});
const stack = (n: string, st: string, created: number, reason = '') => ({
  StackName: n, StackId: arn('cloudformation', `stack/${n}/${(n.length * 99991).toString(16)}-6c1f-11ef-9b1a-0a1b2c3d4e5f`), StackStatus: st, StackStatusReason: reason || undefined, CreationTime: ago(created),
  LastUpdatedTime: st.includes('ROLLBACK') ? ago(2 * D + 3 * H) : ago(created / 2), DriftInformation: { StackDriftStatus: 'NOT_CHECKED' }, Tags: [], Outputs: [],
});
const policyDoc = (p: J) => p.doc;

const acl = (n: number, egress: boolean, action: string, proto: string, cidr: string, from?: number, to?: number) => ({
  RuleNumber: n, Egress: egress, RuleAction: action, Protocol: proto, CidrBlock: cidr, ...(from !== undefined ? { PortRange: { From: from, To: to ?? from } } : {}),
});
function eksCluster(name: string) {
  return {
    name, arn: arn('eks', `cluster/${name}`), version: '1.29', platformVersion: 'eks.12', status: 'ACTIVE', createdAt: ago(420 * D), roleArn: iamArn('role/eks-cluster'),
    endpoint: 'https://4F1C2D3E5A6B7C8D9E0F1A2B3C4D5E6F.gr7.eu-west-3.eks.amazonaws.com',
    resourcesVpcConfig: { vpcId: VPC, subnetIds: PRV.map((x) => x.id), securityGroupIds: [], clusterSecurityGroupId: SG.app, endpointPublicAccess: true, endpointPrivateAccess: true, publicAccessCidrs: ['0.0.0.0/0'] },
    kubernetesNetworkConfig: { serviceIpv4Cidr: '172.20.0.0/16', ipFamily: 'ipv4' }, logging: { clusterLogging: [{ types: ['api', 'audit'], enabled: true }, { types: ['authenticator', 'controllerManager', 'scheduler'], enabled: false }] },
    identity: { oidc: { issuer: 'https://oidc.eks.eu-west-3.amazonaws.com/id/4F1C2D3E5A6B7C8D9E0F1A2B3C4D5E6F' } }, accessConfig: { authenticationMode: 'API_AND_CONFIG_MAP' },
    upgradePolicy: { supportType: 'EXTENDED' }, encryptionConfig: [], tags: { app: 'platform' },
  };
}
// Reachability Analyzer (ec2 network insights): an answer worked out from the demo's own security groups and ACLs
const insightPaths: J[] = [];
const insightAnalyses: J[] = [];
function sgsOfTarget(id: string): string[] {
  const i = insts.find((x) => x.id === id);
  if (i) return i.sgs;
  const e = enis().find((x: J) => x.NetworkInterfaceId === id);
  return e ? (e.Groups ?? []).map((g: J) => g.GroupId) : [];
}
function analysisNow(a: J) {
  if (a.Status !== 'running' || Date.now() < a._done) { const { _done, ...rest } = a; return rest; }
  const path = insightPaths.find((x) => x.NetworkInsightsPathId === a.NetworkInsightsPathId) ?? {};
  const src = sgsOfTarget(path.Source), dst = sgsOfTarget(path.Destination), port = Number(path.DestinationPort ?? 0);
  const g = sgs.find((x) => dst.includes(x.GroupId));
  const allowed = !g || dst.length === 0 || (g.IpPermissions ?? []).some((r: J) => (r.IpProtocol === '-1' || (port >= r.FromPort && port <= r.ToPort)) && ((r.IpRanges ?? []).some((c: J) => c.CidrIp === '0.0.0.0/0') || (r.UserIdGroupPairs ?? []).some((u: J) => src.includes(u.GroupId))));
  const mail = port === 25 && !String(path.Destination).startsWith('eni-') && !String(path.Destination).startsWith('i-');
  Object.assign(a, { Status: 'succeeded', EndDate: iso(Date.now()), NetworkPathFound: allowed && !mail,
    Explanations: !allowed ? [{ ExplanationCode: 'ENI_SG_RULES_MISMATCH', Direction: 'ingress', Component: { Id: path.Destination }, SecurityGroup: { Id: g.GroupId, Name: g.GroupName }, Port: port, Protocols: [path.Protocol] }]
      : mail ? [{ ExplanationCode: 'ACL_RULE_DENY', Direction: 'egress', Acl: { Id: 'acl-0a1b2c3d4e5f60902', Name: 'prod-private' }, AclRule: { RuleNumber: 90, RuleAction: 'deny', Egress: true, PortRange: { From: 25, To: 25 } } }] : [],
    ForwardPathComponents: allowed && !mail ? [{ SequenceNumber: 1, Component: { Id: path.Source } }, { SequenceNumber: 2, Component: { Id: src[0] ?? '' }, SecurityGroupRule: { Direction: 'egress', Cidr: '0.0.0.0/0' } },
      { SequenceNumber: 3, Component: { Id: 'rtb-0a1b2c3d4e5f60302' }, RouteTableRoute: { DestinationCidr: '10.0.0.0/16', GatewayId: 'local' } }, { SequenceNumber: 4, Component: { Id: dst[0] ?? '' }, SecurityGroupRule: { Direction: 'ingress', SecurityGroupId: src[0] } }, { SequenceNumber: 5, Component: { Id: path.Destination } }] : [] });
  const { _done, ...rest } = a;
  return rest;
}

// ── Identity Center: groups and people pushed by Entra ID (SCIM), permission sets across the organization ──
// Problems: bob.durand disabled in Entra but still in aws-platform-admins (AdministratorAccess on prod), an
// auditors group that grants access but is empty, DeveloperAccess not re-provisioned on staging, a direct
// assignment to a local break-glass user, a Billing assignment to a group deleted since.
const IC = (() => {
  const I = 'arn:aws:sso:::instance/ssoins-6804a1b2c3d4e5f6', store = 'd-80671a2b3c', ps = (id: string) => `arn:aws:sso:::permissionSet/ssoins-6804a1b2c3d4e5f6/ps-${id}`;
  const u = (id: string, name: string, given: string, family: string, title: string, status = 'ENABLED', ext = true, upd = 3) => ({ id, name, given, family, title, status, ext, upd });
  const users = [
    u('9067a1b2-0001', 'alice.martin@acme.example', 'Alice', 'Martin', 'Platform lead'),
    u('9067a1b2-0002', 'bob.durand@acme.example', 'Bob', 'Durand', 'SRE (left the company)', 'DISABLED', true, 1),
    u('9067a1b2-0003', 'chloe.petit@acme.example', 'Chloé', 'Petit', 'Developer'),
    u('9067a1b2-0004', 'david.leroy@acme.example', 'David', 'Leroy', 'Developer'),
    u('9067a1b2-0005', 'emma.roux@acme.example', 'Emma', 'Roux', 'Finance'),
    u('9067a1b2-0006', 'break-glass', 'Break', 'Glass', 'Emergency access', 'ENABLED', false, 400),
  ];
  const groups = [
    { id: 'a1c2e3f4-g001', name: 'aws-platform-admins', desc: 'Entra ID: AWS platform administrators', ext: '5d1c8e4a-71b2-4f0e-9c3d-2a6b8f1e0d11' },
    { id: 'a1c2e3f4-g002', name: 'aws-developers', desc: 'Entra ID: product developers', ext: '0f3a9b7c-2e41-4d58-8a6c-7b1e9d2c3f22' },
    { id: 'a1c2e3f4-g003', name: 'aws-readonly-auditors', desc: 'Entra ID: external auditors', ext: '7e2d4c1b-9a83-4b6f-a5d0-3c8e1f9b2a33' },
    { id: 'a1c2e3f4-g004', name: 'aws-billing', desc: 'Entra ID: finance team', ext: '3b6f1a9e-5c27-4e8d-b1a4-9d0c7e2f6b44' },
    { id: 'a1c2e3f4-g005', name: 'oncall-local', desc: 'created by hand in Identity Center', ext: '' },
  ];
  const [admins, devs, auditors, billing, oncall] = groups.map((g) => g.id);
  let n = 0;
  const mem = (g: string, ...us: string[]) => us.map((x) => ({ id: `m-${g.slice(-4)}-${++n}`, g, u: `9067a1b2-000${x}` }));
  const members = [...mem(admins, '1', '2'), ...mem(devs, '1', '3', '4', '5'), ...mem(billing, '5'), ...mem(oncall, '4')];
  const sets = [
    { arn: ps('1a2b3c4d5e6f7a8b'), name: 'AdministratorAccess', desc: 'Full access', session: 'PT1H', relay: '', managed: ['AdministratorAccess'], inline: '', outdated: [] as string[] },
    { arn: ps('2b3c4d5e6f7a8b9c'), name: 'DeveloperAccess', desc: 'Power user, no IAM', session: 'PT8H', relay: 'https://eu-west-3.console.aws.amazon.com/ecs/v2/home', managed: ['PowerUserAccess'],
      inline: JSON.stringify({ Version: '2012-10-17', Statement: [{ Sid: 'NoIam', Effect: 'Deny', Action: ['iam:*', 'organizations:*', 'account:*'], Resource: '*' }] }), outdated: ['210987654321'] },
    { arn: ps('3c4d5e6f7a8b9c0d'), name: 'ReadOnlyAccess', desc: 'Read only + security audit', session: 'PT4H', relay: '', managed: ['job-function/ViewOnlyAccess', 'SecurityAudit'], inline: '', outdated: [] },
    { arn: ps('4d5e6f7a8b9c0d1e'), name: 'Billing', desc: 'Billing console', session: 'PT2H', relay: 'https://console.aws.amazon.com/billing/home', managed: ['job-function/Billing'], inline: '', outdated: [] },
    { arn: ps('5e6f7a8b9c0d1e2f'), name: 'LegacyOps', desc: 'old, to remove', session: 'PT12H', relay: '', managed: ['PowerUserAccess'], inline: '', outdated: [] },
  ];
  const [adm, dev, ro, bil] = sets.map((x) => x.arn);
  const STG = '210987654321', SBX = '345678901234';
  const a = (acct: string, set: string, type: string, pid: string) => ({ acct, set, type, pid });
  const asg = [
    a(ACCOUNT, adm, 'GROUP', admins), a(STG, adm, 'GROUP', admins), a(ACCOUNT, adm, 'USER', '9067a1b2-0006'),
    a(ACCOUNT, dev, 'GROUP', devs), a(STG, dev, 'GROUP', devs), a(SBX, dev, 'GROUP', devs), a(ACCOUNT, dev, 'GROUP', oncall),
    a(ACCOUNT, ro, 'GROUP', auditors), a(STG, ro, 'GROUP', auditors),
    a(ACCOUNT, bil, 'GROUP', billing), a(ACCOUNT, bil, 'GROUP', 'a1c2e3f4-g0ff'),
  ];
  return { I, store, issuer: 'https://scim.eu-west-3.amazonaws.com/Xk81bQz2-e4c7-4b19-9f3a/scim/v2', users, groups, members, sets, asg };
})();
const icUser = (u: (typeof IC.users)[number]) => ({
  UserId: u.id, UserName: u.name, IdentityStoreId: IC.store, DisplayName: `${u.given} ${u.family}`, Name: { GivenName: u.given, FamilyName: u.family }, Title: u.title, UserStatus: u.status,
  Emails: u.name.includes('@') ? [{ Value: u.name, Type: 'work', Primary: true }] : [], ...(u.ext ? { ExternalIds: [{ Issuer: IC.issuer, Id: `${u.id.slice(-4)}e1f2-aad-object-id` }] } : {}),
  CreatedAt: ago(420 * D), CreatedBy: u.ext ? 'SCIM' : `arn:aws:sts::${ACCOUNT}:assumed-role/AWSReservedSSO_AdministratorAccess_3f1c2a9b8d7e6f50/alice.martin@acme.example`,
  UpdatedAt: ago(u.upd * D), UpdatedBy: u.ext ? 'SCIM' : '',
});
const notFound = (what: string): never => { throw new DemoError(404, 'ResourceNotFoundException', `${what} not found`); };

// ── Billing: what each demo resource costs per day (USD), so every Cost Explorer grouping adds up the same ──
interface CostLine { svc: string; region: string; usage: string; d: number; acct?: string; res?: string; tags?: Record<string, string>; from?: number }
const EC2C = 'Amazon Elastic Compute Cloud - Compute', EC2O = 'EC2 - Other', STAGING = '210987654321';
const SPIKE = 9; // days ago: the NAT gateway moved 160 GB in a day (the anomaly)
const prod = { env: 'prod', app: 'shop' };
const COSTS: CostLine[] = [
  { svc: EC2C, region: REGION, usage: 'EUW3-BoxUsage:t3.small', d: 0.53, res: insts[0].id, tags: prod },
  { svc: EC2C, region: REGION, usage: 'EUW3-BoxUsage:t3.small', d: 0.53, res: insts[1].id, tags: prod },
  { svc: EC2C, region: REGION, usage: 'EUW3-BoxUsage:t2.micro', d: 0.32, res: insts[2].id, tags: prod },
  // forgotten for months in another region: the biggest spender
  { svc: EC2C, region: OTHER, usage: 'EU-BoxUsage:m5.2xlarge', d: 10.75, res: insts[4].id, tags: { env: 'test' } },
  { svc: EC2O, region: REGION, usage: 'EUW3-NatGateway-Hours', d: 1.25, res: arn('ec2', `natgateway/${NAT}`), tags: prod },
  { svc: EC2O, region: REGION, usage: 'EUW3-NatGateway-Bytes', d: 0.21, res: arn('ec2', `natgateway/${NAT}`), tags: prod },
  { svc: EC2O, region: REGION, usage: 'EUW3-EBS:VolumeUsage.gp3', d: 0.93, tags: prod },
  { svc: EC2O, region: OTHER, usage: 'EU-EBS:VolumeUsage.gp2', d: 0.67, res: insts[4].id, tags: { env: 'test' } },
  { svc: 'Amazon Elastic Load Balancing', region: REGION, usage: 'EUW3-LoadBalancerUsage', d: 0.68, res: ALB, tags: prod },
  { svc: 'Amazon Relational Database Service', region: REGION, usage: 'EUW3-InstanceUsage:db.t4g.medium', d: 1.78, res: arn('rds', 'db:orders-db'), tags: prod },
  { svc: 'Amazon Relational Database Service', region: REGION, usage: 'EUW3-InstanceUsage:db.t3.medium', d: 1.92, res: arn('rds', 'db:analytics-db'), tags: { env: 'prod', app: 'reporting' } },
  { svc: 'Amazon Relational Database Service', region: REGION, usage: 'EUW3-RDS:GP2-Storage', d: 0.88, res: arn('rds', 'db:analytics-db'), tags: { env: 'prod', app: 'reporting' } },
  { svc: 'Amazon Elastic Container Service', region: REGION, usage: 'EUW3-Fargate-vCPU-Hours:perCPU', d: 1.15, res: CLUSTER, tags: prod },
  { svc: 'Amazon Elastic Container Service for Kubernetes', region: REGION, usage: 'EUW3-AmazonEKS-Hours:perCluster', d: 2.40, res: arn('eks', 'cluster/platform'), tags: { env: 'prod', app: 'platform' }, from: T0 - 24 * D },
  { svc: 'AWS Lambda', region: REGION, usage: 'EUW3-Lambda-GB-Second', d: 0.06, res: arn('lambda', 'function:thumbnailer'), tags: prod },
  { svc: 'AWS Lambda', region: REGION, usage: 'EUW3-Request', d: 0.01, res: arn('lambda', 'function:order-events'), tags: prod },
  { svc: 'Amazon Simple Storage Service', region: REGION, usage: 'EUW3-TimedStorage-ByteHrs', d: 0.14, res: 'acme-shop-assets', tags: prod },
  { svc: 'Amazon Simple Storage Service', region: REGION, usage: 'EUW3-TimedStorage-ByteHrs', d: 0.09, res: 'acme-shop-logs' },
  { svc: 'Amazon Simple Storage Service', region: OTHER, usage: 'EU-TimedStorage-ByteHrs', d: 0.21, res: 'acme-legacy-exports' },
  { svc: 'Amazon CloudFront', region: 'global', usage: 'EU-DataTransfer-Out-Bytes', d: 0.11, res: `arn:aws:cloudfront::${ACCOUNT}:distribution/E2DEMO7SHOP1X`, tags: prod },
  { svc: 'Amazon DynamoDB', region: REGION, usage: 'EUW3-ReadRequestUnits', d: 0.05, res: arn('dynamodb', 'table/shop-sessions'), tags: prod },
  { svc: 'AmazonCloudWatch', region: REGION, usage: 'EUW3-CW:MetricMonitorUsage', d: 0.32 },
  { svc: 'Amazon Route 53', region: 'global', usage: 'HostedZone', d: 0.033 },
  { svc: 'AWS Secrets Manager', region: REGION, usage: 'EUW3-AWSSecretsManager-Secrets', d: 0.013 },
  { svc: 'AWS Key Management Service', region: 'us-east-1', usage: 'USE1-KMS-Keys', d: 0.033 },
  { svc: EC2C, region: REGION, usage: 'EUW3-BoxUsage:t3.medium', d: 1.0, acct: STAGING, tags: { env: 'staging', app: 'shop' } },
  { svc: 'Amazon Relational Database Service', region: REGION, usage: 'EUW3-InstanceUsage:db.t4g.small', d: 0.89, acct: STAGING, tags: { env: 'staging', app: 'shop' } },
];
for (const l of COSTS) l.acct ??= ACCOUNT;
const day0 = (t: number) => { const d = new Date(t); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()); };
/** cost of the lines kept by f on the day starting at t (today: the hours so far) */
function dayCost(t: number, f: (l: CostLine) => boolean, each?: (l: CostLine, v: number) => void) {
  const n = Math.round(t / D), part = t >= day0(T0) ? Math.max(0.05, (T0 - day0(T0)) / D) : 1;
  let sum = 0;
  COSTS.forEach((l, i) => {
    if (!f(l) || (l.from && t + D < l.from)) return;
    let v = l.d * (1 + 0.09 * Math.sin(n * 1.7 + i)) * part;
    if (l.usage === 'EUW3-NatGateway-Bytes' && n === Math.round(day0(T0) / D) - SPIKE) v = 14.8;
    sum += v; each?.(l, v);
  });
  return sum;
}
function costAndUsage(p: J) {
  const a = Date.parse(p.TimePeriod.Start), b = Math.min(Date.parse(p.TimePeriod.End), day0(T0) + D);
  const g = p.GroupBy?.[0];
  const only = p.Filter?.Dimensions?.Key === 'SERVICE' ? new Set<string>(p.Filter.Dimensions.Values) : null;
  const keep = (l: CostLine) => !only || only.has(l.svc);
  const keyOf = (l: CostLine): string | null => {
    if (!g) return '';
    if (g.Type === 'TAG') return `${g.Key}$${l.tags?.[g.Key] ?? ''}`;
    return ({ SERVICE: l.svc, REGION: l.region, LINKED_ACCOUNT: l.acct, USAGE_TYPE: l.usage, RESOURCE_ID: l.res ?? null } as Record<string, string | null | undefined>)[g.Key] ?? null;
  };
  const periods: [number, number][] = [];
  if (p.Granularity === 'DAILY') for (let t = a; t < b; t += D) periods.push([t, t + D]);
  else for (let t = a; t < b;) { const d = new Date(t), e = Math.min(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1), b); periods.push([t, e]); t = e; }
  const money = (v: number) => ({ UnblendedCost: { Amount: v.toFixed(6), Unit: 'USD' } });
  return { GroupDefinitions: p.GroupBy ?? [], ResultsByTime: periods.map(([s, e]) => {
    const by = new Map<string, number>();
    let tot = 0;
    for (let t = s; t < e; t += D) tot += dayCost(t, keep, (l, v) => { const k = keyOf(l); if (k !== null) by.set(k, (by.get(k) ?? 0) + v); });
    return { TimePeriod: { Start: iso(s).slice(0, 10), End: iso(e).slice(0, 10) }, Total: g ? {} : money(tot), Groups: g ? [...by].map(([k, v]) => ({ Keys: [k], Metrics: money(v) })) : [], Estimated: e > day0(T0) };
  }) };
}

const H_: Record<string, Handler> = {
  'sts:GetCallerIdentity': () => ({ UserId: 'AIDADEMO0000000DEMO01', Account: ACCOUNT, Arn: ME }),
  // EC2
  'ec2:DescribeRegions': () => ({ Regions: REGIONS.map((r) => ({ RegionName: r, Endpoint: `ec2.${r}.amazonaws.com`, OptInStatus: 'opt-in-not-required' })) }),
  'ec2:DescribeInstances': (p, region) => {
    const ids: string[] = p.InstanceIds ?? [];
    const list = insts.filter((i) => i.region === region && (!ids.length || ids.includes(i.id)) && i.state !== 'gone');
    return { Reservations: list.map((i) => ({ ReservationId: `r-${i.id.slice(2, 19)}`, OwnerId: ACCOUNT, Instances: [instance(i)] })) };
  },
  'ec2:DescribeInstanceStatus': (_p, region) => ({ InstanceStatuses: insts.filter((i) => i.region === region && i.state === 'running').map((i) => ({ InstanceId: i.id, AvailabilityZone: i.az, InstanceState: { Name: 'running' }, InstanceStatus: { Status: 'ok' }, SystemStatus: { Status: 'ok' } })) }),
  'ec2:DescribeVolumes': (p, region) => ({ Volumes: vols.filter((v) => v.region === region && (!p.VolumeIds || p.VolumeIds.includes(v.VolumeId))).map(({ region: _r, ...v }) => v) }),
  'ec2:DescribeVpcs': (p, region) => ({
    Vpcs: (region === REGION ? [{ VpcId: VPC, CidrBlock: '10.0.0.0/16', State: 'available', IsDefault: false, InstanceTenancy: 'default', Tags: tagList({ Name: 'prod', env: 'prod' }) }, ...NET.vpcs, { VpcId: VPC_DEF, CidrBlock: '172.31.0.0/16', State: 'available', IsDefault: true, Tags: [] }]
      : region === OTHER ? [{ VpcId: 'vpc-0de1f2a3b4c5d6e70', CidrBlock: '172.31.0.0/16', State: 'available', IsDefault: true, Tags: [] }] : [] as J[])
      .filter((v: J) => { const f = (p.Filters ?? []).find((x: J) => x.Name === 'is-default'); return !f || f.Values.includes(String(v.IsDefault)); }),
  }),
  // Billing (Cost Explorer, Budgets, Free Tier): one cost model, every grouping adds up the same lines
  'ce:GetCostAndUsage': (p) => costAndUsage(p),
  'ce:GetCostAndUsageWithResources': (p) => costAndUsage(p),
  'ce:GetCostForecast': (p) => {
    const a = Date.parse(p.TimePeriod.Start), b = Date.parse(p.TimePeriod.End);
    let v = 0;
    for (let t = a; t < b; t += D) v += dayCost(T0 - D, () => true);
    return { Total: { Amount: v.toFixed(4), Unit: 'USD' }, ForecastResultsByTime: [{ TimePeriod: p.TimePeriod, MeanValue: v.toFixed(4) }] };
  },
  'ce:GetTags': () => ({ Tags: ['app', 'env'], ReturnSize: 2, TotalSize: 2 }),
  'ce:GetAnomalies': () => ({ Anomalies: [{
    AnomalyId: 'demo-anomaly-1', AnomalyStartDate: iso(day0(T0) - SPIKE * D).slice(0, 10), AnomalyEndDate: iso(day0(T0) - SPIKE * D).slice(0, 10), DimensionValue: 'EC2 - Other',
    RootCauses: [{ Service: 'EC2 - Other', Region: REGION, LinkedAccount: ACCOUNT, LinkedAccountName: 'acme-shop', UsageType: 'EUW3-NatGateway-Bytes' }],
    AnomalyScore: { MaxScore: 0.93, CurrentScore: 0.12 }, Impact: { MaxImpact: 14.6, TotalImpact: 14.6, TotalActualSpend: 14.8, TotalExpectedSpend: 0.2 }, MonitorArn: `arn:aws:ce::${ACCOUNT}:anomalymonitor/demo`, Feedback: 'NO',
  }] }),
  'budgets:DescribeBudgets': () => {
    const now = new Date(T0), first = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1), next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1);
    const spend = (f: (l: CostLine) => boolean) => { let v = 0; for (let t = first; t <= day0(T0); t += D) v += dayCost(t, f); return v; };
    const fc = (f: (l: CostLine) => boolean) => spend(f) + ((next - T0) / D) * dayCost(day0(T0) - D, f);
    const b = (BudgetName: string, limit: number, f: (l: CostLine) => boolean, filt: J = {}) => ({ BudgetName, BudgetLimit: { Amount: String(limit), Unit: 'USD' }, CostFilters: filt, TimeUnit: 'MONTHLY', BudgetType: 'COST',
      CalculatedSpend: { ActualSpend: { Amount: spend(f).toFixed(2), Unit: 'USD' }, ForecastedSpend: { Amount: fc(f).toFixed(2), Unit: 'USD' } }, TimePeriod: { Start: iso(first), End: '2087-06-15T00:00:00Z' } });
    return { Budgets: [b('monthly-total', 900, () => true), b('ec2-compute', 150, (l) => l.svc === EC2C && l.acct === ACCOUNT, { Service: ['Amazon Elastic Compute Cloud - Compute'] })] };
  },
  'freetier:GetFreeTierUsage': () => ({ freeTierUsages: [
    { service: 'AWS Lambda', operation: 'Invoke', usageType: 'Global-Lambda-GB-Second', region: 'global', actualUsageAmount: 151234, forecastedUsageAmount: 262000, limit: 400000, unit: 'Seconds', description: '400,000 seconds of compute time per month for free under AWS Lambda', freeTierType: 'Always Free' },
    { service: 'AWS Key Management Service', operation: '', usageType: 'eu-west-3-KMS-Requests', region: REGION, actualUsageAmount: 17420, forecastedUsageAmount: 30100, limit: 20000, unit: 'Requests', description: '20,000 free requests per month for AWS Key Management Service', freeTierType: 'Always Free' },
    { service: 'Amazon DynamoDB', operation: '', usageType: 'EUW3-TimedStorage-ByteHrs', region: REGION, actualUsageAmount: 3.1, forecastedUsageAmount: 3.2, limit: 25, unit: 'GB-Mo', description: '25 GB-Mo of storage for free under DynamoDB', freeTierType: 'Always Free' },
    { service: 'Amazon CloudFront', operation: '', usageType: 'Global-DataTransfer-Out-Bytes', region: 'global', actualUsageAmount: 412, forecastedUsageAmount: 700, limit: 1024, unit: 'GB', description: '1 TB of data transfer out per month for free under CloudFront', freeTierType: 'Always Free' },
  ] }),
  'ec2:DescribeSubnets': (_p, region) => ({ Subnets: regional(region) ? [...NET.subnets, ...SUBNETS.map((s) => ({ SubnetId: s.id, VpcId: VPC, CidrBlock: s.cidr, AvailabilityZone: s.az, State: 'available', MapPublicIpOnLaunch: s.pub, AvailableIpAddressCount: s.free, Tags: tagList({ Name: s.name }) }))] : region === OTHER ? [{ SubnetId: 'subnet-0de1000000000f01', VpcId: 'vpc-0de1f2a3b4c5d6e70', CidrBlock: '172.31.16.0/20', AvailabilityZone: 'eu-west-1b', State: 'available', MapPublicIpOnLaunch: true, AvailableIpAddressCount: 4090, Tags: [] }] : [] }),
  'ec2:DescribeRouteTables': (_p, region) => ({
    RouteTables: regional(region) ? [
      { RouteTableId: 'rtb-0a1b2c3d4e5f60301', VpcId: VPC, Routes: [{ DestinationCidrBlock: '10.0.0.0/16', GatewayId: 'local', State: 'active' }, { DestinationCidrBlock: '0.0.0.0/0', GatewayId: IGW, State: 'active' }], Associations: PUB.map((s) => ({ SubnetId: s.id, Main: false })), Tags: tagList({ Name: 'prod-public' }) },
      { RouteTableId: 'rtb-0a1b2c3d4e5f60302', VpcId: VPC, Routes: [{ DestinationCidrBlock: '10.0.0.0/16', GatewayId: 'local', State: 'active' }, NET.prodRoute, { DestinationCidrBlock: '0.0.0.0/0', NatGatewayId: NAT, State: 'active' }, { DestinationPrefixListId: 'pl-6da54004', GatewayId: 'vpce-0a1b2c3d4e5f60401', State: 'active' }], Associations: PRV.map((s) => ({ SubnetId: s.id, Main: false })), Tags: tagList({ Name: 'prod-private' }) },
      { RouteTableId: 'rtb-0a1b2c3d4e5f60303', VpcId: VPC, Routes: [{ DestinationCidrBlock: '10.0.0.0/16', GatewayId: 'local', State: 'active' }], Associations: [{ Main: true }], Tags: [] },
      ...NET.tables,
    ] : [],
  }),
  ...NET.handlers((r) => regional(r)),
  'ec2:DescribeInternetGateways': (_p, region) => ({ InternetGateways: regional(region) ? [...NET.igws, { InternetGatewayId: IGW, Attachments: [{ VpcId: VPC, State: 'available' }], Tags: tagList({ Name: 'prod' }) }] : [] }),
  'ec2:DescribeNatGateways': (_p, region) => ({ NatGateways: regional(region) ? [...NET.nats, { NatGatewayId: NAT, VpcId: VPC, SubnetId: PUB[0].id, State: 'available', ConnectivityType: 'public', CreateTime: ago(400 * D), NatGatewayAddresses: [{ PublicIp: '13.36.144.7', PrivateIp: '10.0.0.100', NetworkInterfaceId: 'eni-0e1f0000000000nat', AllocationId: 'eipalloc-0a1b2c3d4e5f60501' }], Tags: tagList({ Name: 'prod-nat' }) }] : [] }),
  'ec2:DescribeSecurityGroups': (p, region) => ({ SecurityGroups: regional(region) ? sgs.filter((g) => !p.GroupIds || p.GroupIds.includes(g.GroupId)).map((g) => ({ ...g, OwnerId: ACCOUNT, Tags: [] })) : region === OTHER ? [{ GroupId: 'sg-0d1e2f3a4b5c6d707', GroupName: 'launch-wizard-3', Description: 'launch-wizard-3', VpcId: 'vpc-0de1f2a3b4c5d6e70', IpPermissions: [rule('tcp', 22, 22, ['0.0.0.0/0'])], IpPermissionsEgress: ALL_OUT }] : [] }),
  'ec2:DescribeNetworkInterfaces': (_p, region) => ({ NetworkInterfaces: regional(region) ? enis() : [] }),
  'ec2:DescribeAddresses': (_p, region) => ({ Addresses: regional(region) ? [{ AllocationId: 'eipalloc-0a1b2c3d4e5f60501', PublicIp: '13.36.144.7', Domain: 'vpc', AssociationId: 'eipassoc-0a1b2c3d4e5f6', NetworkInterfaceId: 'eni-0e1f0000000000nat', PrivateIpAddress: '10.0.0.100', Tags: tagList({ Name: 'prod-nat' }) }] : [] }),
  'ec2:DescribeVpcEndpoints': (_p, region) => ({ VpcEndpoints: regional(region) ? [{ VpcEndpointId: 'vpce-0a1b2c3d4e5f60401', VpcEndpointType: 'Gateway', VpcId: VPC, ServiceName: `com.amazonaws.${REGION}.s3`, State: 'available', RouteTableIds: ['rtb-0a1b2c3d4e5f60302'], CreationTimestamp: ago(400 * D), Tags: [] }] : [] }),
  'ec2:DescribeKeyPairs': (_p, region) => ({ KeyPairs: regional(region) ? [{ KeyPairId: 'key-0a1b2c3d4e5f60601', KeyName: 'legacy-key', KeyType: 'rsa', CreateTime: ago(700 * D), KeyFingerprint: '1f:51:ae:28:bf:89:e9:d8:1f:25:5d:37:2d:7d:b8:ca:9f:f5:f1:6f' }] : [] }),
  'ec2:DescribeLaunchTemplates': (_p, region) => ({ LaunchTemplates: regional(region) ? [{ LaunchTemplateId: 'lt-0a1b2c3d4e5f60701', LaunchTemplateName: 'shop-web', DefaultVersionNumber: 6, LatestVersionNumber: 7, CreateTime: ago(400 * D), CreatedBy: userArn('ci-deploy') }] : [] }),
  'ec2:DescribeSnapshots': (_p, region) => ({ Snapshots: regional(region) ? [{ SnapshotId: 'snap-0a1b2c3d4e5f60801', VolumeId: 'vol-0bad0d15c0ffee206', VolumeSize: 500, State: 'completed', StartTime: ago(389 * D), Encrypted: false, Description: 'before export', OwnerId: ACCOUNT, Tags: [] }] : [] }),
  // Load balancing, auto scaling
  'elbv2:DescribeLoadBalancers': (_p, region) => ({ LoadBalancers: regional(region) ? [{ LoadBalancerArn: ALB, LoadBalancerName: 'shop-alb', DNSName: `shop-alb-1234567890.${REGION}.elb.amazonaws.com`, Type: 'application', Scheme: 'internet-facing', VpcId: VPC, State: { Code: 'active' }, CreatedTime: ago(400 * D), IpAddressType: 'ipv4', AvailabilityZones: PUB.map((s) => ({ ZoneName: s.az, SubnetId: s.id })), SecurityGroups: [SG.alb] }] : [] }),
  'elbv2:DescribeTargetGroups': (_p, region) => ({
    TargetGroups: regional(region) ? [
      { TargetGroupArn: TG_WEB, TargetGroupName: 'shop-web', Protocol: 'HTTP', Port: 80, VpcId: VPC, TargetType: 'instance', HealthCheckPath: '/health', LoadBalancerArns: [ALB] },
      { TargetGroupArn: TG_PAY, TargetGroupName: 'payments-api', Protocol: 'HTTP', Port: 8080, VpcId: VPC, TargetType: 'ip', HealthCheckPath: '/health', LoadBalancerArns: [ALB] },
      { TargetGroupArn: TG_CART, TargetGroupName: 'cart-api', Protocol: 'HTTP', Port: 8080, VpcId: VPC, TargetType: 'ip', HealthCheckPath: '/health', LoadBalancerArns: [ALB] },
    ] : [],
  }),
  'elbv2:DescribeListeners': (p) => ({
    Listeners: p.LoadBalancerArn === ALB ? [
      { ListenerArn: `${ALB.replace(':loadbalancer/', ':listener/')}/1a2b3c4d5e6f7a8b`, LoadBalancerArn: ALB, Port: 443, Protocol: 'HTTPS', Certificates: [{ CertificateArn: CERT }], SslPolicy: 'ELBSecurityPolicy-TLS13-1-2-2021-06', DefaultActions: [{ Type: 'forward', TargetGroupArn: TG_WEB }] },
      { ListenerArn: `${ALB.replace(':loadbalancer/', ':listener/')}/9f8e7d6c5b4a3f2e`, LoadBalancerArn: ALB, Port: 80, Protocol: 'HTTP', DefaultActions: [{ Type: 'redirect', RedirectConfig: { Protocol: 'HTTPS', Port: '443', StatusCode: 'HTTP_301' } }] },
    ] : [],
  }),
  'elbv2:DescribeRules': (p) => ({ Rules: String(p.ListenerArn ?? '').endsWith('/9f8e7d6c5b4a3f2e')
    ? [{ RuleArn: `${ALB.replace(':loadbalancer/', ':listener-rule/')}/9f8e7d6c5b4a3f2e/0`, Priority: 'default', IsDefault: true, Conditions: [], Actions: [{ Type: 'redirect', RedirectConfig: { Protocol: 'HTTPS', Port: '443', Host: '#{host}', Path: '/#{path}', Query: '#{query}', StatusCode: 'HTTP_301' } }] }]
    : [{ Priority: '10', Conditions: [{ Field: 'path-pattern', Values: ['/api/payments/*'], PathPatternConfig: { Values: ['/api/payments/*'] } }], Actions: [{ Type: 'forward', TargetGroupArn: TG_PAY }] },
      { Priority: '20', Conditions: [{ Field: 'path-pattern', Values: ['/api/cart/*'], PathPatternConfig: { Values: ['/api/cart/*'] } }], Actions: [{ Type: 'forward', TargetGroupArn: TG_CART }] },
      // problem: a host the listener's certificate does not cover
      { Priority: '30', Conditions: [{ Field: 'host-header', Values: ['admin.example.org'], HostHeaderConfig: { Values: ['admin.example.org'] } }], Actions: [{ Type: 'forward', TargetGroupArn: TG_WEB }] },
      { Priority: '40', Conditions: [{ Field: 'host-header', HostHeaderConfig: { Values: ['api.shop.example.com'] } }, { Field: 'http-request-method', HttpRequestMethodConfig: { Values: ['OPTIONS'] } }], Actions: [{ Type: 'fixed-response', FixedResponseConfig: { StatusCode: '204', ContentType: 'text/plain' } }] },
      { Priority: 'default', IsDefault: true, Conditions: [], Actions: [{ Type: 'forward', TargetGroupArn: TG_WEB }] }] }),
  'elbv2:DescribeListenerCertificates': (p) => ({ Certificates: String(p.ListenerArn ?? '').endsWith('/1a2b3c4d5e6f7a8b') ? [{ CertificateArn: CERT, IsDefault: true }] : [] }),
  'elbv2:DescribeLoadBalancerAttributes': () => ({ Attributes: [{ Key: 'access_logs.s3.enabled', Value: 'true' }, { Key: 'access_logs.s3.bucket', Value: 'acme-shop-logs' }, { Key: 'access_logs.s3.prefix', Value: 'alb' },
    { Key: 'deletion_protection.enabled', Value: 'true' }, { Key: 'idle_timeout.timeout_seconds', Value: '60' }, { Key: 'routing.http.drop_invalid_header_fields.enabled', Value: 'false' }, { Key: 'load_balancing.cross_zone.enabled', Value: 'true' }] }),
  'wafv2:GetWebACLForResource': (p) => (p.ResourceArn === ALB ? { WebACL: { Name: 'shop-waf', Id: 'a1b2c3d4-5678-90ab-cdef-111122223333', ARN: arn('wafv2', 'regional/webacl/shop-waf/a1b2c3d4-5678-90ab-cdef-111122223333'), DefaultAction: { Allow: {} },
    Rules: [{ Name: 'AWSManagedRulesCommonRuleSet', Priority: 0 }, { Name: 'AWSManagedRulesKnownBadInputsRuleSet', Priority: 1 }, { Name: 'rate-limit', Priority: 2 }] } } : {}),
  'acm:DescribeCertificate': (p) => {
    const cf = p.CertificateArn === CERT_CF;
    if (p.CertificateArn !== CERT && !cf) throw new DemoError(400, 'ResourceNotFoundException', `Could not find certificate ${p.CertificateArn}.`);
    const d = cf ? 'static.shop.example.com' : 'shop.example.com';
    return { Certificate: { CertificateArn: p.CertificateArn, DomainName: d, SubjectAlternativeNames: cf ? [d] : [d, '*.shop.example.com'], Status: 'ISSUED', Type: 'AMAZON_ISSUED', KeyAlgorithm: 'RSA_2048', Issuer: 'Amazon',
      NotBefore: ago(cf ? 65 * D : 155 * D), NotAfter: iso(T0 + (cf ? 300 : 210) * D), InUseBy: [cf ? `arn:aws:cloudfront::${ACCOUNT}:distribution/E2DEMO7SHOP1X` : ALB], RenewalEligibility: 'ELIGIBLE', CreatedAt: ago(cf ? 65 * D : 155 * D),
      DomainValidationOptions: [{ DomainName: d, ValidationStatus: 'SUCCESS', ValidationMethod: 'DNS' }] } };
  },
  // Network ACLs: public subnets take the web and SSH, private ones the VPC; outbound mail blocked from the private subnets
  'ec2:DescribeNetworkAcls': (_p, region) => ({ NetworkAcls: regional(region) ? [
    { NetworkAclId: 'acl-0a1b2c3d4e5f60901', VpcId: VPC, IsDefault: false, Associations: PUB.map((x, k) => ({ NetworkAclAssociationId: `aclassoc-0pub${k}`, SubnetId: x.id, NetworkAclId: 'acl-0a1b2c3d4e5f60901' })), Tags: tagList({ Name: 'prod-public' }),
      Entries: [acl(100, false, 'allow', '6', '0.0.0.0/0', 443), acl(110, false, 'allow', '6', '0.0.0.0/0', 80), acl(120, false, 'allow', '6', '0.0.0.0/0', 22), acl(130, false, 'allow', '6', '0.0.0.0/0', 1024, 65535), acl(140, false, 'allow', '-1', '10.0.0.0/16'), acl(32767, false, 'deny', '-1', '0.0.0.0/0'),
        acl(100, true, 'allow', '-1', '0.0.0.0/0'), acl(32767, true, 'deny', '-1', '0.0.0.0/0')] },
    { NetworkAclId: 'acl-0a1b2c3d4e5f60902', VpcId: VPC, IsDefault: false, Associations: PRV.map((x, k) => ({ NetworkAclAssociationId: `aclassoc-0prv${k}`, SubnetId: x.id, NetworkAclId: 'acl-0a1b2c3d4e5f60902' })), Tags: tagList({ Name: 'prod-private' }),
      Entries: [acl(100, false, 'allow', '-1', '10.0.0.0/16'), acl(110, false, 'allow', '6', '0.0.0.0/0', 1024, 65535), acl(120, false, 'allow', '17', '0.0.0.0/0', 1024, 65535), acl(32767, false, 'deny', '-1', '0.0.0.0/0'),
        acl(90, true, 'deny', '6', '0.0.0.0/0', 25), acl(100, true, 'allow', '-1', '0.0.0.0/0'), acl(32767, true, 'deny', '-1', '0.0.0.0/0')] },
    { NetworkAclId: 'acl-0a1b2c3d4e5f60903', VpcId: VPC, IsDefault: true, Associations: [], Tags: [], Entries: [acl(100, false, 'allow', '-1', '0.0.0.0/0'), acl(32767, false, 'deny', '-1', '0.0.0.0/0'), acl(100, true, 'allow', '-1', '0.0.0.0/0'), acl(32767, true, 'deny', '-1', '0.0.0.0/0')] },
  ] : [] }),
  // EKS: one cluster, in extended support, with an add-on that lost its replicas and no IAM OIDC provider
  'eks:ListClusters': (_p, region) => ({ clusters: regional(region) ? ['platform'] : [] }),
  'eks:DescribeCluster': (p) => ({ cluster: eksCluster(p.name) }),
  'eks:ListNodegroups': () => ({ nodegroups: ['general'] }),
  'eks:DescribeNodegroup': (p) => ({ nodegroup: { nodegroupName: p.nodegroupName, nodegroupArn: arn('eks', `nodegroup/platform/${p.nodegroupName}/7ac3b2e1-1f2d-4c5b-9a8e-0d1c2b3a4f5e`), clusterName: 'platform', version: '1.29', releaseVersion: '1.29.10-20241225',
    status: 'ACTIVE', capacityType: 'ON_DEMAND', scalingConfig: { minSize: 2, maxSize: 4, desiredSize: 2 }, instanceTypes: ['t3.large'], subnets: PRV.map((x) => x.id), amiType: 'AL2_x86_64', nodeRole: iamArn('role/eks-node'),
    resources: { autoScalingGroups: [{ name: 'eks-general-7ac3b2e1' }] }, health: { issues: [] }, createdAt: ago(200 * D) } }),
  'eks:ListAddons': () => ({ addons: ['vpc-cni', 'coredns', 'kube-proxy', 'aws-ebs-csi-driver'] }),
  'eks:DescribeAddon': (p) => ({ addon: { addonName: p.addonName, clusterName: 'platform', addonVersion: ({ 'vpc-cni': 'v1.18.3-eksbuild.1', coredns: 'v1.11.1-eksbuild.9', 'kube-proxy': 'v1.29.3-eksbuild.2', 'aws-ebs-csi-driver': 'v1.31.0-eksbuild.1' } as J)[p.addonName],
    status: p.addonName === 'aws-ebs-csi-driver' ? 'DEGRADED' : 'ACTIVE', health: { issues: p.addonName === 'aws-ebs-csi-driver' ? [{ code: 'InsufficientNumberOfReplicas', message: 'The add-on is unhealthy because it doesn\'t have the desired number of replicas.', resourceIds: ['ebs-csi-controller'] }] : [] } } }),
  'eks:ListInsights': () => ({ insights: [
    { id: 'b3c1d2e4-1111-4a5b-8c9d-000000000001', name: 'Deprecated APIs removed in Kubernetes v1.30', category: 'UPGRADE_READINESS', kubernetesVersion: '1.30', insightStatus: { status: 'WARNING', reason: 'Deprecated API usage detected within last 30 days and your cluster is on Kubernetes v1.29.' } },
    { id: 'b3c1d2e4-1111-4a5b-8c9d-000000000002', name: 'Kubelet version skew', category: 'UPGRADE_READINESS', kubernetesVersion: '1.30', insightStatus: { status: 'PASSING', reason: 'Node kubelet versions match the cluster control plane version.' } },
  ] }),
  'eks:ListFargateProfiles': () => ({ fargateProfileNames: [] }),
  'eks:ListAccessEntries': () => ({ accessEntries: [iamArn('role/eks-node'), iamArn('role/ci-deploy'), ME] }),
  // Reachability Analyzer: the paths and analyses made from the page
  'ec2:DescribeNetworkInsightsPaths': () => ({ NetworkInsightsPaths: insightPaths }),
  'ec2:DescribeNetworkInsightsAnalyses': (p) => ({ NetworkInsightsAnalyses: insightAnalyses.filter((a) => !p.NetworkInsightsAnalysisIds || p.NetworkInsightsAnalysisIds.includes(a.NetworkInsightsAnalysisId)).map(analysisNow) }),
  'elbv2:DescribeTargetHealth': (p) => ({ TargetHealthDescriptions: targetHealth(p.TargetGroupArn) }),
  'autoscaling:DescribeAutoScalingGroups': (_p, region) => ({
    AutoScalingGroups: regional(region) ? [{
      AutoScalingGroupName: 'shop-web', AutoScalingGroupARN: arn('autoscaling', 'autoScalingGroup:5e0a3b1c-7d2f-4e6a-9b8c-1d0e2f3a4b5c:autoScalingGroupName/shop-web'), MinSize: 2, MaxSize: 6, DesiredCapacity: 2,
      Instances: insts.filter((i) => i.asg).map((i) => ({ InstanceId: i.id, AvailabilityZone: i.az, LifecycleState: i.state === 'running' ? 'InService' : 'Pending', HealthStatus: 'Healthy', InstanceType: i.type })),
      TargetGroupARNs: [TG_WEB], VPCZoneIdentifier: PRV.map((s) => s.id).join(','), CreatedTime: ago(400 * D), HealthCheckType: 'ELB', LaunchTemplate: { LaunchTemplateId: 'lt-0a1b2c3d4e5f60701', LaunchTemplateName: 'shop-web', Version: '$Default' }, Tags: [],
    }] : [],
  }),
  // Lambda
  'lambda:ListFunctions': (_p, region) => ({
    Functions: regional(region) ? [
      fn('thumbnailer', 'python3.12', 1024, 30, 20 * D),
      fn('order-events', 'nodejs20.x', 256, 10, 41 * D, { VpcConfig: { VpcId: VPC, SubnetIds: PRV.map((s) => s.id), SecurityGroupIds: [SG.app] } }),
      fn('legacy-report', 'python3.8', 512, 900, 900 * D), // deprecated runtime
    ] : [],
  }),
  'lambda:ListEventSourceMappings': (_p, region) => ({ EventSourceMappings: regional(region) ? [{ UUID: '6f2b8c1d-3e4a-4b5c-9d0e-1f2a3b4c5d6e', EventSourceArn: arn('sqs', 'orders-queue'), FunctionArn: arn('lambda', 'function:order-events'), State: 'Enabled', BatchSize: 10, LastModified: ago(41 * D) }] : [] }),
  'lambda:Invoke': () => ({ StatusCode: 200, ExecutedVersion: '$LATEST', Payload: '{"ok":true,"resized":0}' }),
  // ECS
  'ecs:ListClusters': (_p, region) => ({ clusterArns: regional(region) ? [CLUSTER] : [] }),
  'ecs:DescribeClusters': (_p, region) => ({ clusters: regional(region) ? [{ clusterArn: CLUSTER, clusterName: 'shop', status: 'ACTIVE', runningTasksCount: svcs.reduce((n, s) => n + running(s), 0), pendingTasksCount: svcs.reduce((n, s) => n + s.desired - running(s), 0), activeServicesCount: svcs.length, registeredContainerInstancesCount: 0, capacityProviders: ['FARGATE', 'FARGATE_SPOT'] }] : [] }),
  'ecs:ListServices': () => ({ serviceArns: svcs.map((s) => arn('ecs', `service/shop/${s.name}`)) }),
  'ecs:DescribeServices': (p) => ({ services: svcs.filter((s) => (p.services ?? []).some((x: string) => x === s.name || x.endsWith(`/${s.name}`))).map(service), failures: [] }),
  'ecs:ListTasks': () => ({ taskArns: svcs.flatMap((s) => tasks(s).map((t) => t.taskArn)) }),
  'ecs:DescribeTasks': (p) => ({ tasks: svcs.flatMap(tasks).filter((t) => (p.tasks ?? []).some((x: string) => t.taskArn.endsWith(tail(x)))), failures: [] }),
  'ecs:ListContainerInstances': () => ({ containerInstanceArns: [] }),
  'ecs:DescribeTaskDefinition': (p) => {
    const n = String(p.taskDefinition ?? '').split('/').pop()!.split(':')[0];
    return { taskDefinition: { family: n, revision: Number(svcs.find((s) => s.name === n)?.td.split(':')[1] ?? 1), networkMode: 'awsvpc', cpu: '512', memory: '1024', requiresCompatibilities: ['FARGATE'], executionRoleArn: iamArn('role/ecsTaskExecutionRole'), taskRoleArn: iamArn(`role/${n === 'payments-api' ? 'payments-task' : 'ecsTaskExecutionRole'}`), containerDefinitions: [{ name: n, image: `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${n}:latest`, portMappings: [{ containerPort: 8080 }], environment: [{ name: 'DB_HOST', value: '<redacted>' }, { name: 'LOG_LEVEL', value: '<redacted>' }], secrets: [{ name: 'DB_PASSWORD', valueFrom: arn('secretsmanager', 'secret:orders-db/app-Xy12Zq') }], logConfiguration: { logDriver: 'awslogs', options: { 'awslogs-group': `/ecs/${n}`, 'awslogs-region': REGION } }, healthCheck: { command: ['CMD-SHELL', 'curl -f http://localhost:8080/health || exit 1'] } }] } };
  },
  // Databases
  'rds:DescribeDBInstances': (p, region) => ({ DBInstances: regional(region) ? [rdsInstance(), analyticsDb].filter((d) => !p.DBInstanceIdentifier || d.DBInstanceIdentifier === p.DBInstanceIdentifier) : [] }),
  'rds:DescribeDBSubnetGroups': (_p, region) => ({ DBSubnetGroups: regional(region) ? [{ DBSubnetGroupName: 'shop-db', DBSubnetGroupArn: arn('rds', 'subgrp:shop-db'), VpcId: VPC, SubnetGroupStatus: 'Complete', Subnets: PRV.map((s) => ({ SubnetIdentifier: s.id, SubnetAvailabilityZone: { Name: s.az }, SubnetStatus: 'Active' })) }] : [] }),
  'dynamodb:ListTables': (_p, region) => ({ TableNames: regional(region) ? ['shop-sessions', 'shop-carts'] : [] }),
  'dynamodb:DescribeTable': (p) => ({ Table: { TableName: p.TableName, TableArn: arn('dynamodb', `table/${p.TableName}`), TableStatus: 'ACTIVE', ItemCount: p.TableName === 'shop-carts' ? 18233 : 4120, TableSizeBytes: 9_812_441, BillingModeSummary: { BillingMode: 'PAY_PER_REQUEST' }, KeySchema: [{ AttributeName: 'id', KeyType: 'HASH' }], CreationDateTime: ago(300 * D), SSEDescription: { Status: 'ENABLED' } } }),
  // Messaging, events
  'sqs:ListQueues': (_p, region) => ({ QueueUrls: regional(region) ? ['orders-queue', 'orders-dlq'].map(sqsUrl) : [] }),
  'sqs:GetQueueAttributes': (p) => ({ Attributes: { ApproximateNumberOfMessages: String(p.QueueUrl?.endsWith('dlq') ? 0 : 3), VisibilityTimeout: '60', MessageRetentionPeriod: '345600', QueueArn: arn('sqs', tail(p.QueueUrl ?? '')) } }),
  'sns:ListTopics': (_p, region) => ({ Topics: regional(region) ? [{ TopicArn: arn('sns', 'shop-alerts') }] : [] }),
  'sns:ListSubscriptions': (_p, region) => ({ Subscriptions: regional(region) ? [{ SubscriptionArn: `${arn('sns', 'shop-alerts')}:7c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f`, TopicArn: arn('sns', 'shop-alerts'), Protocol: 'email', Endpoint: 'oncall@example.com', Owner: ACCOUNT }] : [] }),
  'events:ListRules': (_p, region) => ({ Rules: regional(region) ? [{ Name: 'nightly-report', Arn: arn('events', 'rule/nightly-report'), State: 'ENABLED', ScheduleExpression: 'cron(0 2 * * ? *)', EventBusName: 'default' }, { Name: 'order-placed', Arn: arn('events', 'rule/order-placed'), State: 'ENABLED', EventPattern: '{"source":["shop.orders"]}', EventBusName: 'default' }] : [] }),
  'events:ListEventBuses': (_p, region) => ({ EventBuses: regional(region) ? [{ Name: 'default', Arn: arn('events', 'event-bus/default') }] : [] }),
  'stepfunctions:ListStateMachines': (_p, region) => ({ stateMachines: regional(region) ? [{ stateMachineArn: arn('states', 'stateMachine:order-fulfilment'), name: 'order-fulfilment', type: 'STANDARD', creationDate: ago(200 * D) }] : [] }),
  // Containers, secrets, config, keys
  'ecr:DescribeRepositories': (_p, region) => ({ repositories: regional(region) ? svcs.map((s) => ({ repositoryArn: arn('ecr', `repository/${s.name}`), repositoryName: s.name, repositoryUri: `${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com/${s.name}`, createdAt: ago(130 * D), imageScanningConfiguration: { scanOnPush: s.name === 'payments-api' }, imageTagMutability: 'IMMUTABLE' })) : [] }),
  'secretsmanager:ListSecrets': (_p, region) => ({ SecretList: regional(region) ? [
    { ARN: arn('secretsmanager', 'secret:orders-db/app-Xy12Zq'), Name: 'orders-db/app', RotationEnabled: true, LastRotatedDate: ago(12 * D), LastAccessedDate: ago(0), CreatedDate: ago(400 * D) },
    { ARN: arn('secretsmanager', 'secret:stripe/api-key-Ab34Cd'), Name: 'stripe/api-key', RotationEnabled: false, LastAccessedDate: ago(0), CreatedDate: ago(390 * D) },
  ] : [] }),
  'ssm:DescribeParameters': (_p, region) => ({ Parameters: regional(region) ? [{ Name: '/shop/feature-flags', Type: 'String', Tier: 'Standard', Version: 14, LastModifiedDate: ago(6 * D) }, { Name: '/shop/stripe-webhook-secret', Type: 'SecureString', Tier: 'Standard', Version: 2, LastModifiedDate: ago(200 * D) }] : [] }),
  'kms:ListAliases': (_p, region) => ({ Aliases: regional(region) ? [{ AliasName: 'alias/shop-data', AliasArn: arn('kms', 'alias/shop-data'), TargetKeyId: '1234abcd-12ab-34cd-56ef-1234567890ab', CreationDate: ago(400 * D) }, { AliasName: 'alias/aws/rds', AliasArn: arn('kms', 'alias/aws/rds'), TargetKeyId: 'aws-managed-rds' }] : [] }),
  'acm:ListCertificates': (_p, region) => ({ CertificateSummaryList: regional(region) ? [{ CertificateArn: CERT, DomainName: 'shop.example.com', Status: 'ISSUED', Type: 'AMAZON_ISSUED', InUse: true, NotAfter: iso(T0 + 210 * D), CreatedAt: ago(155 * D) }] : region === 'us-east-1' ? [{ CertificateArn: CERT_CF, DomainName: 'static.shop.example.com', Status: 'ISSUED', Type: 'AMAZON_ISSUED', InUse: true, NotAfter: iso(T0 + 300 * D), CreatedAt: ago(65 * D) }] : [] }),
  'cloudformation:DescribeStacks': (_p, region) => ({ Stacks: regional(region) ? [
    stack('shop-network', 'UPDATE_COMPLETE', 400 * D), stack('shop-app', 'UPDATE_COMPLETE', 120 * D),
    // problem: the last update failed and was rolled back
    stack('shop-reporting', 'UPDATE_ROLLBACK_COMPLETE', 300 * D, 'The following resource(s) failed to update: [ReportsBucket].'),
  ] : [] }),
  'cloudformation:DescribeStackEvents': (p) => ({ StackEvents: p.StackName === 'shop-reporting' ? [
    { EventId: '4', StackName: 'shop-reporting', LogicalResourceId: 'shop-reporting', ResourceType: 'AWS::CloudFormation::Stack', ResourceStatus: 'UPDATE_ROLLBACK_COMPLETE', Timestamp: ago(2 * D + 3 * H - 3 * MIN) },
    { EventId: '3', StackName: 'shop-reporting', LogicalResourceId: 'ReportsBucket', ResourceType: 'AWS::S3::Bucket', ResourceStatus: 'UPDATE_FAILED', ResourceStatusReason: 'acme-shop-reports already exists', Timestamp: ago(2 * D + 3 * H - 40 * S) },
    { EventId: '1', StackName: 'shop-reporting', LogicalResourceId: 'shop-reporting', ResourceType: 'AWS::CloudFormation::Stack', ResourceStatus: 'UPDATE_IN_PROGRESS', Timestamp: ago(2 * D + 3 * H) },
  ] : [] }),
  'cloudwatch:DescribeAlarms': (_p, region) => ({ MetricAlarms: regional(region) ? alarms() : [], CompositeAlarms: [] }),
  'cloudtrail:DescribeTrails': (_p, region) => ({ trailList: regional(region) ? [{ Name: 'org-trail', TrailARN: arn('cloudtrail', 'trail/org-trail'), S3BucketName: 'acme-cloudtrail-logs', IsMultiRegionTrail: true, HomeRegion: REGION, LogFileValidationEnabled: true }] : [] }),
  // Logs
  'logs:DescribeLogGroups': (_p, region) => ({ logGroups: regional(region) ? GROUPS.map((g) => ({ logGroupName: g.name, arn: arn('logs', `log-group:${g.name}:*`), logGroupArn: arn('logs', `log-group:${g.name}`), creationTime: g.created, retentionInDays: g.retention, storedBytes: Math.round(g.bytes), logGroupClass: 'STANDARD' })) : [] }),
  'logs:DescribeLogStreams': (p) => {
    const g = GROUPS.find((x) => x.name === p.logGroupName);
    if (!g) return { logStreams: [] };
    const seen = new Map<string, number>();
    for (let t = Date.now(); t > Date.now() - 2 * H; t -= STEP) { const s = g.stream(t); if (!seen.has(s)) seen.set(s, t); }
    return { logStreams: [...seen].map(([logStreamName, t]) => ({ logStreamName, lastEventTimestamp: t, firstEventTimestamp: t - 3 * D, creationTime: t - 3 * D, storedBytes: 0 })) };
  },
  'logs:FilterLogEvents': (p) => {
    const g = GROUPS.find((x) => x.name === p.logGroupName || (p.logGroupIdentifier && String(p.logGroupIdentifier).includes(x.name)));
    if (!g) return { events: [] };
    const to = Math.min(p.endTime ?? Date.now(), Date.now()), from = Math.max(p.startTime ?? to - H, to - 3 * D);
    let ev = linesOf(g, from, to, 50000).filter((e) => matches(e.message, p.filterPattern) && (!p.logStreamNames || p.logStreamNames.includes(e.logStreamName)));
    if (ev.length > 10000) ev = ev.slice(-10000);
    return { events: ev, searchedLogStreams: [] };
  },
  'logs:GetLogEvents': (p) => {
    const g = GROUPS.find((x) => x.name === p.logGroupName);
    return { events: g ? linesOf(g, Date.now() - H, Date.now()).filter((e) => e.logStreamName === p.logStreamName).map(({ timestamp, message, ingestionTime }) => ({ timestamp, message, ingestionTime })) : [] };
  },
  'logs:StartQuery': (p) => {
    const id = `demo-${queries.length}`;
    queries.push({ groups: p.logGroupNames ?? [], from: (p.startTime ?? 0) * 1000, to: (p.endTime ?? 0) * 1000, q: String(p.queryString ?? ''), at: Date.now() });
    return { queryId: id };
  },
  'logs:GetQueryResults': (p) => insightsResults(Number(String(p.queryId).replace('demo-', ''))),
  // SSM
  'ssm:DescribeInstanceInformation': (_p, region) => ({ InstanceInformationList: insts.filter((i) => i.region === region && i.role && i.state !== 'gone').map((i) => ({ InstanceId: i.id, PingStatus: i.state === 'running' ? 'Online' : 'ConnectionLost', LastPingDateTime: i.state === 'running' ? ago(40 * S) : ago(2 * D), AgentVersion: i.name === 'bastion' ? '3.1.1004.0' : '3.3.1142.0', IsLatestVersion: i.name !== 'bastion', PlatformType: 'Linux', PlatformName: 'Amazon Linux', PlatformVersion: '2023', ResourceType: 'EC2Instance', IPAddress: i.ip, ComputerName: `ip-${i.ip.replace(/\./g, '-')}.${REGION}.compute.internal`, RegistrationDate: ago(300 * D) })) }),
  'ssm:ListCommands': () => ({ Commands: commands.map((c) => ({ CommandId: c.id, DocumentName: c.doc, Status: c.done() ? 'Success' : 'InProgress', RequestedDateTime: iso(c.at), Parameters: { commands: c.lines }, InstanceIds: [c.target] })) }),
  'ssm:GetCommandInvocation': (p) => {
    const c = commands.find((x) => x.id === p.CommandId);
    if (!c) throw new DemoError(400, 'InvocationDoesNotExist', 'InvocationDoesNotExist');
    return c.done() ? { CommandId: c.id, InstanceId: c.target, Status: 'Success', ResponseCode: 0, StandardOutputContent: c.lines.map((l) => runLine(l, c.target).replace(/\r/g, '')).join('') } : { CommandId: c.id, InstanceId: c.target, Status: 'InProgress', ResponseCode: -1 };
  },
  'ssm:DescribeSessions': () => ({ Sessions: [{ SessionId: 'jdoe-0a1b2c3d4e5f', Target: insts[0].id, Status: 'Terminated', StartDate: ago(8 * D), EndDate: ago(8 * D - 12 * MIN), Owner: userArn('jdoe') }] }),
  // CloudTrail
  'cloudtrail:LookupEvents': (p, region) => {
    const from = p.StartTime ? Date.parse(p.StartTime) : 0, to = p.EndTime ? Date.parse(p.EndTime) + 5 * S : Date.now() + 5 * S;
    const a = (p.LookupAttributes ?? [])[0];
    const ok = (e: Ev) => {
      if (!a) return true;
      const v = String(a.AttributeValue);
      switch (a.AttributeKey) {
        case 'ReadOnly': return String(!!e.ro) === v;
        case 'EventName': return e.name === v;
        case 'Username': return e.user === v;
        case 'EventSource': return CT_SRC(e.source) === v;
        case 'ResourceName': return e.res.some((r) => r.name === v);
        case 'ResourceType': return e.res.some((r) => r.type === v);
        default: return true;
      }
    };
    const evs = trail.filter((e) => (e.region ?? REGION) === region || e.source === 'iam' || e.source === 'signin' || e.source === 'sts').filter((e) => e.at >= from && e.at <= to && ok(e));
    return { Events: evs.map((e, k) => ({
      EventId: `demo-${k}-${e.at}`, EventName: e.name, EventTime: iso(e.at), EventSource: CT_SRC(e.source), Username: e.user, ReadOnly: String(!!e.ro), Resources: e.res.map((r) => ({ ResourceType: r.type, ResourceName: r.name })),
      CloudTrailEvent: JSON.stringify({ eventVersion: '1.10', eventTime: iso(e.at), eventSource: CT_SRC(e.source), eventName: e.name, awsRegion: e.region ?? REGION, sourceIPAddress: e.ip ?? '', userAgent: e.user === 'demo' ? 'duvoux.net/aws demo' : e.user === 'ci-deploy' ? 'aws-cli/2.17.0' : 'AWS Internal',
        userIdentity: { type: 'IAMUser', arn: userArn(e.user), accountId: ACCOUNT, userName: e.user }, readOnly: !!e.ro, requestParameters: e.req ?? null, ...(e.err ? { errorCode: e.err, errorMessage: e.err === 'BucketAlreadyExists' ? 'The requested bucket name is not available.' : e.err } : {}), recipientAccountId: ACCOUNT }),
    })) };
  },
  // Global: S3, CloudFront, Route 53, IAM, Organizations
  's3:ListBuckets': () => ({ Buckets: [
    { Name: 'acme-shop-assets', CreationDate: ago(400 * D), BucketRegion: REGION }, { Name: 'acme-shop-logs', CreationDate: ago(400 * D), BucketRegion: REGION },
    { Name: 'acme-cloudtrail-logs', CreationDate: ago(800 * D), BucketRegion: REGION }, { Name: 'acme-legacy-exports', CreationDate: ago(700 * D), BucketRegion: 'eu-west-1' },
  ], Owner: { DisplayName: 'acme', ID: 'demo' } }),
  's3:GetPublicAccessBlock': (p) => ({ PublicAccessBlockConfiguration: p.Bucket === 'acme-legacy-exports' ? { BlockPublicAcls: false, IgnorePublicAcls: false, BlockPublicPolicy: false, RestrictPublicBuckets: false } : { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true } }),
  's3:GetBucketEncryption': () => ({ ServerSideEncryptionConfiguration: { Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' }, BucketKeyEnabled: true }] } }),
  'cloudfront:ListDistributions': () => ({ DistributionList: { Quantity: 1, Items: [{ Id: 'E2DEMO7SHOP1X', ARN: `arn:aws:cloudfront::${ACCOUNT}:distribution/E2DEMO7SHOP1X`, DomainName: 'd1a2b3c4d5e6f7.cloudfront.net', Status: 'Deployed', Enabled: true, PriceClass: 'PriceClass_100', Aliases: { Quantity: 1, Items: ['static.shop.example.com'] }, Origins: { Quantity: 1, Items: [{ Id: 'assets', DomainName: 'acme-shop-assets.s3.eu-west-3.amazonaws.com' }] }, ViewerCertificate: { ACMCertificateArn: CERT_CF } }] } }),
  'route53:ListHostedZones': () => ({ HostedZones: [{ Id: '/hostedzone/Z0DEMO1234567890', Name: 'shop.example.com.', ResourceRecordSetCount: 14, Config: { PrivateZone: false } }] }),
  'route53:ListHealthChecks': () => ({ HealthChecks: [] }),
  'route53:ListResourceRecordSets': () => {
    const alias = (n: string, dns: string, zone: string) => ({ Name: n, Type: 'A', AliasTarget: { HostedZoneId: zone, DNSName: dns, EvaluateTargetHealth: true } });
    const albDns = `dualstack.shop-alb-1234567890.${REGION}.elb.amazonaws.com.`;
    return { ResourceRecordSets: [
      { Name: 'shop.example.com.', Type: 'NS', TTL: 172800, ResourceRecords: [{ Value: 'ns-1.awsdns-01.org.' }, { Value: 'ns-2.awsdns-02.co.uk.' }] },
      { Name: 'shop.example.com.', Type: 'SOA', TTL: 900, ResourceRecords: [{ Value: 'ns-1.awsdns-01.org. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400' }] },
      alias('shop.example.com.', albDns, 'Z3Q77PNBQS71R4'), alias('api.shop.example.com.', albDns, 'Z3Q77PNBQS71R4'),
      { Name: 'www.shop.example.com.', Type: 'CNAME', TTL: 300, ResourceRecords: [{ Value: 'shop.example.com' }] },
      alias('static.shop.example.com.', 'd1a2b3c4d5e6f7.cloudfront.net.', 'Z2FDTNDATAQYW2'),
      { Name: 'bastion.shop.example.com.', Type: 'A', TTL: 300, ResourceRecords: [{ Value: '15.237.88.41' }] },
      { Name: '_3c1d6a42.shop.example.com.', Type: 'CNAME', TTL: 300, ResourceRecords: [{ Value: '_9f8e7d6c.acm-validations.aws.' }] },
    ] };
  },
  'iam:ListUsers': () => ({ Users: users.map((u) => ({ UserName: u.UserName, Arn: userArn(u.UserName), CreateDate: ago(u.created), Path: '/', ...(u.console !== undefined ? { PasswordLastUsed: ago(u.console) } : {}) })) }),
  'iam:ListRoles': () => ({ Roles: roles.map((r) => ({ RoleName: r.RoleName, Arn: roleArn(r), Path: r.path ?? '/', CreateDate: ago(r.created), AssumeRolePolicyDocument: doc(r.trust), RoleLastUsed: r.used === null ? {} : { LastUsedDate: ago(r.used) } })) }),
  'iam:ListInstanceProfiles': () => ({ InstanceProfiles: [{ InstanceProfileName: 'shop-web', Arn: iamArn('instance-profile/shop-web'), CreateDate: ago(400 * D), Roles: [{ RoleName: 'shop-web', Arn: iamArn('role/shop-web') }] }] }),
  'iam:ListGroups': () => ({ Groups: groups.map((g) => ({ GroupName: g.GroupName, Arn: iamArn(`group/${g.GroupName}`), CreateDate: ago(700 * D) })) }),
  'iam:ListPolicies': () => ({ Policies: policies.map((p) => ({ PolicyName: p.PolicyName, Arn: polArn(p), DefaultVersionId: 'v1', AttachmentCount: p.n, CreateDate: ago(p.created) })) }),
  'iam:ListOpenIDConnectProviders': () => ({ OpenIDConnectProviderList: [{ Arn: iamArn('oidc-provider/token.actions.githubusercontent.com') }] }),
  'iam:GetOpenIDConnectProvider': () => ({ Url: 'token.actions.githubusercontent.com', ClientIDList: ['sts.amazonaws.com'], ThumbprintList: [], CreateDate: ago(200 * D) }),
  'iam:ListSAMLProviders': () => ({ SAMLProviderList: [] }),
  'iam:GetAccountAuthorizationDetails': () => authDetails(),
  'iam:GenerateCredentialReport': () => ({ State: 'COMPLETE' }),
  'iam:GetCredentialReport': () => ({ Content: credReport(), ReportFormat: 'text/csv', GeneratedTime: ago(MIN) }),
  'iam:ListAccessKeys': (p) => ({ AccessKeyMetadata: keys.filter((k) => k.UserName === p.UserName).map(({ UserName, AccessKeyId, Status, CreateDate }) => ({ UserName, AccessKeyId, Status, CreateDate })) }),
  'iam:GetAccessKeyLastUsed': (p) => { const k = keys.find((x) => x.AccessKeyId === p.AccessKeyId); return { UserName: k?.UserName, AccessKeyLastUsed: k ? { LastUsedDate: iso(k.last), ServiceName: k.svc, Region: REGION } : {} }; },
  'iam:ListMFADevices': (p) => ({ MFADevices: users.find((u) => u.UserName === p.UserName)?.mfa ? [{ UserName: p.UserName, SerialNumber: iamArn(`mfa/${p.UserName}`), EnableDate: ago(300 * D) }] : [] }),
  'iam:GetPolicy': (p) => { const x = policies.find((y) => polArn(y) === p.PolicyArn); return { Policy: { PolicyName: x?.PolicyName ?? tail(p.PolicyArn), Arn: p.PolicyArn, DefaultVersionId: 'v1', AttachmentCount: x?.n ?? 1 } }; },
  'iam:GetPolicyVersion': (p) => {
    const x = policies.find((y) => polArn(y) === p.PolicyArn);
    const managed: Record<string, J> = { AdministratorAccess: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }, ReadOnlyAccess: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: ['*:Describe*', '*:Get*', '*:List*'], Resource: '*' }] } };
    return { PolicyVersion: { VersionId: 'v1', IsDefaultVersion: true, Document: doc(x ? policyDoc(x) : managed[tail(p.PolicyArn)] ?? { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: `${tail(p.PolicyArn).replace(/^Amazon|^AWS|Access$|Policy$|Role$/g, '').toLowerCase()}:*`, Resource: '*' }] }) } };
  },
  'iam:SimulatePrincipalPolicy': (p) => {
    const who = String(p.PolicySourceArn);
    const admin = /user\/(ci-deploy|jdoe|demo)$/.test(who);
    return { EvaluationResults: (p.ActionNames ?? []).map((a: string) => ({ EvalActionName: a, EvalResourceName: (p.ResourceArns ?? ['*'])[0], EvalDecision: admin || (/role\/partner-readonly$/.test(who) && /:(Get|List|Describe)/.test(a)) ? 'allowed' : 'implicitDeny', MatchedStatements: admin ? [{ SourcePolicyId: who.includes('ci-deploy') ? 'ops-full' : 'AdministratorAccess', SourcePolicyType: 'IAM Policy' }] : [] })) };
  },
  'sso-admin:ListInstances': (_p, region) => ({ Instances: region === REGION ? [{ InstanceArn: IC.I, IdentityStoreId: IC.store, Name: 'acme', OwnerAccountId: ACCOUNT, Status: 'ACTIVE', CreatedDate: ago(500 * D) }] : [] }),
  'sso-admin:DescribeInstance': () => ({ InstanceArn: IC.I, IdentityStoreId: IC.store, Name: 'acme', OwnerAccountId: ACCOUNT, Status: 'ACTIVE', CreatedDate: ago(500 * D) }),
  'identitystore:ListUsers': () => ({ Users: IC.users.map(icUser) }),
  'identitystore:DescribeUser': (p) => icUser(IC.users.find((u) => u.id === p.UserId) ?? notFound('User')),
  'identitystore:ListGroups': () => ({ Groups: IC.groups.map((g) => ({ GroupId: g.id, DisplayName: g.name, Description: g.desc, IdentityStoreId: IC.store, ...(g.ext ? { ExternalIds: [{ Issuer: IC.issuer, Id: g.ext }] } : {}), CreatedAt: ago(400 * D), UpdatedAt: ago(g.ext ? 2 * D : 300 * D) })) }),
  'identitystore:ListGroupMemberships': (p) => ({ GroupMemberships: IC.members.filter((m) => m.g === p.GroupId).map((m) => ({ IdentityStoreId: IC.store, MembershipId: m.id, GroupId: m.g, MemberId: { UserId: m.u } })) }),
  'sso-admin:ListPermissionSets': () => ({ PermissionSets: IC.sets.map((x) => x.arn) }),
  'sso-admin:DescribePermissionSet': (p) => { const x = IC.sets.find((y) => y.arn === p.PermissionSetArn) ?? notFound('PermissionSet'); return { PermissionSet: { Name: x.name, PermissionSetArn: x.arn, Description: x.desc, SessionDuration: x.session, CreatedDate: ago(450 * D), ...(x.relay ? { RelayState: x.relay } : {}) } }; },
  'sso-admin:ListAccountsForProvisionedPermissionSet': (p) => {
    const x = IC.sets.find((y) => y.arn === p.PermissionSetArn);
    const l = [...new Set(IC.asg.filter((a) => a.set === p.PermissionSetArn).map((a) => a.acct))];
    return { AccountIds: p.ProvisioningStatus === 'LATEST_PERMISSION_SET_NOT_PROVISIONED' ? l.filter((a) => x?.outdated.includes(a)) : l };
  },
  'sso-admin:ListAccountAssignments': (p) => ({ AccountAssignments: IC.asg.filter((a) => a.acct === p.AccountId && a.set === p.PermissionSetArn).map((a) => ({ AccountId: a.acct, PermissionSetArn: a.set, PrincipalType: a.type, PrincipalId: a.pid })) }),
  'sso-admin:ListManagedPoliciesInPermissionSet': (p) => ({ AttachedManagedPolicies: (IC.sets.find((y) => y.arn === p.PermissionSetArn)?.managed ?? []).map((n) => ({ Name: n, Arn: `arn:aws:iam::aws:policy/${n}` })) }),
  'sso-admin:ListCustomerManagedPolicyReferencesInPermissionSet': (p) => ({ CustomerManagedPolicyReferences: IC.sets.find((y) => y.arn === p.PermissionSetArn)?.name === 'DeveloperAccess' ? [{ Name: 'shop-deploy', Path: '/' }] : [] }),
  'sso-admin:GetInlinePolicyForPermissionSet': (p) => ({ InlinePolicy: IC.sets.find((y) => y.arn === p.PermissionSetArn)?.inline ?? '' }),
  'sso-admin:GetPermissionsBoundaryForPermissionSet': (p) => { if (IC.sets.find((y) => y.arn === p.PermissionSetArn)?.name !== 'DeveloperAccess') throw new DemoError(404, 'ResourceNotFoundException', 'No permissions boundary'); return { PermissionsBoundary: { ManagedPolicyArn: 'arn:aws:iam::aws:policy/PowerUserAccess' } }; },
  'organizations:ListAccounts': () => ({ Accounts: [[ACCOUNT, 'acme-shop', 'ACTIVE'], ['210987654321', 'acme-shop-staging', 'ACTIVE'], ['345678901234', 'sandbox-alice', 'ACTIVE'], ['456789012345', 'sandbox-old', 'SUSPENDED']].map(([Id, Name, Status]) => ({ Id, Name, Status, Email: `aws+${Name}@example.com`, Arn: `arn:aws:organizations::${ACCOUNT}:account/o-demo1a2b3c/${Id}` })) }),
  'accessanalyzer:ListAnalyzers': () => ({ analyzers: [] }),
  'organizations:DescribeOrganization': () => ({ Organization: { Id: 'o-demo1a2b3c', Arn: `arn:aws:organizations::${ACCOUNT}:organization/o-demo1a2b3c`, MasterAccountId: ACCOUNT, MasterAccountEmail: 'aws@example.com', FeatureSet: 'ALL' } }),
  'organizations:ListRoots': () => ({ Roots: [{ Id: 'r-de01', Arn: `arn:aws:organizations::${ACCOUNT}:root/o-demo1a2b3c/r-de01`, Name: 'Root', PolicyTypes: [{ Type: 'SERVICE_CONTROL_POLICY', Status: 'ENABLED' }] }] }),
  'organizations:ListOrganizationalUnitsForParent': (p) => ({ OrganizationalUnits: p.ParentId === 'r-de01' ? [{ Id: 'ou-de01-workload', Name: 'Workloads', Arn: `arn:aws:organizations::${ACCOUNT}:ou/o-demo1a2b3c/ou-de01-workload` }, { Id: 'ou-de01-sandbox', Name: 'Sandbox', Arn: `arn:aws:organizations::${ACCOUNT}:ou/o-demo1a2b3c/ou-de01-sandbox` }] : [] }),
  'organizations:ListAccountsForParent': (p) => {
    const a = (Id: string, Name: string, Status = 'ACTIVE', at = 700 * D) => ({ Id, Name, Email: `aws+${Name}@example.com`, Status, JoinedMethod: Id === ACCOUNT ? 'INVITED' : 'CREATED', JoinedTimestamp: ago(at), Arn: `arn:aws:organizations::${ACCOUNT}:account/o-demo1a2b3c/${Id}` });
    return { Accounts: p.ParentId === 'r-de01' ? [a(ACCOUNT, 'acme-shop', 'ACTIVE', 900 * D)] : p.ParentId === 'ou-de01-workload' ? [a('210987654321', 'acme-shop-staging')] : p.ParentId === 'ou-de01-sandbox' ? [a('345678901234', 'sandbox-alice'), a('456789012345', 'sandbox-old', 'SUSPENDED', 800 * D)] : [] };
  },
};

// ── Logs Insights: the query's filter and limit, on the generated lines ──
const queries: { groups: string[]; from: number; to: number; q: string; at: number }[] = [];
function insightsResults(i: number) {
  const q = queries[i];
  if (!q) throw new DemoError(400, 'ResourceNotFoundException', 'Query does not exist.');
  if (Date.now() - q.at < 1200) return { status: 'Running', results: [], statistics: { bytesScanned: 0 } };
  const like = [...q.q.matchAll(/like\s+\/(.+?)\/|like\s+["'](.+?)["']/g)].map((m) => (m[1] ?? m[2]).toLowerCase());
  const lim = Number(/limit\s+(\d+)/.exec(q.q)?.[1] ?? 1000);
  const count = /stats\s+count\(\*\)(?:\s+as\s+(\w+))?\s+by\s+bin\((\d+)([smh])\)/.exec(q.q);
  let ev = GROUPS.filter((g) => q.groups.includes(g.name)).flatMap((g) => linesOf(g, Math.max(q.from, q.to - 3 * D), q.to, 50000)).filter((e) => like.every((l) => e.message.toLowerCase().includes(l)));
  ev.sort((a, b) => b.timestamp - a.timestamp);
  const bytes = ev.reduce((n, e) => n + e.message.length, 0) * 3;
  if (count) {
    const w = Number(count[2]) * { s: 1e3, m: 6e4, h: 36e5 }[count[3] as 's' | 'm' | 'h'];
    const bins = new Map<number, number>();
    for (const e of ev) { const k = Math.floor(e.timestamp / w) * w; bins.set(k, (bins.get(k) ?? 0) + 1); }
    return { status: 'Complete', statistics: { bytesScanned: bytes, recordsMatched: ev.length }, results: [...bins].sort((a, b) => b[0] - a[0]).slice(0, lim).map(([k, n]) => [{ field: `bin(${count[2]}${count[3]})`, value: new Date(k).toISOString().replace('T', ' ').slice(0, 23) }, { field: count[1] ?? 'count(*)', value: String(n) }]) };
  }
  ev = ev.slice(0, lim);
  return { status: 'Complete', statistics: { bytesScanned: bytes, recordsMatched: ev.length }, results: ev.map((e) => [{ field: '@timestamp', value: new Date(e.timestamp).toISOString().replace('T', ' ').slice(0, 23) }, { field: '@logStream', value: e.logStreamName }, { field: '@message', value: e.message }]) };
}

// ── Changes made from the page ──
type Writer = (p: J, region: string) => J;
const sgOf = (id: string) => { const g = sgs.find((x) => x.GroupId === id); if (!g) throw new DemoError(400, 'InvalidGroup.NotFound', `The security group '${id}' does not exist`); return g; };
const sameRule = (a: J, b: J) => a.IpProtocol === b.IpProtocol && (a.FromPort ?? -1) === (b.FromPort ?? -1) && (a.ToPort ?? -1) === (b.ToPort ?? -1);
const W: Record<string, Writer> = {
  'sso-admin:CreateAccountAssignment': (p) => {
    if (!IC.sets.some((x) => x.arn === p.PermissionSetArn)) notFound('PermissionSet');
    if (!(p.PrincipalType === 'GROUP' ? IC.groups : IC.users).some((x) => x.id === p.PrincipalId)) throw new DemoError(400, 'ValidationException', `${p.PrincipalType} ${p.PrincipalId} does not exist in the identity store`);
    if (!/^\d{12}$/.test(String(p.TargetId))) throw new DemoError(400, 'ValidationException', 'TargetId must be a 12-digit account id');
    if (!IC.asg.some((a) => a.acct === p.TargetId && a.set === p.PermissionSetArn && a.pid === p.PrincipalId)) IC.asg.push({ acct: p.TargetId, set: p.PermissionSetArn, type: p.PrincipalType, pid: p.PrincipalId });
    return { AccountAssignmentCreationStatus: { Status: 'SUCCEEDED', RequestId: crypto.randomUUID(), TargetId: p.TargetId, TargetType: 'AWS_ACCOUNT', PermissionSetArn: p.PermissionSetArn, PrincipalType: p.PrincipalType, PrincipalId: p.PrincipalId } };
  },
  'sso-admin:DeleteAccountAssignment': (p) => {
    const i = IC.asg.findIndex((a) => a.acct === p.TargetId && a.set === p.PermissionSetArn && a.pid === p.PrincipalId);
    if (i < 0) notFound('AccountAssignment');
    IC.asg.splice(i, 1);
    return { AccountAssignmentDeletionStatus: { Status: 'SUCCEEDED', RequestId: crypto.randomUUID(), TargetId: p.TargetId, PermissionSetArn: p.PermissionSetArn, PrincipalType: p.PrincipalType, PrincipalId: p.PrincipalId } };
  },
  'sso-admin:ProvisionPermissionSet': (p) => {
    const x = IC.sets.find((y) => y.arn === p.PermissionSetArn) ?? notFound('PermissionSet');
    x.outdated = p.TargetType === 'AWS_ACCOUNT' ? x.outdated.filter((a) => a !== p.TargetId) : [];
    return { PermissionSetProvisioningStatus: { Status: 'SUCCEEDED', RequestId: crypto.randomUUID(), PermissionSetArn: x.arn } };
  },
  'identitystore:CreateGroupMembership': (p) => {
    const u = IC.users.find((x) => x.id === p.MemberId?.UserId);
    if (!u) throw new DemoError(400, 'ValidationException', `user ${p.MemberId?.UserId} does not exist`);
    if (!IC.groups.some((g) => g.id === p.GroupId)) notFound('Group');
    if (IC.members.some((m) => m.g === p.GroupId && m.u === u.id)) throw new DemoError(409, 'ConflictException', 'Member already exists in the group');
    const id = `m-${crypto.randomUUID()}`;
    IC.members.push({ id, g: p.GroupId, u: u.id });
    return { MembershipId: id, IdentityStoreId: IC.store };
  },
  'identitystore:DeleteGroupMembership': (p) => {
    const i = IC.members.findIndex((m) => m.id === p.MembershipId);
    if (i < 0) notFound('GroupMembership');
    IC.members.splice(i, 1);
    return {};
  },
  'ec2:CreateNetworkInsightsPath': (p) => {
    const x = { NetworkInsightsPathId: `nip-0${(insightPaths.length + 1).toString(16).padStart(16, 'a')}`, NetworkInsightsPathArn: '', CreatedDate: iso(Date.now()), Source: p.Source, Destination: p.Destination, Protocol: p.Protocol, DestinationPort: p.DestinationPort, DestinationIp: p.DestinationIp, Tags: p.TagSpecifications?.[0]?.Tags ?? [] };
    x.NetworkInsightsPathArn = arn('ec2', `network-insights-path/${x.NetworkInsightsPathId}`);
    insightPaths.push(x);
    return { NetworkInsightsPath: x };
  },
  'ec2:StartNetworkInsightsAnalysis': (p) => {
    const a = { NetworkInsightsAnalysisId: `nia-0${(insightAnalyses.length + 1).toString(16).padStart(16, 'b')}`, NetworkInsightsPathId: p.NetworkInsightsPathId, StartDate: iso(Date.now()), Status: 'running', _done: Date.now() + 4 * S };
    insightAnalyses.push(a);
    return { NetworkInsightsAnalysis: analysisNow(a) };
  },
  'rds:StartDBInstance': (p) => {
    if (p.DBInstanceIdentifier !== 'orders-db') throw new DemoError(400, 'InvalidDBInstanceState', 'Instance analytics-db is not stopped, cannot be started.');
    if (dbStatus() !== 'stopped') throw new DemoError(400, 'InvalidDBInstanceState', `Instance orders-db is not stopped, cannot be started.`);
    db.status = 'starting'; db.ready = Date.now() + 25 * S;
    return { DBInstance: rdsInstance() };
  },
  'rds:StopDBInstance': (p) => {
    if (p.DBInstanceIdentifier !== 'orders-db' || dbStatus() !== 'available') throw new DemoError(400, 'InvalidDBInstanceState', `Instance ${p.DBInstanceIdentifier} is not in available state.`);
    db.status = 'stopping'; db.ready = Date.now() + 15 * S; db.since = db.ready;
    return { DBInstance: rdsInstance() };
  },
  'rds:RebootDBInstance': (p) => {
    if (p.DBInstanceIdentifier === 'orders-db') { if (dbStatus() !== 'available') throw new DemoError(400, 'InvalidDBInstanceState', 'DB instance is not in available state.'); db.status = 'rebooting'; db.ready = Date.now() + 15 * S; db.since = db.ready; }
    return { DBInstance: p.DBInstanceIdentifier === 'orders-db' ? rdsInstance() : analyticsDb };
  },
  'ec2:StartInstances': (p) => ({ StartingInstances: setInst(p.InstanceIds ?? [], ['stopped'], 'pending', 'running') }),
  'ec2:StopInstances': (p) => ({ StoppingInstances: setInst(p.InstanceIds ?? [], ['running', 'pending'], 'stopping', 'stopped') }),
  'ec2:TerminateInstances': (p) => ({ TerminatingInstances: setInst(p.InstanceIds ?? [], ['running', 'stopped', 'pending', 'stopping'], 'shutting-down', 'terminated') }),
  'ec2:RebootInstances': () => ({}),
  'ec2:RevokeSecurityGroupIngress': (p) => {
    const g = sgOf(p.GroupId);
    let n = 0;
    for (const r of p.IpPermissions ?? []) {
      const cur = g.IpPermissions.find((x: J) => sameRule(x, r));
      if (!cur) continue;
      const cidrs = new Set((r.IpRanges ?? []).map((x: J) => x.CidrIp));
      const groups = new Set((r.UserIdGroupPairs ?? []).map((x: J) => x.GroupId));
      const before = cur.IpRanges.length + cur.UserIdGroupPairs.length;
      cur.IpRanges = cidrs.size || groups.size ? cur.IpRanges.filter((x: J) => !cidrs.has(x.CidrIp)) : [];
      cur.UserIdGroupPairs = cidrs.size || groups.size ? cur.UserIdGroupPairs.filter((x: J) => !groups.has(x.GroupId)) : [];
      n += before - cur.IpRanges.length - cur.UserIdGroupPairs.length;
    }
    for (const r of p.SecurityGroupRuleIds ?? []) {
      const [k] = String(r).match(/\d+$/) ?? [];
      const cur = g.IpPermissions[Number(k)];
      if (cur) { n += cur.IpRanges.length + cur.UserIdGroupPairs.length; cur.IpRanges = []; cur.UserIdGroupPairs = []; }
    }
    g.IpPermissions = g.IpPermissions.filter((x: J) => x.IpRanges.length || x.UserIdGroupPairs.length || x.Ipv6Ranges.length);
    if (!n) throw new DemoError(400, 'InvalidPermission.NotFound', 'The specified rule does not exist in this security group.');
    return { Return: true };
  },
  'ec2:AuthorizeSecurityGroupIngress': (p) => {
    const g = sgOf(p.GroupId);
    for (const r of p.IpPermissions ?? []) g.IpPermissions.push({ IpProtocol: r.IpProtocol, FromPort: r.FromPort, ToPort: r.ToPort, IpRanges: r.IpRanges ?? [], Ipv6Ranges: r.Ipv6Ranges ?? [], PrefixListIds: [], UserIdGroupPairs: (r.UserIdGroupPairs ?? []).map((x: J) => ({ GroupId: x.GroupId, UserId: ACCOUNT })) });
    return { Return: true };
  },
  'ec2:DeleteVolume': (p) => {
    const i = vols.findIndex((v) => v.VolumeId === p.VolumeId);
    if (i < 0) throw new DemoError(400, 'InvalidVolume.NotFound', `The volume '${p.VolumeId}' does not exist.`);
    if (vols[i].State === 'in-use') throw new DemoError(400, 'VolumeInUse', `Volume ${p.VolumeId} is currently attached to ${vols[i].Attachments[0]?.InstanceId}`);
    vols.splice(i, 1);
    return {};
  },
  'ec2:CreateSnapshot': (p) => ({ SnapshotId: 'snap-0demo00000000901', VolumeId: p.VolumeId, State: 'pending', StartTime: iso(Date.now()) }),
  'ec2:CreateTags': (p) => {
    for (const id of p.Resources ?? []) {
      const v = vols.find((x) => x.VolumeId === id);
      if (v) for (const t of p.Tags ?? []) v.Tags = [...v.Tags.filter((x: J) => x.Key !== t.Key), t];
    }
    return {};
  },
  'ecs:UpdateService': (p) => {
    const s = svcs.find((x) => p.service === x.name || String(p.service).endsWith(`/${x.name}`));
    if (!s) throw new DemoError(400, 'ServiceNotFoundException', 'Service not found.');
    if (typeof p.desiredCount === 'number') s.desired = Math.max(0, Math.min(10, p.desiredCount));
    return { service: service(s) };
  },
  'ecs:StopTask': (p) => ({ task: { taskArn: p.task, lastStatus: 'RUNNING', desiredStatus: 'STOPPED', stoppedReason: p.reason ?? 'Task stopped by user' } }),
  'iam:UpdateAccessKey': (p) => { const k = keys.find((x) => x.AccessKeyId === p.AccessKeyId); if (!k) throw new DemoError(404, 'NoSuchEntity', 'The Access Key with id ' + p.AccessKeyId + ' cannot be found.'); k.Status = p.Status; return {}; },
  'iam:DeleteAccessKey': (p) => { const i = keys.findIndex((x) => x.AccessKeyId === p.AccessKeyId); if (i < 0) throw new DemoError(404, 'NoSuchEntity', 'The Access Key cannot be found.'); keys.splice(i, 1); return {}; },
  'iam:UpdateAssumeRolePolicy': (p) => {
    const r = roles.find((x) => x.RoleName === p.RoleName);
    if (!r) throw new DemoError(404, 'NoSuchEntity', `The role with name ${p.RoleName} cannot be found.`);
    try { r.trust = JSON.parse(p.PolicyDocument); } catch { throw new DemoError(400, 'MalformedPolicyDocument', 'This policy contains invalid Json'); }
    return {};
  },
  'iam:DetachUserPolicy': (p) => { const u = users.find((x) => x.UserName === p.UserName); if (u) u.pol = u.pol.filter((x: J) => x.PolicyArn !== p.PolicyArn); const x = policies.find((y) => polArn(y) === p.PolicyArn); if (x) x.n = Math.max(0, x.n - 1); return {}; },
  'iam:DeleteRole': (p) => { const i = roles.findIndex((x) => x.RoleName === p.RoleName); if (i >= 0) roles.splice(i, 1); return {}; },
  'cloudwatch:DisableAlarmActions': () => ({}),
  'cloudwatch:EnableAlarmActions': () => ({}),
  'logs:PutRetentionPolicy': (p) => { const g = GROUPS.find((x) => x.name === p.logGroupName); if (g) g.retention = p.retentionInDays; return {}; },
  'autoscaling:SetDesiredCapacity': () => ({}),
};
// what CloudTrail calls the resource a write touches
function touched(service: string, p: J): { type: string; name: string }[] {
  const v = p.InstanceIds ?? (p.InstanceId ? [p.InstanceId] : null);
  if (v) return v.map((x: string) => ({ type: 'AWS::EC2::Instance', name: x }));
  if (p.GroupId) return [{ type: 'AWS::EC2::SecurityGroup', name: p.GroupId }];
  if (p.VolumeId) return [{ type: 'AWS::EC2::Volume', name: p.VolumeId }];
  if (p.DBInstanceIdentifier) return [{ type: 'AWS::RDS::DBInstance', name: p.DBInstanceIdentifier }];
  if (p.service) return [{ type: 'AWS::ECS::Service', name: tail(p.service) }];
  if (p.RoleName) return [{ type: 'AWS::IAM::Role', name: p.RoleName }];
  if (p.UserName) return [{ type: 'AWS::IAM::User', name: p.UserName }];
  if (p.AccessKeyId) return [{ type: 'AWS::IAM::AccessKey', name: p.AccessKeyId }];
  if (p.logGroupName) return [{ type: 'AWS::Logs::LogGroup', name: p.logGroupName }];
  const any = Object.values(p).find((x) => typeof x === 'string' && x.length < 200);
  return any ? [{ type: `AWS::${service.toUpperCase()}`, name: String(any) }] : [];
}

// ── Catalog (the bridge's own, for the services of the demo: scripts/aws-demo-catalog.py) ──
let catalog: Promise<J> | null = null;
const loadCatalog = () => (catalog ??= fetch('/aws/demo-catalog.json').then((r) => { if (!r.ok) throw new DemoError(502, 'Catalog', 'demo catalog unavailable'); return r.json(); }));
async function kindOf(service: string, op: string): Promise<string> {
  const c = await loadCatalog();
  const s = c.services.find((x: J) => x.name === service);
  return s?.ops.find((o: J) => o.name === op)?.kind ?? (s ? 'denied' : 'read');
}

// ── Run Command and shell (SSM) ──
const commands: { id: string; target: string; doc: string; lines: string[]; at: number; done: () => boolean }[] = [
  { id: '7f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b', target: insts[0].id, doc: 'AWS-RunShellScript', lines: ['sudo dnf -y update --security'], at: T0 - 6 * D, done: () => true },
];
function runLine(line: string, target: string): string {
  const i = insts.find((x) => x.id === target) ?? insts[0];
  const host = `ip-${i.ip.replace(/\./g, '-')}.${REGION}.compute.internal`;
  const [cmd, ...args] = line.trim().split(/\s+/);
  const a = args.join(' ');
  const up = Math.floor((Date.now() - i.launch) / MIN);
  switch (cmd) {
    case '': return '';
    case 'whoami': return 'ssm-user\r\n';
    case 'id': return 'uid=1001(ssm-user) gid=1001(ssm-user) groups=1001(ssm-user)\r\n';
    case 'hostname': return `${host}\r\n`;
    case 'pwd': return '/usr/bin\r\n';
    case 'date': return `${new Date().toUTCString()}\r\n`;
    case 'uptime': return ` ${new Date().toISOString().slice(11, 19)} up ${Math.floor(up / 1440)} days, ${Math.floor((up % 1440) / 60)}:${String(up % 60).padStart(2, '0')},  1 user,  load average: 0.08, 0.05, 0.01\r\n`;
    case 'uname': return a.includes('a') ? `Linux ${host} 6.1.112-122.189.amzn2023.x86_64 #1 SMP x86_64 GNU/Linux\r\n` : 'Linux\r\n';
    case 'ls': return 'app  logs  nginx.conf\r\n';
    case 'df': return 'Filesystem      Size  Used Avail Use% Mounted on\r\n/dev/nvme0n1p1   20G  6.1G   14G  31% /\r\ntmpfs           970M     0  970M   0% /dev/shm\r\n';
    case 'free': return '               total        used        free      shared  buff/cache   available\r\nMem:            1940         612         402           2         925        1170\r\nSwap:              0           0           0\r\n';
    case 'cat': return a.includes('os-release') ? 'NAME="Amazon Linux"\r\nVERSION="2023"\r\nID="amzn"\r\nPRETTY_NAME="Amazon Linux 2023.6.20241121"\r\n' : `cat: ${a}: No such file or directory\r\n`;
    case 'ps': return '    PID TTY          TIME CMD\r\n   1187 ?        00:02:11 nginx\r\n   1203 ?        00:14:52 node\r\n   2410 pts/0    00:00:00 sh\r\n';
    case 'systemctl': return a.includes('nginx') ? '● nginx.service - The nginx HTTP and reverse proxy server\r\n     Active: \x1b[32mactive (running)\x1b[0m since ' + new Date(i.launch).toUTCString() + '\r\n' : 'Usage: systemctl status nginx\r\n';
    case 'curl': {
      if (/payments|8080|health/.test(a) && !payOk()) return '{"status":"down","checks":{"postgres":"connection refused"}}\r\n';
      return a.includes('health') ? '{"status":"ok"}\r\n' : '<!doctype html><title>acme shop</title>\r\n';
    }
    case 'nc': case 'pg_isready': return dbStatus() === 'available' ? `${DB_HOST}:5432 - accepting connections\r\n` : `${DB_HOST}:5432 - no response\r\n`;
    case 'echo': return `${a.replace(/^["']|["']$/g, '')}\r\n`;
    case 'help': return 'demo shell: whoami, hostname, uptime, uname -a, df -h, free -m, ps, systemctl status nginx, curl localhost/health, pg_isready -h orders-db, cat /etc/os-release, exit\r\n';
    default: return `sh: ${cmd}: command not found\r\n`;
  }
}
interface Shell { id: string; target: string; line: string; out: string[]; wake: (() => void) | null; closed: boolean }
const shells = new Map<string, Shell>();
const PROMPT = 'sh-5.2$ ';
function shellIn(sh: Shell, data: string) {
  for (const ch of data) {
    if (ch === '\r' || ch === '\n') {
      const l = sh.line;
      sh.line = '';
      sh.out.push('\r\n');
      if (l.trim() === 'exit') { sh.out.push('exit\r\n'); sh.closed = true; break; }
      sh.out.push(runLine(l, sh.target) + PROMPT);
    } else if (ch === '\x7f' || ch === '\b') {
      if (sh.line) { sh.line = sh.line.slice(0, -1); sh.out.push('\b \b'); }
    } else if (ch === '\x03') {
      sh.line = ''; sh.out.push(`^C\r\n${PROMPT}`);
    } else if (ch === '\x15' || ch === '\x17') {
      const keep = ch === '\x15' ? '' : sh.line.replace(/\S*\s*$/, '');
      sh.out.push('\b \b'.repeat(sh.line.length - keep.length));
      sh.line = keep;
    } else if (ch === '\x04') {
      if (!sh.line) { sh.closed = true; sh.out.push('exit\r\n'); }
    } else if (ch >= ' ' && ch !== '\x1b') {
      sh.line += ch; sh.out.push(ch);
    }
  }
  sh.wake?.();
}

// ── Live Tail: the lines of the selected groups, as they are produced ──
function liveTail(body: J, signal?: AbortSignal): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  const names = (body.groups ?? []).map((g: string) => String(g).replace(/:\*$/, '').split(':log-group:').pop());
  const gs = GROUPS.filter((g) => names.includes(g.name));
  let last = Date.now() - 10 * S, timer = 0;
  return new ReadableStream({
    start(c) {
      c.enqueue(enc.encode(JSON.stringify({ start: `demo-tail-${Date.now()}` }) + '\n'));
      const push = () => {
        const now = Date.now();
        const ev = gs.flatMap((g) => linesOf(g, last + 1, now).map((e) => ({ t: e.timestamp, g: arn('logs', `log-group:${g.name}`), s: e.logStreamName, m: e.message })))
          .filter((e) => matches(e.m, body.pattern) && (!body.streams || body.streams.includes(e.s))).sort((a, b) => a.t - b.t);
        last = now;
        if (ev.length) c.enqueue(enc.encode(JSON.stringify({ sampled: false, events: ev }) + '\n'));
      };
      push();
      timer = window.setInterval(push, 1000);
      signal?.addEventListener('abort', () => { clearInterval(timer); try { c.close(); } catch { /* closed */ } });
    },
    cancel() { clearInterval(timer); },
  });
}

// ── The bridge ──
let calls = 0, billed = 0;
const billedOps: OpCount = {};
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const fail = (e: unknown) => {
  if (e instanceof DemoError) return json(e.status, { status: 'Failure', code: e.status, awsCode: e.code, message: e.message });
  return json(500, { status: 'Failure', code: 500, awsCode: 'DemoError', message: String((e as Error)?.message ?? e) });
};
const info = () => ({
  version: '3', account: ACCOUNT, arn: ME, profile: 'demo', region: REGION, endpoint: '', showEnv: false, maxItems: 1000, regions: REGIONS, write: true, ssm: true, delete: true,
  calls, billed, billedOps, default: 'demo', assumeRole: '',
  accounts: [{ key: 'demo', profile: 'demo', account: ACCOUNT, arn: ME, region: REGION, ok: true, error: '', readonly: false, via: '' }],
});

async function doCall(body: J, write: boolean) {
  const service = String(body.service ?? ''), op = String(body.op ?? ''), region = String(body.region || REGION), p = body.params ?? {};
  calls++;
  if (isBilled(service, op)) {
    billed++;
    const v = (billedOps[`${service}:${op}`] ??= [0, 0]);
    v[0]++;
    v[1] += op === 'GetMetricData' ? Math.max(1, (p.MetricDataQueries ?? []).length) : 1;
  }
  const kind = await kindOf(service, op);
  const key = `${service}:${op}`;
  if (kind === 'denied') throw new DemoError(403, 'BridgeDenied', `${service}:${op} is never run by the bridge: it hands out a secret or access, reads the content of your data, or changes something although named like a read`);
  if (!write) {
    if (kind !== 'read') throw new DemoError(403, 'BridgeDenied', `${service}:${op} is not a read operation: POST /write (bridge started with --write)`);
    const h = H_[key];
    return { result: h ? h(p, region) : {}, truncated: false, ms: 20 + Math.round(Math.random() * 60) };
  }
  if (kind === 'delete' && body.confirm !== op) throw new DemoError(403, 'BridgeDenied', `${service}:${op} deletes or takes away: confirm it in the page`);
  const w = W[key] ?? H_[key];
  let result: J;
  try {
    result = w ? w(p, region) : {};
  } catch (e) {
    if (e instanceof DemoError) record(op, service, touched(service, p), p, region, e.code);
    throw e;
  }
  if (op === 'SendCommand' && service === 'ssm') {
    const id = `demo-${commands.length}-${Date.now().toString(16)}`;
    commands.unshift({ id, target: (p.InstanceIds ?? [])[0] ?? insts[0].id, doc: p.DocumentName ?? 'AWS-RunShellScript', lines: p.Parameters?.commands ?? [], at: Date.now(), done: ((t) => () => Date.now() - t > 3 * S)(Date.now()) });
    result = { Command: { CommandId: id, Status: 'Pending', DocumentName: p.DocumentName } };
  }
  record(op, service, touched(service, p), p, region);
  return { result, truncated: false, ms: 80 + Math.round(Math.random() * 150) };
}

/** The bridge's HTTP API, answered in the page */
export async function demoFetch(path: string, init: { method?: string; body?: string; signal?: AbortSignal }): Promise<Response> {
  const u = new URL(path, 'http://demo');
  const body = init.body ? JSON.parse(init.body) : {};
  await new Promise((r) => setTimeout(r, 30 + Math.random() * 90));
  try {
    switch (u.pathname) {
      case '/bridge': return json(200, info());
      case '/services': return json(200, { services: (await loadCatalog()).services.map((s: J) => ({ ...s, ops: s.ops.map(({ input: _i, doc: _d, ...o }: J) => o) })) });
      case '/op': {
        const c = await loadCatalog();
        const s = c.services.find((x: J) => x.name === u.searchParams.get('service'));
        const o = s?.ops.find((x: J) => x.name === u.searchParams.get('op'));
        if (!o) throw new DemoError(404, 'UnknownOperation', 'unknown operation');
        return json(200, { service: s.name, op: o.name, input: o.input, doc: o.doc, paged: /^(List|Describe)/.test(o.name), kind: o.kind });
      }
      case '/call': return json(200, await doCall(body, false));
      case '/write': return json(200, await doCall(body, true));
      case '/assume': throw new DemoError(403, 'BridgeDenied', 'demo: the other accounts of the organization are not simulated');
      case '/tail': return new Response(liveTail(body, init.signal), { status: 200 });
      case '/ssm/start': {
        const target = String(body.target ?? '');
        const i = insts.find((x) => x.id === target);
        if (!i || i.state !== 'running') throw new DemoError(400, 'TargetNotConnected', `${target} is not connected.`);
        const id = `demo-${Date.now().toString(36)}`;
        shells.set(id, { id, target, line: '', out: [`\r\nStarting session with SessionId: ${id}\r\n${PROMPT}`], wake: null, closed: false });
        record('StartSession', 'ssm', [{ type: 'AWS::EC2::Instance', name: target }], { target }, REGION);
        return json(200, { id, session: id });
      }
      case '/ssm/in': { const sh = shells.get(body.id); if (sh) shellIn(sh, String(body.data ?? '')); return json(200, {}); }
      case '/ssm/size': return json(200, {});
      case '/ssm/stop': { const sh = shells.get(body.id); if (sh) { sh.closed = true; sh.wake?.(); } return json(200, {}); }
      case '/ssm/out': {
        const sh = shells.get(u.searchParams.get('id') ?? '');
        if (!sh) throw new DemoError(404, 'NoSession', 'no such session');
        const enc = new TextEncoder();
        return new Response(new ReadableStream({
          async pull(c) {
            while (!sh.out.length && !sh.closed) await new Promise<void>((r) => { sh.wake = r; init.signal?.addEventListener('abort', () => r(), { once: true }); });
            if (sh.out.length) c.enqueue(enc.encode(sh.out.splice(0).join('')));
            else { shells.delete(sh.id); c.close(); }
            if (init.signal?.aborted) { try { c.close(); } catch { /* closed */ } }
          },
        }), { status: 200 });
      }
      default: throw new DemoError(404, 'NotFound', 'unknown path');
    }
  } catch (e) {
    return fail(e);
  }
}
