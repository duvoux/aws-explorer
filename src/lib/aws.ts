// /aws: AWS explorer. The browser talks to the local bridge (public/aws/aws-bridge.py → boto3, read-only) on
// http://127.0.0.1, never to duvoux.net. This file: connection, API calls, and the inventory (a fixed set of free
// List / Describe calls normalised into one list of resources with a state, plus target groups → targets).

/** An error answered by the bridge (HTTP status + message) */
export class BridgeError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

export interface Bridge { base: string; token: string }
export interface BridgeInfo {
  version: string; account: string; arn: string; profile: string; region: string; endpoint: string;
  showEnv: boolean; maxItems: number; regions: string[];
  /** --write: changes (never deletions); --ssm: shell and Run Command in instances */
  write?: boolean; ssm?: boolean; delete?: boolean;
  /** --all: --write, --delete and --ssm at once */
  all?: boolean;
  /** --tfstate: how many states or folders of states the bridge may read for /terraform */
  tfstate?: number;
  /** calls made by the bridge since it started, and how many of them AWS bills */
  calls?: number; billed?: number;
  /** the billed ones per service:op: [requests, units] (lib/awsCost.ts) */
  billedOps?: Record<string, [number, number]>;
  /** every account the bridge can use (--profile repeated, --all-profiles, roles assumed with --assume-role) */
  accounts?: AcctInfo[]; default?: string; assumeRole?: string;
  /** the account in use is an assumed role: read-only whatever --write and --ssm say (set by the page) */
  readonly?: boolean;
}
export interface AcctInfo { key: string; profile: string; account: string; arn: string; region: string; ok: boolean; error: string; readonly: boolean; via: string }
export type OpKind = 'read' | 'write' | 'exec' | 'delete';
export interface OpInfo { name: string; required: string[]; kind?: OpKind; billed?: boolean }
export interface ServiceInfo { name: string; full: string; global: boolean; protocol: string; ops: OpInfo[]; all: number }
export interface Shape { type: string; enum?: string[]; members?: Record<string, Shape>; required?: string[]; member?: Shape }
export interface OpDetail { service: string; op: string; input: Shape | null; doc: string; paged: boolean; kind?: OpKind }
export interface CallResult { result: any; truncated: boolean; ms: number;
  /** answered from the bridge's cache: age of the answer in seconds */
  cached?: number }

const KEY = 'aws-bridge';

/** The account calls go to (a key of BridgeInfo.accounts); '' = the bridge's default. A body that names its own
 *  account keeps it (the inventory of every account at once). */
let ACCT = '';
export const setAccount = (key: string) => { ACCT = key; };
export const currentAccount = () => ACCT;
const withAcct = (body: unknown) => (body && typeof body === 'object' && !Array.isArray(body) && !(body as any).account && ACCT ? { ...body, account: ACCT } : body);

// Demo mode (#demo): base "awsdemo:" = a fictitious account simulated in the page (awsDemo.ts, loaded on first use)
export const DEMO_BASE = 'awsdemo:';
export const isDemo = (b: Bridge | null | undefined) => b?.base === DEMO_BASE;
let demo: typeof import('./awsDemo') | null = null;
async function req(b: Bridge, path: string, init: { method?: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }): Promise<Response> {
  if (!isDemo(b)) return fetch(b.base + path, { ...init, cache: 'no-store' });
  demo ??= await import('./awsDemo');
  return demo.demoFetch(path, init);
}

async function getJson<T>(b: Bridge, path: string): Promise<T> {
  const r = await req(b, path, { headers: { Authorization: `Bearer ${b.token}`, Accept: 'application/json' } });
  if (!r.ok) {
    let msg = `HTTP ${r.status}`;
    try { const s = await r.json(); if (s?.message) msg = s.message; } catch { /* not JSON */ }
    throw new BridgeError(r.status, msg);
  }
  return r.json();
}

/** Terraform states the bridge was started with (--tfstate), and one of them, already stripped by the bridge */
export const tfstates = async (b: Bridge) => (await getJson<{ states: { i: number; name: string; size?: number; modified?: string; error?: string }[] }>(b, '/tfstate')).states;
export const tfstate = async (b: Bridge, i: number, name: string) => JSON.stringify(await getJson<unknown>(b, `/tfstate?i=${i}&name=${encodeURIComponent(name)}`));
/** Bridge from the link the bridge prints (#bridge=…&token=…), then sessionStorage; token dropped from the URL */
export function loadBridge(): Bridge | null {
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.has('demo')) return { base: DEMO_BASE, token: 'demo' };
  if (h.get('bridge') && h.get('token')) {
    const b = { base: `http://${h.get('bridge')}`, token: h.get('token')! };
    sessionStorage.setItem(KEY, JSON.stringify(b));
    h.delete('bridge'); h.delete('token');
    history.replaceState(null, '', location.pathname + location.search + (h.toString() ? `#${h}` : ''));
    return b;
  }
  try { return JSON.parse(sessionStorage.getItem(KEY) || 'null'); } catch { return null; }
}

export function saveBridge(b: Bridge | null) {
  if (isDemo(b)) return;
  if (b) sessionStorage.setItem(KEY, JSON.stringify(b)); else sessionStorage.removeItem(KEY);
}

export class AwsError extends BridgeError {
  constructor(status: number, message: string, public code: string) { super(status, message); }
}

export const bridgeInfo = (b: Bridge, recheck = false) => getJson<BridgeInfo>(b, recheck ? '/bridge?recheck=1' : '/bridge');
export const services = async (b: Bridge) => (await getJson<{ services: ServiceInfo[] }>(b, '/services')).services;
export const opDetail = (b: Bridge, service: string, op: string) =>
  getJson<OpDetail>(b, `/op?service=${encodeURIComponent(service)}&op=${encodeURIComponent(op)}`);

/** POST to the bridge, JSON in and out */
export async function post<T = any>(b: Bridge, path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const r = await req(b, path, {
    method: 'POST', signal, body: JSON.stringify(withAcct(body)),
    headers: { Authorization: `Bearer ${b.token}`, Accept: 'application/json', 'Content-Type': 'application/json' },
  });
  let data: any = null;
  try { data = await r.json(); } catch { /* empty */ }
  if (!r.ok) throw new AwsError(r.status, data?.message ?? `HTTP ${r.status}`, data?.awsCode ?? '');
  return data as T;
}

export const call = (b: Bridge, service: string, op: string, region: string, params: Record<string, unknown> = {}, maxItems?: number, signal?: AbortSignal) =>
  post<CallResult>(b, '/call', { service, op, region, params, maxItems }, signal);

/** A call that changes something (bridge --write, --ssm for Run Command, --delete with confirm = the operation's
 *  name for what deletes); printed in the bridge's terminal */
export const write = (b: Bridge, service: string, op: string, region: string, params: Record<string, unknown> = {}, confirm?: string) =>
  post<CallResult>(b, '/write', { service, op, region, params, ...(confirm ? { confirm } : {}) });

/** Streamed answer of the bridge (Live Tail JSON lines, shell output): onChunk for each piece, until the end or abort */
export async function stream(b: Bridge, path: string, body: unknown | null, onChunk: (d: Uint8Array) => void, signal: AbortSignal): Promise<void> {
  const r = await req(b, path, {
    method: body === null ? 'GET' : 'POST', signal, body: body === null ? undefined : JSON.stringify(withAcct(body)),
    headers: { Authorization: `Bearer ${b.token}`, ...(body === null ? {} : { 'Content-Type': 'application/json' }) },
  });
  if (!r.ok) {
    let data: any = null;
    try { data = await r.json(); } catch { /* empty */ }
    throw new AwsError(r.status, data?.message ?? `HTTP ${r.status}`, data?.awsCode ?? '');
  }
  const rd = r.body!.getReader();
  for (;;) {
    const { done, value } = await rd.read();
    if (done) return;
    if (value) onChunk(value);
  }
}

/** Same as stream, cut into JSON lines */
export async function streamLines(b: Bridge, path: string, body: unknown, onLine: (o: any) => void, signal: AbortSignal) {
  const dec = new TextDecoder();
  let buf = '';
  await stream(b, path, body, (d) => {
    buf += dec.decode(d, { stream: true });
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      let o: any;
      try { o = JSON.parse(line); } catch { continue; }
      onLine(o);
    }
  }, signal);
}

/** DescribeDBInstances → describe-db-instances (CLI spelling) */
export const kebab = (op: string) => op.replace(/([a-z0-9])([A-Z])/g, '$1-$2').replace(/([A-Z])([A-Z][a-z])/g, '$1-$2').toLowerCase();

/** The same call as an AWS CLI command line */
export function cliLine(service: string, op: string, region: string, params: Record<string, unknown>, profile: string) {
  const p = Object.keys(params).length ? ` --cli-input-json '${JSON.stringify(params).replace(/'/g, "'\\''")}'` : '';
  return `aws ${service} ${kebab(op)} --region ${region}${profile && profile !== 'default' ? ` --profile ${profile}` : ''}${p}`;
}

// ── Inventory ──

export type State = 'ok' | 'warn' | 'bad' | 'pending' | 'done' | 'term';
export interface Res {
  key: string; service: string; kind: string; id: string; name: string; region: string;
  state: State; status: string; info: string; vpc: string; created: string; raw: any;
  /** the call that lists it (to open it in the API view) */
  src: { service: string; op: string };
  /** bridge account key and 12-digit account id (inventory of several accounts) */
  acct?: string; account?: string;
  /** its tags, from its listing or from the Resource Groups Tagging API */
  tags?: Record<string, string>;
}

/** Tags of a resource, whatever shape its listing gives them ([{Key, Value}], {k: v}, TagList, TagSet…) */
export function tagsOf(raw: any): Record<string, string> | undefined {
  const t = raw?.Tags ?? raw?.TagList ?? raw?.TagSet ?? raw?.tags ?? raw?.ResourceTags;
  if (!t || typeof t !== 'object') return undefined;
  const out: Record<string, string> = {};
  if (Array.isArray(t)) {
    for (const x of t) {
      const k = x?.Key ?? x?.key ?? x?.TagKey;
      if (typeof k === 'string') out[k] = String(x.Value ?? x.value ?? x.TagValue ?? '');
    }
  } else for (const [k, v] of Object.entries(t)) if (v === null || typeof v !== 'object') out[k] = String(v ?? '');
  return Object.keys(out).length ? out : undefined;
}
export interface Hub { id: string; name: string; region: string; kind: string; targets: { id: string; ready: boolean; state: string }[]; raw: any }
export interface Inventory { at: number; res: Res[]; hubs: Hub[]; errors: { src: string; region: string; code: string; message: string }[] }

const tag = (tags: any, k = 'Name') => (Array.isArray(tags) ? tags.find((t: any) => (t.Key ?? t.key) === k)?.Value ?? '' : tags?.[k] ?? '');
const pick = (s: string | undefined, ok: string[], pending: string[], done: string[], bad: string[]): State => {
  const v = (s ?? '').toLowerCase();
  if (ok.includes(v)) return 'ok';
  if (pending.some((p) => v.includes(p))) return 'pending';
  if (done.includes(v)) return 'done';
  if (bad.some((p) => v.includes(p))) return 'bad';
  return v ? 'warn' : 'ok';
};
const tail = (arn: string) => arn.split(/[:/]/).pop() ?? arn;

interface Source {
  service: string; kind: string; op: string; params?: Record<string, unknown>; global?: boolean;
  rows: (r: any, region: string) => Omit<Res, 'key' | 'service' | 'kind' | 'region' | 'src'>[];
}

const base = { vpc: '', created: '', info: '', status: '' };

export const SOURCES: Source[] = [
  {
    service: 'ec2', kind: 'ec2 instance', op: 'DescribeInstances',
    rows: (r) => (r.Reservations ?? []).flatMap((x: any) => x.Instances ?? []).map((i: any) => ({
      ...base, id: i.InstanceId, name: tag(i.Tags) || i.InstanceId, raw: i, vpc: i.VpcId ?? '', created: i.LaunchTime ?? '',
      status: i.State?.Name ?? '', state: ({ running: 'ok', pending: 'pending', stopping: 'pending', stopped: 'done', 'shutting-down': 'term', terminated: 'term' } as Record<string, State>)[i.State?.Name] ?? 'warn',
      info: [i.InstanceType, i.Placement?.AvailabilityZone, i.PrivateIpAddress, i.PublicIpAddress].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ec2', kind: 'ebs volume', op: 'DescribeVolumes',
    rows: (r) => (r.Volumes ?? []).map((v: any) => ({
      ...base, id: v.VolumeId, name: tag(v.Tags) || v.VolumeId, raw: v, created: v.CreateTime ?? '', status: v.State,
      // available = attached to nothing (paid for, unused)
      state: v.State === 'in-use' ? 'ok' : v.State === 'available' ? 'warn' : pick(v.State, [], ['creating', 'deleting'], [], ['error']),
      info: [`${v.Size} GiB`, v.VolumeType, v.Encrypted ? '🔒' : 'not encrypted', (v.Attachments ?? []).map((a: any) => a.InstanceId).join(',')].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ec2', kind: 'vpc', op: 'DescribeVpcs',
    rows: (r) => (r.Vpcs ?? []).map((v: any) => ({
      ...base, id: v.VpcId, name: tag(v.Tags) || v.VpcId, raw: v, vpc: v.VpcId, status: v.State, state: v.State === 'available' ? 'ok' : 'pending',
      info: [v.CidrBlock, v.IsDefault ? 'default' : ''].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ec2', kind: 'nat gateway', op: 'DescribeNatGateways',
    rows: (r) => (r.NatGateways ?? []).filter((n: any) => n.State !== 'deleted').map((n: any) => ({
      ...base, id: n.NatGatewayId, name: tag(n.Tags) || n.NatGatewayId, raw: n, vpc: n.VpcId ?? '', created: n.CreateTime ?? '', status: n.State,
      state: pick(n.State, ['available'], ['pending', 'deleting'], [], ['failed']), info: n.ConnectivityType ?? '',
    })),
  },
  {
    service: 'elbv2', kind: 'load balancer', op: 'DescribeLoadBalancers',
    rows: (r) => (r.LoadBalancers ?? []).map((l: any) => ({
      ...base, id: l.LoadBalancerArn, name: l.LoadBalancerName, raw: l, vpc: l.VpcId ?? '', created: l.CreatedTime ?? '', status: l.State?.Code ?? '',
      state: pick(l.State?.Code, ['active'], ['provisioning'], [], ['failed']), info: [l.Type, l.Scheme, l.DNSName].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'autoscaling', kind: 'auto scaling group', op: 'DescribeAutoScalingGroups',
    rows: (r) => (r.AutoScalingGroups ?? []).map((g: any) => {
      const n = (g.Instances ?? []).filter((i: any) => i.LifecycleState === 'InService').length;
      return {
        ...base, id: g.AutoScalingGroupARN ?? g.AutoScalingGroupName, name: g.AutoScalingGroupName, raw: g, created: g.CreatedTime ?? '',
        status: `${n}/${g.DesiredCapacity}`, state: n < g.DesiredCapacity ? 'warn' : 'ok', info: `min ${g.MinSize} · max ${g.MaxSize}`,
      };
    }),
  },
  {
    service: 'lambda', kind: 'lambda function', op: 'ListFunctions',
    rows: (r) => (r.Functions ?? []).map((f: any) => ({
      ...base, id: f.FunctionArn, name: f.FunctionName, raw: f, vpc: f.VpcConfig?.VpcId ?? '', created: f.LastModified ?? '',
      status: f.State ?? f.LastUpdateStatus ?? '', state: f.State ? pick(f.State, ['active'], ['pending'], ['inactive'], ['failed']) : 'ok',
      info: [f.Runtime ?? f.PackageType, `${f.MemorySize} MB`, `${f.Timeout} s`].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ecs', kind: 'ecs cluster', op: 'DescribeClusters', params: { include: ['STATISTICS'] },
    rows: (r) => (r.clusters ?? []).map((c: any) => ({
      ...base, id: c.clusterArn, name: c.clusterName, raw: c, status: c.status,
      state: pick(c.status, ['active'], ['provisioning', 'deprovisioning'], ['inactive'], ['failed']),
      info: `${c.runningTasksCount ?? 0} tasks · ${c.activeServicesCount ?? 0} services`,
    })),
  },
  {
    service: 'eks', kind: 'eks cluster', op: 'ListClusters',
    rows: (r) => (r.clusters ?? []).map((n: string) => ({ ...base, id: n, name: n, raw: { name: n }, status: '', state: 'ok' as State })),
  },
  {
    service: 'rds', kind: 'rds instance', op: 'DescribeDBInstances',
    rows: (r) => (r.DBInstances ?? []).map((d: any) => ({
      ...base, id: d.DBInstanceArn ?? d.DBInstanceIdentifier, name: d.DBInstanceIdentifier, raw: d, vpc: d.DBSubnetGroup?.VpcId ?? '',
      created: d.InstanceCreateTime ?? '', status: d.DBInstanceStatus,
      state: pick(d.DBInstanceStatus, ['available'], ['creating', 'modifying', 'backing-up', 'rebooting', 'starting', 'stopping', 'upgrading', 'maintenance', 'renaming', 'configuring'], ['stopped'], ['failed', 'incompatible', 'storage-full', 'inaccessible']),
      info: [d.Engine, d.EngineVersion, d.DBInstanceClass, d.MultiAZ ? 'multi-AZ' : '', d.StorageEncrypted === false ? 'not encrypted' : ''].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'dynamodb', kind: 'dynamodb table', op: 'ListTables',
    rows: (r) => (r.TableNames ?? []).map((n: string) => ({ ...base, id: n, name: n, raw: { TableName: n }, state: 'ok' as State })),
  },
  {
    service: 'elasticache', kind: 'cache cluster', op: 'DescribeCacheClusters',
    rows: (r) => (r.CacheClusters ?? []).map((c: any) => ({
      ...base, id: c.ARN ?? c.CacheClusterId, name: c.CacheClusterId, raw: c, created: c.CacheClusterCreateTime ?? '', status: c.CacheClusterStatus,
      state: pick(c.CacheClusterStatus, ['available'], ['creating', 'modifying', 'rebooting', 'snapshotting'], [], ['failed', 'incompatible']),
      info: [c.Engine, c.EngineVersion, c.CacheNodeType].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'efs', kind: 'efs file system', op: 'DescribeFileSystems',
    rows: (r) => (r.FileSystems ?? []).map((f: any) => ({
      ...base, id: f.FileSystemArn ?? f.FileSystemId, name: f.Name || f.FileSystemId, raw: f, created: f.CreationTime ?? '', status: f.LifeCycleState,
      state: pick(f.LifeCycleState, ['available'], ['creating', 'updating', 'deleting'], [], ['error']), info: `${Math.round((f.SizeInBytes?.Value ?? 0) / 2 ** 20)} MiB`,
    })),
  },
  {
    service: 'sqs', kind: 'sqs queue', op: 'ListQueues',
    rows: (r) => (r.QueueUrls ?? []).map((u: string) => ({ ...base, id: u, name: u.split('/').pop()!, raw: { QueueUrl: u }, state: 'ok' as State, info: u.endsWith('.fifo') ? 'FIFO' : '' })),
  },
  {
    service: 'sns', kind: 'sns topic', op: 'ListTopics',
    rows: (r) => (r.Topics ?? []).map((t: any) => ({ ...base, id: t.TopicArn, name: tail(t.TopicArn), raw: t, state: 'ok' as State })),
  },
  {
    service: 'apigateway', kind: 'rest api', op: 'GetRestApis',
    rows: (r) => (r.items ?? []).map((a: any) => ({ ...base, id: a.id, name: a.name, raw: a, created: a.createdDate ?? '', state: 'ok' as State, info: (a.endpointConfiguration?.types ?? []).join(',') })),
  },
  {
    service: 'apigatewayv2', kind: 'http api', op: 'GetApis',
    rows: (r) => (r.Items ?? []).map((a: any) => ({ ...base, id: a.ApiId, name: a.Name, raw: a, created: a.CreatedDate ?? '', state: 'ok' as State, info: [a.ProtocolType, a.ApiEndpoint].filter(Boolean).join(' · ') })),
  },
  {
    service: 'stepfunctions', kind: 'state machine', op: 'ListStateMachines',
    rows: (r) => (r.stateMachines ?? []).map((s: any) => ({ ...base, id: s.stateMachineArn, name: s.name, raw: s, created: s.creationDate ?? '', state: 'ok' as State, info: s.type ?? '' })),
  },
  {
    service: 'events', kind: 'eventbridge rule', op: 'ListRules',
    rows: (r) => (r.Rules ?? []).map((x: any) => ({ ...base, id: x.Arn, name: x.Name, raw: x, status: x.State, state: x.State === 'ENABLED' ? 'ok' as State : 'done' as State, info: x.ScheduleExpression ?? (x.EventPattern ? 'pattern' : '') })),
  },
  {
    service: 'ecr', kind: 'ecr repository', op: 'DescribeRepositories',
    rows: (r) => (r.repositories ?? []).map((x: any) => ({ ...base, id: x.repositoryArn, name: x.repositoryName, raw: x, created: x.createdAt ?? '', state: 'ok' as State, info: x.imageScanningConfiguration?.scanOnPush ? 'scan on push' : '' })),
  },
  {
    service: 'secretsmanager', kind: 'secret', op: 'ListSecrets',
    rows: (r) => (r.SecretList ?? []).map((s: any) => ({
      ...base, id: s.ARN, name: s.Name, raw: s, created: s.CreatedDate ?? '', state: s.DeletedDate ? 'term' as State : 'ok' as State,
      info: [s.RotationEnabled ? 'rotation' : 'no rotation', s.LastAccessedDate ? `used ${String(s.LastAccessedDate).slice(0, 10)}` : ''].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'cloudformation', kind: 'cloudformation stack', op: 'DescribeStacks',
    rows: (r) => (r.Stacks ?? []).map((s: any) => ({
      ...base, id: s.StackId, name: s.StackName, raw: s, created: s.CreationTime ?? '', status: s.StackStatus,
      state: /FAILED|ROLLBACK_COMPLETE$/.test(s.StackStatus) ? 'bad' : /IN_PROGRESS/.test(s.StackStatus) ? 'pending' : /ROLLBACK/.test(s.StackStatus) ? 'warn' : 'ok',
      info: s.DriftInformation?.StackDriftStatus && s.DriftInformation.StackDriftStatus !== 'NOT_CHECKED' ? `drift ${s.DriftInformation.StackDriftStatus}` : '',
    })),
  },
  {
    service: 'cloudwatch', kind: 'cloudwatch alarm', op: 'DescribeAlarms',
    rows: (r) => [...(r.MetricAlarms ?? []), ...(r.CompositeAlarms ?? [])].map((a: any) => ({
      ...base, id: a.AlarmArn, name: a.AlarmName, raw: a, created: a.StateUpdatedTimestamp ?? '', status: a.StateValue,
      state: a.StateValue === 'ALARM' ? 'bad' : a.StateValue === 'INSUFFICIENT_DATA' ? 'warn' : a.ActionsEnabled === false ? 'done' : 'ok',
      info: a.MetricName ? `${a.Namespace} ${a.MetricName} ${a.ComparisonOperator?.replace(/Threshold|Than|OrEqualTo/g, (m: string) => ({ Threshold: '', Than: '', OrEqualTo: '=' })[m] ?? '')} ${a.Threshold}` : a.AlarmRule ?? '',
    })),
  },
  // ── Network (VPC) ──
  {
    service: 'ec2', kind: 'subnet', op: 'DescribeSubnets',
    rows: (r) => (r.Subnets ?? []).map((x: any) => ({
      ...base, id: x.SubnetId, name: tag(x.Tags) || x.SubnetId, raw: x, vpc: x.VpcId ?? '', status: x.State,
      state: x.State === 'available' ? (x.AvailableIpAddressCount === 0 ? 'warn' : 'ok') : 'pending',
      info: [x.CidrBlock, x.AvailabilityZone, `${x.AvailableIpAddressCount} free IPs`, x.MapPublicIpOnLaunch ? 'public IP' : ''].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ec2', kind: 'route table', op: 'DescribeRouteTables',
    rows: (r) => (r.RouteTables ?? []).map((x: any) => {
      const black = (x.Routes ?? []).filter((t: any) => t.State === 'blackhole').length;
      const main = (x.Associations ?? []).some((a: any) => a.Main);
      const subnets = (x.Associations ?? []).filter((a: any) => a.SubnetId).length;
      return {
        ...base, id: x.RouteTableId, name: tag(x.Tags) || x.RouteTableId, raw: x, vpc: x.VpcId ?? '', status: black ? `${black} blackhole` : '',
        state: black ? 'bad' as State : 'ok' as State, info: [main ? 'main' : '', `${(x.Routes ?? []).length} routes`, subnets ? `${subnets} subnets` : ''].filter(Boolean).join(' · '),
      };
    }),
  },
  {
    service: 'ec2', kind: 'internet gateway', op: 'DescribeInternetGateways',
    rows: (r) => (r.InternetGateways ?? []).map((x: any) => {
      const vpc = (x.Attachments ?? [])[0]?.VpcId ?? '';
      return { ...base, id: x.InternetGatewayId, name: tag(x.Tags) || x.InternetGatewayId, raw: x, vpc, status: vpc ? 'attached' : 'detached', state: vpc ? 'ok' as State : 'warn' as State };
    }),
  },
  {
    service: 'ec2', kind: 'egress-only gateway', op: 'DescribeEgressOnlyInternetGateways',
    rows: (r) => (r.EgressOnlyInternetGateways ?? []).map((x: any) => ({ ...base, id: x.EgressOnlyInternetGatewayId, name: tag(x.Tags) || x.EgressOnlyInternetGatewayId, raw: x, vpc: (x.Attachments ?? [])[0]?.VpcId ?? '', state: 'ok' as State })),
  },
  {
    service: 'ec2', kind: 'security group', op: 'DescribeSecurityGroups',
    rows: (r) => (r.SecurityGroups ?? []).map((x: any) => {
      // open to the world on something else than http(s)
      const open = (x.IpPermissions ?? []).filter((p: any) => [...(p.IpRanges ?? []).map((i: any) => i.CidrIp), ...(p.Ipv6Ranges ?? []).map((i: any) => i.CidrIpv6)].some((c) => c === '0.0.0.0/0' || c === '::/0'))
        .map((p: any) => (p.IpProtocol === '-1' ? 'all' : p.FromPort === p.ToPort ? String(p.FromPort) : `${p.FromPort}-${p.ToPort}`)).filter((p: string) => p !== '80' && p !== '443');
      return {
        ...base, id: x.GroupId, name: x.GroupName, raw: x, vpc: x.VpcId ?? '', status: open.length ? `0.0.0.0/0 → ${open.join(',')}` : '',
        state: open.length ? 'warn' as State : 'ok' as State, info: `${(x.IpPermissions ?? []).length} in · ${(x.IpPermissionsEgress ?? []).length} out${x.Description ? ' · ' + x.Description : ''}`,
      };
    }),
  },
  {
    service: 'ec2', kind: 'network interface', op: 'DescribeNetworkInterfaces',
    rows: (r) => (r.NetworkInterfaces ?? []).map((x: any) => ({
      ...base, id: x.NetworkInterfaceId, name: tag(x.TagSet) || x.Description || x.NetworkInterfaceId, raw: x, vpc: x.VpcId ?? '', status: x.Status,
      state: x.Status === 'in-use' ? 'ok' : x.Status === 'available' ? 'warn' : 'pending',
      info: [x.InterfaceType, x.PrivateIpAddress, x.Association?.PublicIp, x.AvailabilityZone].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ec2', kind: 'elastic ip', op: 'DescribeAddresses',
    rows: (r) => (r.Addresses ?? []).map((x: any) => {
      const used = x.AssociationId || x.InstanceId || x.NetworkInterfaceId;
      return { ...base, id: x.AllocationId ?? x.PublicIp, name: tag(x.Tags) || x.PublicIp, raw: x, status: used ? 'associated' : 'unused', state: used ? 'ok' as State : 'warn' as State, info: [x.PublicIp, x.PrivateIpAddress, x.Domain].filter(Boolean).join(' · ') };
    }),
  },
  {
    service: 'ec2', kind: 'vpc endpoint', op: 'DescribeVpcEndpoints',
    rows: (r) => (r.VpcEndpoints ?? []).map((x: any) => ({
      ...base, id: x.VpcEndpointId, name: tag(x.Tags) || x.ServiceName, raw: x, vpc: x.VpcId ?? '', created: x.CreationTimestamp ?? '', status: x.State,
      state: pick(x.State, ['available'], ['pending', 'deleting'], ['deleted'], ['failed', 'rejected', 'expired']), info: [x.VpcEndpointType, x.ServiceName].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ec2', kind: 'vpc peering', op: 'DescribeVpcPeeringConnections',
    rows: (r) => (r.VpcPeeringConnections ?? []).map((x: any) => ({
      ...base, id: x.VpcPeeringConnectionId, name: tag(x.Tags) || x.VpcPeeringConnectionId, raw: x, vpc: x.RequesterVpcInfo?.VpcId ?? '', status: x.Status?.Code ?? '',
      state: pick(x.Status?.Code, ['active'], ['pending', 'provisioning', 'initiating', 'deleting'], ['deleted'], ['failed', 'rejected', 'expired']),
      info: `${x.RequesterVpcInfo?.VpcId} ↔ ${x.AccepterVpcInfo?.VpcId}${x.AccepterVpcInfo?.OwnerId !== x.RequesterVpcInfo?.OwnerId ? ' · cross-account' : ''}`,
    })),
  },
  {
    service: 'ec2', kind: 'network acl', op: 'DescribeNetworkAcls',
    rows: (r) => (r.NetworkAcls ?? []).map((x: any) => ({
      ...base, id: x.NetworkAclId, name: tag(x.Tags) || x.NetworkAclId, raw: x, vpc: x.VpcId ?? '', state: 'ok' as State,
      info: [x.IsDefault ? 'default' : '', `${(x.Entries ?? []).length} rules`, `${(x.Associations ?? []).length} subnets`].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ec2', kind: 'transit gateway', op: 'DescribeTransitGateways',
    rows: (r) => (r.TransitGateways ?? []).map((x: any) => ({ ...base, id: x.TransitGatewayId, name: tag(x.Tags) || x.TransitGatewayId, raw: x, created: x.CreationTime ?? '', status: x.State, state: pick(x.State, ['available'], ['pending', 'modifying', 'deleting'], ['deleted'], []) })),
  },
  {
    service: 'ec2', kind: 'tgw attachment', op: 'DescribeTransitGatewayAttachments',
    rows: (r) => (r.TransitGatewayAttachments ?? []).map((x: any) => ({ ...base, id: x.TransitGatewayAttachmentId, name: tag(x.Tags) || x.TransitGatewayAttachmentId, raw: x, status: x.State, state: pick(x.State, ['available'], ['pending', 'modifying', 'deleting', 'initiating'], ['deleted'], ['failed', 'rejected']), info: [x.ResourceType, x.ResourceId].filter(Boolean).join(' · ') })),
  },
  {
    service: 'ec2', kind: 'tgw route table', op: 'DescribeTransitGatewayRouteTables',
    rows: (r) => (r.TransitGatewayRouteTables ?? []).map((x: any) => ({ ...base, id: x.TransitGatewayRouteTableId, name: tag(x.Tags) || x.TransitGatewayRouteTableId, raw: x, created: x.CreationTime ?? '', status: x.State, state: pick(x.State, ['available'], ['pending', 'deleting'], ['deleted'], []), info: x.TransitGatewayId ?? '' })),
  },
  {
    service: 'network-firewall', kind: 'network firewall', op: 'ListFirewalls',
    rows: (r) => (r.Firewalls ?? []).map((x: any) => ({ ...base, id: x.FirewallArn, name: x.FirewallName, raw: x, state: 'ok' as State })),
  },
  {
    service: 'ec2', kind: 'vpn connection', op: 'DescribeVpnConnections',
    rows: (r) => (r.VpnConnections ?? []).map((x: any) => {
      const up = (x.VgwTelemetry ?? []).filter((t: any) => t.Status === 'UP').length;
      return { ...base, id: x.VpnConnectionId, name: tag(x.Tags) || x.VpnConnectionId, raw: x, status: `${x.State} · ${up}/${(x.VgwTelemetry ?? []).length} tunnels`, state: x.State !== 'available' ? pick(x.State, [], ['pending', 'deleting'], ['deleted'], []) : up ? (up < (x.VgwTelemetry ?? []).length ? 'warn' : 'ok') : 'bad' };
    }),
  },
  {
    service: 'ec2', kind: 'vpn gateway', op: 'DescribeVpnGateways',
    rows: (r) => (r.VpnGateways ?? []).map((x: any) => ({ ...base, id: x.VpnGatewayId, name: tag(x.Tags) || x.VpnGatewayId, raw: x, vpc: (x.VpcAttachments ?? []).find((a: any) => a.State === 'attached')?.VpcId ?? '', status: x.State, state: pick(x.State, ['available'], ['pending', 'deleting'], ['deleted'], []) })),
  },
  {
    service: 'ec2', kind: 'customer gateway', op: 'DescribeCustomerGateways',
    rows: (r) => (r.CustomerGateways ?? []).map((x: any) => ({ ...base, id: x.CustomerGatewayId, name: tag(x.Tags) || x.CustomerGatewayId, raw: x, status: x.State, state: pick(x.State, ['available'], ['pending', 'deleting'], ['deleted'], []), info: x.IpAddress ?? '' })),
  },
  {
    service: 'ec2', kind: 'flow log', op: 'DescribeFlowLogs',
    rows: (r) => (r.FlowLogs ?? []).map((x: any) => ({ ...base, id: x.FlowLogId, name: tag(x.Tags) || `${x.ResourceId} → ${x.LogGroupName ?? x.LogDestination ?? ''}`, raw: x, created: x.CreationTime ?? '', status: x.DeliverLogsStatus ?? '', state: x.DeliverLogsStatus === 'FAILED' ? 'bad' as State : 'ok' as State, info: [x.TrafficType, x.LogDestinationType].filter(Boolean).join(' · ') })),
  },
  // ── Compute around EC2 ──
  {
    service: 'ec2', kind: 'ami', op: 'DescribeImages', params: { Owners: ['self'] },
    rows: (r) => (r.Images ?? []).map((x: any) => ({ ...base, id: x.ImageId, name: x.Name || x.ImageId, raw: x, created: x.CreationDate ?? '', status: x.State, state: pick(x.State, ['available'], ['pending'], ['deregistered', 'disabled'], ['failed', 'error', 'invalid']), info: [x.Architecture, x.PlatformDetails, x.Public ? 'PUBLIC' : ''].filter(Boolean).join(' · ') })),
  },
  {
    service: 'ec2', kind: 'ebs snapshot', op: 'DescribeSnapshots', params: { OwnerIds: ['self'] },
    rows: (r) => (r.Snapshots ?? []).map((x: any) => ({ ...base, id: x.SnapshotId, name: tag(x.Tags) || x.Description || x.SnapshotId, raw: x, created: x.StartTime ?? '', status: x.State, state: pick(x.State, ['completed'], ['pending'], [], ['error']), info: [`${x.VolumeSize} GiB`, x.VolumeId, x.Encrypted ? '🔒' : 'not encrypted'].filter(Boolean).join(' · ') })),
  },
  {
    service: 'ec2', kind: 'launch template', op: 'DescribeLaunchTemplates',
    rows: (r) => (r.LaunchTemplates ?? []).map((x: any) => ({ ...base, id: x.LaunchTemplateId, name: x.LaunchTemplateName, raw: x, created: x.CreateTime ?? '', state: 'ok' as State, info: `v${x.DefaultVersionNumber}/${x.LatestVersionNumber}` })),
  },
  {
    service: 'ec2', kind: 'key pair', op: 'DescribeKeyPairs',
    rows: (r) => (r.KeyPairs ?? []).map((x: any) => ({ ...base, id: x.KeyPairId ?? x.KeyName, name: x.KeyName, raw: x, created: x.CreateTime ?? '', state: 'ok' as State, info: x.KeyType ?? '' })),
  },
  {
    service: 'ec2', kind: 'spot request', op: 'DescribeSpotInstanceRequests',
    rows: (r) => (r.SpotInstanceRequests ?? []).map((x: any) => ({ ...base, id: x.SpotInstanceRequestId, name: tag(x.Tags) || x.SpotInstanceRequestId, raw: x, created: x.CreateTime ?? '', status: x.State, state: pick(x.State, ['active'], ['open'], ['closed', 'cancelled'], ['failed']), info: [x.InstanceId, x.Status?.Code].filter(Boolean).join(' · ') })),
  },
  // ── Load balancing ──
  {
    service: 'elbv2', kind: 'target group', op: 'DescribeTargetGroups',
    rows: (r) => (r.TargetGroups ?? []).map((x: any) => ({ ...base, id: x.TargetGroupArn, name: x.TargetGroupName, raw: x, vpc: x.VpcId ?? '', state: (x.LoadBalancerArns ?? []).length ? 'ok' as State : 'warn' as State, status: (x.LoadBalancerArns ?? []).length ? '' : 'no load balancer', info: [x.TargetType, x.Protocol && `${x.Protocol}:${x.Port}`, x.HealthCheckPath].filter(Boolean).join(' · ') })),
  },
  {
    service: 'elb', kind: 'classic load balancer', op: 'DescribeLoadBalancers',
    rows: (r) => (r.LoadBalancerDescriptions ?? []).map((x: any) => ({ ...base, id: x.LoadBalancerName, name: x.LoadBalancerName, raw: x, vpc: x.VPCId ?? '', created: x.CreatedTime ?? '', state: 'ok' as State, info: [x.Scheme, x.DNSName, `${(x.Instances ?? []).length} instances`].filter(Boolean).join(' · ') })),
  },
  // ── Serverless, containers, data ──
  {
    service: 'lambda', kind: 'event source mapping', op: 'ListEventSourceMappings',
    rows: (r) => (r.EventSourceMappings ?? []).map((x: any) => ({
      ...base, id: x.UUID, name: `${tail(x.EventSourceArn ?? '')} → ${tail(x.FunctionArn ?? '')}`, raw: x, created: x.LastModified ?? '', status: x.State,
      state: pick(x.State, ['enabled'], ['creating', 'enabling', 'disabling', 'updating', 'deleting'], ['disabled'], []),
      info: [x.LastProcessingResult, x.BatchSize && `batch ${x.BatchSize}`].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'logs', kind: 'log group', op: 'DescribeLogGroups',
    rows: (r) => (r.logGroups ?? []).map((x: any) => ({
      ...base, id: x.logGroupArn ?? String(x.arn ?? '').replace(/:\*$/, ''), name: x.logGroupName, raw: x, created: x.creationTime ? new Date(x.creationTime).toISOString() : '', state: 'ok' as State,
      info: [`${(x.storedBytes ?? 0) > 2 ** 30 ? ((x.storedBytes ?? 0) / 2 ** 30).toFixed(1) + ' GiB' : Math.round((x.storedBytes ?? 0) / 2 ** 20) + ' MiB'}`, x.retentionInDays ? `${x.retentionInDays} d` : 'retention ∞', x.logGroupClass].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'kms', kind: 'kms key', op: 'ListAliases',
    rows: (r) => (r.Aliases ?? []).filter((a: any) => a.TargetKeyId && !String(a.AliasName).startsWith('alias/aws/')).map((x: any) => ({ ...base, id: x.TargetKeyId, name: x.AliasName, raw: x, created: x.CreationDate ?? '', state: 'ok' as State, info: x.AliasArn ?? '' })),
  },
  {
    service: 'acm', kind: 'certificate', op: 'ListCertificates',
    rows: (r) => (r.CertificateSummaryList ?? []).map((x: any) => {
      const days = x.NotAfter ? (Date.parse(x.NotAfter) - Date.now()) / 864e5 : 999;
      return { ...base, id: x.CertificateArn, name: x.DomainName, raw: x, created: x.CreatedAt ?? '', status: x.Status, state: x.Status !== 'ISSUED' ? pick(x.Status, [], ['pending'], ['inactive', 'revoked'], ['expired', 'failed', 'validation_timed_out']) : days < 15 ? 'warn' as State : 'ok' as State, info: [x.Type, x.InUse === false ? 'unused' : '', x.NotAfter ? `→ ${String(x.NotAfter).slice(0, 10)}` : ''].filter(Boolean).join(' · ') };
    }),
  },
  {
    service: 'ssm', kind: 'ssm managed instance', op: 'DescribeInstanceInformation',
    rows: (r) => (r.InstanceInformationList ?? []).map((x: any) => ({
      ...base, id: x.InstanceId, name: x.ComputerName || x.Name || x.InstanceId, raw: x, status: x.PingStatus, created: x.RegistrationDate ?? '',
      state: x.PingStatus === 'Online' ? 'ok' : x.PingStatus === 'ConnectionLost' ? 'bad' : 'done',
      info: [x.PlatformName, x.PlatformVersion, `agent ${x.AgentVersion}`, x.IsLatestVersion === false ? 'agent outdated' : '', x.IPAddress].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'ssm', kind: 'ssm parameter', op: 'DescribeParameters',
    rows: (r) => (r.Parameters ?? []).map((x: any) => ({ ...base, id: x.ARN ?? x.Name, name: x.Name, raw: x, created: x.LastModifiedDate ?? '', state: 'ok' as State, info: [x.Type, x.Tier, `v${x.Version}`].filter(Boolean).join(' · ') })),
  },
  {
    service: 'rds', kind: 'rds cluster', op: 'DescribeDBClusters',
    rows: (r) => (r.DBClusters ?? []).map((d: any) => ({
      ...base, id: d.DBClusterArn ?? d.DBClusterIdentifier, name: d.DBClusterIdentifier, raw: d, created: d.ClusterCreateTime ?? '', status: d.Status,
      state: pick(d.Status, ['available'], ['creating', 'modifying', 'backing-up', 'starting', 'stopping', 'upgrading', 'maintenance', 'renaming', 'migrating'], ['stopped'], ['failed', 'inaccessible', 'incompatible']),
      info: [d.Engine, d.EngineVersion, d.EngineMode, `${(d.DBClusterMembers ?? []).length} members`].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'rds', kind: 'db subnet group', op: 'DescribeDBSubnetGroups',
    rows: (r) => (r.DBSubnetGroups ?? []).map((x: any) => ({ ...base, id: x.DBSubnetGroupArn ?? x.DBSubnetGroupName, name: x.DBSubnetGroupName, raw: x, vpc: x.VpcId ?? '', status: x.SubnetGroupStatus, state: x.SubnetGroupStatus === 'Complete' ? 'ok' as State : 'warn' as State, info: `${(x.Subnets ?? []).length} subnets` })),
  },
  {
    service: 'elasticache', kind: 'replication group', op: 'DescribeReplicationGroups',
    rows: (r) => (r.ReplicationGroups ?? []).map((x: any) => ({ ...base, id: x.ARN ?? x.ReplicationGroupId, name: x.ReplicationGroupId, raw: x, status: x.Status, state: pick(x.Status, ['available'], ['creating', 'modifying', 'snapshotting'], [], ['create-failed']), info: [x.Engine, x.CacheNodeType, x.ClusterEnabled ? 'cluster mode' : ''].filter(Boolean).join(' · ') })),
  },
  {
    service: 'cloudtrail', kind: 'cloudtrail trail', op: 'DescribeTrails',
    rows: (r) => (r.trailList ?? []).map((x: any) => ({ ...base, id: x.TrailARN, name: x.Name, raw: x, state: 'ok' as State, info: [x.IsMultiRegionTrail ? 'multi-region' : x.HomeRegion, x.S3BucketName, x.CloudWatchLogsLogGroupArn ? 'CloudWatch Logs' : ''].filter(Boolean).join(' · ') })),
  },
  {
    service: 'sns', kind: 'sns subscription', op: 'ListSubscriptions',
    rows: (r) => (r.Subscriptions ?? []).map((x: any) => ({ ...base, id: x.SubscriptionArn, name: `${tail(x.TopicArn)} → ${x.Endpoint}`, raw: x, status: x.SubscriptionArn === 'PendingConfirmation' ? 'pending' : '', state: x.SubscriptionArn === 'PendingConfirmation' ? 'pending' as State : 'ok' as State, info: x.Protocol ?? '' })),
  },
  {
    service: 'events', kind: 'event bus', op: 'ListEventBuses',
    rows: (r) => (r.EventBuses ?? []).map((x: any) => ({ ...base, id: x.Arn, name: x.Name, raw: x, state: 'ok' as State })),
  },
  {
    service: 'scheduler', kind: 'schedule', op: 'ListSchedules',
    rows: (r) => (r.Schedules ?? []).map((x: any) => ({ ...base, id: x.Arn, name: x.Name, raw: x, created: x.CreationDate ?? '', status: x.State, state: x.State === 'ENABLED' ? 'ok' as State : 'done' as State, info: [x.GroupName, tail(x.Target?.Arn ?? '')].filter(Boolean).join(' · ') })),
  },
  {
    service: 'kinesis', kind: 'kinesis stream', op: 'ListStreams',
    rows: (r) => (r.StreamSummaries ?? (r.StreamNames ?? []).map((n: string) => ({ StreamName: n }))).map((x: any) => ({ ...base, id: x.StreamARN ?? x.StreamName, name: x.StreamName, raw: x, created: x.StreamCreationTimestamp ?? '', status: x.StreamStatus ?? '', state: pick(x.StreamStatus, ['active', ''], ['creating', 'updating', 'deleting'], [], []), info: x.StreamModeDetails?.StreamMode ?? '' })),
  },
  {
    service: 'firehose', kind: 'firehose stream', op: 'ListDeliveryStreams',
    rows: (r) => (r.DeliveryStreamNames ?? []).map((n: string) => ({ ...base, id: n, name: n, raw: { DeliveryStreamName: n }, state: 'ok' as State })),
  },
  {
    service: 'glue', kind: 'glue job', op: 'ListJobs',
    rows: (r) => (r.JobNames ?? []).map((n: string) => ({ ...base, id: n, name: n, raw: { JobName: n }, state: 'ok' as State })),
  },
  {
    service: 'athena', kind: 'athena workgroup', op: 'ListWorkGroups',
    rows: (r) => (r.WorkGroups ?? []).map((x: any) => ({ ...base, id: x.Name, name: x.Name, raw: x, created: x.CreationTime ?? '', status: x.State, state: x.State === 'ENABLED' ? 'ok' as State : 'done' as State })),
  },
  {
    service: 'cognito-idp', kind: 'user pool', op: 'ListUserPools', params: { MaxResults: 60 },
    rows: (r) => (r.UserPools ?? []).map((x: any) => ({ ...base, id: x.Id, name: x.Name, raw: x, created: x.CreationDate ?? '', state: 'ok' as State })),
  },
  {
    service: 'cognito-identity', kind: 'identity pool', op: 'ListIdentityPools', params: { MaxResults: 60 },
    rows: (r) => (r.IdentityPools ?? []).map((x: any) => ({ ...base, id: x.IdentityPoolId, name: x.IdentityPoolName, raw: x, state: 'ok' as State })),
  },
  {
    service: 'sso-admin', kind: 'identity center', op: 'ListInstances',
    rows: (r) => (r.Instances ?? []).map((x: any) => ({ ...base, id: x.InstanceArn, name: x.Name || x.IdentityStoreId, raw: x, created: x.CreatedDate ?? '', status: x.Status ?? '',
      state: !x.Status || x.Status === 'ACTIVE' ? 'ok' as State : 'pending' as State, info: x.IdentityStoreId })),
  },
  {
    service: 'accessanalyzer', kind: 'access analyzer', op: 'ListAnalyzers',
    rows: (r) => (r.analyzers ?? []).map((x: any) => ({ ...base, id: x.arn, name: x.name, raw: x, created: x.createdAt ?? '', status: x.status, state: x.status === 'ACTIVE' ? 'ok' as State : 'warn' as State, info: x.type })),
  },
  {
    service: 'codebuild', kind: 'codebuild project', op: 'ListProjects',
    rows: (r) => (r.projects ?? []).map((n: string) => ({ ...base, id: n, name: n, raw: { name: n }, state: 'ok' as State })),
  },
  {
    service: 'codepipeline', kind: 'pipeline', op: 'ListPipelines',
    rows: (r) => (r.pipelines ?? []).map((x: any) => ({ ...base, id: x.name, name: x.name, raw: x, created: x.created ?? '', state: 'ok' as State, info: x.pipelineType ?? '' })),
  },
  {
    service: 'elasticbeanstalk', kind: 'beanstalk environment', op: 'DescribeEnvironments',
    rows: (r) => (r.Environments ?? []).map((x: any) => ({ ...base, id: x.EnvironmentArn ?? x.EnvironmentId, name: x.EnvironmentName, raw: x, created: x.DateCreated ?? '', status: `${x.Status} · ${x.Health}`, state: x.Status !== 'Ready' ? 'pending' as State : x.Health === 'Red' ? 'bad' as State : x.Health === 'Yellow' ? 'warn' as State : x.Health === 'Grey' ? 'done' as State : 'ok' as State, info: [x.ApplicationName, x.SolutionStackName ?? x.PlatformArn].filter(Boolean).join(' · ') })),
  },
  {
    service: 'opensearch', kind: 'opensearch domain', op: 'ListDomainNames',
    rows: (r) => (r.DomainNames ?? []).map((x: any) => ({ ...base, id: x.DomainName, name: x.DomainName, raw: x, state: 'ok' as State, info: x.EngineType ?? '' })),
  },
  {
    service: 'redshift', kind: 'redshift cluster', op: 'DescribeClusters',
    rows: (r) => (r.Clusters ?? []).map((x: any) => ({ ...base, id: x.ClusterIdentifier, name: x.ClusterIdentifier, raw: x, vpc: x.VpcId ?? '', created: x.ClusterCreateTime ?? '', status: x.ClusterStatus, state: pick(x.ClusterStatus, ['available'], ['creating', 'modifying', 'rebooting', 'resizing', 'resuming', 'pausing'], ['paused'], ['incompatible', 'hardware-failure', 'storage-full']), info: [x.NodeType, `${x.NumberOfNodes} nodes`].join(' · ') })),
  },
  {
    service: 'kafka', kind: 'msk cluster', op: 'ListClustersV2',
    rows: (r) => (r.ClusterInfoList ?? []).map((x: any) => ({ ...base, id: x.ClusterArn, name: x.ClusterName, raw: x, created: x.CreationTime ?? '', status: x.State, state: pick(x.State, ['active'], ['creating', 'updating', 'rebooting_broker', 'healing', 'maintenance'], [], ['failed']), info: x.ClusterType ?? '' })),
  },
  {
    service: 'apprunner', kind: 'app runner service', op: 'ListServices',
    rows: (r) => (r.ServiceSummaryList ?? []).map((x: any) => ({ ...base, id: x.ServiceArn, name: x.ServiceName, raw: x, created: x.CreatedAt ?? '', status: x.Status, state: pick(x.Status, ['running'], ['operation_in_progress'], ['paused'], ['create_failed', 'delete_failed']), info: x.ServiceUrl ?? '' })),
  },
  {
    service: 'batch', kind: 'batch compute env', op: 'DescribeComputeEnvironments',
    rows: (r) => (r.computeEnvironments ?? []).map((x: any) => ({ ...base, id: x.computeEnvironmentArn, name: x.computeEnvironmentName, raw: x, status: `${x.state} · ${x.status}`, state: x.status === 'INVALID' ? 'bad' as State : x.state === 'DISABLED' ? 'done' as State : pick(x.status, ['valid'], ['creating', 'updating', 'deleting'], [], []), info: [x.type, x.computeResources?.type].filter(Boolean).join(' · ') })),
  },
  {
    service: 'sesv2', kind: 'ses identity', op: 'ListEmailIdentities',
    rows: (r) => (r.EmailIdentities ?? []).map((x: any) => ({ ...base, id: x.IdentityName, name: x.IdentityName, raw: x, status: x.VerificationStatus ?? '', state: x.VerificationStatus === 'SUCCESS' ? 'ok' as State : x.VerificationStatus === 'FAILED' ? 'bad' as State : 'pending' as State, info: x.IdentityType ?? '' })),
  },
  {
    service: 'backup', kind: 'backup plan', op: 'ListBackupPlans',
    rows: (r) => (r.BackupPlansList ?? []).map((x: any) => ({ ...base, id: x.BackupPlanArn, name: x.BackupPlanName, raw: x, created: x.CreationDate ?? '', state: 'ok' as State, info: x.LastExecutionDate ? `last ${String(x.LastExecutionDate).slice(0, 10)}` : '' })),
  },
  {
    service: 'wafv2', kind: 'web acl', op: 'ListWebACLs', params: { Scope: 'REGIONAL' },
    rows: (r) => (r.WebACLs ?? []).map((x: any) => ({ ...base, id: x.ARN, name: x.Name, raw: x, state: 'ok' as State })),
  },
  {
    service: 'appsync', kind: 'graphql api', op: 'ListGraphqlApis',
    rows: (r) => (r.graphqlApis ?? []).map((x: any) => ({ ...base, id: x.arn, name: x.name, raw: x, state: 'ok' as State, info: x.authenticationType ?? '' })),
  },
  {
    service: 'mq', kind: 'mq broker', op: 'ListBrokers',
    rows: (r) => (r.BrokerSummaries ?? []).map((x: any) => ({ ...base, id: x.BrokerArn, name: x.BrokerName, raw: x, created: x.Created ?? '', status: x.BrokerState, state: pick(x.BrokerState, ['running'], ['creation_in_progress', 'reboot_in_progress', 'deletion_in_progress'], [], ['creation_failed']), info: [x.EngineType, x.HostInstanceType].filter(Boolean).join(' · ') })),
  },
  {
    service: 'sagemaker', kind: 'sagemaker endpoint', op: 'ListEndpoints',
    rows: (r) => (r.Endpoints ?? []).map((x: any) => ({ ...base, id: x.EndpointArn, name: x.EndpointName, raw: x, created: x.CreationTime ?? '', status: x.EndpointStatus, state: pick(x.EndpointStatus, ['inservice'], ['creating', 'updating', 'systemupdating', 'rollingback', 'deleting'], ['outofservice'], ['failed']) })),
  },
  {
    service: 'sagemaker', kind: 'sagemaker notebook', op: 'ListNotebookInstances',
    rows: (r) => (r.NotebookInstances ?? []).map((x: any) => ({ ...base, id: x.NotebookInstanceArn, name: x.NotebookInstanceName, raw: x, created: x.CreationTime ?? '', status: x.NotebookInstanceStatus, state: pick(x.NotebookInstanceStatus, ['inservice'], ['pending', 'stopping', 'updating', 'deleting'], ['stopped'], ['failed']), info: x.InstanceType ?? '' })),
  },
  // Every tagged resource of every service (catch-all: what the list above does not know)
  {
    service: 'resourcegroupstaggingapi', kind: '*', op: 'GetResources',
    rows: (r) => (r.ResourceTagMappingList ?? []).map((x: any) => ({ ...base, id: x.ResourceARN, name: tag(x.Tags) || tail(x.ResourceARN), raw: x, state: 'ok' as State, info: (x.Tags ?? []).filter((t: any) => t.Key !== 'Name').slice(0, 3).map((t: any) => `${t.Key}=${t.Value}`).join(' · ') })),
  },
  // Global services: listed once, from us-east-1
  {
    service: 's3', kind: 's3 bucket', op: 'ListBuckets', global: true,
    rows: (r) => (r.Buckets ?? []).map((b: any) => ({ ...base, id: b.Name, name: b.Name, raw: b, created: b.CreationDate ?? '', state: 'ok' as State, info: b.BucketRegion ?? '' })),
  },
  {
    service: 'cloudfront', kind: 'cloudfront distribution', op: 'ListDistributions', global: true,
    rows: (r) => (r.DistributionList?.Items ?? []).map((d: any) => ({
      ...base, id: d.Id, name: (d.Aliases?.Items ?? [])[0] ?? d.DomainName, raw: d, status: d.Status,
      state: !d.Enabled ? 'done' : d.Status === 'Deployed' ? 'ok' : 'pending', info: [d.DomainName, d.PriceClass].filter(Boolean).join(' · '),
    })),
  },
  {
    service: 'route53', kind: 'hosted zone', op: 'ListHostedZones', global: true,
    rows: (r) => (r.HostedZones ?? []).map((z: any) => ({ ...base, id: z.Id, name: z.Name, raw: z, state: 'ok' as State, info: `${z.ResourceRecordSetCount ?? '?'} records${z.Config?.PrivateZone ? ' · private' : ''}` })),
  },
  {
    service: 'iam', kind: 'iam user', op: 'ListUsers', global: true,
    rows: (r) => (r.Users ?? []).map((u: any) => ({ ...base, id: u.Arn, name: u.UserName, raw: u, created: u.CreateDate ?? '', state: 'ok' as State, info: u.PasswordLastUsed ? `console ${String(u.PasswordLastUsed).slice(0, 10)}` : '' })),
  },
  {
    service: 'iam', kind: 'iam role', op: 'ListRoles', global: true,
    rows: (r) => (r.Roles ?? []).map((x: any) => ({ ...base, id: x.Arn, name: x.RoleName, raw: x, created: x.CreateDate ?? '', state: 'ok' as State, info: [x.Path !== '/' ? x.Path : '', x.Description].filter(Boolean).join(' · ') })),
  },
  {
    service: 'iam', kind: 'instance profile', op: 'ListInstanceProfiles', global: true,
    rows: (r) => (r.InstanceProfiles ?? []).map((x: any) => ({ ...base, id: x.Arn, name: x.InstanceProfileName, raw: x, created: x.CreateDate ?? '', state: (x.Roles ?? []).length ? 'ok' as State : 'warn' as State, info: (x.Roles ?? []).map((ro: any) => ro.RoleName).join(', ') })),
  },
  {
    service: 'iam', kind: 'iam group', op: 'ListGroups', global: true,
    rows: (r) => (r.Groups ?? []).map((x: any) => ({ ...base, id: x.Arn, name: x.GroupName, raw: x, created: x.CreateDate ?? '', state: 'ok' as State })),
  },
  {
    service: 'iam', kind: 'iam policy', op: 'ListPolicies', params: { Scope: 'Local' }, global: true,
    rows: (r) => (r.Policies ?? []).map((x: any) => ({ ...base, id: x.Arn, name: x.PolicyName, raw: x, created: x.CreateDate ?? '', state: x.AttachmentCount ? 'ok' as State : 'warn' as State, status: x.AttachmentCount ? '' : 'unattached', info: `${x.AttachmentCount} attachments · v${String(x.DefaultVersionId ?? '').replace('v', '')}` })),
  },
  {
    service: 'iam', kind: 'oidc provider', op: 'ListOpenIDConnectProviders', global: true,
    rows: (r) => (r.OpenIDConnectProviderList ?? []).map((x: any) => ({ ...base, id: x.Arn, name: String(x.Arn).split(':oidc-provider/').pop()!, raw: x, state: 'ok' as State })),
  },
  {
    service: 'iam', kind: 'saml provider', op: 'ListSAMLProviders', global: true,
    rows: (r) => (r.SAMLProviderList ?? []).map((x: any) => ({ ...base, id: x.Arn, name: String(x.Arn).split(':saml-provider/').pop()!, raw: x, created: x.CreateDate ?? '',
      state: x.ValidUntil && new Date(x.ValidUntil).getTime() < Date.now() ? 'warn' as State : 'ok' as State, info: x.ValidUntil ? `valid until ${String(x.ValidUntil).slice(0, 10)}` : '' })),
  },
  {
    service: 'route53', kind: 'health check', op: 'ListHealthChecks', global: true,
    rows: (r) => (r.HealthChecks ?? []).map((x: any) => ({ ...base, id: x.Id, name: x.HealthCheckConfig?.FullyQualifiedDomainName ?? x.HealthCheckConfig?.IPAddress ?? x.Id, raw: x, state: 'ok' as State, info: [x.HealthCheckConfig?.Type, x.HealthCheckConfig?.ResourcePath].filter(Boolean).join(' · ') })),
  },
  {
    service: 'wafv2', kind: 'web acl (cloudfront)', op: 'ListWebACLs', params: { Scope: 'CLOUDFRONT' }, global: true,
    rows: (r) => (r.WebACLs ?? []).map((x: any) => ({ ...base, id: x.ARN, name: x.Name, raw: x, state: 'ok' as State })),
  },
];

/** Region for a source: global ones are asked once, in us-east-1 */
const regionsFor = (s: Source, regions: string[]) => (s.global ? ['us-east-1'] : regions);
const chunks = <T>(a: T[], n: number) => Array.from({ length: Math.ceil(a.length / n) }, (_, i) => a.slice(i * n, i * n + n));

/** service:type of an ARN (arn:aws:ssm:eu-west-3:123:document/x → ssm document) */
export function arnKind(arn: string): string {
  const p = arn.split(':');
  if (p.length < 6) return 'resource';
  const res = p.slice(5).join(':').replace(/^\//, '');
  const type = /[/:]/.test(res) ? res.split(/[/:]/)[0] : '';
  return `${p[2]}${type ? ' ' + type : ''}`;
}

/** Runs the whole inventory with a few calls in flight at once; failures are collected, not fatal.
 *  Sources first (one List / Describe per type and region), then what hangs off a parent (ECS services and tasks,
 *  listeners, target health, EFS mount targets, EKS node groups), then every other tagged resource of the account. */
/** the calls an inventory of these regions makes, before ECS and the follow-ups (for the cost estimate) */
export const inventoryPlan = (regions: string[]) =>
  SOURCES.filter((s) => s.kind !== 'ecs cluster' && s.kind !== '*').flatMap((s) => regionsFor(s, regions).map(() => ({ service: s.service, op: s.op })))
    .concat(regions.flatMap(() => [{ service: 'ecs', op: 'ListClusters' }, { service: 'resourcegroupstaggingapi', op: 'GetResources' }]));

export async function inventory(b: Bridge, regions: string[], onProgress?: (done: number, total: number) => void, signal?: AbortSignal,
  acct: { key: string; id: string; prefix: boolean } = { key: '', id: '', prefix: false }): Promise<Inventory> {
  // every call of this inventory goes to one account (several inventories run at once in "all accounts")
  const call = (b: Bridge, service: string, op: string, region: string, params: Record<string, unknown> = {}, maxItems?: number, signal?: AbortSignal) =>
    post<CallResult>(b, '/call', { service, op, region, params, maxItems, account: acct.key || undefined }, signal);
  const jobs = SOURCES.filter((s) => s.kind !== 'ecs cluster' && s.kind !== '*').flatMap((s) => regionsFor(s, regions).map((region) => ({ s, region })));
  const res: Res[] = [];
  const errors: Inventory['errors'] = [];
  let done = 0, total = jobs.length + regions.length * 2;
  const tick = () => onProgress?.(++done, total);
  const fail = (src: string, region: string, e: unknown) => {
    if (signal?.aborted) throw e;
    const err = e as AwsError;
    errors.push({ src, region, code: err.code || String(err.status ?? ''), message: err.message });
  };
  const add = (kind: string, service: string, op: string, region: string, rows: Omit<Res, 'key' | 'service' | 'kind' | 'region' | 'src'>[]) => {
    for (const x of rows) res.push({ ...x, tags: x.tags ?? tagsOf(x.raw), service, kind, region, key: `${acct.prefix ? acct.key + '|' : ''}${kind}|${region}|${x.id}`, src: { service, op }, acct: acct.key, account: acct.id });
  };
  const run = async ({ s, region }: (typeof jobs)[number]) => {
    try {
      const r = await call(b, s.service, s.op, region, s.params ?? {}, undefined, signal);
      add(s.kind, s.service, s.op, s.global ? 'global' : region, s.rows(r.result, region));
    } catch (e) {
      fail(`${s.service}:${s.op}`, region, e);
    } finally {
      tick();
    }
  };
  await pool(jobs, 10, run);
  const of = (kind: string, region?: string) => res.filter((x) => x.kind === kind && (!region || x.region === region));
  const c = (service: string, op: string, region: string, params: Record<string, unknown> = {}, max?: number) => call(b, service, op, region, params, max, signal).then((r) => r.result);

  // ECS: clusters, then their services, tasks and container instances
  await pool(regions, 6, async (region) => {
    try {
      const arns: string[] = (await c('ecs', 'ListClusters', region)).clusterArns ?? [];
      if (!arns.length) return;
      const src = SOURCES.find((s) => s.kind === 'ecs cluster')!;
      add('ecs cluster', 'ecs', 'DescribeClusters', region, src.rows(await c('ecs', 'DescribeClusters', region, { clusters: arns.slice(0, 100), include: ['STATISTICS'] }), region));
      await pool(arns.slice(0, 100), 4, async (cluster) => {
        try {
          const svcs: string[] = (await c('ecs', 'ListServices', region, { cluster }, 500)).serviceArns ?? [];
          for (const ch of chunks(svcs, 10)) {
            add('ecs service', 'ecs', 'DescribeServices', region, ((await c('ecs', 'DescribeServices', region, { cluster, services: ch })).services ?? []).map((x: any) => ({
              ...base, id: x.serviceArn, name: x.serviceName, raw: x, created: x.createdAt ?? '', status: `${x.runningCount}/${x.desiredCount}${(x.deployments ?? []).length > 1 ? ' · deploying' : ''}`,
              state: x.status !== 'ACTIVE' ? 'done' as State : (x.deployments ?? []).some((d: any) => d.rolloutState === 'FAILED') ? 'bad' as State : (x.deployments ?? []).length > 1 ? 'pending' as State : x.runningCount < x.desiredCount ? 'warn' as State : 'ok' as State,
              info: [x.launchType ?? x.capacityProviderStrategy?.[0]?.capacityProvider, tail(x.taskDefinition ?? ''), tail(cluster)].filter(Boolean).join(' · '),
            })));
          }
        } catch (e) { fail('ecs:DescribeServices', region, e); }
        try {
          const tasks: string[] = (await c('ecs', 'ListTasks', region, { cluster }, 1000)).taskArns ?? [];
          for (const ch of chunks(tasks, 100)) {
            add('ecs task', 'ecs', 'DescribeTasks', region, ((await c('ecs', 'DescribeTasks', region, { cluster, tasks: ch })).tasks ?? []).map((x: any) => {
              const ip = (x.attachments ?? []).flatMap((a: any) => a.details ?? []).find((d: any) => d.name === 'privateIPv4Address')?.value;
              return {
                ...base, id: x.taskArn, name: `${x.group ?? 'task'} · ${tail(x.taskArn).slice(0, 8)}`, raw: x, created: x.createdAt ?? '', status: `${x.lastStatus}${x.healthStatus && x.healthStatus !== 'UNKNOWN' ? ' · ' + x.healthStatus : ''}`,
                state: x.healthStatus === 'UNHEALTHY' ? 'bad' as State : pick(x.lastStatus, ['running'], ['provisioning', 'pending', 'activating', 'deactivating', 'stopping', 'deprovisioning'], ['stopped'], []),
                info: [tail(x.taskDefinitionArn ?? ''), x.launchType, ip, x.cpu && `${x.cpu} cpu`, x.memory && `${x.memory} MB`].filter(Boolean).join(' · '),
              };
            }));
          }
        } catch (e) { fail('ecs:DescribeTasks', region, e); }
        try {
          const cis: string[] = (await c('ecs', 'ListContainerInstances', region, { cluster }, 500)).containerInstanceArns ?? [];
          for (const ch of chunks(cis, 100)) {
            add('ecs container instance', 'ecs', 'DescribeContainerInstances', region, ((await c('ecs', 'DescribeContainerInstances', region, { cluster, containerInstances: ch })).containerInstances ?? []).map((x: any) => ({
              ...base, id: x.containerInstanceArn, name: x.ec2InstanceId || tail(x.containerInstanceArn), raw: x, status: x.status, created: x.registeredAt ?? '',
              state: !x.agentConnected ? 'bad' as State : pick(x.status, ['active'], ['draining', 'registering', 'deregistering'], ['inactive'], []),
              info: `${x.runningTasksCount} tasks · ${tail(cluster)}`,
            })));
          }
        } catch (e) { fail('ecs:DescribeContainerInstances', region, e); }
      });
    } catch (e) {
      fail('ecs:ListClusters', region, e);
    } finally {
      tick();
    }
  });

  // Load balancers: listeners; target groups: health of their targets (the "traffic" of the 3D view)
  const hubs: Hub[] = [];
  await pool(of('load balancer'), 6, async (lb) => {
    try {
      add('listener', 'elbv2', 'DescribeListeners', lb.region, ((await c('elbv2', 'DescribeListeners', lb.region, { LoadBalancerArn: lb.id })).Listeners ?? []).map((x: any) => ({
        ...base, id: x.ListenerArn, name: `${lb.name}:${x.Port}`, raw: x, vpc: lb.vpc, state: 'ok' as State,
        info: [x.Protocol, (x.DefaultActions ?? []).map((a: any) => a.Type).join(','), (x.Certificates ?? []).length ? 'TLS' : ''].filter(Boolean).join(' · '),
      })));
    } catch (e) { fail('elbv2:DescribeListeners', lb.region, e); }
  });
  await pool(of('target group').slice(0, 300), 6, async (tg) => {
    try {
      const h: any[] = (await c('elbv2', 'DescribeTargetHealth', tg.region, { TargetGroupArn: tg.id })).TargetHealthDescriptions ?? [];
      tg.raw = { ...tg.raw, Targets: h };
      const bad = h.filter((t) => !['healthy', 'unused', 'draining'].includes(t.TargetHealth?.State)).length;
      tg.status = `${h.length - bad}/${h.length} healthy`;
      if (bad) tg.state = 'bad';
      else if (!h.length && tg.state === 'ok') { tg.state = 'warn'; tg.status = 'no target'; }
      if ((tg.raw.LoadBalancerArns ?? []).length) {
        hubs.push({ id: tg.id, name: tg.name, region: tg.region, kind: 'target group', raw: tg.raw,
          targets: h.map((t) => ({ id: t.Target?.Id ?? '', ready: t.TargetHealth?.State === 'healthy', state: t.TargetHealth?.State ?? '' })) });
      }
    } catch { /* one target group */ }
  });
  // EFS mount targets (one ENI per subnet)
  await pool(of('efs file system'), 6, async (fs) => {
    try {
      add('efs mount target', 'efs', 'DescribeMountTargets', fs.region, ((await c('efs', 'DescribeMountTargets', fs.region, { FileSystemId: fs.raw.FileSystemId })).MountTargets ?? []).map((x: any) => ({
        ...base, id: x.MountTargetId, name: `${fs.name} · ${x.AvailabilityZoneName ?? x.SubnetId}`, raw: x, vpc: x.VpcId ?? '', status: x.LifeCycleState,
        state: pick(x.LifeCycleState, ['available'], ['creating', 'updating', 'deleting'], ['deleted'], ['error']), info: [x.IpAddress, x.SubnetId].filter(Boolean).join(' · '),
      })));
    } catch (e) { fail('efs:DescribeMountTargets', fs.region, e); }
  });
  // EKS: the cluster itself (VPC, version, state) and its node groups
  await pool(of('eks cluster'), 4, async (k) => {
    try {
      const x = (await c('eks', 'DescribeCluster', k.region, { name: k.name })).cluster;
      Object.assign(k, { raw: x, vpc: x.resourcesVpcConfig?.vpcId ?? '', status: x.status, created: x.createdAt ?? '', state: pick(x.status, ['active'], ['creating', 'updating', 'deleting'], [], ['failed']), info: [`v${x.version}`, x.platformVersion].join(' · ') });
      for (const n of (await c('eks', 'ListNodegroups', k.region, { clusterName: k.name })).nodegroups ?? []) {
        const g = (await c('eks', 'DescribeNodegroup', k.region, { clusterName: k.name, nodegroupName: n })).nodegroup;
        add('eks nodegroup', 'eks', 'DescribeNodegroup', k.region, [{
          ...base, id: g.nodegroupArn, name: `${k.name}/${n}`, raw: g, vpc: k.vpc, created: g.createdAt ?? '', status: `${g.status} · ${g.scalingConfig?.desiredSize}`,
          state: (g.health?.issues ?? []).length ? 'bad' : pick(g.status, ['active'], ['creating', 'updating', 'deleting'], [], ['create_failed', 'delete_failed', 'degraded']),
          info: [(g.instanceTypes ?? []).join(','), `min ${g.scalingConfig?.minSize} · max ${g.scalingConfig?.maxSize}`, g.capacityType].filter(Boolean).join(' · '),
        }]);
      }
    } catch (e) { fail('eks:DescribeCluster', k.region, e); }
  });

  // Every other tagged resource (Resource Groups Tagging API): what no source above lists
  const known = new Map<string, Res[]>();
  const know = (k: string, x: Res) => { if (k) (known.get(k) ?? known.set(k, []).get(k)!).push(x); };
  for (const x of res) { know(x.id, x); know(tail(x.id), x); if (x.raw?.arn) know(x.raw.arn, x); }
  // its tags also complete those of the resources already listed (many listings give none)
  const enrich = (x: { id: string; raw: any }) => {
    const t = tagsOf(x.raw);
    if (!t) return;
    for (const r of known.get(x.id) ?? known.get(tail(x.id)) ?? []) r.tags = { ...t, ...r.tags };
  };
  const catchAll = SOURCES.find((s) => s.kind === '*')!;
  await pool(regions.includes('us-east-1') ? regions : [...regions, 'us-east-1'], 6, async (region) => {
    try {
      const all = catchAll.rows(await c('resourcegroupstaggingapi', 'GetResources', region, {}, 5000), region);
      for (const x of all) enrich(x);
      const rows = all
        .filter((x) => !known.has(x.id) && !known.has(tail(x.id)) && (region === 'us-east-1' ? regions.includes('us-east-1') || x.id.split(':')[3] === '' : true));
      for (const x of rows) add(arnKind(x.id), x.id.split(':')[2] ?? '', 'GetResources', x.id.split(':')[3] ? region : 'global', [x]);
    } catch (e) {
      fail('tagging:GetResources', region, e);
    } finally {
      tick();
    }
  });
  done = total;
  onProgress?.(done, total);
  res.sort((a, b) => a.kind.localeCompare(b.kind) || a.region.localeCompare(b.region) || a.name.localeCompare(b.name));
  return { at: Date.now(), res, hubs, errors };
}

async function pool<T>(items: T[], n: number, fn: (x: T) => Promise<void>) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => { while (i < items.length) await fn(items[i++]); }));
}

/** AWS console page of a resource, when there is a simple one */
export function consoleUrl(r: Res): string {
  const reg = r.region === 'global' ? 'us-east-1' : r.region;
  const c = `https://${reg}.console.aws.amazon.com`;
  const e = encodeURIComponent;
  switch (r.kind) {
    case 'ec2 instance': return `${c}/ec2/home?region=${reg}#InstanceDetails:instanceId=${r.id}`;
    case 'ebs volume': return `${c}/ec2/home?region=${reg}#VolumeDetails:volumeId=${r.id}`;
    case 'vpc': return `${c}/vpcconsole/home?region=${reg}#VpcDetails:VpcId=${r.id}`;
    case 'nat gateway': return `${c}/vpcconsole/home?region=${reg}#NatGatewayDetails:natGatewayId=${r.id}`;
    case 'load balancer': return `${c}/ec2/home?region=${reg}#LoadBalancer:loadBalancerArn=${e(r.id)}`;
    case 'auto scaling group': return `${c}/ec2/home?region=${reg}#AutoScalingGroupDetails:id=${e(r.name)}`;
    case 'lambda function': return `${c}/lambda/home?region=${reg}#/functions/${e(r.name)}`;
    case 'ecs cluster': return `${c}/ecs/v2/clusters/${e(r.name)}?region=${reg}`;
    case 'eks cluster': return `${c}/eks/home?region=${reg}#/clusters/${e(r.name)}`;
    case 'rds instance': return `${c}/rds/home?region=${reg}#database:id=${e(r.name)}`;
    case 'dynamodb table': return `${c}/dynamodbv2/home?region=${reg}#table?name=${e(r.name)}`;
    case 'sqs queue': return `${c}/sqs/v3/home?region=${reg}#/queues/${e(r.id)}`;
    case 'sns topic': return `${c}/sns/v3/home?region=${reg}#/topic/${r.id}`;
    case 'cloudformation stack': return `${c}/cloudformation/home?region=${reg}#/stacks/stackinfo?stackId=${e(r.id)}`;
    case 'cloudwatch alarm': return `${c}/cloudwatch/home?region=${reg}#alarmsV2:alarm/${e(r.name)}`;
    case 'secret': return `${c}/secretsmanager/secret?name=${e(r.name)}&region=${reg}`;
    case 'ecr repository': return `${c}/ecr/repositories/private/${r.raw?.registryId ?? ''}/${r.name}?region=${reg}`;
    case 'state machine': return `${c}/states/home?region=${reg}#/statemachines/view/${e(r.id)}`;
    case 's3 bucket': return `https://s3.console.aws.amazon.com/s3/buckets/${e(r.name)}`;
    case 'cloudfront distribution': return `https://us-east-1.console.aws.amazon.com/cloudfront/v4/home#/distributions/${r.id}`;
    case 'hosted zone': return `https://us-east-1.console.aws.amazon.com/route53/v2/hostedzones#ListRecordSets/${r.id.split('/').pop()}`;
    case 'iam user': return `https://us-east-1.console.aws.amazon.com/iam/home#/users/details/${e(r.name)}`;
    default: return '';
  }
}

/** The first list of objects in an API answer (what a table can show), with its path */
export function firstList(v: any, path = ''): { path: string; rows: any[] } | null {
  if (Array.isArray(v)) {
    if (v.length && v.every((x) => x && typeof x === 'object' && !Array.isArray(x))) return { path, rows: v };
    if (v.length && v.every((x) => typeof x !== 'object')) return { path, rows: v.map((x) => ({ value: x })) };
    // Nested lists (Reservations[].Instances[]): flatten one level
    if (v.length && v.every((x) => x && typeof x === 'object')) {
      for (const k of Object.keys(v[0])) {
        if (Array.isArray(v[0][k]) && v[0][k].length && typeof v[0][k][0] === 'object') return { path: `${path}[].${k}`, rows: v.flatMap((x) => x[k] ?? []) };
      }
    }
    return null;
  }
  if (v && typeof v === 'object') {
    for (const [k, x] of Object.entries(v)) {
      const f = firstList(x, path ? `${path}.${k}` : k);
      if (f) return f;
    }
  }
  return null;
}

/** Scalar columns worth showing for a list of objects (first 12, most frequent first) */
export function columnsOf(rows: any[]): string[] {
  const n = new Map<string, number>();
  for (const r of rows.slice(0, 200)) for (const [k, v] of Object.entries(r)) if (v === null || typeof v !== 'object' || (k === 'Tags' && Array.isArray(v))) n.set(k, (n.get(k) ?? 0) + 1);
  return [...n].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k]) => k);
}

export const cellText = (v: any, k = '') => (k === 'Tags' && Array.isArray(v) ? tag(v) : v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v));

/** A skeleton of the parameters: required members, with an example value of their type */
export function skeleton(s: Shape | null, onlyRequired = true): unknown {
  if (!s) return {};
  if (s.type === 'structure') {
    const o: Record<string, unknown> = {};
    for (const k of onlyRequired ? s.required ?? [] : Object.keys(s.members ?? {})) o[k] = skeleton(s.members?.[k] ?? null, true);
    return o;
  }
  if (s.type === 'list') return [skeleton(s.member ?? null, true)];
  if (s.enum?.length) return s.enum[0];
  return s.type === 'integer' || s.type === 'long' ? 0 : s.type === 'boolean' ? false : '';
}
