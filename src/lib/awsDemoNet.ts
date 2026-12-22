// /aws demo, the network around the "prod" VPC of awsDemo.ts: three more VPCs behind a transit gateway, and an
// inspection VPC (AWS Network Firewall, NAT gateways) that everything between them and to the internet goes through.
// Planted problem: the inspection attachment is not in appliance mode, so a conversation between two availability
// zones goes out by one firewall endpoint and comes back by the other, which drops it: its CloudWatch metrics show the
// drops, until the attachment is repaired.

type J = any;
const tags = (o: Record<string, string>) => Object.entries(o).map(([Key, Value]) => ({ Key, Value }));
const AZS = ['eu-west-3a', 'eu-west-3b'];
const LET = ['a', 'b'];

export const TGW = 'tgw-0acde1000000000a1';
const at = (n: number) => `tgw-attach-0acde20000000000${n}`;
const tr = (n: number) => `tgw-rtb-0acde30000000000${n}`;
const EP = ['vpce-0acde400000000fa1', 'vpce-0acde400000000fb2'];
const NATS = ['nat-0acde500000000ba1', 'nat-0acde500000000bb2'];
const IGW = 'igw-0acde600000000c01';

interface Spoke { n: number; name: string; env: string; id: string; net: string; prv: string[] }
const SPOKES: Spoke[] = [
  { n: 2, name: 'staging', env: 'staging', id: 'vpc-0acde700000000002', net: '10.30', prv: ['10.30.10.0/24', '10.30.11.0/24'] },
  { n: 3, name: 'dev', env: 'dev', id: 'vpc-0acde700000000003', net: '10.40', prv: ['10.40.10.0/24', '10.40.11.0/24'] },
  { n: 4, name: 'shared-services', env: 'shared', id: 'vpc-0acde700000000004', net: '10.50', prv: ['10.50.10.0/24', '10.50.11.0/24'] },
];
const INSP = 'vpc-0acde700000000009';
const sid = (vpc: number, tier: number, k: number) => `subnet-0acde8${vpc}${tier}${k}00000000`;
const rid = (vpc: number, tier: number, k = 0) => `rtb-0acde9${vpc}${tier}${k}00000000`;
const loc = (cidr: string) => ({ DestinationCidrBlock: cidr, GatewayId: 'local', State: 'active', Origin: 'CreateRouteTable' });
const to = (DestinationCidrBlock: string, t: J) => ({ DestinationCidrBlock, ...t, State: 'active', Origin: 'CreateRoute' });

export function demoNet(account: string, prodVpc: string, prodNat: string) {
  const arn = (s: string) => `arn:aws:network-firewall:eu-west-3:${account}:${s}`;
  const FW = arn('firewall/inspection'), POLICY = arn('firewall-policy/strict-egress');
  const subnet = (SubnetId: string, VpcId: string, CidrBlock: string, k: number, Name: string, pub = false) => ({ SubnetId, VpcId, CidrBlock, AvailabilityZone: AZS[k], State: 'available', MapPublicIpOnLaunch: pub, AvailableIpAddressCount: CidrBlock.endsWith('/24') ? 243 : 10, OwnerId: account, Tags: tags({ Name }) });
  const table = (RouteTableId: string, VpcId: string, Name: string, subnets: string[], Routes: J[], main = false) => ({ RouteTableId, VpcId, Routes, Associations: [...(main ? [{ Main: true }] : []), ...subnets.map((SubnetId) => ({ SubnetId, Main: false }))], OwnerId: account, Tags: tags({ Name }) });
  const viaTgw = { TransitGatewayId: TGW };
  const pTgw = LET.map((_, k) => sid(1, 3, k));

  const vpcs = [...SPOKES.map((s) => ({ id: s.id, cidr: `${s.net}.0.0/16`, name: s.name, env: s.env })), { id: INSP, cidr: '10.90.0.0/24', name: 'inspection', env: 'network' }]
    .map((v) => ({ VpcId: v.id, CidrBlock: v.cidr, State: 'available', IsDefault: false, InstanceTenancy: 'default', OwnerId: account, Tags: tags({ Name: v.name, env: v.env }) }));
  const subnets = [
    ...LET.map((l, k) => subnet(pTgw[k], prodVpc, `10.0.250.${k * 16}/28`, k, `prod-tgw-${l}`)),
    ...SPOKES.flatMap((s) => LET.flatMap((l, k) => [subnet(sid(s.n, 1, k), s.id, s.prv[k], k, `${s.name}-private-${l}`), subnet(sid(s.n, 3, k), s.id, `${s.net}.250.${k * 16}/28`, k, `${s.name}-tgw-${l}`)])),
    ...LET.flatMap((l, k) => [subnet(sid(9, 1, k), INSP, `10.90.0.${k * 16}/28`, k, `inspection-tgw-${l}`), subnet(sid(9, 2, k), INSP, `10.90.0.${64 + k * 16}/28`, k, `inspection-firewall-${l}`), subnet(sid(9, 3, k), INSP, `10.90.0.${128 + k * 16}/28`, k, `inspection-public-${l}`, true)]),
  ];
  const tables = [
    ...SPOKES.flatMap((s) => [
      table(rid(s.n, 1), s.id, `${s.name}-private`, LET.map((_, k) => sid(s.n, 1, k)), [loc(`${s.net}.0.0/16`), to('0.0.0.0/0', viaTgw)]),
      table(rid(s.n, 3), s.id, `${s.name}-tgw`, LET.map((_, k) => sid(s.n, 3, k)), [loc(`${s.net}.0.0/16`)], true),
    ]),
    ...LET.flatMap((l, k) => [
      table(rid(9, 1, k), INSP, `inspection-tgw-${l}`, [sid(9, 1, k)], [loc('10.90.0.0/24'), to('0.0.0.0/0', { GatewayId: EP[k] })], k === 0),
      table(rid(9, 2, k), INSP, `inspection-firewall-${l}`, [sid(9, 2, k)], [loc('10.90.0.0/24'), to('10.0.0.0/8', viaTgw), to('0.0.0.0/0', { NatGatewayId: NATS[k] })]),
      table(rid(9, 3, k), INSP, `inspection-public-${l}`, [sid(9, 3, k)], [loc('10.90.0.0/24'), to('10.0.0.0/8', { GatewayId: EP[k] }), to('0.0.0.0/0', { GatewayId: IGW })]),
    ]),
  ];
  const atts = [
    { n: 1, name: 'prod', vpc: prodVpc, rtb: 1, subnets: pTgw },
    ...SPOKES.map((s) => ({ n: s.n, name: s.name, vpc: s.id, rtb: s.name === 'shared-services' ? 3 : 2, subnets: LET.map((_, k) => sid(s.n, 3, k)) })),
    { n: 9, name: 'inspection', vpc: INSP, rtb: 4, subnets: LET.map((_, k) => sid(9, 1, k)) },
  ];
  const tgwTables = [[1, 'tgw-rtb-prod'], [2, 'tgw-rtb-nonprod'], [3, 'tgw-rtb-shared'], [4, 'tgw-rtb-inspection']] as [number, string][];
  const r = (DestinationCidrBlock: string, n: number, Type = 'static') => ({ DestinationCidrBlock, Type, State: 'active', TransitGatewayAttachments: [{ TransitGatewayAttachmentId: at(n), ResourceType: 'vpc', ResourceId: atts.find((a) => a.n === n)!.vpc }] });
  const hole = (DestinationCidrBlock: string) => ({ DestinationCidrBlock, Type: 'static', State: 'blackhole' });
  const tgwRoutes: Record<string, J[]> = {
    [tr(1)]: [r('0.0.0.0/0', 9), hole('10.30.0.0/16'), hole('10.40.0.0/16')],
    [tr(2)]: [r('0.0.0.0/0', 9), hole('10.0.0.0/16')],
    [tr(3)]: [r('0.0.0.0/0', 9)],
    [tr(4)]: [r('10.0.0.0/16', 1, 'propagated'), r('10.30.0.0/16', 2, 'propagated'), r('10.40.0.0/16', 3, 'propagated'), r('10.50.0.0/16', 4, 'propagated')],
  };
  /** changed by ModifyTransitGatewayVpcAttachment: the planted problem can be repaired */
  const appliance: Record<string, string> = {};

  // ── CloudWatch: figures per minute, the same for the same minute, that add up along the way ──
  const day = (t: number) => 1 + 0.45 * Math.sin((t / 3_600_000 / 24) * 2 * Math.PI) + 0.25 * Math.sin(t / 660_000);
  const noise = (t: number, k: number) => { const x = Math.sin(t / 60_000 * 12.9898 + k * 78.233) * 43758.5453; return 0.85 + 0.3 * (x - Math.floor(x)); };
  /** megabits per second sent and received by each VPC */
  const LOAD: Record<number, [number, number]> = { 1: [420, 180], 2: [36, 95], 3: [9, 48], 4: [230, 310] };
  const mbit = (n: number, way: 0 | 1, t: number) => LOAD[n][way] * day(t) * noise(t, n * 2 + way);
  const bytes = (m: number) => Math.round((m * 1e6 * 60) / 8);
  const SP = [1, 2, 3, 4];
  const all = (way: 0 | 1, t: number) => SP.reduce((x, n) => x + mbit(n, way, t), 0);
  const drops = (t: number) => (appliance[at(9)] === 'enable' ? 0 : Math.round(140 * day(t) * noise(t, 40)));
  const d = (o: Record<string, string>) => Object.entries(o).map(([Name, Value]) => ({ Name, Value }));
  const metrics: { Namespace: string; MetricName: string; Dimensions: { Name: string; Value: string }[]; v: (t: number) => number | null }[] = [
    ...[...SP, 9].flatMap((n) => {
      const M: [string, (t: number) => number][] = [
        ['BytesIn', (t) => bytes(n === 9 ? all(0, t) * 0.92 : mbit(n, 0, t))], ['BytesOut', (t) => bytes(n === 9 ? all(0, t) : mbit(n, 1, t))],
        ['PacketDropCountBlackhole', (t) => (n === 2 ? Math.round(34 * noise(t, 50)) : 0)], ['PacketDropCountNoRoute', () => 0],
      ];
      return M.flatMap(([MetricName, v]) => [
        { Namespace: 'AWS/TransitGateway', MetricName, Dimensions: d({ TransitGateway: TGW, TransitGatewayAttachment: at(n) }), v },
        ...AZS.map((z, k) => ({ Namespace: 'AWS/TransitGateway', MetricName, Dimensions: d({ TransitGatewayAttachment: at(n), AvailabilityZone: z }), v: (t: number) => Math.round(v(t) * (k ? 0.4 : 0.6)) })),
      ]);
    }),
    ...[...NATS, prodNat].flatMap((id, k) => ([['BytesOutToDestination', [22, 15, 64][k]], ['BytesInFromDestination', [140, 96, 310][k]], ['ErrorPortAllocation', 0]] as [string, number][])
      .map(([MetricName, m], j) => ({ Namespace: 'AWS/NATGateway', MetricName, Dimensions: d({ NatGatewayId: id }), v: (t: number) => bytes(m * day(t) * noise(t, 20 + k * 3 + j)) }))),
    ...AZS.flatMap((z, k) => ['Stateless', 'Stateful'].flatMap((Engine) => [
      { Namespace: 'AWS/NetworkFirewall', MetricName: 'ReceivedBytes', Dimensions: d({ FirewallName: 'inspection', AvailabilityZone: z, Engine }), v: (t: number) => bytes(all(0, t) * (k ? 0.4 : 0.6)) },
      ...(Engine === 'Stateful' ? [{ Namespace: 'AWS/NetworkFirewall', MetricName: 'DroppedPackets', Dimensions: d({ FirewallName: 'inspection', AvailabilityZone: z, Engine }), v: (t: number) => (k ? drops(t) || null : null) }] : []),
    ])),
  ];
  const same = (a: J[] = [], b: J[] = []) => a.length === b.length && a.every((x) => b.some((y) => y.Name === x.Name && y.Value === x.Value));

  return {
    vpcs, subnets, tables,
    /** what the private subnets of prod reach through the transit gateway */
    prodRoute: to('10.0.0.0/8', viaTgw),
    igws: [{ InternetGatewayId: IGW, OwnerId: account, Attachments: [{ VpcId: INSP, State: 'available' }], Tags: tags({ Name: 'inspection' }) }],
    nats: NATS.map((NatGatewayId, k) => ({ NatGatewayId, VpcId: INSP, SubnetId: sid(9, 3, k), State: 'available', ConnectivityType: 'public', CreateTime: '2025-11-03T09:12:00Z', NatGatewayAddresses: [{ PublicIp: ['203.0.113.21', '203.0.113.22'][k], PrivateIp: `10.90.0.${133 + k * 16}`, NetworkInterfaceId: `eni-0acdea00000000b${k}1`, AllocationId: `eipalloc-0acdeb0000000b${k}1` }], Tags: tags({ Name: `inspection-nat-${LET[k]}` }) })),
    handlers: (regional: (r: string) => boolean): Record<string, (p: J, region: string) => J> => ({
      'ec2:DescribeTransitGateways': (_p, g) => ({ TransitGateways: regional(g) ? [{ TransitGatewayId: TGW, TransitGatewayArn: `arn:aws:ec2:${g}:${account}:transit-gateway/${TGW}`, OwnerId: account, State: 'available', CreationTime: '2025-11-03T09:00:00Z', Options: { DefaultRouteTableAssociation: 'disable', DefaultRouteTablePropagation: 'disable', AmazonSideAsn: 64512 }, Tags: tags({ Name: 'core-tgw' }) }] : [] }),
      'ec2:DescribeTransitGatewayAttachments': (_p, g) => ({ TransitGatewayAttachments: regional(g) ? atts.map((a) => ({ TransitGatewayAttachmentId: at(a.n), TransitGatewayId: TGW, TransitGatewayOwnerId: account, ResourceOwnerId: account, ResourceType: 'vpc', ResourceId: a.vpc, State: 'available', Association: { TransitGatewayRouteTableId: tr(a.rtb), State: 'associated' }, Tags: tags({ Name: a.name }) })) : [] }),
      'ec2:DescribeTransitGatewayVpcAttachments': (_p, g) => ({ TransitGatewayVpcAttachments: regional(g) ? atts.map((a) => ({ TransitGatewayAttachmentId: at(a.n), TransitGatewayId: TGW, VpcId: a.vpc, VpcOwnerId: account, State: 'available', SubnetIds: a.subnets, Options: { DnsSupport: 'enable', Ipv6Support: 'disable', ApplianceModeSupport: appliance[at(a.n)] ?? 'disable' }, Tags: tags({ Name: a.name }) })) : [] }),
      'ec2:ModifyTransitGatewayVpcAttachment': (p) => { const m = p.Options?.ApplianceModeSupport; if (m) appliance[p.TransitGatewayAttachmentId] = m; return { TransitGatewayVpcAttachment: { TransitGatewayAttachmentId: p.TransitGatewayAttachmentId, State: 'modifying' } }; },
      'ec2:DescribeTransitGatewayRouteTables': (_p, g) => ({ TransitGatewayRouteTables: regional(g) ? tgwTables.map(([n, Name]) => ({ TransitGatewayRouteTableId: tr(n), TransitGatewayId: TGW, State: 'available', DefaultAssociationRouteTable: false, DefaultPropagationRouteTable: false, CreationTime: '2025-11-03T09:05:00Z', Tags: tags({ Name }) })) : [] }),
      'ec2:SearchTransitGatewayRoutes': (p) => ({ Routes: tgwRoutes[p.TransitGatewayRouteTableId] ?? [], AdditionalRoutesAvailable: false }),
      'cloudwatch:ListMetrics': (p, g) => ({ Metrics: regional(g) ? metrics.filter((m) => (!p.Namespace || m.Namespace === p.Namespace) && (!p.MetricName || m.MetricName === p.MetricName)).map(({ v: _v, ...m }) => m) : [] }),
      'cloudwatch:GetMetricData': (p, g) => {
        const from = Math.ceil(new Date(p.StartTime).getTime() / 60_000) * 60_000, to = Math.min(new Date(p.EndTime).getTime(), Date.now() - 90_000);
        return { MetricDataResults: (p.MetricDataQueries ?? []).map((q: J) => {
          const w = q.MetricStat?.Metric, step = Math.max(60, Number(q.MetricStat?.Period) || 60) * 1000, Timestamps: string[] = [], Values: number[] = [];
          const m = regional(g) && w && metrics.find((x) => x.Namespace === w.Namespace && x.MetricName === w.MetricName && same(w.Dimensions, x.Dimensions));
          if (m) for (let t = to - (to % step); t >= from && Timestamps.length < 1500; t -= step) { const v = t < to ? m.v(t) : null; if (v !== null) { Timestamps.push(new Date(t).toISOString()); Values.push(v * (step / 60_000)); } }
          return { Id: q.Id, Label: w?.MetricName ?? q.Id, Timestamps, Values, StatusCode: 'Complete' };
        }) };
      },
      'network-firewall:ListFirewalls': (_p, g) => ({ Firewalls: regional(g) ? [{ FirewallName: 'inspection', FirewallArn: FW }] : [] }),
      'network-firewall:DescribeFirewall': () => ({
        Firewall: { FirewallName: 'inspection', FirewallArn: FW, FirewallPolicyArn: POLICY, VpcId: INSP, SubnetMappings: LET.map((_, k) => ({ SubnetId: sid(9, 2, k) })), DeleteProtection: true },
        FirewallStatus: { Status: 'READY', ConfigurationSyncStateSummary: 'IN_SYNC', SyncStates: Object.fromEntries(AZS.map((z, k) => [z, { Attachment: { SubnetId: sid(9, 2, k), EndpointId: EP[k], Status: 'READY' } }])) },
      }),
      'network-firewall:DescribeFirewallPolicy': () => ({
        FirewallPolicyResponse: { FirewallPolicyName: 'strict-egress', FirewallPolicyArn: POLICY, FirewallPolicyStatus: 'ACTIVE' },
        FirewallPolicy: { StatelessDefaultActions: ['aws:forward_to_sfe'], StatelessFragmentDefaultActions: ['aws:forward_to_sfe'], StatefulEngineOptions: { RuleOrder: 'STRICT_ORDER' }, StatefulDefaultActions: ['aws:drop_established', 'aws:alert_established'], StatefulRuleGroupReferences: [{ ResourceArn: arn('stateful-rulegroup/allowed-domains'), Priority: 10 }] },
      }),
    }),
  };
}
