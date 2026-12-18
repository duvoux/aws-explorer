// /aws context menu (right click on a resource anywhere: table, sphere, graph, relations, 3D). Besides the hand-written
// actions, it lists every operation of the AWS API that takes this resource: an operation applies when one of its
// required parameters can be filled with the resource's own id, name or ARN (InstanceIds ← InstanceId, cluster ←
// clusterArn, Bucket ← name…). Changes go through the confirmation dialog, reads open in the API view, prefilled.
// Several resources of one type selected: the operations taking a list of them (StopInstances, CreateTags…).

import { opDetail, services, escapeHtml as esc, skeleton, type Bridge, type OpInfo, type Res, type ServiceInfo, type Shape } from './aws';
import { actionsFor, confirmCall, regionOf, runAction, type Ctx } from './awsWrite';

type Lang = 'fr' | 'en' | 'es';
const L = {
  fr: {
    writes: (n: number) => `✎ toutes les modifications (${n})`, reads: (n: number) => `📖 toutes les lectures (${n})`, back: '← retour', search: 'chercher…',
    dels: (n: number) => `🗑 suppressions (${n})`, del: '🗑 supprimer', loading: 'catalogue des opérations…', none: 'aucune', denied: 'Supprimer, résilier, détacher, révoquer… : relancez le pont avec --delete.', delOn: 'Suppressions autorisées (--delete) : nom à retaper.',
    noWrite: 'Pont en lecture seule : relancez-le avec --write pour modifier.', ro: 'Compte en lecture seule (rôle assumé).', sel: (n: number, k: string) => `${n} × ${k}`,
    missing: 'à remplir :', exec: 'exécute sur les instances',
  },
  en: {
    writes: (n: number) => `✎ every change (${n})`, reads: (n: number) => `📖 every read (${n})`, back: '← back', search: 'search…',
    dels: (n: number) => `🗑 deletions (${n})`, del: '🗑 delete', loading: 'operation catalog…', none: 'none', denied: 'Delete, terminate, detach, revoke…: restart the bridge with --delete.', delOn: 'Deletions allowed (--delete): retype the name.',
    noWrite: 'Read-only bridge: restart it with --write to change things.', ro: 'Read-only account (assumed role).', sel: (n: number, k: string) => `${n} × ${k}`,
    missing: 'to fill:', exec: 'runs on instances',
  },
  es: {
    writes: (n: number) => `✎ todas las modificaciones (${n})`, reads: (n: number) => `📖 todas las lecturas (${n})`, back: '← volver', search: 'buscar…',
    dels: (n: number) => `🗑 eliminaciones (${n})`, del: '🗑 eliminar', loading: 'catálogo de operaciones…', none: 'ninguna', denied: 'Eliminar, terminar, desasociar, revocar…: reinicie el puente con --delete.', delOn: 'Eliminaciones permitidas (--delete): vuelva a escribir el nombre.',
    noWrite: 'Puente en solo lectura: reinícielo con --write para modificar.', ro: 'Cuenta en solo lectura (rol asumido).', sel: (n: number, k: string) => `${n} × ${k}`,
    missing: 'a rellenar:', exec: 'ejecuta en las instancias',
  },
};

// ── Operation catalog (shared with the API view) ──
let cat: Promise<ServiceInfo[]> | null = null;
let catDone: ServiceInfo[] | null = null;
export function catalogOf(b: Bridge): Promise<ServiceInfo[]> {
  cat ??= services(b).then((x) => (catDone = x), (e) => { cat = null; throw e; });
  return cat;
}
export function resetCatalog() { cat = null; catDone = null; }

/** Service names of ARNs (catch-all resources) → boto3 names */
const SVC: Record<string, string> = { elasticloadbalancing: 'elbv2', monitoring: 'cloudwatch', states: 'stepfunctions', email: 'ses', 'execute-api': 'apigateway', events: 'events', es: 'opensearch', elasticfilesystem: 'efs' };
/** Other services whose operations may take this kind of resource */
const EXTRA: Record<string, string[]> = {
  'ec2 instance': ['autoscaling', 'ssm', 'elbv2', 'cloudwatch'], 'ssm managed instance': ['ec2'], 'auto scaling group': ['ec2'],
  'load balancer': ['wafv2', 'shield'], 'lambda function': ['logs'], 'log group': [], 'ecs service': ['application-autoscaling'],
  'dynamodb table': ['application-autoscaling'], 'rds instance': [], 'iam role': [], 's3 bucket': [],
};
/** Parameter names whose value is not in the resource's own JSON under that name */
const ALIAS: Record<string, Record<string, (r: Res) => string | undefined>> = {
  's3 bucket': { Bucket: (r) => r.name },
  'sqs queue': { QueueUrl: (r) => r.raw?.QueueUrl ?? r.id },
  'sns topic': { TopicArn: (r) => r.id },
  'log group': { logGroupName: (r) => r.name, logGroupIdentifier: (r) => r.name },
  'dynamodb table': { TableName: (r) => r.name },
  'athena workgroup': { WorkGroup: (r) => r.name },
  'oidc provider': { OpenIDConnectProviderArn: (r) => r.id }, 'saml provider': { SAMLProviderArn: (r) => r.id },
  'identity pool': { IdentityPoolId: (r) => r.id }, 'identity center': { InstanceArn: (r) => r.id },
  'access analyzer': { analyzerName: (r) => r.name, analyzerArn: (r) => r.id },
  'ecs cluster': { cluster: (r) => r.id },
  'ecs service': { service: (r) => r.id, cluster: (r) => r.raw?.clusterArn },
  'ecs task': { task: (r) => r.id, cluster: (r) => r.raw?.clusterArn },
  'ecs container instance': { containerInstance: (r) => r.id, cluster: (r) => r.raw?.clusterArn },
  'iam role': { RoleName: (r) => r.name }, 'iam user': { UserName: (r) => r.name }, 'iam group': { GroupName: (r) => r.name },
  'cloudfront distribution': { Id: (r) => r.id }, 'hosted zone': { HostedZoneId: (r) => r.id.split('/').pop(), Id: (r) => r.id.split('/').pop() },
  'eks cluster': { name: (r) => r.name, clusterName: (r) => r.name },
  'eks nodegroup': { clusterName: (r) => r.raw?.clusterName, nodegroupName: (r) => r.raw?.nodegroupName },
  'kms key': { KeyId: (r) => r.raw?.KeyId ?? r.id }, secret: { SecretId: (r) => r.id },
  'cloudformation stack': { StackName: (r) => r.name }, 'ecr repository': { repositoryName: (r) => r.name },
  'state machine': { stateMachineArn: (r) => r.id }, 'cloudwatch alarm': { AlarmName: (r) => r.name, AlarmNames: (r) => r.name },
  'lambda function': { FunctionName: (r) => r.name }, 'ssm managed instance': { InstanceId: (r) => r.id, InstanceIds: (r) => r.id },
};
const ARN_KEYS = ['resourcearn', 'resourcearns', 'resourcearnlist', 'resource', 'resourcename'];
const ID_KEYS = ['resources', 'resourceid', 'resourceids', 'resourceidlist'];

export function arnOf(r: Res): string {
  if (r.id.startsWith('arn:')) return r.id;
  const raw = r.raw && typeof r.raw === 'object' ? r.raw : {};
  for (const k of ['Arn', 'ARN', 'arn']) if (typeof raw[k] === 'string' && raw[k].startsWith('arn:')) return raw[k];
  const words = r.kind.split(' ').filter((w) => w.length > 2);
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string' && v.startsWith('arn:') && /arn$/i.test(k) && words.some((w) => k.toLowerCase().includes(w))) return v;
  }
  return '';
}

/** The resource's own identifiers: a parameter filled with one of them makes the operation apply */
function own(r: Res): Set<string> {
  const s = new Set([r.id, r.name, arnOf(r), r.id.split(/[:/]/).pop() ?? ''].filter(Boolean));
  return s;
}

/** Value of parameter `m` for this resource (undefined: unknown) */
function valueFor(r: Res, m: string): string | undefined {
  const a = ALIAS[r.kind]?.[m];
  if (a) return a(r);
  const lm = m.toLowerCase();
  if (ARN_KEYS.includes(lm)) return arnOf(r) || undefined;
  if (ID_KEYS.includes(lm)) return r.id;
  if (lm === 'name') return r.name;
  if (lm === 'arn') return arnOf(r) || undefined;
  const raw = r.raw && typeof r.raw === 'object' ? r.raw : {};
  const keys = new Map(Object.keys(raw).map((k) => [k.toLowerCase(), k]));
  const bases = [lm];
  if (/s$/.test(lm)) bases.push(lm.replace(/(ids|arns|names|s)$/, (x) => x.slice(0, -1)));
  for (const b of bases) for (const suf of ['', 'name', 'arn', 'id', 'identifier', 'url']) {
    const k = keys.get(b + suf);
    if (k && (typeof raw[k] === 'string' || typeof raw[k] === 'number') && raw[k] !== '') return String(raw[k]);
  }
  return undefined;
}

export interface OpMatch { service: string; op: OpInfo; missing: string[]; list: boolean }

/** Every operation (of the resource's service and a few related ones) that takes this resource */
/** Parameters that name any resource (Name, Id, ResourceArn…): they make an operation apply only if its name speaks of
 *  this kind of resource (or of tags), so that CreateDocument(Name) or CreateFlowLogs(ResourceIds) stay off an instance */
const GENERIC = /^(name|id|arn|resource(s|id|ids|idlist|arn|arns|arnlist|name)?)$/i;
const SVC_WORDS = new Set(['ec2', 'ebs', 'rds', 'ecs', 'eks', 'iam', 's3', 'sqs', 'sns', 'kms', 'efs', 'ssm', 'ecr', 'elb', 'aws']);

export function opsFor(r: Res, catalog: ServiceInfo[]): OpMatch[] {
  const mine = own(r);
  const words = r.kind.split(' ').filter((w) => !SVC_WORDS.has(w) && w.length > 2);
  const about = (op: string) => {
    const o = op.toLowerCase();
    return (words.length > 0 && (words.some((w) => o.includes(w.replace(/s$/, ''))) || o.includes(words.join('')))) || /tag/.test(o);
  };
  const svc0 = SVC[r.service] ?? r.service;
  const names = [...new Set([svc0, ...(EXTRA[r.kind] ?? [])])];
  const out: OpMatch[] = [];
  for (const name of names) {
    const s = catalog.find((x) => x.name === name);
    if (!s) continue;
    for (const op of s.ops) {
      let hit = false, list = false;
      const missing: string[] = [];
      for (const m of op.required) {
        const v = valueFor(r, m);
        if (v === undefined) { missing.push(m); continue; }
        if (mine.has(v) && (!GENERIC.test(m) || about(op.name))) { hit = true; if (/s$|List$/.test(m)) list = true; }
      }
      const lo = op.name.toLowerCase();
      // CreateBucket(Bucket), CreateFunction(FunctionName)…: make another one, not act on this one
      if (hit && /^create/.test(lo) && (words.some((w) => lo.endsWith(w)) || lo.endsWith(words.join('')))) continue;
      // no required parameter, but named after the kind (AuthorizeSecurityGroupIngress: GroupId is optional)
      if (!hit && !op.required.length && words.length > 1 && lo.includes(words.join('')) && !/^(create|run|import|copy|describe|list|get)/.test(lo)) { out.push({ service: name, op, missing: [], list: false }); continue; }
      if (hit) out.push({ service: name, op, missing, list });
    }
  }
  return out;
}

/** The operation that deletes the resource itself (TerminateInstances, DeleteAutoScalingGroup, DeleteBucket…), if any */
export function deleteOf(r: Res, matches: OpMatch[], many = false): OpMatch | undefined {
  const words = r.kind.split(' ').filter((w) => !SVC_WORDS.has(w) && w.length > 2);
  if (!words.length) return undefined;
  const last = words[words.length - 1].replace(/s$/, '');
  const svc0 = SVC[r.service] ?? r.service;
  return matches
    .filter((m) => m.op.kind === 'delete' && !m.missing.length && (!many || m.list))
    .filter((m) => {
      const rest = m.op.name.match(/^(Delete|Terminate|Deregister)(.+)$/)?.[2]?.toLowerCase().replace(/s$/, '');
      return !!rest && (rest === words.join('') || rest.endsWith(last)) && !/tag|polic|permission|attribute|version|alias/.test(rest);
    })
    .sort((a, b) => Number(b.service === svc0) - Number(a.service === svc0) || a.op.name.length - b.op.name.length)[0];
}

/** Parameters of an operation for one or several resources of a kind: required members, and the optional ones that
 *  name the resource (or its ECS cluster) */
export function paramsFor(rs: Res[], input: Shape | null): Record<string, unknown> {
  const r = rs[0];
  const p = (skeleton(input) ?? {}) as Record<string, unknown>;
  const req = new Set(input?.required ?? []);
  const mine = own(r);
  for (const [m, shape] of Object.entries(input?.members ?? {})) {
    const v = valueFor(r, m);
    if (v === undefined) continue;
    if (!req.has(m) && !mine.has(v) && !/^cluster(name)?$/i.test(m)) continue;
    if (shape.type === 'list') {
      p[m] = mine.has(v) ? rs.map((x) => valueFor(x, m) ?? x.id) : [v];
    } else p[m] = v;
  }
  return p;
}

// ── The menu ──
export interface MenuItem { label: string; run: () => void; cls?: string; title?: string; href?: string }
export interface MenuHooks {
  /** opens a read operation in the API view, prefilled */
  openRead: (service: string, op: string, params: Record<string, unknown>, region: string) => void;
}

let box: HTMLDivElement | null = null;
export function closeMenu() { box?.remove(); box = null; }
document.addEventListener('pointerdown', (e) => { if (box && !box.contains(e.target as Node)) closeMenu(); }, true);
document.addEventListener('keydown', (e) => { if (box && e.key === 'Escape') { e.stopPropagation(); closeMenu(); } }, true);
window.addEventListener('blur', () => closeMenu());

const item = 'block w-full text-left px-2 py-0.5 rounded hover:bg-terminal-green/15 whitespace-nowrap overflow-hidden text-ellipsis';
const sep = '<div class="border-t border-terminal-green/20 my-1"></div>';

/** A plain menu (things that are not inventory resources: Identity Center groups and people, accounts…) */
export function simpleMenu(x: number, y: number, title: string, items: MenuItem[]) {
  closeMenu();
  const d = (box = document.createElement('div'));
  d.setAttribute('role', 'menu');
  d.className = 'fixed z-50 bg-terminal-bg border border-terminal-green/50 rounded shadow-lg p-1 font-mono text-xs text-terminal-white';
  d.style.width = '20rem';
  d.innerHTML = `<div class="px-2 py-1 text-terminal-cyan truncate border-b border-terminal-green/30 mb-1">${esc(title)}</div>` +
    items.map((m, i) => `<button type="button" role="menuitem" data-i="${i}" class="${item} ${m.cls ?? ''}" ${m.title ? `title="${esc(m.title)}"` : ''}>${esc(m.label)}</button>`).join('');
  (document.getElementById('aws') ?? document.body).appendChild(d);
  d.style.left = `${Math.max(4, Math.min(x, innerWidth - d.offsetWidth - 4))}px`;
  d.style.top = `${Math.max(4, Math.min(y, innerHeight - d.offsetHeight - 4))}px`;
  d.addEventListener('click', (e) => {
    const b = (e.target as HTMLElement).closest('[data-i]') as HTMLElement | null;
    if (!b) return;
    closeMenu();
    items[Number(b.dataset.i)].run();
  });
}

/** Opens the menu at (x, y) (client coordinates) for one resource, or several of the same kind */
export function openMenu(ctx: Ctx, hooks: MenuHooks, x: number, y: number, rs: Res[], top: MenuItem[], bottom: MenuItem[]) {
  closeMenu();
  const T = L[ctx.lang as Lang];
  const r = rs[0];
  const b = ctx.bridge();
  if (!r || !b) return;
  const d = (box = document.createElement('div'));
  d.setAttribute('role', 'menu');
  d.className = 'fixed z-50 bg-terminal-bg border border-terminal-green/50 rounded shadow-lg p-1 font-mono text-xs text-terminal-white';
  d.style.width = '23rem';
  document.getElementById('aws')!.appendChild(d);
  const place = () => {
    const w = d.offsetWidth, h = d.offsetHeight;
    d.style.left = `${Math.max(4, Math.min(x, innerWidth - w - 4))}px`;
    d.style.top = `${Math.max(4, Math.min(y, innerHeight - h - 4))}px`;
  };
  const many = rs.length > 1;
  const info = ctx.info();
  const curated = many ? [] : actionsFor(r);
  let matches: OpMatch[] | null = null;

  const main = () => {
    const writes = matches?.filter((m) => (m.op.kind === 'write' || m.op.kind === 'exec') && (!many || m.list)) ?? [];
    const dels = matches?.filter((m) => m.op.kind === 'delete' && (!many || m.list)) ?? [];
    const reads = matches?.filter((m) => m.op.kind === 'read' && (!many || m.list)) ?? [];
    const kill = matches ? deleteOf(r, matches, many) : undefined;
    const items: MenuItem[] = [
      ...(many ? [] : top),
      ...curated.map((a) => ({ label: a.label[ctx.lang as Lang], cls: 'text-terminal-yellow', title: `${a.service}:${a.op}`, run: () => { closeMenu(); runAction(ctx, a, r); } })),
      ...(kill ? [{ label: `${T.del} (${kill.op.name})`, cls: 'text-terminal-red', title: `${kill.service}:${kill.op.name}`, run: () => { closeMenu(); runOp(ctx, hooks, rs, kill); } }] : []),
    ];
    d.innerHTML = `<div class="px-2 py-1 text-terminal-cyan truncate border-b border-terminal-green/30 mb-1">${esc(many ? T.sel(rs.length, r.kind) : `${r.kind} · ${r.name}`)}</div>` +
      items.map((it, i) => it.href
        ? `<a class="${item} text-terminal-cyan" href="${esc(it.href)}" target="_blank" rel="noopener noreferrer" data-i="${i}">${esc(it.label)}</a>`
        : `<button type="button" class="${item} ${it.cls ?? ''}" data-i="${i}" ${it.title ? `title="${esc(it.title)}"` : ''}>${esc(it.label)}</button>`).join('') +
      (items.length ? sep : '') +
      (matches
        ? `<button type="button" class="${item} text-terminal-yellow" data-sub="w">${T.writes(writes.length)} ▸</button><button type="button" class="${item} text-terminal-green" data-sub="r">${T.reads(reads.length)} ▸</button><button type="button" class="${item} text-terminal-red" data-sub="d">${T.dels(dels.length)} ▸</button>`
        : `<p class="px-2 text-terminal-dim">${T.loading}</p>`) +
      (bottom.length && !many ? sep + bottom.map((it, i) => it.href
        ? `<a class="${item} text-terminal-cyan" href="${esc(it.href)}" target="_blank" rel="noopener noreferrer">${esc(it.label)}</a>`
        : `<button type="button" class="${item}" data-b="${i}">${esc(it.label)}</button>`).join('') : '') +
      `${sep}<p class="px-2 text-terminal-dim whitespace-normal">${info?.readonly ? T.ro + ' ' : !info?.write ? T.noWrite + ' ' : ''}${info?.delete && !info.readonly ? T.delOn : T.denied}</p>`;
    d.onclick = (e) => {
      const t = e.target as HTMLElement;
      const i = t.closest('[data-i]') as HTMLElement | null;
      if (i && !t.closest('a')) { items[Number(i.dataset.i)].run(); return; }
      if (t.closest('a')) { closeMenu(); return; }
      const bb = t.closest('[data-b]') as HTMLElement | null;
      if (bb) { closeMenu(); bottom[Number(bb.dataset.b)].run(); return; }
      const s = t.closest('[data-sub]') as HTMLElement | null;
      if (s) sub(s.dataset.sub === 'w' ? writes : s.dataset.sub === 'd' ? dels : reads, s.dataset.sub !== 'r');
    };
    place();
  };

  const sub = (list: OpMatch[], write: boolean) => {
    const verb = (n: string) => n.match(/^[A-Z][a-z]+/)?.[0] ?? n;
    d.innerHTML = `<div class="flex gap-1 mb-1"><button type="button" data-back class="${item} w-auto text-terminal-dim">${T.back}</button>
      <input data-q class="grow bg-black/40 border border-terminal-green/30 rounded px-1" placeholder="${T.search}" autocomplete="off" spellcheck="false" /></div>
      <div data-list class="overflow-y-auto" style="max-height: 60vh"></div>`;
    const q = d.querySelector<HTMLInputElement>('[data-q]')!;
    const render = () => {
      const f = q.value.trim().toLowerCase();
      const l = list.filter((m) => !f || `${m.service}:${m.op.name}`.toLowerCase().includes(f))
        .sort((a, b) => verb(a.op.name).localeCompare(verb(b.op.name)) || a.op.name.localeCompare(b.op.name));
      let last = '';
      d.querySelector('[data-list]')!.innerHTML = l.length ? l.map((m) => {
        const v = verb(m.op.name);
        const head = v !== last ? `<p class="px-2 pt-1 text-terminal-dim">${esc(v)}</p>` : '';
        last = v;
        const i = list.indexOf(m);
        return `${head}<button type="button" class="${item} ${m.op.kind === 'exec' ? 'op-exec' : m.op.kind === 'delete' ? 'text-terminal-red' : write ? 'op-write' : ''}" data-op="${i}" title="${esc(m.missing.length ? `${T.missing} ${m.missing.join(', ')}` : '')}">${m.op.kind === 'exec' ? '⚡ ' : ''}${esc(m.op.name)}${m.service !== (SVC[r.service] ?? r.service) ? ` <span class="text-terminal-dim">${esc(m.service)}</span>` : ''}${m.missing.length ? ` <span class="text-terminal-dim">+${m.missing.length}</span>` : ''}${m.op.billed ? ' <span class="text-terminal-yellow">$</span>' : ''}</button>`;
      }).join('') : `<p class="px-2 text-terminal-dim">${T.none}</p>`;
      place();
    };
    q.addEventListener('input', render);
    d.onclick = (e) => {
      const t = e.target as HTMLElement;
      if (t.closest('[data-back]')) { main(); return; }
      const o = t.closest('[data-op]') as HTMLElement | null;
      if (o) { closeMenu(); runOp(ctx, hooks, rs, list[Number(o.dataset.op)]); }
    };
    render();
    q.focus();
  };

  main();
  if (catDone) { matches = opsFor(r, catDone); main(); }
  else catalogOf(b).then((c) => { if (box === d) { matches = opsFor(r, c); main(); } }, (e) => ctx.msg((e as Error).message));
}

/** One operation of the catalog on the resource(s): reads open in the API view, changes in the confirmation dialog */
async function runOp(ctx: Ctx, hooks: MenuHooks, rs: Res[], m: OpMatch) {
  const b = ctx.bridge();
  if (!b) return;
  const r = rs[0];
  try {
    const det = await opDetail(b, m.service, m.op.name);
    const params = paramsFor(rs, det.input);
    const region = regionOf(r);
    if (m.op.kind === 'read') { hooks.openRead(m.service, m.op.name, params, region); return; }
    const res = await confirmCall(ctx, {
      service: m.service, op: m.op.name, region, params, exec: m.op.kind === 'exec', doc: det.doc,
      del: m.op.kind === 'delete', retype: rs.length > 1 ? `${m.op.name} ${rs.length}` : r.name || r.id,
      title: rs.length > 1 ? `${rs.length} × ${r.kind}: ${rs.map((x) => x.name).join(', ').slice(0, 200)}` : `${r.kind} · ${r.name}`,
    });
    if (res) setTimeout(() => ctx.refresh(), 2500);
  } catch (e) {
    ctx.msg((e as Error).message);
  }
}
