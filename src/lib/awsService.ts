// The detail of an ECS service in the control-room look: the way of a request as a map one can click through, what the
// tool knows of the service beside it, and the last lines of its logs. The data comes from ChainView.serviceMap.
import { escapeHtml as esc, type Res, type State } from './aws';
import type { ChainView } from './awsChain';

export interface MapNode { id: string; key?: string; name: string; kind: string; state?: State; status?: string; port?: number; on?: boolean }
export interface ServiceMap {
  cols: MapNode[][];
  /** from, to, on the way of a request to this service */
  links: [string, string, boolean][];
  facts: {
    rollout?: string; running: number; desired: number; image: string; td: string; cpu?: string; memory?: string; launch?: string; cluster: string;
    role?: { name: string; key?: string }; deployed?: string; healthy: number; targets: number; reason?: string;
    alarms: { name: string; key: string; state: State; status: string }[];
  };
  logs: string[];
}

const L = {
  fr: {
    map: 'Le chemin d’une requête', note: 'À droite, ce que les groupes de sécurité laissent joindre et les secrets que cite la définition de tâche. Ce n’est pas du trafic mesuré.',
    tasks: (a: number, b: number) => `${a} tâche${a > 1 ? 's' : ''} sur ${b}`, zones: (n: string) => `${n} zone${Number(n) > 1 ? 's' : ''}`, kinds: { dns: 'Route 53', 'load balancer': 'Load balancer', 'ecs service': 'ECS', 'target group': 'Cibles', secret: 'Secret', 'ssm parameter': 'Paramètre SSM' } as Record<string, string>,
    st: 'État', states: { stable: 'Stable', short: 'Incomplet', IN_PROGRESS: 'Déploiement en cours', FAILED: 'Déploiement en échec' }, run: 'Tâches', of: 'sur', health: 'Cibles saines', image: 'Image', size: 'Taille', role: 'Rôle IAM', dep: 'Déployé', cluster: 'Cluster', alarms: 'Alarmes',
    logs: 'Derniers journaux', openLogs: 'Ouvrir les journaux', none: 'Aucune ligne depuis une demi-heure.', cpu: 'vCPU',
  },
  en: {
    map: 'The path of a request', note: 'On the right, what the security groups allow it to reach and the secrets its task definition names. This is not measured traffic.',
    tasks: (a: number, b: number) => `${a} of ${b} task${b > 1 ? 's' : ''}`, zones: (n: string) => `${n} zone${Number(n) > 1 ? 's' : ''}`, kinds: { dns: 'Route 53', 'load balancer': 'Load balancer', 'ecs service': 'ECS', 'target group': 'Targets', secret: 'Secret', 'ssm parameter': 'SSM parameter' } as Record<string, string>,
    st: 'State', states: { stable: 'Stable', short: 'Short of tasks', IN_PROGRESS: 'Deploying', FAILED: 'Deployment failed' }, run: 'Tasks', of: 'of', health: 'Healthy targets', image: 'Image', size: 'Size', role: 'IAM role', dep: 'Deployed', cluster: 'Cluster', alarms: 'Alarms',
    logs: 'Latest logs', openLogs: 'Open the logs', none: 'No line in the last half hour.', cpu: 'vCPU',
  },
  es: {
    map: 'El camino de una petición', note: 'A la derecha, lo que los grupos de seguridad dejan alcanzar y los secretos que cita la definición de tarea. No es tráfico medido.',
    tasks: (a: number, b: number) => `${a} tarea${a > 1 ? 's' : ''} de ${b}`, zones: (n: string) => `${n} zona${Number(n) > 1 ? 's' : ''}`, kinds: { dns: 'Route 53', 'load balancer': 'Balanceador', 'ecs service': 'ECS', 'target group': 'Destinos', secret: 'Secreto', 'ssm parameter': 'Parámetro SSM' } as Record<string, string>,
    st: 'Estado', states: { stable: 'Estable', short: 'Incompleto', IN_PROGRESS: 'Despliegue en curso', FAILED: 'Despliegue fallido' }, run: 'Tareas', of: 'de', health: 'Destinos sanos', image: 'Imagen', size: 'Tamaño', role: 'Rol IAM', dep: 'Desplegado', cluster: 'Clúster', alarms: 'Alarmas',
    logs: 'Últimos registros', openLogs: 'Abrir los registros', none: 'Ninguna línea en la última media hora.', cpu: 'vCPU',
  },
};
type T = (typeof L)['fr'];

function since(iso: string, lang: string): string {
  const s = (Date.parse(iso) - Date.now()) / 1000, f = new Intl.RelativeTimeFormat(lang, { numeric: 'always' });
  const [n, u] = Math.abs(s) < 3600 ? [s / 60, 'minute'] : Math.abs(s) < 86400 ? [s / 3600, 'hour'] : [s / 86400, 'day'];
  return f.format(Math.round(n as number), u as Intl.RelativeTimeFormatUnit);
}
const sub = (n: MapNode, T: T) => {
  const k = T.kinds[n.kind] ?? n.kind.replace(/^(\w+) .*/, (_, a) => a.toUpperCase());
  if (n.kind === 'ecs service') { const [a, b] = (n.status ?? '0/0').split('/').map(Number); return `${k}, ${T.tasks(a, b)}`; }
  if (n.kind === 'load balancer') return n.status ? T.zones(n.status) : k;
  return [k, n.kind === 'secret' || n.kind === 'dns' ? '' : n.status, n.port && `port ${n.port}`].filter(Boolean).join(', ');
};

const H = 62, GAP = 16;
/** Boxes on a grid, in columns when there is room, one under the other on a phone (then without the neighbours) */
function layout(box: HTMLElement, m: ServiceMap) {
  const W = box.clientWidth;
  if (!W) return;
  const wide = W >= 600;
  const at = new Map<string, { x: number; y: number; w: number }>();
  let height = 0;
  if (wide) {
    const n = m.cols.length, w = Math.min(208, (W - (n - 1) * 34) / n), dx = n > 1 ? Math.min((W - w) / (n - 1), w + 90) : 0;
    height = Math.max(...m.cols.map((c) => c.length * (H + GAP) - GAP));
    m.cols.forEach((c, i) => c.forEach((v, j) => at.set(v.id, { x: i * dx, y: (height - (c.length * (H + GAP) - GAP)) / 2 + j * (H + GAP), w })));
  } else {
    for (const c of m.cols) {
      const l = c.some((v) => v.on) ? c.filter((v) => v.on) : c;
      const w = l.length > 1 ? (W - 10) / 2 : Math.min(W, 260);
      l.forEach((v, j) => at.set(v.id, { x: l.length > 1 ? (j % 2) * (w + 10) : (W - w) / 2, y: height + Math.floor(j / 2) * (H + 10), w }));
      height += Math.ceil(l.length / 2) * (H + 10) - 10 + 30;
    }
    height -= 30;
  }
  box.style.height = `${height}px`;
  for (const b of box.querySelectorAll<HTMLElement>('[data-m]')) {
    const p = at.get(b.dataset.m!);
    b.hidden = !p;
    if (p) Object.assign(b.style, { left: `${p.x}px`, top: `${p.y}px`, width: `${p.w}px` });
  }
  const state = new Map(m.cols.flat().map((v) => [v.id, v.state]));
  const d = (a: string, b: string) => {
    const p = at.get(a), q = at.get(b);
    if (!p || !q) return '';
    if (!wide) { const x = p.x + p.w / 2, y = p.y + H, u = q.x + q.w / 2, v = q.y, k = Math.max(12, (v - y) / 2); return `M${x} ${y}C${x} ${y + k} ${u} ${v - k} ${u} ${v}`; }
    const x = p.x + p.w, y = p.y + H / 2, u = q.x, v = q.y + H / 2, k = (u - x) / 2;
    return `M${x} ${y}C${x + k} ${y} ${u - k} ${v} ${u} ${v}`;
  };
  const svg = box.querySelector('svg')!;
  svg.setAttribute('viewBox', `0 0 ${W} ${height}`);
  svg.innerHTML = [...m.links].sort((a, b) => Number(a[2]) - Number(b[2])).map(([a, b, lit]) => `<path class="${lit ? (['bad', 'done', 'warn'].includes(state.get(b) ?? '') && !m.cols.flat().find((v) => v.id === b)?.on ? 'lit cut' : 'lit') : ''}" d="${d(a, b)}"/>`).join('');
}

/** Draws it in el; the returned function forgets it (another resource opened) */
export function showService(el: HTMLElement, chain: ChainView, r: Res, o: { lang: string; open: (key: string) => void; logs: (groups: string[]) => void }): () => void {
  const T = L[o.lang as keyof typeof L] ?? L.fr;
  let off = false, ro: ResizeObserver | null = null;
  el.hidden = false;
  el.innerHTML = `<div class="sv-map" aria-busy="true"></div>`;
  chain.serviceMap(r).then((m) => {
    if (off) return;
    const f = m.facts, short = f.running < f.desired;
    const st = f.rollout === 'FAILED' ? 'FAILED' : f.rollout === 'IN_PROGRESS' ? 'IN_PROGRESS' : short || f.healthy < f.targets ? 'short' : 'stable';
    const tone = st === 'stable' ? 's-ok' : st === 'IN_PROGRESS' ? 's-pending' : 's-bad';
    const row = (k: string, v: string, cls = '') => v ? `<div><dt>${esc(k)}</dt><dd class="${cls}">${v}</dd></div>` : '';
    el.innerHTML = `<h3>${T.map}</h3>
      <div class="sv-map"><svg aria-hidden="true"></svg>${m.cols.flat().map((n) => `<${n.key && !n.on ? `button type="button" data-key="${esc(n.key)}"` : 'div'} class="sv-node ${n.on ? 'on' : ''}" data-m="${esc(n.id)}" title="${esc(n.name)}"><b><i class="s-${n.state ?? 'done'}"></i><span>${esc(n.name)}</span></b><small>${esc(sub(n, T))}</small></${n.key && !n.on ? 'button' : 'div'}>`).join('')}</div>
      <p class="sv-note">${T.note}</p>
      <div class="sv-under">
        <dl class="sv-facts">${row(T.st, esc(T.states[st]), tone)}${row(T.run, `${f.running} ${T.of} ${f.desired}`, short ? 's-bad' : '')}${f.targets ? row(T.health, `${f.healthy} ${T.of} ${f.targets}`, f.healthy < f.targets ? 's-bad' : '') : ''}
          ${f.alarms.length ? row(T.alarms, f.alarms.map((a) => `<button type="button" data-key="${esc(a.key)}" class="s-${a.state}">${esc(a.name)}</button>`).join(', ')) : ''}
          ${row(T.image, esc(f.image || f.td))}${f.cpu ? row(T.size, `${Number(f.cpu) / 1024} ${T.cpu}, ${Number(f.memory) >= 1024 ? `${Number(f.memory) / 1024} Go`.replace('Go', o.lang === 'fr' ? 'Go' : 'GB') : `${esc(f.memory ?? '')} Mo`.replace('Mo', o.lang === 'fr' ? 'Mo' : 'MB')}`) : ''}
          ${row(T.role, f.role ? (f.role.key ? `<button type="button" data-key="${esc(f.role.key)}">${esc(f.role.name)}</button>` : esc(f.role.name)) : '')}${row(T.cluster, esc(f.cluster))}${f.deployed ? row(T.dep, esc(since(f.deployed, o.lang))) : ''}</dl>
        ${m.logs.length ? `<div class="sv-logs"><div class="sv-head"><h3>${T.logs}</h3><button type="button" data-logs class="border">${T.openLogs}</button></div>${f.reason ? `<p class="s-bad">${esc(f.reason)}</p>` : ''}<pre>…</pre></div>` : ''}
      </div>`;
    const box = el.querySelector<HTMLElement>('.sv-map')!;
    layout(box, m);
    ro = new ResizeObserver(() => layout(box, m));
    ro.observe(box);
    el.onclick = (e) => {
      const t = e.target as HTMLElement;
      const k = t.closest<HTMLElement>('button[data-key]')?.dataset.key;
      if (k) o.open(k);
      if (t.closest('[data-logs]')) o.logs(m.logs);
    };
    const pre = el.querySelector('pre');
    if (pre) chain.lastLines(r, m.logs[0]).then((l) => {
      if (off) return;
      pre.innerHTML = l.length ? l.map((x) => {
        let text = x.m, bad = /\b(error|fatal|critical|exception|panic)\b/i.test(x.m);
        // a JSON line: its message, then what says how it went
        try { const j = JSON.parse(x.m); if (typeof j.msg === 'string' || typeof j.message === 'string') { bad = /error|fatal/i.test(j.level ?? ''); text = [j.msg ?? j.message, j.ms !== undefined && `${j.ms} ms`, j.error].filter(Boolean).join('  '); } } catch { /* plain text */ }
        return `<span class="${bad ? 's-bad' : ''}"><time>${new Date(x.t).toLocaleTimeString(o.lang)}</time> ${esc(text)}</span>`;
      }).join('\n') : T.none;
    }, (e) => { if (!off) pre.textContent = (e as Error).message; });
  }, (e) => { if (!off) el.innerHTML = `<p class="s-bad">${esc((e as Error).message)}</p>`; });
  return () => { off = true; ro?.disconnect(); el.onclick = null; el.hidden = true; el.innerHTML = ''; };
}
