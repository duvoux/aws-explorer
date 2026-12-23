// /aws 3D view: one platform per resource type (or service, region, VPC, state), each resource a capsule standing
// on it, coloured by state; target groups float above with one link per target (red when it is not healthy).
// Same Babylon.js scene as /k8s and /ceph (k8s3dScene.ts), downloaded the first time this view opens.

import { isLite, whenSized, QUALITIES, savedQuality, saveQuality, type Quality } from './render3d';
import { escapeHtml, type Hub, type Inventory, type Res } from './aws';
import { LOOK, fold, stateColors } from './awsLook';
import type { Cluster3DScene, Node3D, Pick3D, Pod3D, PodState, Svc3D, World } from './k8s3dScene';

type Lang = 'fr' | 'en' | 'es';
type Group = 'kind' | 'service' | 'region' | 'vpc' | 'state' | 'account';
type Sort = 'name' | 'state' | 'age';
const GROUPS: Group[] = ['kind', 'service', 'region', 'vpc', 'state', 'account'];
const SORTS: Sort[] = ['name', 'state', 'age'];
const PREFS = 'aws-3d';
const RANK: Record<PodState, number> = { bad: 0, pending: 1, warn: 2, ok: 3, done: 4, term: 5 };

const L = {
  fr: {
    render: 'Rendu', qualities: { auto: 'auto', high: 'complet', low: 'léger' }, why: { auto: 'auto', forced: 'choisi', touch: 'appareil tactile', narrow: 'fenêtre étroite' }, liteOn: 'rendu léger', liteOff: 'rendu complet',
    loading: 'chargement du moteur 3D…', noGl: 'WebGL indisponible dans ce navigateur : utilisez l’inventaire.',
    hubs: 'target groups et cibles', home: 'recentrer', full: 'plein écran', open: 'voir dans l’inventaire →', waiting: 'hors VPC',
    help: 'glisser : tourner · ctrl/clic droit : déplacer · molette ou +/- : zoom · flèches : déplacer · maj+flèches : tourner · clic : détails · double-clic : s’approcher',
    states: { ok: 'en service', warn: 'à vérifier', bad: 'en échec / alarme', pending: 'en transition', done: 'arrêté / désactivé', term: 'supprimé' } as Record<PodState, string>,
    groupBy: 'Regrouper par', groups: { account: 'compte', kind: 'type', service: 'service', region: 'région', vpc: 'VPC', state: 'état' },
    sortBy: 'Trier par', sorts: { name: 'nom', state: 'problèmes d’abord', age: 'plus récents' },
    showAll: 'tout afficher', stateHint: 'cliquez un état pour n’afficher que lui ; plusieurs se cumulent', shown: (n: number, t: number) => `${n}/${t} affichée(s)`,
    pick: 'Cliquez une ressource, une plateforme ou un target group.', res: 'ressource(s)', targets: 'cibles saines', status: (n: number, k: number, r: number) => `${n} ressource(s) · ${k} type(s) · ${r} région(s)`,
  },
  en: {
    render: 'Rendering', qualities: { auto: 'auto', high: 'full', low: 'light' }, why: { auto: 'auto', forced: 'chosen', touch: 'touch device', narrow: 'narrow window' }, liteOn: 'light rendering', liteOff: 'full rendering',
    loading: 'loading the 3D engine…', noGl: 'WebGL is not available in this browser: use the inventory.',
    hubs: 'target groups and targets', home: 'recenter', full: 'full screen', open: 'show in the inventory →', waiting: 'no VPC',
    help: 'drag: rotate · ctrl/right drag: pan · wheel or +/-: zoom · arrows: pan · shift+arrows: rotate · click: details · double-click: fly to',
    states: { ok: 'in service', warn: 'to check', bad: 'failed / alarm', pending: 'changing', done: 'stopped / disabled', term: 'deleted' } as Record<PodState, string>,
    groupBy: 'Group by', groups: { account: 'account', kind: 'type', service: 'service', region: 'region', vpc: 'VPC', state: 'state' },
    sortBy: 'Sort by', sorts: { name: 'name', state: 'problems first', age: 'newest' },
    showAll: 'show all', stateHint: 'click a state to show only it; several add up', shown: (n: number, t: number) => `${n}/${t} shown`,
    pick: 'Click a resource, a platform or a target group.', res: 'resource(s)', targets: 'healthy targets', status: (n: number, k: number, r: number) => `${n} resource(s) · ${k} type(s) · ${r} region(s)`,
  },
  es: {
    render: 'Renderizado', qualities: { auto: 'auto', high: 'completo', low: 'ligero' }, why: { auto: 'auto', forced: 'elegido', touch: 'dispositivo táctil', narrow: 'ventana estrecha' }, liteOn: 'renderizado ligero', liteOff: 'renderizado completo',
    loading: 'cargando el motor 3D…', noGl: 'WebGL no está disponible en este navegador: use el inventario.',
    hubs: 'target groups y destinos', home: 'recentrar', full: 'pantalla completa', open: 'ver en el inventario →', waiting: 'sin VPC',
    help: 'arrastrar: girar · ctrl/clic derecho: desplazar · rueda o +/-: zoom · flechas: desplazar · mayús+flechas: girar · clic: detalles · doble clic: acercarse',
    states: { ok: 'en servicio', warn: 'a revisar', bad: 'en error / alarma', pending: 'en transición', done: 'parado / desactivado', term: 'eliminado' } as Record<PodState, string>,
    groupBy: 'Agrupar por', groups: { account: 'cuenta', kind: 'tipo', service: 'servicio', region: 'región', vpc: 'VPC', state: 'estado' },
    sortBy: 'Ordenar por', sorts: { name: 'nombre', state: 'problemas primero', age: 'más recientes' },
    showAll: 'mostrar todo', stateHint: 'haga clic en un estado para ver solo ese; varios se suman', shown: (n: number, t: number) => `${n}/${t} mostrado(s)`,
    pick: 'Haga clic en un recurso, una plataforma o un target group.', res: 'recurso(s)', targets: 'destinos sanos', status: (n: number, k: number, r: number) => `${n} recurso(s) · ${k} tipo(s) · ${r} región(es)`,
  },
};

export const RES_COLORS: Record<PodState, string> = stateColors({ ok: '#2bff88', warn: '#ffd23f', bad: '#ff3b4e', pending: '#ff9f1c', done: '#6b7280', term: '#9ca3af' }, true);
const field = 'bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white text-xs';
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs';

interface GroupData { key: string; n: number; counts: Record<PodState, number> }

export interface Aws3DOptions {
  lang: Lang;
  /** Shows a resource (by key) or a filter in the inventory */
  onOpen: (key: string | null, filter: string) => void;
  /** right click on a resource */
  onMenu?: (key: string, x: number, y: number) => void;
}

export class Aws3DView {
  private T: (typeof L)['fr'];
  private scene: Cluster3DScene | null = null;
  private loading: Promise<void> | null = null;
  private visible = false;
  private inv: Inventory | null = null;
  private world: World | null = null;
  private selected: Pick3D = null;
  private infoHtml = '';
  private prefs: { group: Group; sort: Sort; states: PodState[] } = { group: 'kind', sort: 'state', states: [] };
  private canvas: HTMLCanvasElement;
  private tip: HTMLElement;
  private info: HTMLElement;
  private status: HTMLElement;
  private stage: HTMLElement;
  private quality: Quality = savedQuality();
  private lite = isLite(this.quality);

  constructor(private el: HTMLElement, private o: Aws3DOptions) {
    const T = (this.T = L[o.lang]);
    el.innerHTML = `
      <div class="grid gap-3 items-start lg:grid-cols-[1fr_18rem]">
        <div data-stage class="relative border border-terminal-green/30 rounded overflow-hidden bg-black">
          <canvas data-canvas tabindex="0" aria-label="3D AWS account" class="block w-full outline-none touch-none" style="height: 65vh"></canvas>
          <div data-tip class="pointer-events-none absolute z-10 max-w-xs bg-gray-900/95 border border-terminal-green/30 rounded px-2 py-1 text-xs text-terminal-white whitespace-pre-line" hidden></div>
          <p data-status class="absolute left-2 bottom-2 right-2 text-xs text-terminal-dim"></p>
          <div class="absolute right-2 top-2 flex gap-1">
            <button data-act="home" type="button" class="${btn} bg-black/60">⌂ ${T.home}</button>
            <button data-act="full" type="button" class="${btn} bg-black/60">⛶ ${T.full}</button>
          </div>
        </div>
        <aside class="space-y-3 text-xs">
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.groupBy}<select data-pref="group" class="${field}">${GROUPS.map((g) => `<option value="${g}">${T.groups[g]}</option>`).join('')}</select></label>
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.sortBy}<select data-pref="sort" class="${field}">${SORTS.map((g) => `<option value="${g}">${T.sorts[g]}</option>`).join('')}</select></label>
          <label class="flex items-center gap-2 text-terminal-white"><input data-svc type="checkbox" checked /> ${T.hubs}</label>
          <ul class="space-y-0.5 text-terminal-white">
            ${(Object.keys(RES_COLORS) as PodState[]).map((s) => `<li><button type="button" data-state="${s}" aria-pressed="false" class="w-full flex items-center gap-2 rounded px-1 border border-transparent hover:border-terminal-green/40 text-left"><span class="inline-block w-3 h-3 rounded-full" style="background:${RES_COLORS[s]}${LOOK ? '' : `;box-shadow:0 0 6px ${RES_COLORS[s]}`}"></span>${T.states[s]} <span data-count="${s}" class="text-terminal-dim ml-auto"></span></button></li>`).join('')}
            <li class="flex items-center justify-between gap-2 text-terminal-dim"><span>${T.stateHint}</span><button type="button" data-act="all-states" class="${btn}" hidden>${T.showAll}</button></li>
            <li class="flex items-center gap-2"><span class="inline-block w-3 h-1" style="background:#36e7ff"></span>healthy <span class="inline-block w-3 h-1 ml-2" style="background:#ff3b4e"></span>unhealthy</li>
          </ul>
          <p data-help class="text-terminal-dim">${T.help}</p>
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.render}<select data-quality class="${field}">${QUALITIES.map((q) => `<option value="${q}">${T.qualities[q]}</option>`).join('')}</select></label>
          <p data-diag class="text-terminal-dim break-words"></p>
          <div data-info class="border border-terminal-green/20 rounded p-2 text-terminal-white whitespace-pre-wrap break-words">${T.pick}</div>
        </aside>
      </div>`;
    const q = <E extends HTMLElement>(s: string) => el.querySelector(s) as E;
    fold(q('[data-help]'), o.lang);
    this.canvas = q('[data-canvas]');
    this.canvas.addEventListener('contextmenu', (e) => {
      const p = this.hovered;
      if (p?.kind === 'pod' && o.onMenu) { e.preventDefault(); o.onMenu((p.pod.data as Res).key, e.clientX, e.clientY); }
    });
    this.tip = q('[data-tip]');
    this.info = q('[data-info]');
    this.status = q('[data-status]');
    this.stage = q('[data-stage]');
    try { Object.assign(this.prefs, JSON.parse(localStorage.getItem(PREFS) || '{}')); } catch { /* defaults */ }
    if (!GROUPS.includes(this.prefs.group)) this.prefs.group = 'kind';
    if (!SORTS.includes(this.prefs.sort)) this.prefs.sort = 'state';
    if (!Array.isArray(this.prefs.states)) this.prefs.states = [];
    this.prefs.states = this.prefs.states.filter((x) => x in RES_COLORS);
    for (const sel of el.querySelectorAll<HTMLSelectElement>('select[data-pref]')) {
      const k = sel.dataset.pref as 'group' | 'sort';
      sel.value = this.prefs[k];
      sel.addEventListener('change', () => {
        if (k === 'group') this.prefs.group = sel.value as Group; else this.prefs.sort = sel.value as Sort;
        this.savePrefs();
        this.rebuild();
        if (k === 'group') setTimeout(() => this.scene?.home(), 300);
      });
    }
    const qs = q<HTMLSelectElement>('[data-quality]');
    qs.value = this.quality;
    qs.addEventListener('change', () => {
      this.quality = qs.value as Quality;
      saveQuality(this.quality);
      this.restartScene();
    });
    q<HTMLInputElement>('[data-svc]').addEventListener('change', (e) => this.scene?.showServices((e.target as HTMLInputElement).checked));
    el.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest('button[data-act]') as HTMLElement | null;
      const st = (e.target as HTMLElement).closest('button[data-state]') as HTMLElement | null;
      if (st) { this.toggleState(st.dataset.state as PodState); return; }
      if (!b) return;
      const act = b.dataset.act;
      if (act === 'all-states') { this.prefs.states = []; this.savePrefs(); this.rebuild(); return; }
      if (act === 'home') this.scene?.home();
      else if (act === 'full') {
        if (document.fullscreenElement === this.stage) document.exitFullscreen();
        else this.stage.requestFullscreen?.().catch(() => {});
      } else if (act === 'open' && this.selected) {
        const s = this.selected;
        if (s.kind === 'pod') o.onOpen((s.pod.data as Res).key, '');
        else if (s.kind === 'svc') o.onOpen(null, (s.svc.data as Hub).targets.map((t) => t.id).join('|'));
        else o.onOpen(null, this.filterFor((s.node.data as GroupData).key));
      }
    });
    document.addEventListener('fullscreenchange', () => {
      this.canvas.style.height = document.fullscreenElement === this.stage ? '100vh' : '65vh';
    });
  }

  get isVisible() { return this.visible; }

  private savePrefs() { localStorage.setItem(PREFS, JSON.stringify(this.prefs)); }

  /** Legend click: show only the chosen states (several add up); none chosen = all */
  private toggleState(s: PodState) {
    const set = new Set(this.prefs.states);
    if (set.has(s)) set.delete(s); else set.add(s);
    this.prefs.states = (Object.keys(RES_COLORS) as PodState[]).filter((x) => set.has(x));
    this.savePrefs();
    this.rebuild();
    setTimeout(() => this.scene?.home(), 300);
  }

  private paintStates() {
    const on = new Set(this.prefs.states);
    for (const b of this.el.querySelectorAll<HTMLElement>('button[data-state]')) {
      const s = b.dataset.state as PodState;
      b.setAttribute('aria-pressed', String(on.has(s)));
      b.style.opacity = on.size && !on.has(s) ? '0.45' : '';
      b.style.borderColor = on.has(s) && !LOOK ? 'rgba(0,255,65,.7)' : '';
      b.style.background = on.has(s) && !LOOK ? 'rgba(0,255,65,.12)' : '';
    }
    (this.el.querySelector('[data-act="all-states"]') as HTMLElement).hidden = !on.size;
  }

  private visibleRes(inv: Inventory): Res[] {
    const on = new Set(this.prefs.states);
    return on.size ? inv.res.filter((r) => on.has(r.state)) : inv.res;
  }

  show() {
    this.visible = true;
    this.ensureScene().then(() => {
      if (!this.visible || !this.scene) return;
      this.scene.start();
      this.rebuild();
    });
  }

  hide() {
    this.visible = false;
    this.scene?.stop();
    this.tip.hidden = true;
  }

  update(inv: Inventory) {
    this.inv = inv;
    if (this.visible) this.rebuild();
  }

  private filterFor(key: string) {
    const g = this.prefs.group;
    const v = key.includes(' ') ? `'${key}'` : key;
    return g === 'kind' ? `type=${v}` : g === 'service' ? `service=${v}` : g === 'region' ? `region=${v}` : g === 'vpc' ? `vpc=${v}` : g === 'account' ? `account=${v}` : `state=${v}`;
  }

  private setStatus(text: string, bad = false) {
    this.status.className = `absolute left-2 bottom-2 right-2 text-xs ${bad ? 'text-terminal-red' : 'text-terminal-dim'}`;
    this.status.textContent = text;
  }

  private showDiag() {
    const d = this.el.querySelector('[data-diag]');
    if (d && this.scene) d.textContent = `${this.scene.info()} · ${this.lite.lite ? this.T.liteOn : this.T.liteOff} (${this.T.why[this.lite.why as keyof typeof this.T.why]})`;
  }

  private restartScene() {
    this.lite = isLite(this.quality);
    this.scene?.dispose();
    this.scene = null;
    this.loading = null;
    if (this.visible) this.show();
  }

  private ensureScene(): Promise<void> {
    if (this.scene) return Promise.resolve();
    if (this.loading) return this.loading;
    const gl = document.createElement('canvas').getContext('webgl2') ?? document.createElement('canvas').getContext('webgl');
    if (!gl) { this.setStatus(this.T.noGl, true); return Promise.resolve(); }
    this.setStatus(this.T.loading);
    this.loading = whenSized(this.canvas).then(() => import('./k8s3dScene')).then(({ createClusterScene }) => {
      this.lite = isLite(this.quality);
      this.scene = createClusterScene(this.canvas, {
        shape: 'capsule',
        hubLabels: true,
        gauges: ['', ''],
        lite: this.lite.lite,
        reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches,
        envUrl: '/k8s/3d/studio.env',
        onHover: (p, x, y) => this.hover(p, x, y),
        onSelect: (p) => this.select(p),
      });
      this.showDiag();
      this.setStatus('');
    }).catch((e) => this.setStatus(`${this.T.noGl} (${(e as Error).message})`, true));
    return this.loading;
  }

  private rebuild() {
    const inv = this.inv;
    if (!inv || !this.scene || !this.visible) return;
    this.world = this.build(inv);
    this.scene.update(this.world);
    const counts = { ok: 0, warn: 0, bad: 0, pending: 0, done: 0, term: 0 } as Record<PodState, number>;
    for (const r of inv.res) counts[r.state]++;
    this.paintStates();
    for (const s of Object.keys(counts) as PodState[]) {
      const e = this.el.querySelector(`[data-count="${s}"]`);
      if (e) e.textContent = counts[s] ? String(counts[s]) : '';
    }
    const st = this.T.status(inv.res.length, new Set(inv.res.map((r) => r.kind)).size, new Set(inv.res.map((r) => r.region)).size);
    this.setStatus(this.prefs.states.length ? `${st} · ${this.T.shown(this.world.pods.length, inv.res.length)}` : st, counts.bad > 0);
    if (this.selected) this.reselect();
  }

  private keyOf(r: Res): string {
    const g = this.prefs.group;
    return g === 'kind' ? r.kind : g === 'service' ? r.service : g === 'region' ? r.region : g === 'vpc' ? r.vpc : g === 'account' ? r.acct || '-' : r.state;
  }

  private build(inv: Inventory): World {
    const { group, sort } = this.prefs;
    const T = this.T;
    const pad = (n: number) => String(Math.max(0, Math.round(n))).padStart(16, '0');
    const res = this.visibleRes(inv);
    const pods: Pod3D[] = res.map((r) => ({
      id: r.key, ns: r.region, name: r.name, node: this.keyOf(r) || null, state: r.state, h: 1, data: r,
      sort: sort === 'state' ? `${RANK[r.state]}|${r.name}` : sort === 'age' ? `${pad(9e15 - (Date.parse(r.created) || 0))}|${r.name}` : `${r.name}|${r.id}`,
    }));
    const by = new Map<string, Res[]>();
    for (const r of res) { const k = this.keyOf(r); if (k) (by.get(k) ?? by.set(k, []).get(k)!).push(r); }
    const nodes: Node3D[] = [...by].map(([key, list]) => {
      const counts = { ok: 0, warn: 0, bad: 0, pending: 0, done: 0, term: 0 } as Record<PodState, number>;
      for (const r of list) counts[r.state]++;
      const label = group === 'state' ? T.states[key as PodState] || key : key;
      return {
        name: label, state: (counts.bad ? 'bad' : counts.warn || counts.pending ? 'warn' : 'ok') as Node3D['state'], cpu: null, mem: null,
        sub: [`${list.length} ${T.res}`, counts.bad ? `${counts.bad} ✖` : '', counts.warn + counts.pending ? `${counts.warn + counts.pending} ▲` : ''].filter(Boolean).join(' · '),
        data: { key, n: list.length, counts } satisfies GroupData,
      };
    }).sort((a, b) => group === 'state' ? RANK[(a.data as GroupData).key as PodState] - RANK[(b.data as GroupData).key as PodState] : a.name.localeCompare(b.name));
    // Pods reference their platform by its label
    if (group === 'state') for (const p of pods) p.node = T.states[p.node as PodState] || p.node;

    // A target id is an instance id, an IP or a Lambda ARN: link it to the resource with that id in the same region
    const byId = new Map<string, Res>();
    for (const r of res) byId.set(`${r.region}|${r.id}`, r);
    const svcs: Svc3D[] = inv.hubs.map((h) => ({
      id: h.id, ns: h.region, name: h.name, data: h,
      pods: h.targets.map((t) => ({ t, r: byId.get(`${h.region}|${t.id}`) })).filter((x) => x.r).map((x) => ({ id: x.r!.key, ready: x.t.ready })),
    })).filter((h) => !this.prefs.states.length || h.pods.length);
    return { nodes, pods, svcs, waiting: T.waiting };
  }

  private describe(p: NonNullable<Pick3D>): string {
    const T = this.T;
    if (p.kind === 'pod') {
      const r = p.pod.data as Res;
      return [
        `${r.name}`,
        `${r.kind} · ${r.region}`,
        r.id !== r.name ? r.id : '',
        r.status ? `${T.states[r.state]} (${r.status})` : T.states[r.state],
        r.info, r.vpc ? `VPC ${r.vpc}` : '',
      ].filter(Boolean).join('\n');
    }
    if (p.kind === 'node') {
      const d = p.node.data as GroupData;
      return [
        `${T.groups[this.prefs.group]} ${p.node.name}`,
        `${d.n} ${T.res}`,
        ...(Object.keys(d.counts) as PodState[]).filter((s) => d.counts[s]).map((s) => `${T.states[s]} : ${d.counts[s]}`),
      ].join('\n');
    }
    const h = p.svc.data as Hub;
    return [
      `target group ${h.name} · ${h.region}`,
      `${h.targets.filter((t) => t.ready).length}/${h.targets.length} ${T.targets}`,
      ...h.targets.slice(0, 12).map((t) => `${t.ready ? '●' : '○'} ${t.id} ${t.state}`),
    ].join('\n');
  }

  private hovered: Pick3D = null;
  private hover(p: Pick3D, x: number, y: number) {
    this.hovered = p;
    if (!p) { this.tip.hidden = true; return; }
    this.tip.textContent = this.describe(p);
    this.tip.style.left = `${Math.max(0, Math.min(x + 14, this.canvas.clientWidth - 280))}px`;
    this.tip.style.top = `${y + 14}px`;
    this.tip.hidden = false;
  }

  private select(p: Pick3D) {
    this.selected = p;
    if (!p) { this.info.textContent = this.T.pick; this.infoHtml = ''; return; }
    const html = escapeHtml(this.describe(p)) + `\n\n<button type="button" data-act="open" class="${btn}">${this.T.open}</button>`;
    if (html !== this.infoHtml) { this.info.innerHTML = html; this.infoHtml = html; }
  }

  private reselect() {
    const s = this.selected!, w = this.world!;
    const p: Pick3D = s.kind === 'pod' ? ((x) => (x ? { kind: 'pod' as const, pod: x } : null))(w.pods.find((x) => x.id === s.pod.id))
      : s.kind === 'svc' ? ((x) => (x ? { kind: 'svc' as const, svc: x } : null))(w.svcs.find((x) => x.id === s.svc.id))
      : ((x) => (x ? { kind: 'node' as const, node: x } : null))(w.nodes.find((x) => x.name === s.node.name));
    this.select(p);
  }
}
