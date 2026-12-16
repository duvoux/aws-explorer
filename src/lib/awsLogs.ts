// /aws CloudWatch Logs view: log groups and streams, a search (FilterLogEvents) over a time range, a live tail
// (StartLiveTail relayed by the bridge as JSON lines; when it is not available, FilterLogEvents every 2 s),
// and Logs Insights queries. Up to 10 groups at once.

import { call, escapeHtml as esc, streamLines, AwsError } from './aws';
import type { Ctx } from './awsWrite';

const L = {
  fr: {
    groups: 'Groupes de logs', filter: 'filtrer les groupes', streams: 'Flux récents', allStreams: 'tous les flux', pattern: 'motif de filtre CloudWatch (ex. ERROR, "timeout", { $.level = "error" })',
    search: 'rechercher', live: '▶ en direct', stop: '■ arrêter', pause: '⏸ pause', resume: '▶ reprendre', clear: 'effacer', wrap: 'retour à la ligne', insights: 'Logs Insights',
    pick: 'Cochez un ou plusieurs groupes (10 max), puis recherchez ou passez en direct.', max10: '10 groupes au maximum',
    liveOn: (n: number) => `en direct sur ${n} groupe(s) · Live Tail`, polling: (n: number) => `en direct sur ${n} groupe(s) · interrogation toutes les 2 s (Live Tail indisponible)`,
    sampled: 'échantillonné (trop d’événements)', found: (n: number, ms: number) => `${n} événement(s) · ${ms} ms`, none: 'aucun événement',
    query: 'Requête', run: 'exécuter', status: (s: string, n: number, mb: string) => `${s} · ${n} ligne(s) · ${mb} Mo analysés`,
    range: 'période', ended: 'session Live Tail terminée, relancée', cost: 'Live Tail : environ 0,01 $ par minute · Insights : 0,005 $ par Go analysé',
    region: 'région',
  },
  en: {
    groups: 'Log groups', filter: 'filter groups', streams: 'Recent streams', allStreams: 'all streams', pattern: 'CloudWatch filter pattern (e.g. ERROR, "timeout", { $.level = "error" })',
    search: 'search', live: '▶ live', stop: '■ stop', pause: '⏸ pause', resume: '▶ resume', clear: 'clear', wrap: 'wrap lines', insights: 'Logs Insights',
    pick: 'Tick one or more groups (10 max), then search or go live.', max10: '10 groups at most',
    liveOn: (n: number) => `live on ${n} group(s) · Live Tail`, polling: (n: number) => `live on ${n} group(s) · polling every 2 s (Live Tail unavailable)`,
    sampled: 'sampled (too many events)', found: (n: number, ms: number) => `${n} event(s) · ${ms} ms`, none: 'no event',
    query: 'Query', run: 'run', status: (s: string, n: number, mb: string) => `${s} · ${n} row(s) · ${mb} MB scanned`,
    range: 'range', ended: 'Live Tail session ended, restarted', cost: 'Live Tail: about $0.01 per minute · Insights: $0.005 per GB scanned',
    region: 'region',
  },
  es: {
    groups: 'Grupos de logs', filter: 'filtrar grupos', streams: 'Flujos recientes', allStreams: 'todos los flujos', pattern: 'patrón de filtro CloudWatch (p. ej. ERROR, "timeout", { $.level = "error" })',
    search: 'buscar', live: '▶ en directo', stop: '■ detener', pause: '⏸ pausa', resume: '▶ reanudar', clear: 'borrar', wrap: 'ajustar líneas', insights: 'Logs Insights',
    pick: 'Marque uno o varios grupos (10 máx.), luego busque o pase a directo.', max10: '10 grupos como máximo',
    liveOn: (n: number) => `en directo en ${n} grupo(s) · Live Tail`, polling: (n: number) => `en directo en ${n} grupo(s) · consulta cada 2 s (Live Tail no disponible)`,
    sampled: 'muestreado (demasiados eventos)', found: (n: number, ms: number) => `${n} evento(s) · ${ms} ms`, none: 'ningún evento',
    query: 'Consulta', run: 'ejecutar', status: (s: string, n: number, mb: string) => `${s} · ${n} fila(s) · ${mb} MB analizados`,
    range: 'periodo', ended: 'sesión Live Tail terminada, relanzada', cost: 'Live Tail: unos 0,01 $ por minuto · Insights: 0,005 $ por GB analizado',
    region: 'región',
  },
};

const RANGES: [string, number][] = [['5 min', 5], ['15 min', 15], ['1 h', 60], ['3 h', 180], ['12 h', 720], ['24 h', 1440], ['3 d', 4320], ['7 d', 10080], ['30 d', 43200]];
const field = 'bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white text-xs';
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs disabled:opacity-40';
const MAX_LINES = 5000;

interface Group { name: string; arn: string; bytes: number; retention?: number }
interface Ev { t: number; g: string; s: string; m: string; id?: string }

export class LogsView {
  private T;
  private groups: Group[] = [];
  private sel = new Set<string>();
  private stream = '';
  private region = '';
  private live: AbortController | null = null;
  private pollTimer = 0;
  private paused = false;
  private buffer: Ev[] = [];
  private loaded = '';
  private $ = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-l="${s}"]`) as E;

  constructor(private el: HTMLElement, private ctx: Ctx) {
    this.T = L[ctx.lang];
    const T = this.T;
    el.innerHTML = `
      <div class="grid gap-3 items-start lg:grid-cols-[22rem_1fr] text-xs">
        <div class="border border-terminal-green/30 rounded p-2 min-w-0">
          <div class="flex gap-2 mb-2 items-center"><span class="text-terminal-yellow">${T.groups}</span><span data-l="gcount" class="text-terminal-dim"></span>
            <label class="ml-auto text-terminal-dim">${T.region} <select data-l="region" class="${field}"></select></label></div>
          <input data-l="gq" class="${field} w-full mb-2" placeholder="${T.filter}" autocomplete="off" spellcheck="false" />
          <ul data-l="glist" class="overflow-y-auto space-y-0.5" style="height: 34vh"></ul>
          <div class="text-terminal-yellow mt-2 mb-1">${T.streams}</div>
          <ul data-l="slist" class="overflow-y-auto space-y-0.5" style="height: 20vh"></ul>
        </div>
        <div class="border border-terminal-green/30 rounded p-2 min-w-0">
          <div class="flex flex-wrap gap-2 items-center mb-2">
            <input data-l="pat" class="${field} grow min-w-[16rem]" placeholder='${esc(T.pattern)}' autocomplete="off" spellcheck="false" />
            <label class="text-terminal-dim">${T.range} <select data-l="range" class="${field}">${RANGES.map(([l, m]) => `<option value="${m}" ${m === 60 ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
            <button data-l="search" class="${btn}" type="button">⌕ ${T.search}</button>
            <button data-l="live" class="${btn}" type="button">${T.live}</button>
            <button data-l="pause" class="${btn}" type="button" disabled>${T.pause}</button>
            <button data-l="clear" class="${btn}" type="button">${T.clear}</button>
            <label class="text-terminal-dim flex items-center gap-1"><input data-l="wrap" type="checkbox" checked /> ${T.wrap}</label>
          </div>
          <p data-l="status" class="text-terminal-dim mb-1"></p>
          <div data-l="out" class="font-mono bg-black/40 rounded p-2 overflow-auto" style="height: 52vh"></div>
          <details data-l="ins" class="mt-2"><summary class="text-terminal-yellow cursor-pointer">${T.insights}</summary>
            <textarea data-l="q" rows="3" spellcheck="false" class="w-full mt-1 bg-black/40 border border-terminal-green/30 rounded p-2 text-terminal-white">fields @timestamp, @logStream, @message\n| sort @timestamp desc\n| limit 200</textarea>
            <div class="flex gap-2 items-center"><button data-l="qrun" class="${btn}" type="button">▶ ${T.run}</button><span data-l="qstatus" class="text-terminal-dim"></span></div>
            <div data-l="qout" class="mt-2 overflow-auto" style="max-height: 50vh"></div>
          </details>
          <p class="text-terminal-dim mt-2">${T.cost}</p>
        </div>
      </div>`;
    this.$('gq').addEventListener('input', () => this.renderGroups());
    this.$('glist').addEventListener('click', (e) => {
      const t = e.target as HTMLElement;
      const li = t.closest('[data-g]') as HTMLElement | null;
      if (!li) return;
      const name = li.dataset.g!;
      if (t.matches('input[type=checkbox]')) {
        if ((t as HTMLInputElement).checked) {
          if (this.sel.size >= 10) { (t as HTMLInputElement).checked = false; ctx.msg(this.T.max10); return; }
          this.sel.add(name);
        } else this.sel.delete(name);
      } else { this.sel = new Set([name]); }
      this.stream = '';
      this.renderGroups();
      this.loadStreams();
      if (this.live) this.restartLive(); else if (!t.matches('input[type=checkbox]')) this.search();
    });
    this.$('slist').addEventListener('click', (e) => {
      const li = (e.target as HTMLElement).closest('[data-s]') as HTMLElement | null;
      if (!li) return;
      this.stream = li.dataset.s!;
      this.renderStreams();
      if (this.live) this.restartLive(); else this.search();
    });
    this.$<HTMLSelectElement>('region').addEventListener('change', () => { this.stopLive(); this.region = this.$<HTMLSelectElement>('region').value; this.sel.clear(); this.loaded = ''; this.load(); });
    this.$('search').addEventListener('click', () => this.search());
    this.$<HTMLInputElement>('pat').addEventListener('keydown', (e) => { if (e.key === 'Enter') { if (this.live) this.restartLive(); else this.search(); } });
    this.$('live').addEventListener('click', () => (this.live ? this.stopLive() : this.startLive()));
    this.$('pause').addEventListener('click', () => {
      this.paused = !this.paused;
      this.$('pause').textContent = this.paused ? this.T.resume : this.T.pause;
      if (!this.paused) { this.append(this.buffer); this.buffer = []; }
    });
    this.$('clear').addEventListener('click', () => { this.$('out').innerHTML = ''; });
    this.$<HTMLInputElement>('wrap').addEventListener('change', () => this.wrap());
    this.$('out').addEventListener('click', (e) => {
      const m = (e.target as HTMLElement).closest('[data-m]') as HTMLElement | null;
      if (!m) return;
      const txt = m.dataset.raw ?? m.textContent ?? '';
      if (m.dataset.pretty) { m.textContent = txt; delete m.dataset.pretty; return; }
      try { m.dataset.raw = txt; m.textContent = JSON.stringify(JSON.parse(txt.slice(txt.indexOf('{'))), null, 2); m.dataset.pretty = '1'; } catch { /* not JSON */ }
    });
    this.$('qrun').addEventListener('click', () => this.insights());
    this.wrap();
  }

  /** Opens the view, optionally on given log groups (names) */
  open(o: { groups?: string[]; region?: string } = {}) {
    const info = this.ctx.info();
    if (!info) return;
    const rs = this.$<HTMLSelectElement>('region');
    if (!rs.options.length) rs.innerHTML = info.regions.map((r) => `<option>${r}</option>`).join('');
    const want = o.region ?? (this.region || this.ctx.region());
    if (want !== this.region) { this.stopLive(); this.region = want; this.loaded = ''; this.sel.clear(); }
    rs.value = this.region;
    if (o.groups?.length) { this.sel = new Set(o.groups.slice(0, 10)); this.stream = ''; }
    this.load().then(() => { if (o.groups?.length) { this.loadStreams(); this.search(); } });
  }

  hide() { this.stopLive(); }

  private wrap() { this.$('out').style.whiteSpace = this.$<HTMLInputElement>('wrap').checked ? 'pre-wrap' : 'pre'; }

  private async load() {
    if (this.loaded === this.region) { this.renderGroups(); return; }
    this.$('glist').innerHTML = '<li class="text-terminal-dim">…</li>';
    try {
      const r = await call(this.ctx.bridge()!, 'logs', 'DescribeLogGroups', this.region, {}, 5000);
      this.groups = (r.result.logGroups ?? []).map((g: any) => ({ name: g.logGroupName, arn: g.logGroupArn ?? String(g.arn ?? '').replace(/:\*$/, ''), bytes: g.storedBytes ?? 0, retention: g.retentionInDays }));
      this.loaded = this.region;
    } catch (e) { this.$('glist').innerHTML = `<li class="text-terminal-red">${esc((e as Error).message)}</li>`; return; }
    this.renderGroups();
    if (!this.sel.size) this.status(this.T.pick);
  }

  private renderGroups() {
    const q = this.$<HTMLInputElement>('gq').value.trim().toLowerCase();
    const list = this.groups.filter((g) => !q || g.name.toLowerCase().includes(q));
    this.$('gcount').textContent = `${this.sel.size ? this.sel.size + ' / ' : ''}${this.groups.length}`;
    const size = (b: number) => (b > 2 ** 30 ? (b / 2 ** 30).toFixed(1) + ' GiB' : b > 2 ** 20 ? Math.round(b / 2 ** 20) + ' MiB' : Math.round(b / 1024) + ' KiB');
    this.$('glist').innerHTML = list.slice(0, 2000).map((g) => `<li data-g="${esc(g.name)}" class="pick flex gap-1 items-center ${this.sel.has(g.name) ? 'on' : ''}"><input type="checkbox" ${this.sel.has(g.name) ? 'checked' : ''} />
      <span class="truncate grow text-terminal-white" title="${esc(g.name)}">${esc(g.name)}</span><span class="text-terminal-dim">${size(g.bytes)}${g.retention ? ' · ' + g.retention + 'd' : ''}</span></li>`).join('');
  }

  private async loadStreams() {
    const g = [...this.sel][0];
    const ul = this.$('slist');
    if (!g || this.sel.size !== 1) { ul.innerHTML = ''; return; }
    ul.innerHTML = '<li class="text-terminal-dim">…</li>';
    try {
      const r = await call(this.ctx.bridge()!, 'logs', 'DescribeLogStreams', this.region, { logGroupName: g, orderBy: 'LastEventTime', descending: true, limit: 50 }, 50);
      this.streams = (r.result.logStreams ?? []).map((s: any) => ({ name: s.logStreamName, last: s.lastEventTimestamp ?? s.lastIngestionTime ?? 0 }));
      this.renderStreams();
    } catch (e) { ul.innerHTML = `<li class="text-terminal-red">${esc((e as Error).message)}</li>`; }
  }
  private streams: { name: string; last: number }[] = [];
  private renderStreams() {
    this.$('slist').innerHTML = `<li data-s="" class="pick ${this.stream ? '' : 'on'} text-terminal-green">${this.T.allStreams}</li>` + this.streams.map((s) =>
      `<li data-s="${esc(s.name)}" class="pick ${this.stream === s.name ? 'on' : ''} flex gap-2"><span class="truncate grow text-terminal-white" title="${esc(s.name)}">${esc(s.name)}</span><span class="text-terminal-dim">${s.last ? new Date(s.last).toLocaleString(this.ctx.lang) : ''}</span></li>`).join('');
  }

  private status(t: string, cls = 'text-terminal-dim') { const p = this.$('status'); p.textContent = t; p.className = `${cls} mb-1`; }

  private selected() { return this.groups.filter((g) => this.sel.has(g.name)); }

  private line(e: Ev, multi: boolean) {
    const m = e.m.replace(/\n$/, '');
    const lvl = /\b(ERROR|FATAL|CRITICAL|Exception|Traceback|panic)\b/.test(m) ? 'text-terminal-red' : /\b(WARN|WARNING)\b/.test(m) ? 'text-terminal-yellow' : 'text-terminal-white';
    const src = multi ? `${e.g.split(':log-group:').pop()!.replace(/:\*$/, '')} ` : '';
    return `<div><span class="text-terminal-dim">${new Date(e.t).toISOString().replace('T', ' ').slice(0, 23)} ${esc(src)}${esc(e.s.length > 40 ? '…' + e.s.slice(-38) : e.s)} </span><span data-m class="${lvl} cursor-pointer">${esc(m)}</span></div>`;
  }

  private append(evs: Ev[]) {
    if (!evs.length) return;
    if (this.paused) { this.buffer.push(...evs); this.buffer = this.buffer.slice(-MAX_LINES); return; }
    const out = this.$('out');
    const atEnd = out.scrollTop + out.clientHeight >= out.scrollHeight - 30;
    out.insertAdjacentHTML('beforeend', evs.map((e) => this.line(e, this.sel.size > 1)).join(''));
    while (out.childElementCount > MAX_LINES) out.firstElementChild!.remove();
    if (atEnd) out.scrollTop = out.scrollHeight;
  }

  /** FilterLogEvents over the period, every selected group, merged by time */
  private async search() {
    const gs = this.selected();
    if (!gs.length) { this.status(this.T.pick); return; }
    this.stopLive();
    const t0 = performance.now();
    const minutes = Number(this.$<HTMLSelectElement>('range').value);
    this.status('…');
    this.$('out').innerHTML = '';
    try {
      const all = (await Promise.all(gs.map((g) => this.filter(g, Date.now() - minutes * 6e4, 2000)))).flat().sort((a, b) => a.t - b.t);
      this.append(all.slice(-MAX_LINES));
      this.status(all.length ? this.T.found(all.length, Math.round(performance.now() - t0)) : this.T.none);
    } catch (e) { this.status((e as Error).message, 'text-terminal-red'); }
  }

  private async filter(g: Group, start: number, max: number): Promise<Ev[]> {
    const p: Record<string, unknown> = { logGroupName: g.name, startTime: start, interleaved: true };
    const pat = this.$<HTMLInputElement>('pat').value.trim();
    if (pat) p.filterPattern = pat;
    if (this.stream && this.sel.size === 1) p.logStreamNames = [this.stream];
    const r = await call(this.ctx.bridge()!, 'logs', 'FilterLogEvents', this.region, p, max);
    return (r.result.events ?? []).map((e: any) => ({ t: e.timestamp, g: g.arn, s: e.logStreamName ?? '', m: e.message ?? '', id: e.eventId }));
  }

  private restartLive() { if (this.live) { this.stopLive(); this.startLive(); } }

  private stopLive() {
    this.live?.abort();
    this.live = null;
    clearInterval(this.pollTimer);
    this.$('live').textContent = this.T.live;
    this.$<HTMLButtonElement>('pause').disabled = true;
  }

  private startLive() {
    const gs = this.selected();
    if (!gs.length) { this.status(this.T.pick); return; }
    const ctl = (this.live = new AbortController());
    this.$('live').textContent = this.T.stop;
    this.$<HTMLButtonElement>('pause').disabled = false;
    this.status('…');
    const pat = this.$<HTMLInputElement>('pat').value.trim();
    const body = { region: this.region, groups: gs.map((g) => g.arn), pattern: pat || undefined, streams: this.stream && gs.length === 1 ? [this.stream] : undefined };
    let got = false;
    const run = () => streamLines(this.ctx.bridge()!, '/tail', body, (o) => {
      got = true;
      if (o.start !== undefined) this.status(this.T.liveOn(gs.length), 'text-terminal-green');
      if (o.events) {
        this.append(o.events.map((e: any) => ({ t: e.t, g: e.g, s: e.s, m: e.m })));
        if (o.sampled) this.status(`${this.T.liveOn(gs.length)} · ${this.T.sampled}`, 'text-terminal-yellow');
      } else if (o.error) throw new AwsError(502, o.message || o.error, o.error);
    }, ctl.signal);
    const loop = async () => {
      try {
        await run();
        if (!ctl.signal.aborted) { this.status(this.T.ended, 'text-terminal-yellow'); return loop(); }
      } catch (e) {
        if (ctl.signal.aborted) return;
        if (got) { setTimeout(() => { if (!ctl.signal.aborted) loop(); }, 2000); return; }
        this.poll(gs, ctl, (e as Error).message);
      }
    };
    loop();
  }

  /** Fallback: FilterLogEvents every 2 s from the last event seen */
  private poll(gs: Group[], ctl: AbortController, why: string) {
    this.status(this.T.polling(gs.length), 'text-terminal-yellow');
    this.$('status').title = why;
    const since = new Map(gs.map((g) => [g.name, Date.now() - 60e3]));
    const seen = new Set<string>();
    const tick = async () => {
      if (ctl.signal.aborted || document.hidden) return;
      try {
        const evs = (await Promise.all(gs.map(async (g) => {
          const l = await this.filter(g, since.get(g.name)!, 1000);
          if (l.length) since.set(g.name, Math.max(...l.map((e) => e.t)) - 2000);
          return l;
        }))).flat().filter((e) => !seen.has(e.id!) && (seen.add(e.id!), true)).sort((a, b) => a.t - b.t);
        if (seen.size > 20000) seen.clear();
        if (!ctl.signal.aborted) this.append(evs);
      } catch (e) { if (!ctl.signal.aborted) this.status((e as Error).message, 'text-terminal-red'); }
    };
    tick();
    this.pollTimer = window.setInterval(tick, 2000);
  }

  private async insights() {
    const gs = this.selected();
    if (!gs.length) { this.status(this.T.pick); return; }
    const b = this.ctx.bridge()!;
    const minutes = Number(this.$<HTMLSelectElement>('range').value);
    const st = this.$('qstatus'), out = this.$('qout');
    st.textContent = '…';
    out.innerHTML = '';
    try {
      const end = Math.floor(Date.now() / 1000);
      const { queryId } = (await call(b, 'logs', 'StartQuery', this.region, { logGroupNames: gs.map((g) => g.name), startTime: end - minutes * 60, endTime: end, queryString: this.$<HTMLTextAreaElement>('q').value, limit: 10000 })).result;
      for (;;) {
        await new Promise((r) => setTimeout(r, 1000));
        const r = (await call(b, 'logs', 'GetQueryResults', this.region, { queryId })).result;
        const rows: any[][] = r.results ?? [];
        st.textContent = this.T.status(r.status, rows.length, ((r.statistics?.bytesScanned ?? 0) / 2 ** 20).toFixed(1));
        if (rows.length || r.status !== 'Running') {
          const cols = [...new Set(rows.flatMap((x) => x.map((c: any) => c.field)).filter((f) => f !== '@ptr'))];
          out.innerHTML = `<table class="w-full text-left whitespace-nowrap"><thead class="sticky top-0 bg-terminal-bg text-terminal-yellow"><tr>${cols.map((c) => `<th class="px-2">${esc(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((x) => {
            const o = Object.fromEntries(x.map((c: any) => [c.field, c.value]));
            return `<tr>${cols.map((c) => `<td class="px-2 align-top ${c === '@message' ? 'whitespace-pre-wrap' : ''}">${esc(String(o[c] ?? ''))}</td>`).join('')}</tr>`;
          }).join('')}</tbody></table>`;
        }
        if (!['Running', 'Scheduled'].includes(r.status)) break;
      }
    } catch (e) { st.textContent = (e as Error).message; st.className = 'text-terminal-red'; }
  }
}
