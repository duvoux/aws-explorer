// /aws CloudTrail view: LookupEvents (the last 90 days of management events, free) with one attribute filter, a
// time range, "changes only" / "errors only", newest first, auto-refresh. A click on a user, an event name or a
// resource pivots the filter on it; resources known to the inventory open in it.

import { LOOK } from './awsLook';
import { call, escapeHtml as esc } from './aws';
import { DELETE } from './awsHistory';
import type { Ctx } from './awsWrite';

const ATTRS = ['', 'EventName', 'Username', 'ResourceName', 'ResourceType', 'EventSource', 'AccessKeyId', 'EventId', 'ReadOnly'];
/** column titles: capitals in the terminal look only */
const head = (s: string) => (LOOK ? s[0] + s.slice(1).toLowerCase() : s);
const L = {
  fr: {
    attr: 'filtre', none: '(aucun)', value: 'valeur', range: 'période', writes: 'modifications seulement', dels: 'suppressions seulement', errors: 'erreurs seulement', max: 'max', every: 'actualisation', off: 'manuelle',
    search: 'rechercher', time: 'HEURE', event: 'ÉVÉNEMENT', user: 'UTILISATEUR', source: 'SOURCE', res: 'RESSOURCES', ip: 'IP', err: 'ERREUR',
    found: (n: number, s: number, ms: number) => `${n} événement(s)${s !== n ? ` (${s} lus)` : ''} · ${ms} ms`, region: 'région',
    help: 'Événements de gestion des 90 derniers jours dans cette région (IAM, CloudFront, Route 53 : us-east-1). Clic sur une valeur : filtrer dessus ; sur une ligne : le détail.',
    open: 'ouvrir dans l’inventaire',
  },
  en: {
    attr: 'filter', none: '(none)', value: 'value', range: 'range', writes: 'changes only', dels: 'deletions only', errors: 'errors only', max: 'max', every: 'refresh', off: 'manual',
    search: 'search', time: 'TIME', event: 'EVENT', user: 'USER', source: 'SOURCE', res: 'RESOURCES', ip: 'IP', err: 'ERROR',
    found: (n: number, s: number, ms: number) => `${n} event(s)${s !== n ? ` (${s} read)` : ''} · ${ms} ms`, region: 'region',
    help: 'Management events of the last 90 days in this region (IAM, CloudFront, Route 53: us-east-1). Click a value to filter on it, a row for the details.',
    open: 'open in the inventory',
  },
  es: {
    attr: 'filtro', none: '(ninguno)', value: 'valor', range: 'periodo', writes: 'solo cambios', dels: 'solo eliminaciones', errors: 'solo errores', max: 'máx.', every: 'actualización', off: 'manual',
    search: 'buscar', time: 'HORA', event: 'EVENTO', user: 'USUARIO', source: 'ORIGEN', res: 'RECURSOS', ip: 'IP', err: 'ERROR',
    found: (n: number, s: number, ms: number) => `${n} evento(s)${s !== n ? ` (${s} leídos)` : ''} · ${ms} ms`, region: 'región',
    help: 'Eventos de gestión de los últimos 90 días en esta región (IAM, CloudFront, Route 53: us-east-1). Clic en un valor para filtrar; en una fila, el detalle.',
    open: 'abrir en el inventario',
  },
};
const RANGES: [string, number][] = [['1 h', 1], ['6 h', 6], ['24 h', 24], ['3 d', 72], ['7 d', 168], ['30 d', 720], ['90 d', 2160]];
const field = 'bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white text-xs';
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs';

interface Row { id: string; time: string; name: string; user: string; source: string; ro: boolean; err: string; ip: string; res: { type: string; name: string }[]; raw: any }

export class TrailView {
  private T;
  private rows: Row[] = [];
  private timer = 0;
  private region = '';
  private ctl: AbortController | null = null;
  private $ = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-t="${s}"]`) as E;

  constructor(private el: HTMLElement, private ctx: Ctx) {
    const T = (this.T = L[ctx.lang]);
    el.innerHTML = `
      <div class="text-xs">
        <div class="flex flex-wrap gap-2 items-center mb-2">
          <label class="text-terminal-dim">${T.region} <select data-t="region" class="${field}"></select></label>
          <label class="text-terminal-dim">${T.attr} <select data-t="attr" class="${field}">${ATTRS.map((a) => `<option value="${a}">${a || T.none}</option>`).join('')}</select></label>
          <input data-t="value" class="${field} w-64" placeholder="${T.value}" autocomplete="off" spellcheck="false" list="aws-trail-dl" />
          <datalist id="aws-trail-dl"><option>true</option><option>false</option></datalist>
          <label class="text-terminal-dim">${T.range} <select data-t="range" class="${field}">${RANGES.map(([l, h]) => `<option value="${h}" ${h === 24 ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
          <label class="text-terminal-dim flex items-center gap-1"><input data-t="writes" type="checkbox" checked /> ${T.writes}</label>
          <label class="text-terminal-dim flex items-center gap-1" title="Delete*, Terminate*, Remove*, Deregister*…"><input data-t="dels" type="checkbox" /> ${T.dels}</label>
          <label class="text-terminal-dim flex items-center gap-1"><input data-t="errors" type="checkbox" /> ${T.errors}</label>
          <label class="text-terminal-dim">${T.max} <select data-t="max" class="${field}"><option>50</option><option selected>200</option><option>1000</option><option>5000</option></select></label>
          <label class="text-terminal-dim">${T.every} <select data-t="every" class="${field}"><option value="0">${T.off}</option><option value="15">15 s</option><option value="30">30 s</option><option value="60">1 min</option><option value="300">5 min</option></select></label>
          <button data-t="go" class="${btn}" type="button">⌕ ${T.search}</button>
          <span data-t="status" class="text-terminal-dim"></span>
        </div>
        <p class="text-terminal-dim mb-2">${T.help}</p>
        <div class="border border-terminal-green/30 rounded overflow-auto" style="height: 50vh">
          <table class="w-full text-left whitespace-nowrap"><thead class="sticky top-0 bg-terminal-bg text-terminal-yellow"><tr>
            <th>${head(T.time)}</th><th>${head(T.event)}</th><th>${head(T.user)}</th><th>${head(T.source)}</th><th>${head(T.res)}</th><th>${T.ip}</th><th>${head(T.err)}</th></tr></thead>
          <tbody data-t="body"></tbody></table>
        </div>
        <pre data-t="detail" class="mt-2 p-2 bg-black/40 rounded overflow-auto whitespace-pre-wrap break-all text-terminal-white" style="max-height: 40vh" hidden></pre>
      </div>`;
    this.$('go').addEventListener('click', () => this.load());
    this.$<HTMLInputElement>('value').addEventListener('keydown', (e) => { if (e.key === 'Enter') this.load(); });
    this.$('region').addEventListener('change', () => { this.region = this.$<HTMLSelectElement>('region').value; this.load(); });
    for (const k of ['attr', 'range', 'max']) this.$(k).addEventListener('change', () => this.load());
    this.$('writes').addEventListener('change', () => this.load());
    this.$('errors').addEventListener('change', () => this.render());
    // deletions: CloudTrail filters the changes, the page keeps the destructive ones
    this.$('dels').addEventListener('change', () => { if (this.$<HTMLInputElement>('dels').checked && !this.$<HTMLInputElement>('writes').checked) { this.$<HTMLInputElement>('writes').checked = true; this.load(); } else this.render(); });
    this.$('every').addEventListener('change', () => this.schedule());
    this.$('body').addEventListener('click', (e) => {
      const t = e.target as HTMLElement;
      const piv = t.closest('[data-pivot]') as HTMLElement | null;
      if (piv) {
        const [a, ...v] = piv.dataset.pivot!.split('|');
        const known = a === 'ResourceName' && this.findRes(v.join('|'));
        if (known && (e as MouseEvent).altKey === false && piv.dataset.known) { ctx.openRes(known.key); return; }
        this.$<HTMLSelectElement>('attr').value = a;
        this.$<HTMLInputElement>('value').value = v.join('|');
        this.load();
        return;
      }
      const tr = t.closest('tr[data-i]') as HTMLElement | null;
      if (!tr) return;
      const d = this.$('detail');
      d.hidden = false;
      d.textContent = JSON.stringify(this.rows[Number(tr.dataset.i)].raw, null, 2);
    });
  }

  private findRes(name: string) {
    return this.ctx.inv()?.res.find((r) => r.id === name || r.name === name || (r.id.startsWith('arn:') && r.id.endsWith(name)));
  }

  /** Opens the view, optionally filtered (from a resource: ResourceName = its id or name) */
  open(o: { attr?: string; value?: string; region?: string } = {}) {
    const info = this.ctx.info();
    if (!info) return;
    const rs = this.$<HTMLSelectElement>('region');
    if (!rs.options.length) rs.innerHTML = info.regions.map((r) => `<option>${r}</option>`).join('');
    this.region = o.region ?? (this.region || this.ctx.region());
    rs.value = this.region;
    if (o.attr !== undefined) {
      this.$<HTMLSelectElement>('attr').value = o.attr;
      this.$<HTMLInputElement>('value').value = o.value ?? '';
      // from a resource: every event, reads included
      this.$<HTMLInputElement>('writes').checked = false;
    }
    this.load();
    this.schedule();
  }

  hide() { clearInterval(this.timer); this.ctl?.abort(); }

  private schedule() {
    clearInterval(this.timer);
    const s = Number(this.$<HTMLSelectElement>('every').value);
    if (s) this.timer = window.setInterval(() => { if (!document.hidden && !this.el.hidden) this.load(true); }, s * 1000);
  }

  private async load(quiet = false) {
    const b = this.ctx.bridge();
    if (!b) return;
    this.ctl?.abort();
    const ctl = (this.ctl = new AbortController());
    const attr = this.$<HTMLSelectElement>('attr').value, value = this.$<HTMLInputElement>('value').value.trim();
    const hours = Number(this.$<HTMLSelectElement>('range').value);
    const p: Record<string, unknown> = { StartTime: new Date(Date.now() - hours * 3.6e6).toISOString(), EndTime: new Date().toISOString() };
    if (attr && value) p.LookupAttributes = [{ AttributeKey: attr, AttributeValue: value }];
    // "changes only" without another filter: let CloudTrail do it
    else if (this.$<HTMLInputElement>('writes').checked) p.LookupAttributes = [{ AttributeKey: 'ReadOnly', AttributeValue: 'false' }];
    if (!quiet) this.$('status').textContent = '…';
    const t0 = performance.now();
    try {
      const r = await call(b, 'cloudtrail', 'LookupEvents', this.$<HTMLSelectElement>('region').value, p, Number(this.$<HTMLSelectElement>('max').value), ctl.signal);
      if (ctl.signal.aborted) return;
      this.rows = (r.result.Events ?? []).map((e: any) => {
        let ev: any = {};
        try { ev = JSON.parse(e.CloudTrailEvent ?? '{}'); } catch { /* keep the summary */ }
        return {
          id: e.EventId, time: e.EventTime, name: e.EventName, user: e.Username ?? ev.userIdentity?.arn?.split('/').pop() ?? ev.userIdentity?.invokedBy ?? '', source: String(e.EventSource ?? '').replace('.amazonaws.com', ''),
          ro: e.ReadOnly === 'true' || ev.readOnly === true, err: ev.errorCode ? `${ev.errorCode}${ev.errorMessage ? ': ' + ev.errorMessage : ''}` : '', ip: ev.sourceIPAddress ?? '',
          res: (e.Resources ?? []).map((x: any) => ({ type: x.ResourceType ?? '', name: x.ResourceName ?? '' })), raw: { ...e, CloudTrailEvent: ev },
        } as Row;
      }).sort((a: Row, b: Row) => b.time.localeCompare(a.time));
      this.render(Math.round(performance.now() - t0));
    } catch (e) {
      if (!ctl.signal.aborted) this.$('status').textContent = (e as Error).message;
    }
  }

  private ms = 0;
  private render(ms = this.ms) {
    this.ms = ms;
    const writes = this.$<HTMLInputElement>('writes').checked, errors = this.$<HTMLInputElement>('errors').checked, dels = this.$<HTMLInputElement>('dels').checked;
    const list = this.rows.filter((r) => (!writes || !r.ro) && (!errors || r.err) && (!dels || DELETE.test(r.name)));
    const piv = (a: string, v: string, label = v, cls = 'text-terminal-white') => v ? `<span data-pivot="${esc(a)}|${esc(v)}" class="${cls} hover:underline cursor-pointer">${esc(label)}</span>` : '';
    this.$('body').innerHTML = list.map((r) => `<tr data-i="${this.rows.indexOf(r)}" class="${r.err ? 'bg-terminal-red/10' : ''}">
      <td class="text-terminal-dim">${esc(new Date(r.time).toLocaleString(this.ctx.lang))}</td>
      <td>${piv('EventName', r.name, r.name, r.ro ? 'text-terminal-dim' : DELETE.test(r.name) ? 'text-terminal-red' : 'text-terminal-yellow')}</td>
      <td>${piv('Username', r.user)}</td>
      <td>${piv('EventSource', r.source + '.amazonaws.com', r.source, 'text-terminal-dim')}</td>
      <td>${r.res.slice(0, 4).map((x) => { const k = this.findRes(x.name); return `<span data-pivot="ResourceName|${esc(x.name)}" ${k ? `data-known="1" data-key="${esc(k.key)}"` : ''} title="${esc(x.type)}${k ? ' · ' + esc(this.T.open) : ''}" class="${k ? 'text-terminal-cyan underline' : 'text-terminal-white'} cursor-pointer">${esc(x.name.length > 50 ? '…' + x.name.slice(-48) : x.name)}</span>`; }).join(' ')}${r.res.length > 4 ? ` +${r.res.length - 4}` : ''}</td>
      <td class="text-terminal-dim">${esc(r.ip)}</td>
      <td class="text-terminal-red">${esc(r.err.slice(0, 80))}</td></tr>`).join('');
    this.$('status').textContent = this.T.found(list.length, this.rows.length, ms);
  }
}
