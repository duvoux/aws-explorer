// /aws: who created, changed or deleted a resource, and when. CloudTrail LookupEvents (management events of the last
// 90 days, free, 2 calls a second per region) on the resource's name, read when its detail opens; changes only, newest
// first. A deletion found is put first: who, when, from where, how (console, CLI, SDK, an AWS service).

import { call, escapeHtml as esc, type Bridge } from './aws';

type Lang = 'fr' | 'en' | 'es';
const L = {
  fr: {
    title: '🕵 historique', loading: 'lecture de CloudTrail…', none: (r: string) => `aucune modification sur 90 jours dans ${r} (CloudTrail, événements de gestion)`,
    deleted: 'supprimé', created: 'créé', changed: 'dernière modification', by: 'par', from: 'depuis', ago: (s: string) => `il y a ${s}`, more: (n: number) => `${n} modification(s)`,
    all: 'tout voir dans CloudTrail', err: 'CloudTrail illisible', via: { console: 'console', cli: 'CLI', sdk: 'SDK', service: 'service AWS', tf: 'Terraform', page: 'cette page' },
    note: 'CloudTrail garde 90 jours d’événements de gestion ; au-delà, ou pour un autre compte, il faut un trail vers S3.',
  },
  en: {
    title: '🕵 history', loading: 'reading CloudTrail…', none: (r: string) => `no change in 90 days in ${r} (CloudTrail, management events)`,
    deleted: 'deleted', created: 'created', changed: 'last change', by: 'by', from: 'from', ago: (s: string) => `${s} ago`, more: (n: number) => `${n} change(s)`,
    all: 'see all in CloudTrail', err: 'CloudTrail unreadable', via: { console: 'console', cli: 'CLI', sdk: 'SDK', service: 'AWS service', tf: 'Terraform', page: 'this page' },
    note: 'CloudTrail keeps 90 days of management events; beyond that, or for another account, a trail to S3 is needed.',
  },
  es: {
    title: '🕵 historial', loading: 'leyendo CloudTrail…', none: (r: string) => `ningún cambio en 90 días en ${r} (CloudTrail, eventos de gestión)`,
    deleted: 'eliminado', created: 'creado', changed: 'último cambio', by: 'por', from: 'desde', ago: (s: string) => `hace ${s}`, more: (n: number) => `${n} cambio(s)`,
    all: 'ver todo en CloudTrail', err: 'CloudTrail ilegible', via: { console: 'consola', cli: 'CLI', sdk: 'SDK', service: 'servicio AWS', tf: 'Terraform', page: 'esta página' },
    note: 'CloudTrail guarda 90 días de eventos de gestión; más allá, o para otra cuenta, hace falta un trail hacia S3.',
  },
};

export const DELETE = /^(Delete|Terminate|Remove|Deregister|Purge|Release|ScheduleKeyDeletion|DisableKey|CancelSpot|Revoke)/;
const CREATE = /^(Create|Run|Register|Allocate|Put(Bucket|Function)?$|Import|Launch|Request|Issue|Publish)/;

export interface HistEvent { time: string; name: string; who: string; kind: string; ip: string; via: string; err: string; id: string }

/** who made the call: a user, a role session (role/session), the root account, or an AWS service */
function who(ev: any, username?: string): { who: string; kind: string } {
  const u = ev.userIdentity ?? {};
  if (u.type === 'Root') return { who: 'root', kind: 'Root' };
  if (u.type === 'AWSService' || (!u.type && ev.invokedBy)) return { who: u.invokedBy ?? ev.invokedBy ?? 'AWS', kind: 'AWSService' };
  if (u.type === 'AssumedRole') {
    const role = u.sessionContext?.sessionIssuer?.userName ?? String(u.arn ?? '').split('/')[1] ?? '';
    const sess = String(u.arn ?? '').split('/').pop() ?? '';
    return { who: role && sess && sess !== role ? `${role}/${sess}` : role || sess, kind: 'AssumedRole' };
  }
  return { who: u.userName ?? username ?? String(u.arn ?? '').split('/').pop() ?? '?', kind: u.type ?? '' };
}
function via(ev: any): keyof typeof L.en.via | '' {
  const a = String(ev.userAgent ?? '');
  if (/duvoux\.net\/aws|duvoux-aws-bridge/.test(a)) return 'page';
  if (ev.userIdentity?.type === 'AWSService' || /\.amazonaws\.com$/.test(a)) return 'service';
  if (/terraform/i.test(a)) return 'tf';
  if (/aws-cli/i.test(a)) return 'cli';
  if (/console|signin|AWS Internal|Mozilla/i.test(a)) return 'console';
  return a ? 'sdk' : '';
}

/** the changes CloudTrail knows for this resource name (newest first) */
export async function historyOf(b: Bridge, region: string, name: string, signal?: AbortSignal): Promise<HistEvent[]> {
  const r = await call(b, 'cloudtrail', 'LookupEvents', region, { LookupAttributes: [{ AttributeKey: 'ResourceName', AttributeValue: name }] }, 200, signal);
  return (r.result.Events ?? []).map((e: any) => {
    let ev: any = {};
    try { ev = JSON.parse(e.CloudTrailEvent ?? '{}'); } catch { /* the summary is enough */ }
    if (e.ReadOnly === 'true' || ev.readOnly === true) return null;
    const w = who(ev, e.Username);
    return { time: e.EventTime, name: e.EventName, who: w.who, kind: w.kind, ip: ev.sourceIPAddress ?? '', via: via(ev), err: ev.errorCode ?? '', id: e.EventId } as HistEvent;
  }).filter(Boolean).sort((a: HistEvent, b: HistEvent) => b.time.localeCompare(a.time));
}

function ago(t: string, lang: Lang): string {
  const s = Math.max(0, (Date.now() - Date.parse(t)) / 1000);
  const v = s < 3600 ? `${Math.max(1, Math.round(s / 60))} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} ${lang === 'en' ? 'd' : 'j'}`;
  return L[lang].ago(lang === 'es' ? v.replace(' j', ' d') : v);
}

const cache = new Map<string, { at: number; ev: HistEvent[] }>();

/** Fills `el` with the history of the resource; returns a cancel function. onAll opens the CloudTrail tab on it. */
export function showHistory(el: HTMLElement, o: { lang: Lang; bridge: Bridge; region: string; names: string[]; onAll: (name: string) => void; onUser: (user: string) => void }): () => void {
  const T = L[o.lang];
  const ctl = new AbortController();
  const key = `${o.region}|${o.names.join('|')}`;
  el.innerHTML = `<b class="text-terminal-yellow">${T.title}</b> <span class="text-terminal-dim">${T.loading}</span>`;
  const line = (label: string, e: HistEvent, cls: string) => `<div class="flex flex-wrap gap-x-2"><b class="${cls}">${label}</b>
    <span class="text-terminal-white">${esc(new Date(e.time).toLocaleString(o.lang))}</span><span class="text-terminal-dim">(${esc(ago(e.time, o.lang))})</span>
    <span>${T.by} <button type="button" data-user="${esc(e.who)}" class="text-terminal-cyan hover:underline">${esc(e.who)}</button>${e.kind === 'Root' ? ' <b class="text-terminal-red">root</b>' : ''}</span>
    ${e.via ? `<span class="text-terminal-dim">· ${esc(T.via[e.via as keyof typeof T.via] ?? e.via)}</span>` : ''}${e.ip ? `<span class="text-terminal-dim">· ${T.from} ${esc(e.ip)}</span>` : ''}
    <span class="text-terminal-dim">· ${esc(e.name)}${e.err ? ` <span class="text-terminal-red">✗ ${esc(e.err)}</span>` : ''}</span></div>`;
  const render = (ev: HistEvent[], name: string) => {
    if (!ev.length) { el.innerHTML = `<b class="text-terminal-yellow">${T.title}</b> <span class="text-terminal-dim">${esc(T.none(o.region))}</span>`; return; }
    const ok = ev.filter((e) => !e.err);
    const del = ok.find((e) => DELETE.test(e.name));
    const made = [...ok].reverse().find((e) => CREATE.test(e.name));
    const last = ok.find((e) => e !== del && e !== made);
    el.innerHTML = `<div class="flex flex-wrap gap-2 items-baseline mb-1"><b class="text-terminal-yellow">${T.title}</b>
      <button type="button" data-all class="text-terminal-cyan hover:underline">${T.more(ev.length)} · ${T.all}</button></div>
      ${del ? line(`✕ ${T.deleted}`, del, 'text-terminal-red') : ''}${last ? line(T.changed, last, 'text-terminal-yellow') : ''}${made ? line(`+ ${T.created}`, made, 'text-terminal-green') : ''}
      <div class="text-terminal-dim opacity-70">${T.note}</div>`;
    el.querySelector('[data-all]')?.addEventListener('click', () => o.onAll(name));
    for (const b of el.querySelectorAll<HTMLElement>('[data-user]')) b.addEventListener('click', () => o.onUser(b.dataset.user!));
  };
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < 120_000) { render(hit.ev, o.names[0]); return () => {}; }
  // a short wait: going through several resources quickly reads only the last one
  const t = window.setTimeout(async () => {
    try {
      let ev: HistEvent[] = [], name = o.names[0];
      for (const n of o.names) {
        ev = await historyOf(o.bridge, o.region, n, ctl.signal);
        name = n;
        if (ev.length) break;
      }
      cache.set(key, { at: Date.now(), ev });
      if (!ctl.signal.aborted) render(ev, name);
    } catch (e) {
      if (!ctl.signal.aborted) el.innerHTML = `<b class="text-terminal-yellow">${T.title}</b> <span class="text-terminal-red">${T.err}: ${esc((e as Error).message)}</span>`;
    }
  }, 350);
  return () => { clearTimeout(t); ctl.abort(); };
}
