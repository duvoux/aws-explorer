// /aws network architecture view: VPCs grouped by the transit gateway route table they use, the transit gateway's
// route tables, the inspection / egress VPCs zone by zone, the way out; a packet followed hop by hop, there and back;
// who reaches whom; what looks wrong; what changed since the previous reading. The model is in awsNetModel.ts.
// On request, the traffic of each link per minute (CloudWatch, billed: the price is on the button, and it stops by
// itself after an hour); see awsNetTraffic.ts.

import { LOOK } from './awsLook';
import { escapeHtml as esc } from './aws';
import type { Ctx } from './awsWrite';
import { checks, diff, loadNet, mainSubnet, matrix, roundTrip, sampleIp, validTarget, MATRIX_MAX, type Cell, type Change, type Check, type CheckId, type Net, type NetError, type Note, type Path, type Route, type RoundTrip, type Scope, type Subnet, type Tier, type Verdict, type Vpc } from './awsNetModel';
import { bps, discover, guess, hourly, readTraffic, WINDOW, type Flow, type Series, type Traffic } from './awsNetTraffic';
import { priceOf } from './awsCost';

const btn = 'border border-terminal-green/40 text-terminal-green rounded px-2 hover:bg-terminal-green/10 disabled:opacity-40';
const field = 'bg-transparent border border-terminal-green/30 rounded px-1 text-terminal-green focus:outline-none focus:border-terminal-green';
const COLORS = ['#3b82f6', '#14b8a6', '#a855f7', '#f59e0b', '#ec4899', '#84cc16', '#06b6d4', '#f97316'];
/** a colour of the map, as text that stays readable on a light page */
const ink = (c: string) => (LOOK ? `color-mix(in srgb, ${c} 55%, var(--lk-ink))` : c);
const TIER: Record<Tier, string> = { firewall: '#ef4444', tgw: '#a855f7', public: '#f59e0b', private: '#3b82f6', isolated: '#64748b' };
const EVERY = 'aws.net.every', TEVERY = 'aws.net.traffic.every';
/** The traffic reading stops by itself after this long: nobody pays for a forgotten tab */
const TRAFFIC_MAX = 3600;
const REDISCOVER = 900e3;

const L = {
  fr: {
    traffic: { title: 'Trafic par minute', start: 'Mesurer', stop: 'Arrêter', about: 'CloudWatch, facturé par AWS 0,01 $ les 1 000 métriques. Ne lit rien sans votre clic, ni quand l’onglet est caché, et s’arrête seul après une heure.',
      wait: 'lecture…', at: (t: string, m: number) => `minute de ${t}${m > 0 ? ` (il y a ${m} min)` : ''}`, cost: (n: number, h: string, s: string) => `${n} métriques · ≈ ${h}/h · dépensé ≈ ${s}`, ended: 'arrêté après une heure', none: 'Aucune métrique pour ce réseau : ni Transit Gateway, ni NAT Gateway, ni pare-feu actif, ou pas encore de données.',
      left: (n: number) => `${n} métriques non lues (500 au plus)`, errors: 'Métriques refusées ou en échec', drop: (n: string) => `${n} paquets rejetés`, ports: (n: string) => `${n} connexions refusées, plus de port libre`, up: 'sort du VPC', down: 'entre dans le VPC', name: 'où', hist: `${WINDOW} dernières minutes`, drops: 'rejets dans la minute' },
    title: 'Architecture réseau', intro: 'VPC, tables de routage, Transit Gateway, Network Firewall et sorties, lus en direct. Appels gratuits ; le pont garde les réponses quelques instants pour ne pas solliciter AWS à chaque onglet.',
    read: 'Relire', every: 'relire', off: 'à la main', min: (n: number) => `toutes les ${n} min`, loading: (a: number, b: number) => `lecture… ${a}/${b}`,
    stat: (t: string, c: number, k: number, age: number) => `lu à ${t} · ${c} appel(s) à AWS${k ? ` · ${k} réponse(s) du cache (${age} s au plus)` : ''}`,
    none: 'Aucun VPC dans cette région et ce compte. Choisissez une autre région, ou « tous les comptes » pour un réseau partagé.',
    noTgw: 'Pas de Transit Gateway ici : chaque VPC est montré seul.', other: 'sans Transit Gateway', hubs: 'Inspection et sortie', exits: 'Sorties', internet: 'Internet', outside: 'VPN, Direct Connect, peering',
    unread: 'compte non lu : connu par ses routes seulement', partial: 'table incomplète (plus de 1000 routes, ou lecture refusée)', assoc: 'utilisée par', nobody: 'personne', subnets: 'sous-réseaux et routes', noTable: 'table invisible depuis ce compte',
    trace: 'Suivre un paquet', from: 'de', to: 'vers', go: 'Tracer', swap: '⇄', ip: 'une adresse IP, ou un sous-réseau de la liste', badIp: 'Adresse IPv4 attendue.', forth: 'aller', back: 'retour', noBack: 'pas de retour à vérifier',
    sym: 'même point de pare-feu à l’aller et au retour', asym: 'le retour ne passe pas par le même point de pare-feu : il sera rejeté',
    limits: 'Routage IPv4 seulement : ni security groups, ni ACL, ni règles du pare-feu ; les listes de préfixes (S3…) sont montrées mais pas suivies. La vue « joignabilité » vérifie security groups et ACL.',
    matrix: 'Qui atteint qui', matrixNote: 'D’après les routes, dans le pire cas entre zones. Cliquez sur une case pour le détail.', tooMany: `matrice limitée à ${MATRIX_MAX} VPC`, checks: 'À vérifier', ok: 'Rien d’anormal dans le routage.', paths: (n: number) => `${n} trajet(s)`,
    changes: 'Changé depuis la lecture précédente', errors: 'Lectures refusées ou en échec (la vue est incomplète)', same: 'aucun changement',
    verdict: { delivered: 'arrive', internet: 'sort sur Internet', outside: 'sort par VPN / Direct Connect', blocked: 'bloqué', unknown: 'inconnu' } as Record<Verdict, string>,
    note: { '': '', blackhole: 'route « blackhole » : le paquet est jeté', noroute: 'aucune route vers cette adresse', noaz: 'le VPC n’a pas d’attachement au Transit Gateway dans cette zone', nosubnet: 'aucun sous-réseau ne contient cette adresse', privateip: 'adresse privée envoyée vers Internet : elle n’y mène nulle part', notable: 'table de routage invisible',
      hidden: 'la suite est dans un compte ou une ressource que le pont ne lit pas', loop: 'le paquet tourne en rond', appliance: 'appliance mode : même zone à l’aller et au retour', crossaz: 'change de zone', publicip: 'il faut une adresse IP publique', peerinactive: 'peering inactif', eni: 'interface d’une machine : la suite dépend d’elle', vpn: 'suite hors AWS', partial: 'table de routes incomplète' } as Record<Note, string>,
    check: { appliance: 'Appliance mode désactivé devant un pare-feu multi-zone : les échanges entre zones sont rejetés', blackhole: 'Route vers une ressource disparue', fwaz: 'Zone sans point de pare-feu', overlap: 'Adresses qui se chevauchent sur le même Transit Gateway', asym: 'Aller et retour par des points de pare-feu différents', noreturn: 'Le paquet arrive, mais la réponse ne revient pas', natshared: 'Une seule NAT Gateway pour plusieurs zones : si sa zone tombe, les autres perdent Internet', notaz: 'Zone routée vers le Transit Gateway sans attachement' } as Record<CheckId, string>,
    tier: { firewall: 'pare-feu', tgw: 'transit', public: 'public', private: 'privé', isolated: 'isolé' } as Record<Tier, string>,
  },
  en: {
    traffic: { title: 'Traffic per minute', start: 'Measure', stop: 'Stop', about: 'CloudWatch, billed by AWS $0.01 per 1,000 metrics. Reads nothing without your click, nor while the tab is hidden, and stops by itself after an hour.',
      wait: 'reading…', at: (t: string, m: number) => `minute of ${t}${m > 0 ? ` (${m} min ago)` : ''}`, cost: (n: number, h: string, s: string) => `${n} metrics · ≈ ${h}/h · spent ≈ ${s}`, ended: 'stopped after an hour', none: 'No metric for this network: no active transit gateway, NAT gateway or firewall, or no data yet.',
      left: (n: number) => `${n} metrics not read (500 at most)`, errors: 'Metrics refused or failed', drop: (n: string) => `${n} packets dropped`, ports: (n: string) => `${n} connections refused, no free port`, up: 'leaves the VPC', down: 'enters the VPC', name: 'where', hist: `last ${WINDOW} minutes`, drops: 'drops in the minute' },
    title: 'Network architecture', intro: 'VPCs, route tables, transit gateway, Network Firewall and ways out, read live. Free calls; the bridge keeps answers for a moment so that every tab does not ask AWS again.',
    read: 'Read again', every: 'read again', off: 'by hand', min: (n: number) => `every ${n} min`, loading: (a: number, b: number) => `reading… ${a}/${b}`,
    stat: (t: string, c: number, k: number, age: number) => `read at ${t} · ${c} call(s) to AWS${k ? ` · ${k} answer(s) from the cache (${age} s at most)` : ''}`,
    none: 'No VPC in this region and account. Pick another region, or "all accounts" for a shared network.',
    noTgw: 'No transit gateway here: each VPC is shown on its own.', other: 'no transit gateway', hubs: 'Inspection and egress', exits: 'Ways out', internet: 'Internet', outside: 'VPN, Direct Connect, peering',
    unread: 'account not read: known by its routes only', partial: 'incomplete table (over 1000 routes, or reading refused)', assoc: 'used by', nobody: 'nobody', subnets: 'subnets and routes', noTable: 'table not visible from this account',
    trace: 'Follow a packet', from: 'from', to: 'to', go: 'Trace', swap: '⇄', ip: 'an IP address, or a subnet of the list', badIp: 'IPv4 address expected.', forth: 'there', back: 'back', noBack: 'no return to check',
    sym: 'same firewall endpoint both ways', asym: 'the answer does not go through the same firewall endpoint: it will be dropped',
    limits: 'IPv4 routing only: no security groups, ACLs or firewall rules; prefix lists (S3…) are shown but not followed. The "reachability" view checks security groups and ACLs.',
    matrix: 'Who reaches whom', matrixNote: 'From the routes, worst case across zones. Click a cell for the detail.', tooMany: `matrix limited to ${MATRIX_MAX} VPCs`, checks: 'To check', ok: 'Nothing abnormal in the routing.', paths: (n: number) => `${n} path(s)`,
    changes: 'Changed since the previous reading', errors: 'Readings refused or failed (the view is incomplete)', same: 'no change',
    verdict: { delivered: 'arrives', internet: 'leaves to the internet', outside: 'leaves by VPN / Direct Connect', blocked: 'blocked', unknown: 'unknown' } as Record<Verdict, string>,
    note: { '': '', blackhole: 'blackhole route: the packet is dropped', noroute: 'no route to this address', noaz: 'the VPC has no transit gateway attachment in this zone', nosubnet: 'no subnet holds this address', privateip: 'private address sent to the internet: it leads nowhere there', notable: 'route table not visible',
      hidden: 'the rest is in an account or a resource the bridge does not read', loop: 'the packet goes round in circles', appliance: 'appliance mode: same zone both ways', crossaz: 'changes zone', publicip: 'needs a public IP address', peerinactive: 'peering inactive', eni: 'a machine\'s interface: the rest is up to it', vpn: 'continues outside AWS', partial: 'incomplete route table' } as Record<Note, string>,
    check: { appliance: 'Appliance mode off in front of a multi-zone firewall: conversations between zones are dropped', blackhole: 'Route to a resource that is gone', fwaz: 'Zone without a firewall endpoint', overlap: 'Overlapping addresses on the same transit gateway', asym: 'There and back through different firewall endpoints', noreturn: 'The packet arrives, but the answer does not come back', natshared: 'One NAT gateway for several zones: if its zone fails, the others lose the internet', notaz: 'Zone routed to the transit gateway without an attachment' } as Record<CheckId, string>,
    tier: { firewall: 'firewall', tgw: 'transit', public: 'public', private: 'private', isolated: 'isolated' } as Record<Tier, string>,
  },
  es: {
    traffic: { title: 'Tráfico por minuto', start: 'Medir', stop: 'Parar', about: 'CloudWatch, facturado por AWS a 0,01 $ por cada 1000 métricas. No lee nada sin su clic, ni con la pestaña oculta, y se para solo al cabo de una hora.',
      wait: 'leyendo…', at: (t: string, m: number) => `minuto de las ${t}${m > 0 ? ` (hace ${m} min)` : ''}`, cost: (n: number, h: string, s: string) => `${n} métricas · ≈ ${h}/h · gastado ≈ ${s}`, ended: 'parado tras una hora', none: 'Ninguna métrica para esta red: sin Transit Gateway, NAT Gateway ni firewall activos, o aún sin datos.',
      left: (n: number) => `${n} métricas sin leer (500 como máximo)`, errors: 'Métricas denegadas o fallidas', drop: (n: string) => `${n} paquetes descartados`, ports: (n: string) => `${n} conexiones rechazadas, sin puerto libre`, up: 'sale del VPC', down: 'entra en el VPC', name: 'dónde', hist: `últimos ${WINDOW} minutos`, drops: 'descartes en el minuto' },
    title: 'Arquitectura de red', intro: 'VPC, tablas de rutas, Transit Gateway, Network Firewall y salidas, leídos en directo. Llamadas gratuitas; el puente guarda las respuestas unos instantes para no consultar a AWS desde cada pestaña.',
    read: 'Releer', every: 'releer', off: 'a mano', min: (n: number) => `cada ${n} min`, loading: (a: number, b: number) => `leyendo… ${a}/${b}`,
    stat: (t: string, c: number, k: number, age: number) => `leído a las ${t} · ${c} llamada(s) a AWS${k ? ` · ${k} respuesta(s) de la caché (${age} s como máximo)` : ''}`,
    none: 'Ningún VPC en esta región y cuenta. Elija otra región, o «todas las cuentas» para una red compartida.',
    noTgw: 'Sin Transit Gateway aquí: cada VPC se muestra solo.', other: 'sin Transit Gateway', hubs: 'Inspección y salida', exits: 'Salidas', internet: 'Internet', outside: 'VPN, Direct Connect, peering',
    unread: 'cuenta no leída: conocida solo por sus rutas', partial: 'tabla incompleta (más de 1000 rutas, o lectura denegada)', assoc: 'usada por', nobody: 'nadie', subnets: 'subredes y rutas', noTable: 'tabla no visible desde esta cuenta',
    trace: 'Seguir un paquete', from: 'de', to: 'a', go: 'Trazar', swap: '⇄', ip: 'una dirección IP, o una subred de la lista', badIp: 'Se espera una dirección IPv4.', forth: 'ida', back: 'vuelta', noBack: 'sin vuelta que comprobar',
    sym: 'mismo punto de firewall a la ida y a la vuelta', asym: 'la vuelta no pasa por el mismo punto de firewall: será descartada',
    limits: 'Solo enrutamiento IPv4: ni security groups, ni ACL, ni reglas del firewall; las listas de prefijos (S3…) se muestran pero no se siguen. La vista «accesibilidad» comprueba security groups y ACL.',
    matrix: 'Quién alcanza a quién', matrixNote: 'Según las rutas, en el peor caso entre zonas. Pulse una casilla para el detalle.', tooMany: `matriz limitada a ${MATRIX_MAX} VPC`, checks: 'Por comprobar', ok: 'Nada anormal en el enrutamiento.', paths: (n: number) => `${n} trayecto(s)`,
    changes: 'Cambiado desde la lectura anterior', errors: 'Lecturas denegadas o fallidas (la vista está incompleta)', same: 'ningún cambio',
    verdict: { delivered: 'llega', internet: 'sale a Internet', outside: 'sale por VPN / Direct Connect', blocked: 'bloqueado', unknown: 'desconocido' } as Record<Verdict, string>,
    note: { '': '', blackhole: 'ruta «blackhole»: el paquete se descarta', noroute: 'ninguna ruta hacia esta dirección', noaz: 'el VPC no tiene conexión al Transit Gateway en esta zona', nosubnet: 'ninguna subred contiene esta dirección', privateip: 'dirección privada enviada a Internet: allí no lleva a ninguna parte', notable: 'tabla de rutas no visible',
      hidden: 'el resto está en una cuenta o un recurso que el puente no lee', loop: 'el paquete da vueltas', appliance: 'appliance mode: misma zona a la ida y a la vuelta', crossaz: 'cambia de zona', publicip: 'hace falta una dirección IP pública', peerinactive: 'peering inactivo', eni: 'interfaz de una máquina: el resto depende de ella', vpn: 'continúa fuera de AWS', partial: 'tabla de rutas incompleta' } as Record<Note, string>,
    check: { appliance: 'Appliance mode desactivado ante un firewall multizona: los intercambios entre zonas se descartan', blackhole: 'Ruta hacia un recurso desaparecido', fwaz: 'Zona sin punto de firewall', overlap: 'Direcciones que se solapan en el mismo Transit Gateway', asym: 'Ida y vuelta por puntos de firewall distintos', noreturn: 'El paquete llega, pero la respuesta no vuelve', natshared: 'Un solo NAT Gateway para varias zonas: si su zona cae, las demás pierden Internet', notaz: 'Zona enrutada al Transit Gateway sin conexión' } as Record<CheckId, string>,
    tier: { firewall: 'firewall', tgw: 'tránsito', public: 'pública', private: 'privada', isolated: 'aislada' } as Record<Tier, string>,
  },
};

const HOP: Record<string, string> = { src: '●', table: '▤', tgw: '⇄', fw: '🛡', nat: '⇅', igw: '🌐', pcx: '↔', dst: '◎', stop: '✕' };

/** What a verdict and a stop mean, for the views that show a path in one line (/terraform) */
export const pathText = (lang: Ctx['lang']) => ({ verdict: L[lang].verdict, note: L[lang].note });

export class NetView {
  private T;
  private net: Net | null = null;
  private cells: Cell[] = [];
  private color = new Map<string, string>();
  private scopeKey = '';
  private ctl: AbortController | null = null;
  private timer = 0;
  private nextAt = 0;
  private opened = new Set<string>();
  private frame = 0;
  // Traffic: off until asked for
  private tOn = false;
  private series: Series[] | null = null;
  private foundAt = 0;
  private left = 0;
  private tErrors: NetError[] = [];
  private traffic: Traffic | null = null;
  private tCtl: AbortController | null = null;
  private tNext = 0;
  private tUsed = 0;
  private spent = 0;
  private tText = '';

  constructor(private el: HTMLElement, private ctx: Ctx, private scopes: () => Scope[]) {
    const T = (this.T = L[ctx.lang]);
    el.innerHTML = `<div class="text-xs space-y-4">
      <div class="space-y-1">
        <div class="flex flex-wrap items-center gap-2"><b class="text-terminal-cyan text-sm">⬡ ${T.title}</b>
          <button type="button" data-i="read" class="${btn}">↻ ${T.read}</button>
          <label class="text-terminal-dim">${T.every} <select data-i="every" class="${field}"><option value="0" class="bg-gray-900">${T.off}</option>${[1, 2, 5].map((m) => `<option value="${m * 60}" class="bg-gray-900">${T.min(m)}</option>`).join('')}</select></label>
          <span data-i="stat" class="text-terminal-dim" aria-live="polite"></span></div>
        <p data-i="intro" class="text-terminal-dim max-w-4xl">${T.intro}</p>
      </div>
      <div data-i="tbar" class="space-y-1" hidden>
        <div class="flex flex-wrap items-center gap-2"><b class="text-terminal-cyan">≋ ${T.traffic.title}</b>
          <button type="button" data-i="tgo" class="${btn}"></button>
          <select data-i="tevery" class="${field}" aria-label="${T.every}">${[1, 2, 5].map((m) => `<option value="${m * 60}" class="bg-gray-900">${T.min(m)}</option>`).join('')}</select>
          <span data-i="tstat" class="text-terminal-dim"></span></div>
        <p class="text-terminal-dim max-w-4xl">${T.traffic.about}</p><div data-i="terr"></div>
      </div>
      <div data-i="errors" hidden></div><div data-i="changes" hidden></div>
      <div data-i="map" class="relative"></div>
      <div data-i="rest" class="space-y-4" hidden>
        <section data-i="traffic" class="space-y-1" hidden></section>
        <section class="space-y-2"><b class="text-terminal-yellow">${T.trace}</b>
          <form data-i="form" class="flex flex-wrap items-center gap-2">
            <label class="text-terminal-dim">${T.from} <select data-i="from" class="${field} max-w-[16rem]"></select></label>
            <label class="text-terminal-dim flex items-center gap-1">${T.to} <input data-i="to" list="aws-net-ips" class="${field} w-56 max-w-full" placeholder="${T.ip}" autocomplete="off" spellcheck="false" /></label>
            <datalist id="aws-net-ips"></datalist>
            <button type="submit" class="${btn} text-terminal-cyan">${T.go}</button></form>
          <div data-i="path" aria-live="polite"></div>
          <p class="text-terminal-dim max-w-4xl">${T.limits}</p></section>
        <section data-i="checks" class="space-y-1"></section>
        <section data-i="matrix" class="space-y-1"></section>
      </div></div>`;
    const every = this.q<HTMLSelectElement>('every');
    every.value = localStorage.getItem(EVERY) ?? '300';
    if (!every.value) every.value = '300';
    every.addEventListener('change', () => { localStorage.setItem(EVERY, every.value); this.plan(); });
    const te = this.q<HTMLSelectElement>('tevery');
    te.value = localStorage.getItem(TEVERY) ?? '60';
    if (!te.value) te.value = '60';
    te.addEventListener('change', () => { localStorage.setItem(TEVERY, te.value); if (this.tOn) this.tNext = Date.now() + this.tPeriod() * 1e3; this.tBar(); });
    this.q('tgo').addEventListener('click', () => { if (this.tOn) this.tStop(); else this.tStart(); });
    this.q('read').addEventListener('click', () => this.load(true));
    this.q('form').addEventListener('submit', (e) => { e.preventDefault(); this.run(); });
    el.addEventListener('click', (e) => this.click(e as MouseEvent));
    el.addEventListener('toggle', (e) => {
      const d = e.target as HTMLDetailsElement;
      if (d.dataset.open) { if (d.open) this.opened.add(d.dataset.open); else this.opened.delete(d.dataset.open); }
      this.lines();
    }, true);
    new ResizeObserver(() => this.lines()).observe(this.q('map'));
    // Nothing is read while the view or the tab is hidden; a reading that became due meanwhile runs on return
    this.timer = window.setInterval(() => {
      if (this.nextAt && Date.now() >= this.nextAt && !document.hidden && !this.el.hidden && !this.ctl) this.load();
      if (this.tOn && this.tNext && Date.now() >= this.tNext && !document.hidden && !this.el.hidden && !this.tCtl) this.tRead();
    }, 1000);
  }

  private q = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-i="${s}"]`) as E;
  private period = () => Number(this.q<HTMLSelectElement>('every').value) || 0;
  private plan() { this.nextAt = this.period() ? Date.now() + this.period() * 1e3 : 0; }
  private key = (s: Scope[]) => `${this.ctx.bridge()?.base}|${s.map((x) => `${x.key}/${x.region}`).join()}`;

  open() {
    if (this.net && this.key(this.scopes()) === this.scopeKey && Date.now() - this.net.at < 60e3) { this.lines(); return; }
    this.load();
  }
  /** Another account or region was picked */
  changed() { if (!this.el.hidden && this.key(this.scopes()) !== this.scopeKey) this.load(); }
  /** A network that is not read from AWS (/terraform: the states, or a simulated plan): drawn as is, nothing to read again or to measure */
  show(n: Net) {
    this.tStop(true);
    this.net = n; this.nextAt = 0;
    for (const i of ['read', 'every', 'stat', 'intro']) (this.q(i).closest('label') ?? this.q(i)).hidden = true;
    this.render();
    this.q('tbar').hidden = true;
  }
  /** Follows this packet on the map shown */
  follow(from: string, to: string) { this.q<HTMLSelectElement>('from').value = from; this.q<HTMLInputElement>('to').value = to; this.run(); }
  /** Disconnected: nothing of the previous account stays on screen */
  reset() {
    this.ctl?.abort(); this.ctl = null; this.net = null; this.cells = []; this.scopeKey = ''; this.nextAt = 0; this.opened.clear();
    this.tStop(true); this.spent = 0; this.q('tbar').hidden = true;
    for (const i of ['map', 'path', 'checks', 'matrix', 'errors', 'changes', 'stat', 'from']) this.q(i).innerHTML = '';
    for (const i of ['rest', 'errors', 'changes']) this.q(i).hidden = true;
    this.q<HTMLInputElement>('to').value = '';
  }

  private async load(fresh = false) {
    const b = this.ctx.bridge(), scopes = this.scopes();
    if (!b || !scopes.length) return;
    this.ctl?.abort();
    const c = (this.ctl = new AbortController());
    const k = this.key(scopes), stat = this.q('stat');
    try {
      const n = await loadNet(b, scopes, { ttl: Math.max(30, Math.floor(this.period() / 2)), fresh, signal: c.signal, onProgress: (x, y) => { if (this.ctl === c) stat.textContent = this.T.loading(x, y); } });
      if (this.ctl !== c) return;
      const prev = this.scopeKey === k ? this.net : null;
      if (!prev) this.tStop(true); // another network, another price: asked for again
      const ch = prev ? diff(prev, n) : [];
      this.net = n;
      this.scopeKey = k;
      stat.textContent = this.T.stat(new Date(n.at).toLocaleTimeString(this.ctx.lang), n.calls, n.cached, n.oldest) + (prev && !ch.length && !n.errors.length ? ` · ${this.T.same}` : '');
      this.showErrors();
      if (ch.length) this.showChanges(ch);
      // Same network: the page is left as it is (selection, open details, trace)
      if (!prev || ch.length || prev.errors.length || n.errors.length) { if (ch.length) this.series = null; this.render(); }
    } catch (e) {
      if (this.ctl === c && !c.signal.aborted) stat.textContent = (e as Error).message;
    } finally {
      if (this.ctl === c) { this.ctl = null; this.plan(); }
    }
  }

  // ── Texts ──
  private vname = (id: string) => this.net?.vpcs.get(id)?.name ?? id;
  private short(r: Route): string {
    const n = this.net!;
    if (r.kind === 'local') return 'local';
    if (r.kind === 'igw') return 'IGW';
    if (r.kind === 'nat') return n.nats.get(r.target)?.name ?? r.target;
    if (r.kind === 'tgw') return n.tgws.get(r.target)?.name ?? r.target;
    if (r.kind === 'vpce') { for (const f of n.fws.values()) { const e = f.endpoints.find((x) => x.id === r.target); if (e) return `🛡 ${e.az.slice(-2)}`; } }
    if (r.kind === 'pcx') { const p = n.pcx.get(r.target); return p ? `↔ ${this.vname(p.a)} / ${this.vname(p.b)}` : r.target; }
    return r.target;
  }
  private link = (id: string, text: string, cls = 'text-terminal-green') => `<button type="button" data-res="${esc(id)}" class="${cls} hover:underline text-left break-all" title="${esc(id)}">${esc(text)}</button>`;
  private routes = (rtb: string) => {
    const t = this.net!.rtbs.get(rtb);
    if (!t) return `<div class="text-terminal-dim">${this.T.noTable}</div>`;
    return `<div class="text-terminal-dim">${this.link(t.id, t.name, 'text-terminal-dim')}</div>` + t.routes.filter((r) => r.kind !== 'local').map((r) => `<div class="${r.blackhole ? 'text-terminal-red' : 'text-terminal-white'} break-all" title="${esc(r.target)}">${esc(r.dst)} → ${esc(this.short(r))}${r.blackhole ? ' ✕' : ''}</div>`).join('');
  };
  private subnetBox = (s: Subnet) => `<div class="rounded border p-1 min-w-0" style="border-color:${TIER[s.tier]}80" data-node="s:${esc(s.id)}">
    <div class="flex flex-wrap justify-between gap-x-2">${this.link(s.id, s.name)}<span style="color:${ink(TIER[s.tier])}">${this.T.tier[s.tier]}</span></div>
    <div class="text-terminal-cyan">${esc(s.cidr)}</div>${this.routes(s.rtb)}</div>`;

  private byAz(v: Vpc, tiers: Tier[], cols: string) {
    const list = [...this.net!.subnets.values()].filter((s) => s.vpc === v.id);
    return [...new Set(list.map((s) => s.az))].sort().map((az) => `<div class="border-t border-dashed border-terminal-green/20 pt-1"><div class="text-terminal-dim">${esc(az)}</div><div class="grid gap-1 ${cols}">${
      list.filter((s) => s.az === az).sort((a, b) => tiers.indexOf(a.tier) - tiers.indexOf(b.tier) || a.name.localeCompare(b.name)).map(this.subnetBox).join('')}</div></div>`).join('');
  }

  private vpcCard(v: Vpc, color: string) {
    const n = this.net!, T = this.T;
    const nats = [...n.nats.values()].filter((g) => g.vpc === v.id);
    const many = new Set([...n.vpcs.values()].map((x) => x.account)).size > 1;
    const badges = [v.env, v.igw ? 'IGW' : '', nats.length ? `${nats.length} NAT` : ''].filter(Boolean).map((x) => `<span class="border border-current rounded px-1 text-terminal-dim">${esc(x)}</span>`).join(' ');
    const k = `v:${v.id}`;
    return `<div class="rounded border border-terminal-green/20 p-2 space-y-1 min-w-0" style="${LOOK ? `border-color:${color}` : `border-left:4px solid ${color}`}" data-node="${esc(k)}">
      <div class="flex flex-wrap items-baseline justify-between gap-x-2">${this.link(v.id, v.name, 'font-bold text-terminal-green')}<span class="text-terminal-cyan">${v.cidrs.map(esc).join(', ')}</span></div>
      <div class="flex flex-wrap gap-1">${badges}${many ? `<span class="text-terminal-dim">${esc(v.account)}</span>` : ''}</div>
      ${this.slots(v)}${nats.map((g) => this.slot(`n:${g.id}`, `⇅ ${g.name}`)).join('')}
      ${v.known ? `<details data-open="${esc(k)}" ${this.opened.has(k) ? 'open' : ''}><summary class="cursor-pointer text-terminal-dim">${T.subnets}</summary><div class="space-y-1 pt-1">${this.byAz(v, ['public', 'private', 'isolated', 'tgw', 'firewall'], 'grid-cols-1')}</div></details>` : `<div class="text-terminal-yellow">${T.unread}</div>`}</div>`;
  }

  private hubCard(v: Vpc) {
    const n = this.net!;
    const fws = [...n.fws.values()].filter((f) => f.vpc === v.id);
    const att = [...n.atts.values()].find((a) => a.resource === v.id);
    return `<div class="rounded border-2 border-terminal-cyan/50 p-2 space-y-1 min-w-0" data-node="v:${esc(v.id)}">
      <div class="flex flex-wrap items-baseline justify-between gap-x-2">${this.link(v.id, v.name, 'font-bold text-terminal-cyan')}<span class="text-terminal-cyan">${v.cidrs.map(esc).join(', ')}</span></div>
      ${att?.appliance !== null && att ? `<div class="${att.appliance ? 'text-terminal-green' : fws.length ? 'text-terminal-red' : 'text-terminal-dim'}">appliance mode : ${att.appliance ? 'enable' : 'disable'}</div>` : ''}
      ${fws.map((f) => `<div>🛡 ${this.link(f.arn, f.name)} <span class="text-terminal-dim">${esc([f.policy, f.order, ...f.defaults].filter(Boolean).join(' · '))}</span></div>${f.endpoints.map((e) => this.slot(`f:${f.arn}|${e.az}`, `🛡 ${e.az.slice(-2)}`)).join('')}`).join('')}
      ${this.slots(v)}
      ${v.known ? this.byAz(v, ['tgw', 'firewall', 'public', 'private', 'isolated'], 'grid-cols-1 sm:grid-cols-3 lg:grid-cols-1 2xl:grid-cols-3') : `<div class="text-terminal-yellow">${this.T.unread}</div>`}</div>`;
  }

  private render() {
    const n = this.net!, T = this.T, map = this.q('map');
    this.cells = matrix(n);
    const vpcs = [...n.vpcs.values()].sort((a, b) => a.name.localeCompare(b.name));
    this.q('rest').hidden = !n.subnets.size;
    if (!vpcs.length) { map.innerHTML = `<p class="text-terminal-yellow">${T.none}</p>`; return; }
    this.color.clear();
    const attOf = (v: Vpc) => [...n.atts.values()].find((a) => a.resource === v.id);
    const spokes = vpcs.filter((v) => !v.hub), hubs = vpcs.filter((v) => v.hub);
    // Route tables in the order of their users; those of the hubs (the way back) last
    const users = (id: string) => vpcs.filter((v) => attOf(v)?.rtb === id);
    const rtbs = [...n.tgwRtbs.values()].sort((a, b) => Number(users(a.id).some((v) => v.hub)) - Number(users(b.id).some((v) => v.hub)) || a.name.localeCompare(b.name));
    rtbs.forEach((t, i) => this.color.set(t.id, COLORS[i % COLORS.length]));
    const colorOf = (v: Vpc) => this.color.get(attOf(v)?.rtb ?? '') ?? '#64748b';
    const groups = [...rtbs.map((t) => ({ title: t.name, color: this.color.get(t.id)!, list: spokes.filter((v) => attOf(v)?.rtb === t.id) })),
      { title: T.other, color: '#64748b', list: spokes.filter((v) => !rtbs.some((t) => t.id === attOf(v)?.rtb)) }].filter((g) => g.list.length);
    const head = (t: string) => `<div class="text-terminal-dim uppercase tracking-wide">${esc(t)}</div>`;
    const group = (g: (typeof groups)[number]) => `<div class="space-y-1"><div style="color:${ink(g.color)}">${esc(g.title)}</div>${g.list.map((v) => this.vpcCard(v, g.color)).join('')}</div>`;

    if (!n.tgws.size && !rtbs.length) {
      map.innerHTML = `<p class="text-terminal-dim mb-2">${T.noTgw}</p><div class="grid gap-3 md:grid-cols-2 xl:grid-cols-3 items-start">${vpcs.map((v) => this.vpcCard(v, colorOf(v))).join('')}</div>`;
    } else {
      const tgwHtml = [...n.tgws.values()].map((g) => `<div class="rounded border border-terminal-green/30 p-2 space-y-2">
        <div>⇄ ${this.link(g.id, g.name, 'font-bold text-terminal-green')} <span class="text-terminal-dim">${esc([g.account, g.region].filter(Boolean).join(' · '))}</span></div>
        ${rtbs.filter((t) => t.tgw === g.id).map((t) => `<div class="rounded border p-2 min-w-0" style="border-color:${this.color.get(t.id)}" data-node="t:${esc(t.id)}">
          <div>${this.link(t.id, t.name, 'font-bold')} <span class="text-terminal-dim">${T.assoc} ${users(t.id).map((v) => esc(v.name)).join(', ') || T.nobody}</span></div>
          ${t.routes.map((r) => `<div class="flex justify-between gap-2 ${r.blackhole ? 'text-terminal-red' : 'text-terminal-white'}"><span>${esc(r.dst)}</span><span class="text-right break-all">${r.blackhole ? '✕ blackhole' : `→ ${esc(r.atts.map((x) => { const a = n.atts.get(x); return a ? this.vname(a.resource) : x; }).join(' / '))}`}${r.propagated ? ' <span class="text-terminal-dim">↻</span>' : ''}</span></div>`).join('')}
          ${t.partial ? `<div class="text-terminal-yellow">${T.partial}</div>` : ''}</div>`).join('') || `<div class="text-terminal-yellow">${T.noTable}</div>`}</div>`).join('');
      const exits = hubs.filter((v) => v.igw).map((v) => `<div class="rounded border p-2 space-y-1" style="border-color:${TIER.public}" data-node="x:${esc(v.id)}"><b style="color:${ink(TIER.public)}">🌐 ${T.internet}</b><div class="text-terminal-dim">${esc(v.name)}</div>${[...n.nats.values()].filter((g) => g.vpc === v.id).flatMap((g) => [...g.ips.map((ip) => `<div>${this.link(g.id, ip)}</div>`), this.slot(`n:${g.id}`)]).join('')}</div>`).join('');
      const out = [...n.atts.values()].filter((a) => a.type !== 'vpc').map((a) => `<div>${this.link(a.id, a.name)} <span class="text-terminal-dim">${esc(a.type)}</span></div>${this.slot(`a:${a.id}`)}`).join('');
      map.innerHTML = `<svg data-i="svg" class="absolute inset-0 w-full h-full pointer-events-none hidden lg:block" aria-hidden="true"></svg>
        <div class="grid grid-cols-[minmax(0,1fr)] gap-6 lg:gap-x-12 items-start lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)_minmax(0,1.4fr)_minmax(0,.55fr)]">
        <div class="space-y-3 min-w-0">${head('VPC')}${groups.map(group).join('')}</div>
        <div class="space-y-3 min-w-0">${head('Transit Gateway')}${tgwHtml}</div>
        <div class="space-y-3 min-w-0">${hubs.length ? head(T.hubs) + hubs.map((v) => this.hubCard(v)).join('') : ''}</div>
        <div class="space-y-3 min-w-0">${exits || out ? head(T.exits) : ''}${exits}${out ? `<div class="rounded border border-terminal-green/30 p-2"><b>${T.outside}</b>${out}</div>` : ''}</div></div>`;
    }
    this.q('tbar').hidden = !(n.atts.size + n.nats.size + n.fws.size);
    this.tBar();
    this.paint();
    this.fillForm();
    this.showChecks(checks(n, this.cells));
    this.showMatrix();
    if (this.q('path').innerHTML) this.run(false);
    this.lines();
  }

  /** Links between the cards: VPC → its table, table → where its default route goes, hub → its return table, hub → internet */
  private lines() {
    cancelAnimationFrame(this.frame);
    this.frame = requestAnimationFrame(() => {
      const n = this.net, svg = this.el.querySelector<SVGSVGElement>('[data-i="svg"]');
      if (!n || !svg || this.el.hidden || !svg.getClientRects().length) return;
      const o = svg.getBoundingClientRect();
      const nodes = new Map([...this.el.querySelectorAll<HTMLElement>('[data-node]')].map((x) => [x.dataset.node!, x]));
      const used = new Map<string, number>();
      let html = '', lane = 0;
      const flow = (keys: string[]) => keys.reduce((x, k) => { const f = this.traffic?.flows.get(k); return x + (f?.up ?? 0) + (f?.down ?? 0); }, 0);
      // Measured links are drawn wider with their traffic: one step per power of ten above 10 kb/s
      const line = (a: string, b: string, color: string, dash = false, keys: string[] = []) => {
        const v = flow(keys), w = 1.5 + (v > 1e4 ? Math.min(6, Math.log10(v / 1e4)) * 0.8 : 0);
        const x = nodes.get(a)?.getBoundingClientRect(), y = nodes.get(b)?.getBoundingClientRect();
        if (!x || !y) return;
        const right = x.left < y.left, x1 = (right ? x.right : x.left) - o.left, x2 = (right ? y.left : y.right) - o.left;
        const slot = used.get(b + right) ?? 0;
        used.set(b + right, slot + 1);
        const y1 = x.top - o.top + 14 + (dash ? 10 : 0), y2 = y.top - o.top + Math.min(y.height - 6, 14 + slot * 7), mid = (x1 + x2) / 2 + ((lane++ % 5) - 2) * 4;
        const d = right ? 5 : -5;
        html += `<path d="M${x1} ${y1}H${mid}V${y2}H${x2 - d}" fill="none" stroke="${color}" stroke-width="${w.toFixed(1)}" ${dash ? 'stroke-dasharray="4 3"' : ''}/><path d="M${x2} ${y2}l${-d * 1.4} -3.5v7z" fill="${color}"/>`;
      };
      for (const a of n.atts.values()) if (a.type === 'vpc' && a.rtb) line(`v:${a.resource}`, `t:${a.rtb}`, this.color.get(a.rtb) ?? '#64748b', !!n.vpcs.get(a.resource)?.hub, [`a:${a.id}`]);
      for (const t of n.tgwRtbs.values()) for (const v of new Set(t.routes.filter((r) => !r.blackhole).flatMap((r) => r.atts.map((x) => n.atts.get(x)?.resource ?? '')))) if (n.vpcs.get(v)?.hub) line(`t:${t.id}`, `v:${v}`, this.color.get(t.id)!);
      for (const v of n.vpcs.values()) if (v.hub && v.igw) line(`v:${v.id}`, `x:${v.id}`, TIER.public, false, [...n.nats.values()].filter((g) => g.vpc === v.id).map((g) => `n:${g.id}`));
      svg.innerHTML = html;
    });
  }

  // ── Traffic ──
  private tPeriod = () => Number(this.q<HTMLSelectElement>('tevery').value) || 60;
  private usd = (v: number) => { const x = v.toLocaleString(this.ctx.lang, { maximumSignificantDigits: 2 }); return this.ctx.lang === 'en' ? `$${x}` : `${x} $`; };
  private num = (v: number) => Math.round(v).toLocaleString(this.ctx.lang);
  /** Where a figure goes once measured; empty until then */
  private slot = (key: string, label = '') => `<div data-tr="${esc(key)}" data-label="${esc(label)}" hidden></div>`;
  private slots = (v: Vpc) => [...this.net!.atts.values()].filter((a) => a.resource === v.id && a.type === 'vpc').map((a) => this.slot(`a:${a.id}`)).join('');

  private tStart() {
    if (!this.net || !this.ctx.bridge()) return;
    this.tOn = true; this.tUsed = 0; this.tText = '';
    this.tRead();
  }
  private tStop(clear = false, text = '') {
    this.tCtl?.abort(); this.tCtl = null; this.tOn = false; this.tNext = 0;
    if (clear) { this.traffic = null; this.series = null; this.left = 0; this.tErrors = []; this.paint(); }
    this.tBar(text);
  }

  private async tRead() {
    const b = this.ctx.bridge(), n = this.net;
    if (!b || !n) return this.tStop();
    const c = (this.tCtl = new AbortController());
    if (!this.traffic) this.tBar(this.T.traffic.wait);
    try {
      if (!this.series || Date.now() - this.foundAt > REDISCOVER) {
        const d = await discover(b, n, this.scopes(), c.signal);
        if (this.tCtl !== c) return;
        this.series = d.series; this.left = d.left; this.foundAt = Date.now(); this.tErrors = d.errors;
        this.spent += d.asked * priceOf('cloudwatch', 'ListMetrics').usd;
      }
      if (!this.series.length) { this.traffic = null; this.paint(); return this.tStop(false, this.T.traffic.none); }
      const t = await readTraffic(b, this.series, { ttl: 55, signal: c.signal });
      if (this.tCtl !== c) return;
      this.spent += t.billed * priceOf('cloudwatch', 'GetMetricData').usd;
      this.tUsed += this.tPeriod();
      // A failed reading leaves the previous figures, with their minute
      if (t.minute || !this.traffic) this.traffic = t;
      this.traffic.errors = t.errors;
      this.tText = '';
      this.paint();
      if (this.tUsed >= TRAFFIC_MAX) this.tStop(false, this.T.traffic.ended);
    } catch (e) {
      if (this.tCtl === c && !c.signal.aborted) this.tErrors = [{ src: 'cloudwatch', where: '', code: '', message: (e as Error).message }];
    } finally {
      if (this.tCtl === c) { this.tCtl = null; this.tNext = this.tOn ? Date.now() + this.tPeriod() * 1e3 : 0; this.tBar(); }
    }
  }

  /** text stays until the next start */
  private tBar(text = this.tText) {
    this.tText = text;
    const T = this.T.traffic, n = this.net, t = this.traffic, go = this.q('tgo');
    if (!n) return;
    const perHour = this.usd(hourly(this.series?.length ?? guess(n), this.tPeriod()));
    go.textContent = this.tOn ? `■ ${T.stop}` : `▶ ${T.start} (≈ ${perHour}/h)`;
    go.dataset.on = String(this.tOn);
    const at = t?.minute ? T.at(new Date(t.minute).toLocaleTimeString(this.ctx.lang, { hour: '2-digit', minute: '2-digit' }), Math.floor((Date.now() - t.minute) / 60e3)) : '';
    this.q('tstat').textContent = [text, at, t && this.series ? T.cost(this.series.length, perHour, this.usd(this.spent)) : '', this.left ? T.left(this.left) : ''].filter(Boolean).join(' · ');
    const errs = [...this.tErrors, ...(t?.errors ?? [])];
    this.q('terr').innerHTML = errs.length ? `<details class="text-terminal-yellow"><summary class="cursor-pointer">⚠ ${T.errors} : ${errs.length}</summary><ul class="pl-4">${errs.slice(0, 30).map((x) => `<li class="break-words">${esc(x.src)} <span class="text-terminal-dim">${esc(x.where)} · ${esc(x.code)} ${esc(x.message.slice(0, 200))}</span></li>`).join('')}</ul></details>` : '';
  }

  private bad = (f: Flow) => { const T = this.T.traffic; return [f.drop ? T.drop(this.num(f.drop)) : '', f.ports ? T.ports(this.num(f.ports)) : ''].filter(Boolean).map((x) => `<span class="text-terminal-red">✕ ${esc(x)}</span>`).join(' '); };
  private rate = (v: number | null) => (v === null ? '–' : bps(v, this.ctx.lang));

  /** Figures on the cards, width of the links, table: the map itself is not drawn again */
  private paint() {
    const t = this.traffic, T = this.T.traffic;
    for (const el of this.el.querySelectorAll<HTMLElement>('[data-tr]')) {
      const f = t?.flows.get(el.dataset.tr!), label = el.dataset.label ?? '';
      el.hidden = !f;
      if (!f) { el.innerHTML = ''; continue; }
      el.className = 'flex flex-wrap gap-x-2 text-terminal-white';
      el.innerHTML = `${label ? `<span class="text-terminal-dim">${esc(label)}</span>` : ''}${el.dataset.tr!.startsWith('f:') ? `<span>${this.rate(f.up)}</span>` : `<span title="${T.up}">↑ ${this.rate(f.up)}</span><span title="${T.down}">↓ ${this.rate(f.down)}</span>`}${this.bad(f)}`;
    }
    this.trafficTable();
    this.lines();
  }

  private spark(f: Flow) {
    const W = 120, H = 20, max = Math.max(...f.hist, 1), dm = Math.max(...f.dropHist), k = Math.max(1, f.hist.length - 1);
    const pts = f.hist.map((v, i) => `${((i / k) * W).toFixed(1)},${(H - 1 - (v / max) * (H - 3)).toFixed(1)}`).join(' ');
    const drops = dm ? f.dropHist.map((v, i) => (v ? `<path d="M${((i / k) * (W - 2) + 1).toFixed(1)} ${H}v${(-(v / dm) * 7).toFixed(1)}" stroke="var(--t-red)" stroke-width="2"/>` : '')).join('') : '';
    const top = `max ${bps(max, this.ctx.lang)}`;
    return `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="${top}"><title>${top}</title>${drops}<polyline points="${pts}" fill="none" stroke="var(--t-cyan)" stroke-width="1.5"/></svg>`;
  }

  private trafficTable() {
    const n = this.net, t = this.traffic, T = this.T.traffic, el = this.q('traffic');
    el.hidden = !n || !t?.flows.size;
    if (el.hidden) { el.innerHTML = ''; return; }
    const rows = [...t!.flows].map(([key, f]) => {
      const id = key.slice(2);
      if (key[0] === 'a') { const a = n!.atts.get(id)!; return { f, id: a.id, icon: '⇄', name: a.type === 'vpc' ? this.vname(a.resource) : a.name, sub: a.type === 'vpc' ? '' : a.type }; }
      if (key[0] === 'n') { const g = n!.nats.get(id)!; return { f, id, icon: '⇅', name: g.name, sub: this.vname(g.vpc) }; }
      const i = id.lastIndexOf('|'), fw = n!.fws.get(id.slice(0, i));
      return { f, id: id.slice(0, i), icon: '🛡', name: fw?.name ?? id, sub: id.slice(i + 1) };
    }).sort((a, b) => (b.f.up ?? 0) + (b.f.down ?? 0) - (a.f.up ?? 0) - (a.f.down ?? 0));
    const th = (x: string, cls = 'text-left') => `<th class="px-2 py-1 font-normal ${cls}">${x}</th>`;
    el.innerHTML = `<b class="text-terminal-yellow">${T.title}</b>
      <div class="overflow-x-auto"><table class="border border-terminal-green/20"><thead><tr class="text-terminal-dim">${th(T.name)}${th('↑', 'text-right')}${th('↓', 'text-right')}${th(T.hist)}${th(T.drops)}</tr></thead>
      <tbody>${rows.slice(0, 100).map((r) => `<tr class="border-t border-terminal-green/10"><td class="px-2 py-1 whitespace-nowrap">${r.icon} ${this.link(r.id, r.name)} <span class="text-terminal-dim">${esc(r.sub)}</span></td><td class="px-2 py-1 text-right text-terminal-white whitespace-nowrap">${this.rate(r.f.up)}</td><td class="px-2 py-1 text-right text-terminal-white whitespace-nowrap">${this.rate(r.f.down)}</td><td class="px-2 py-1">${this.spark(r.f)}</td><td class="px-2 py-1 whitespace-nowrap">${this.bad(r.f)}</td></tr>`).join('')}</tbody></table></div>`;
  }

  // ── Packet ──
  private fillForm() {
    const n = this.net!, from = this.q<HTMLSelectElement>('from'), old = from.value;
    const vs = [...n.vpcs.values()].filter((v) => v.known).sort((a, b) => Number(a.hub) - Number(b.hub) || a.name.localeCompare(b.name));
    const subs = (v: Vpc) => [...n.subnets.values()].filter((s) => s.vpc === v.id).sort((a, b) => a.name.localeCompare(b.name));
    from.innerHTML = vs.map((v) => `<optgroup label="${esc(v.name)}" class="bg-gray-900">${subs(v).map((s) => `<option value="${esc(s.id)}">${esc(s.name)} · ${esc(s.az.slice(-2))}</option>`).join('')}</optgroup>`).join('');
    const first = vs.map((v) => mainSubnet(n, v.id)).find(Boolean);
    from.value = n.subnets.has(old) ? old : first?.id ?? '';
    this.el.querySelector('#aws-net-ips')!.innerHTML = `<option value="1.1.1.1">${this.T.internet}</option>` + vs.flatMap((v) => subs(v).filter((s) => s.tier !== 'tgw' && s.tier !== 'firewall').map((s) => `<option value="${esc(sampleIp(s.cidr))}">${esc(v.name)} · ${esc(s.name)} · ${esc(s.az.slice(-2))}</option>`)).join('');
  }

  private hops(p: Path, title: string) {
    const T = this.T;
    return `<div class="space-y-1"><div class="text-terminal-dim">${title}</div><ol class="flex flex-wrap items-stretch gap-1">${p.hops.map((h) => {
      const bad = h.kind === 'stop';
      return `<li class="rounded border px-2 py-1 max-w-[17rem] min-w-0 ${bad ? 'border-terminal-red text-terminal-red' : h.kind === 'fw' ? 'border-terminal-yellow/60' : 'border-terminal-green/30'}">
        <div>${HOP[h.kind]} ${h.id ? this.link(h.id, h.name) : ''}${h.az ? ` <span class="text-terminal-dim">${esc(h.az.slice(-2))}</span>` : ''}</div>
        ${h.vpc && h.kind !== 'stop' ? `<div class="text-terminal-dim">${esc(this.vname(h.vpc))}</div>` : ''}${h.rule ? `<div class="text-terminal-white break-all">${esc(h.rule)}</div>` : ''}${h.note ? `<div class="${bad ? '' : h.note === 'crossaz' ? 'text-terminal-yellow' : 'text-terminal-dim'}">${T.note[h.note]}</div>` : ''}</li>`;
    }).join('<li class="self-center text-terminal-dim" aria-hidden="true">→</li>')}</ol></div>`;
  }

  private tone = (t: RoundTrip) => (t.go.verdict === 'blocked' || t.symmetric === false ? 'text-terminal-red' : t.go.verdict === 'unknown' ? 'text-terminal-yellow' : 'text-terminal-green');

  private run(mark = true) {
    const n = this.net, T = this.T, out = this.q('path');
    const from = this.q<HTMLSelectElement>('from').value, to = this.q<HTMLInputElement>('to').value.trim();
    if (!n) return;
    if (!validTarget(to)) { out.innerHTML = `<p class="text-terminal-yellow">${T.badIp}</p>`; return; }
    const t = roundTrip(n, from, to);
    const back = t.back ? this.hops(t.back, T.back) + (t.symmetric === null ? '' : `<p class="${t.symmetric ? 'text-terminal-green' : 'text-terminal-red'}">${t.symmetric ? (t.go.fws.length ? `✓ ${T.sym}` : '') : `✕ ${t.back.verdict === 'delivered' ? T.asym : T.check.noreturn}`}</p>`) : t.go.verdict === 'blocked' ? '' : `<p class="text-terminal-dim">${T.noBack}</p>`;
    out.innerHTML = `<div class="space-y-2" data-verdict="${t.go.verdict}" data-symmetric="${t.symmetric}"><p class="${this.tone(t)} font-bold">${esc(n.subnets.get(from)?.name ?? from)} → ${esc(to)} : ${T.verdict[t.go.verdict]}${t.go.why ? ` (${T.note[t.go.why]})` : ''}</p>${this.hops(t.go, T.forth)}${back}</div>`;
    if (mark) out.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  // ── Panels ──
  private showChecks(list: Check[]) {
    const T = this.T, by = new Map<CheckId, Check[]>();
    for (const c of list) (by.get(c.id) ?? by.set(c.id, []).get(c.id)!).push(c);
    this.q('checks').innerHTML = `<b class="text-terminal-yellow">${T.checks}</b>` + (list.length ? [...by].map(([id, cs]) => `<details data-open="c:${id}" ${this.opened.has(`c:${id}`) ? 'open' : ''}><summary class="cursor-pointer ${cs[0].level === 'bad' ? 'text-terminal-red' : 'text-terminal-yellow'}">${cs[0].level === 'bad' ? '✕' : '⚠'} ${T.check[id]} <span class="text-terminal-dim">(${id === 'asym' || id === 'noreturn' ? T.paths(cs.length) : cs.length})</span></summary>
      <ul class="pl-4">${cs.slice(0, 100).map((c) => `<li>${this.link(c.ref, c.where)} <span class="text-terminal-dim break-all">${esc(c.detail)}</span></li>`).join('')}</ul></details>`).join('') : `<p class="text-terminal-green">${this.net!.errors.length ? '–' : `✓ ${T.ok}`}</p>`);
  }

  private showMatrix() {
    const T = this.T, el = this.q('matrix'), froms = [...new Set(this.cells.map((c) => c.from))];
    if (!froms.length) { el.innerHTML = [...this.net!.vpcs.values()].filter((v) => v.known && !v.hub).length > MATRIX_MAX ? `<p class="text-terminal-dim">${T.tooMany}</p>` : ''; return; }
    const tos = [...froms, 'internet'];
    const cell = (a: string, b: string) => {
      const i = this.cells.findIndex((c) => c.from === a && c.to === b), c = this.cells[i];
      if (!c) return '<td class="px-2 py-1 text-terminal-dim text-center">·</td>';
      const { go } = c.trip, bad = c.trip.symmetric === false;
      const text = bad ? '⚠' : go.verdict === 'blocked' ? '✕' : go.verdict === 'unknown' ? '?' : '✓';
      return `<td class="px-2 py-1 text-center"><button type="button" data-cell="${i}" class="${this.tone(c.trip)} hover:underline whitespace-nowrap" title="${esc(`${T.verdict[go.verdict]}${go.why ? ` : ${T.note[go.why]}` : ''}${bad ? ` · ${T.asym}` : ''}`)}">${text}${go.fws.length ? ' 🛡' : ''}</button></td>`;
    };
    el.innerHTML = `<b class="text-terminal-yellow">${T.matrix}</b><p class="text-terminal-dim">${T.matrixNote} 🛡 = Network Firewall.</p>
      <div class="overflow-x-auto"><table class="border border-terminal-green/20"><thead><tr class="text-terminal-dim"><th class="px-2 py-1 text-left font-normal">${T.from} ↓ ${T.to} →</th>${tos.map((v) => `<th class="px-2 py-1 font-normal">${esc(v === 'internet' ? T.internet : this.vname(v))}</th>`).join('')}</tr></thead>
      <tbody>${froms.map((a) => `<tr class="border-t border-terminal-green/10"><th class="px-2 py-1 text-left font-normal text-terminal-green">${esc(this.vname(a))}</th>${tos.map((b) => cell(a, b)).join('')}</tr>`).join('')}</tbody></table></div>`;
  }

  private showErrors() {
    const e = this.net!.errors, el = this.q('errors');
    el.hidden = !e.length;
    el.innerHTML = e.length ? `<details class="text-terminal-yellow"><summary class="cursor-pointer">⚠ ${this.T.errors} : ${e.length}</summary><ul class="pl-4">${e.slice(0, 60).map((x) => `<li>${esc(x.src)} <span class="text-terminal-dim">${esc(x.where)} · ${esc(x.code)} ${esc(x.message.slice(0, 200))}</span></li>`).join('')}</ul></details>` : '';
  }
  private showChanges(list: Change[]) {
    const el = this.q('changes');
    el.hidden = false;
    el.innerHTML = `<div class="border border-terminal-cyan/50 rounded p-2"><b class="text-terminal-cyan">${this.T.changes} · ${new Date().toLocaleTimeString(this.ctx.lang)}</b><ul class="max-h-48 overflow-y-auto">${list.slice(0, 100).map((c) => `<li class="break-all"><span class="${c.sign === '−' ? 'text-terminal-red' : c.sign === '+' ? 'text-terminal-green' : 'text-terminal-yellow'}">${c.sign}</span> ${esc(c.text)}</li>`).join('')}</ul></div>`;
  }

  private click(e: MouseEvent) {
    const t = e.target as HTMLElement;
    const c = t.closest<HTMLElement>('[data-cell]');
    if (c) {
      const x = this.cells[Number(c.dataset.cell)];
      this.q<HTMLSelectElement>('from').value = x.src;
      this.q<HTMLInputElement>('to').value = x.ip;
      this.run();
      return;
    }
    const r = t.closest<HTMLElement>('[data-res]');
    if (r) {
      const id = r.dataset.res!, res = this.ctx.inv()?.res.find((x) => x.id === id);
      if (res) this.ctx.openRes(res.key); else this.ctx.msg(id);
    }
  }
}
