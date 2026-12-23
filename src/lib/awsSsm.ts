// /aws SSM view: managed instances (DescribeInstanceInformation), a shell in one of them (Session Manager: the
// bridge opens the session and speaks the data-channel protocol, the page reads the output as a stream and posts
// the keys; xterm.js, self-hosted), Run Command (SendCommand, then GetCommandInvocation until it ends) and the
// history of commands and sessions. Shell and commands need the bridge's --ssm flag.

import { call, escapeHtml as esc, post, stream } from './aws';
import { canRun, confirmCall, type Ctx } from './awsWrite';
import { LOOK } from './awsLook';

const L = {
  fr: {
    title: 'Instances gérées par SSM', region: 'région', none: 'Aucune instance gérée par SSM dans cette région (agent SSM + rôle avec AmazonSSMManagedInstanceCore).',
    shell: '>_ shell', run: '⚡ commande', history: 'historique', pick: 'Choisissez une instance.', open: 'ouvrir le shell', close: 'fermer', closed: 'session fermée',
    commands: 'Commandes (une par ligne)', doc: 'document', timeout: 'délai (s)', send: 'exécuter', waiting: 'en attente…', exit: 'code de sortie',
    sessions: 'Sessions', cmds: 'Commandes', ping: 'ping', agent: 'agent', name: 'nom', platform: 'plateforme', ip: 'IP', offline: 'instance hors ligne (ping ≠ Online)',
    opening: 'ouverture de la session…', inventory: 'dans l’inventaire',
  },
  en: {
    title: 'SSM managed instances', region: 'region', none: 'No SSM managed instance in this region (SSM agent + a role with AmazonSSMManagedInstanceCore).',
    shell: '>_ shell', run: '⚡ command', history: 'history', pick: 'Pick an instance.', open: 'open the shell', close: 'close', closed: 'session closed',
    commands: 'Commands (one per line)', doc: 'document', timeout: 'timeout (s)', send: 'run', waiting: 'waiting…', exit: 'exit code',
    sessions: 'Sessions', cmds: 'Commands', ping: 'ping', agent: 'agent', name: 'name', platform: 'platform', ip: 'IP', offline: 'instance offline (ping ≠ Online)',
    opening: 'opening the session…', inventory: 'in the inventory',
  },
  es: {
    title: 'Instancias administradas por SSM', region: 'región', none: 'Ninguna instancia administrada por SSM en esta región (agente SSM + un rol con AmazonSSMManagedInstanceCore).',
    shell: '>_ shell', run: '⚡ comando', history: 'historial', pick: 'Elija una instancia.', open: 'abrir el shell', close: 'cerrar', closed: 'sesión cerrada',
    commands: 'Comandos (uno por línea)', doc: 'documento', timeout: 'plazo (s)', send: 'ejecutar', waiting: 'en espera…', exit: 'código de salida',
    sessions: 'Sesiones', cmds: 'Comandos', ping: 'ping', agent: 'agente', name: 'nombre', platform: 'plataforma', ip: 'IP', offline: 'instancia fuera de línea (ping ≠ Online)',
    opening: 'abriendo la sesión…', inventory: 'en el inventario',
  },
};
const field = 'bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white text-xs';
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs disabled:opacity-40';

type Tab = 'shell' | 'run' | 'history';

export class SsmView {
  private T;
  private list: any[] = [];
  private target = '';
  private tab: Tab = 'shell';
  private region = '';
  private closeShell: (() => void) | null = null;
  private $ = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-s="${s}"]`) as E;

  constructor(private el: HTMLElement, private ctx: Ctx) {
    const T = (this.T = L[ctx.lang]);
    el.innerHTML = `
      <div class="grid gap-3 items-start lg:grid-cols-[minmax(24rem,32rem)_1fr] text-xs">
        <div class="border border-terminal-green/30 rounded p-2 min-w-0">
          <div class="flex items-center gap-2 mb-2"><span class="text-terminal-yellow">${T.title}</span><span data-s="count" class="text-terminal-dim"></span>
            <label class="ml-auto text-terminal-dim">${T.region} <select data-s="region" class="${field}"></select></label><button data-s="reload" class="${btn}" type="button">↻</button></div>
          <div class="overflow-auto" style="height: 58vh"><table class="w-full text-left whitespace-nowrap"><thead class="sticky top-0 bg-terminal-bg text-terminal-yellow"><tr>
            <th>${T.ping}</th><th>ID</th><th>${T.name}</th><th>${T.platform}</th><th>${T.ip}</th><th>${T.agent}</th></tr></thead><tbody data-s="body"></tbody></table></div>
        </div>
        <div class="border border-terminal-green/30 rounded p-2 min-w-0">
          <div class="flex flex-wrap items-center gap-2 mb-2">
            <b data-s="target" class="text-terminal-cyan"></b>
            <nav data-s="tabs" class="flex gap-1 ml-auto">
              <button data-tab="shell" class="${btn}" type="button">${T.shell}</button>
              <button data-tab="run" class="${btn}" type="button">${T.run}</button>
              <button data-tab="history" class="${btn}" type="button">${T.history}</button>
            </nav>
          </div>
          <p data-s="msg" class="text-terminal-yellow mb-2" hidden></p>
          <div data-s="pane-shell">
            <div class="flex gap-2 mb-2"><button data-s="open" class="${btn}" type="button">▶ ${T.open}</button><button data-s="close" class="${btn}" type="button" disabled>■ ${T.close}</button><span data-s="sstatus" class="text-terminal-dim"></span></div>
            <div data-s="term" class="bg-black rounded p-1" style="height: 52vh"></div>
          </div>
          <div data-s="pane-run" hidden>
            <label class="block text-terminal-dim mb-1">${T.commands}</label>
            <textarea data-s="cmds" rows="5" spellcheck="false" class="w-full bg-black/40 border border-terminal-green/30 rounded p-2 text-terminal-white">uptime\ndf -h\nsystemctl --failed --no-pager</textarea>
            <div class="flex flex-wrap gap-2 items-center my-2">
              <label class="text-terminal-dim">${T.doc} <select data-s="doc" class="${field}"><option>AWS-RunShellScript</option><option>AWS-RunPowerShellScript</option></select></label>
              <label class="text-terminal-dim">${T.timeout} <input data-s="tmo" type="number" value="120" min="1" max="172800" class="${field} w-20" /></label>
              <button data-s="send" class="${btn}" type="button">⚡ ${T.send}</button><span data-s="rstatus" class="text-terminal-dim"></span>
            </div>
            <pre data-s="rout" class="p-2 bg-black/40 rounded overflow-auto whitespace-pre-wrap break-all text-terminal-white" style="max-height: 44vh"></pre>
          </div>
          <div data-s="pane-history" hidden>
            <div class="text-terminal-yellow mb-1">${T.cmds}</div><div data-s="hcmds" class="overflow-auto mb-3" style="max-height: 26vh"></div>
            <div class="text-terminal-yellow mb-1">${T.sessions}</div><div data-s="hsess" class="overflow-auto" style="max-height: 22vh"></div>
            <pre data-s="hout" class="mt-2 p-2 bg-black/40 rounded overflow-auto whitespace-pre-wrap break-all text-terminal-white" style="max-height: 30vh" hidden></pre>
          </div>
        </div>
      </div>`;
    this.$('region').addEventListener('change', () => { this.region = this.$<HTMLSelectElement>('region').value; this.load(); });
    this.$('reload').addEventListener('click', () => this.load());
    this.$('body').addEventListener('click', (e) => {
      const a = (e.target as HTMLElement).closest('[data-res]') as HTMLElement | null;
      if (a) { ctx.openRes(a.dataset.res!); return; }
      const tr = (e.target as HTMLElement).closest('tr[data-id]') as HTMLElement | null;
      if (tr) this.select(tr.dataset.id!);
    });
    this.$('tabs').addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest('[data-tab]') as HTMLElement | null;
      if (b) this.setTab(b.dataset.tab as Tab);
    });
    this.$('open').addEventListener('click', () => this.shell());
    this.$('close').addEventListener('click', () => this.closeShell?.());
    this.$('send').addEventListener('click', () => this.runCommand());
    this.$('hcmds').addEventListener('click', (e) => {
      const tr = (e.target as HTMLElement).closest('tr[data-cmd]') as HTMLElement | null;
      if (tr) this.showInvocation(tr.dataset.cmd!, this.$('hout'));
    });
  }

  open(o: { target?: string; region?: string; tab?: Tab } = {}) {
    const info = this.ctx.info();
    if (!info) return;
    const rs = this.$<HTMLSelectElement>('region');
    if (!rs.options.length) rs.innerHTML = info.regions.map((r) => `<option>${r}</option>`).join('');
    const want = o.region ?? (this.region || this.ctx.region());
    const reload = want !== this.region || !this.list.length;
    this.region = want;
    rs.value = want;
    if (o.tab) this.tab = o.tab;
    (reload ? this.load() : Promise.resolve()).then(() => { if (o.target) this.select(o.target); else this.setTab(this.tab); });
  }

  hide() { /* the shell stays open while another view is shown */ }

  private async load() {
    this.$('body').innerHTML = '<tr><td colspan="6" class="text-terminal-dim">…</td></tr>';
    try {
      this.list = (await call(this.ctx.bridge()!, 'ssm', 'DescribeInstanceInformation', this.region, {}, 1000)).result.InstanceInformationList ?? [];
    } catch (e) { this.$('body').innerHTML = `<tr><td colspan="6" class="text-terminal-red">${esc((e as Error).message)}</td></tr>`; return; }
    this.$('count').textContent = String(this.list.length);
    const inv = this.ctx.inv();
    this.$('body').innerHTML = this.list.length ? this.list.map((x) => {
      const ec2 = inv?.res.find((r) => r.kind === 'ec2 instance' && r.id === x.InstanceId);
      const ping = x.PingStatus === 'Online' ? 's-ok' : x.PingStatus === 'ConnectionLost' ? 's-bad' : 's-done';
      return `<tr data-id="${esc(x.InstanceId)}" class="${x.InstanceId === this.target ? 'sel' : ''}"><td class="${ping}">● ${esc(x.PingStatus)}</td><td class="text-terminal-white">${esc(x.InstanceId)}</td>
        <td>${ec2 ? `<span data-res="${esc(ec2.key)}" class="text-terminal-cyan underline cursor-pointer" title="${esc(this.T.inventory)}">${esc(ec2.name)}</span>` : esc(x.ComputerName ?? x.Name ?? '')}</td>
        <td class="text-terminal-dim">${esc(`${x.PlatformName ?? ''} ${x.PlatformVersion ?? ''}`)}</td><td class="text-terminal-dim">${esc(x.IPAddress ?? '')}</td>
        <td class="${x.IsLatestVersion === false ? 's-warn' : 'text-terminal-dim'}">${esc(x.AgentVersion ?? '')}</td></tr>`;
    }).join('') : `<tr><td colspan="6" class="text-terminal-dim p-2 whitespace-normal">${this.T.none}</td></tr>`;
  }

  private select(id: string) {
    if (id !== this.target) this.closeShell?.();
    this.target = id;
    for (const tr of this.el.querySelectorAll<HTMLElement>('tr[data-id]')) tr.classList.toggle('sel', tr.dataset.id === id);
    const x = this.list.find((i) => i.InstanceId === id);
    this.$('target').textContent = `${id}${x?.ComputerName ? ' · ' + x.ComputerName : ''}`;
    this.$<HTMLSelectElement>('doc').value = x?.PlatformType === 'Windows' ? 'AWS-RunPowerShellScript' : 'AWS-RunShellScript';
    const m = this.$('msg');
    const why = canRun(this.ctx, true) || (x && x.PingStatus !== 'Online' ? this.T.offline : '');
    m.textContent = why;
    m.hidden = !why;
    this.setTab(this.tab);
  }

  private setTab(t: Tab) {
    this.tab = t;
    for (const b of this.el.querySelectorAll<HTMLElement>('[data-tab]')) b.setAttribute('aria-pressed', String(b.dataset.tab === t));
    for (const p of ['shell', 'run', 'history'] as Tab[]) this.$(`pane-${p}`).hidden = p !== t;
    if (!this.target) { this.$('target').textContent = this.T.pick; return; }
    if (t === 'history') this.history();
  }

  private async shell() {
    if (!this.target) return;
    const why = canRun(this.ctx, true);
    if (why) { this.ctx.msg(why); return; }
    this.closeShell?.();
    const b = this.ctx.bridge()!;
    const el = this.$('term');
    const status = this.$('sstatus');
    const [{ Terminal }, { FitAddon }] = await Promise.all([import('@xterm/xterm'), import('@xterm/addon-fit'), import('@xterm/xterm/css/xterm.css')]);
    const css = getComputedStyle(document.documentElement);
    const v = (n: string) => css.getPropertyValue(n).trim();
    el.innerHTML = '';
    const term = new Terminal({ cursorBlink: true, fontSize: 13, fontFamily: LOOK ? '"Geist Mono", ui-monospace, monospace' : '"JetBrains Mono", "Fira Code", monospace', theme: LOOK ? { background: '#0f1211', foreground: '#f1f4f2', cursor: '#c8f560', cursorAccent: '#0f1211' } : { background: '#000', foreground: v('--t-white'), cursor: v('--t-green') } });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    fit.fit();
    status.textContent = this.T.opening;
    const ctl = new AbortController();
    let id = '';
    let chain: Promise<unknown> = Promise.resolve();
    let pending = '';
    const target = this.target;
    const flush = () => {
      if (!pending || !id) return;
      const data = pending;
      pending = '';
      chain = chain.then(() => post(b, '/ssm/in', { id, data }).catch((e) => term.write(`\r\n\x1b[31m${(e as Error).message}\x1b[0m\r\n`)));
    };
    const ro = new ResizeObserver(() => fit.fit());
    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      ro.disconnect();
      ctl.abort();
      if (id) post(b, '/ssm/stop', { id }).catch(() => {});
      term.write(`\r\n\x1b[33m[${this.T.closed}]\x1b[0m\r\n`);
      this.$<HTMLButtonElement>('close').disabled = true;
      this.$<HTMLButtonElement>('open').disabled = false;
      status.textContent = '';
      this.closeShell = null;
    };
    this.closeShell = close;
    this.$<HTMLButtonElement>('close').disabled = false;
    this.$<HTMLButtonElement>('open').disabled = true;
    try {
      const r = await post(b, '/ssm/start', { region: this.region, target, cols: term.cols, rows: term.rows });
      id = r.id;
      status.textContent = `${target} · ${r.session}`;
    } catch (e) {
      term.write(`\x1b[31m${(e as Error).message}\x1b[0m\r\n`);
      close();
      return;
    }
    term.onData((s) => { pending += s; queueMicrotask(flush); });
    term.onResize(({ cols, rows }) => { if (id && !closed) chain = chain.then(() => post(b, '/ssm/size', { id, cols, rows }).catch(() => {})); });
    ro.observe(el);
    term.focus();
    stream(b, `/ssm/out?id=${encodeURIComponent(id)}`, null, (d) => term.write(d), ctl.signal).then(close, () => close());
    window.addEventListener('pagehide', close, { once: true });
  }

  private async runCommand() {
    if (!this.target) return;
    const lines = this.$<HTMLTextAreaElement>('cmds').value.split('\n').filter((l) => l.trim());
    if (!lines.length) return;
    const params = { InstanceIds: [this.target], DocumentName: this.$<HTMLSelectElement>('doc').value, TimeoutSeconds: Number(this.$<HTMLInputElement>('tmo').value) || 120, Parameters: { commands: lines }, Comment: 'duvoux.net/aws' };
    const res = await confirmCall(this.ctx, { service: 'ssm', op: 'SendCommand', region: this.region, exec: true, title: this.target, params });
    if (!res) return;
    const id = res.result.Command?.CommandId;
    if (id) this.showInvocation(id, this.$('rout'), this.$('rstatus'));
  }

  /** GetCommandInvocation until the command ends */
  private async showInvocation(commandId: string, out: HTMLElement, status?: HTMLElement) {
    const b = this.ctx.bridge()!;
    out.hidden = false;
    out.textContent = this.T.waiting;
    for (let i = 0; i < 400; i++) {
      try {
        const r = (await call(b, 'ssm', 'GetCommandInvocation', this.region, { CommandId: commandId, InstanceId: this.target })).result;
        const end = !['Pending', 'InProgress', 'Delayed'].includes(r.Status);
        if (status) status.textContent = `${r.Status}${end ? ` · ${this.T.exit} ${r.ResponseCode}` : ''}`;
        out.textContent = `${r.StandardOutputContent ?? ''}${r.StandardErrorContent ? `\n── stderr ──\n${r.StandardErrorContent}` : ''}` || r.Status;
        if (end) return;
      } catch (e) {
        if ((e as { code?: string }).code !== 'InvocationDoesNotExist' || i > 10) { out.textContent = (e as Error).message; return; }
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
  }

  private async history() {
    const b = this.ctx.bridge()!;
    const c = this.$('hcmds'), s = this.$('hsess');
    c.textContent = s.textContent = '…';
    const table = (head: string[], rows: string[]) => `<table class="w-full text-left whitespace-nowrap"><thead class="text-terminal-yellow"><tr>${head.map((h) => `<th class="pr-3">${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
    call(b, 'ssm', 'ListCommands', this.region, { InstanceId: this.target }, 50).then((r) => {
      c.innerHTML = table(['', 'document', 'status', 'commands'], (r.result.Commands ?? []).map((x: any) =>
        `<tr data-cmd="${esc(x.CommandId)}" class="cursor-pointer"><td class="text-terminal-dim">${esc(new Date(x.RequestedDateTime).toLocaleString(this.ctx.lang))}</td><td>${esc(x.DocumentName)}</td><td class="${x.Status === 'Success' ? 's-ok' : x.Status === 'Failed' ? 's-bad' : 's-warn'}">${esc(x.Status)}</td><td class="text-terminal-white">${esc((x.Parameters?.commands ?? []).join(' ; ').slice(0, 120))}</td></tr>`));
    }, (e) => { c.textContent = (e as Error).message; });
    call(b, 'ssm', 'DescribeSessions', this.region, { State: 'History', Filters: [{ key: 'Target', value: this.target }] }, 50).then((r) => {
      s.innerHTML = table(['start', 'end', 'owner', 'status'], (r.result.Sessions ?? []).map((x: any) =>
        `<tr><td class="text-terminal-dim">${esc(x.StartDate ? new Date(x.StartDate).toLocaleString(this.ctx.lang) : '')}</td><td class="text-terminal-dim">${esc(x.EndDate ? new Date(x.EndDate).toLocaleString(this.ctx.lang) : '')}</td><td>${esc(String(x.Owner ?? '').split('/').pop() ?? '')}</td><td>${esc(x.Status ?? '')}</td></tr>`));
    }, (e) => { s.textContent = (e as Error).message; });
  }
}
