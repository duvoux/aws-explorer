// /aws Organizations view: the tree of your AWS Organization (root → OUs → accounts), read from the first bridge
// account allowed to (the management account or a delegated administrator). For each account: whether the bridge has
// a profile for it (→ use it), else, with `--assume-role NAME`, a button that opens it through that role, read-only.

import { escapeHtml as esc, post, type AcctInfo, type AwsError } from './aws';
import type { Ctx } from './awsWrite';

const L = {
  fr: {
    title: 'Organisation AWS', reload: 'relire', recheck: 'revérifier les profils', from: 'lue depuis', use: 'utiliser', open: (r: string) => `ouvrir via ${r} (lecture seule)`,
    profiles: 'Comptes du pont', none: 'Aucun profil du pont ne peut lire l’organisation (il faut le compte de gestion ou un administrateur délégué).',
    member: (m: string) => `Ce compte est membre de l’organisation ${m} ; la liste des comptes se lit depuis le compte de gestion.`,
    noOrg: 'Ce compte n’appartient à aucune organisation.', hint: 'Plusieurs comptes : relancez le pont avec plusieurs --profile, ou --all-profiles ; --assume-role OrganizationAccountAccessRole ouvre les comptes sans profil (lecture seule).',
    ro: 'lecture seule', bad: 'session invalide', current: 'en cours', opened: (k: string) => `compte ${k} ouvert (lecture seule)`, noRole: 'pont lancé sans --assume-role',
  },
  en: {
    title: 'AWS Organization', reload: 'reload', recheck: 'check the profiles again', from: 'read from', use: 'use', open: (r: string) => `open through ${r} (read-only)`,
    profiles: 'Bridge accounts', none: 'No bridge profile can read the organization (it takes the management account or a delegated administrator).',
    member: (m: string) => `This account is a member of organization ${m}; the account list is read from the management account.`,
    noOrg: 'This account belongs to no organization.', hint: 'Several accounts: restart the bridge with several --profile, or --all-profiles; --assume-role OrganizationAccountAccessRole opens the accounts that have no profile (read-only).',
    ro: 'read-only', bad: 'invalid session', current: 'in use', opened: (k: string) => `account ${k} opened (read-only)`, noRole: 'bridge started without --assume-role',
  },
  es: {
    title: 'Organización AWS', reload: 'releer', recheck: 'volver a comprobar los perfiles', from: 'leída desde', use: 'usar', open: (r: string) => `abrir vía ${r} (solo lectura)`,
    profiles: 'Cuentas del puente', none: 'Ningún perfil del puente puede leer la organización (hace falta la cuenta de administración o un administrador delegado).',
    member: (m: string) => `Esta cuenta es miembro de la organización ${m}; la lista de cuentas se lee desde la cuenta de administración.`,
    noOrg: 'Esta cuenta no pertenece a ninguna organización.', hint: 'Varias cuentas: reinicie el puente con varios --profile, o --all-profiles; --assume-role OrganizationAccountAccessRole abre las cuentas sin perfil (solo lectura).',
    ro: 'solo lectura', bad: 'sesión no válida', current: 'en uso', opened: (k: string) => `cuenta ${k} abierta (solo lectura)`, noRole: 'puente iniciado sin --assume-role',
  },
};
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0 text-xs';

interface Node { id: string; name: string; type: 'root' | 'ou'; accounts: any[]; children: Node[] }

export class OrgView {
  private T;
  private tree: Node | null = null;
  private from = '';
  private note = '';
  private busy = false;

  constructor(private el: HTMLElement, private ctx: Ctx, private current: () => string) {
    const T = (this.T = L[ctx.lang]);
    el.innerHTML = `<div class="text-xs space-y-3">
      <div class="flex flex-wrap items-center gap-2"><b class="text-terminal-cyan text-sm">${T.title}</b>
        <button data-o="reload" type="button" class="${btn}">↻ ${T.reload}</button><button data-o="recheck" type="button" class="${btn}">${T.recheck}</button>
        <span data-o="status" class="text-terminal-dim"></span></div>
      <div data-o="accts"></div>
      <div data-o="tree" class="border border-terminal-green/30 rounded p-2 overflow-auto" style="max-height: 55vh"></div>
      <p class="text-terminal-dim">${T.hint}</p></div>`;
    el.addEventListener('click', (e) => this.click(e));
  }

  private q = <E extends HTMLElement = HTMLElement>(s: string) => this.el.querySelector(`[data-o="${s}"]`) as E;
  private accounts = (): AcctInfo[] => this.ctx.info()?.accounts ?? [];

  open() {
    this.renderAccts();
    if (!this.tree && !this.note) this.load();
    else this.renderTree();
  }

  /** The tree, from the first profile (not an assumed role) that may list it */
  async load() {
    const b = this.ctx.bridge();
    if (!b || this.busy) return;
    this.busy = true;
    this.q('status').textContent = '…';
    this.tree = null; this.note = ''; this.from = '';
    const g = (acct: string, op: string, params: Record<string, unknown> = {}) => post(b, '/call', { service: 'organizations', op, region: 'us-east-1', params, account: acct }).then((r) => r.result);
    for (const a of this.accounts().filter((x) => x.ok && !x.readonly)) {
      try {
        const roots = (await g(a.key, 'ListRoots')).Roots ?? [];
        if (!roots.length) continue;
        const walk = async (id: string, name: string, type: Node['type']): Promise<Node> => {
          const [acc, ous] = await Promise.all([g(a.key, 'ListAccountsForParent', { ParentId: id }), g(a.key, 'ListOrganizationalUnitsForParent', { ParentId: id })]);
          const children = await Promise.all((ous.OrganizationalUnits ?? []).map((o: any) => walk(o.Id, o.Name, 'ou')));
          return { id, name, type, accounts: acc.Accounts ?? [], children };
        };
        this.tree = await walk(roots[0].Id, roots[0].Name ?? 'Root', 'root');
        this.from = a.key;
        break;
      } catch (e) {
        const code = (e as AwsError).code ?? '';
        if (code === 'AWSOrganizationsNotInUseException' && !this.note) this.note = this.T.noOrg;
        else if (code === 'AccessDeniedException' && !this.note) {
          try {
            const o = (await g(a.key, 'DescribeOrganization')).Organization;
            this.note = this.T.member(`${o.Id} (${o.MasterAccountId})`);
          } catch { /* not in one */ }
        }
      }
    }
    if (!this.tree && !this.note) this.note = this.T.none;
    this.busy = false;
    this.q('status').textContent = this.from ? `${this.T.from} ${this.from}` : '';
    this.renderTree();
  }

  private renderAccts() {
    const T = this.T;
    const cur = this.current();
    this.q('accts').innerHTML = `<p class="text-terminal-yellow mb-1">${T.profiles}</p><ul class="space-y-0.5">${this.accounts().map((a) => `<li class="flex flex-wrap gap-2 items-center">
      <span class="${a.ok ? 's-ok' : 's-bad'}">●</span><b class="text-terminal-white">${esc(a.key)}</b><span class="text-terminal-dim">${esc(a.account || '-')}</span>
      <span class="text-terminal-cyan truncate max-w-[32rem]">${esc(a.ok ? a.arn : `${T.bad} · ${a.error.slice(0, 160)}`)}</span>${a.readonly ? `<span class="text-terminal-yellow">🔒 ${T.ro}</span>` : ''}
      ${a.ok ? (a.key === cur ? `<span class="text-terminal-dim">· ${T.current}</span>` : `<button type="button" data-use="${esc(a.key)}" class="${btn}">${T.use}</button>`) : ''}</li>`).join('')}</ul>`;
  }

  private renderTree() {
    const box = this.q('tree');
    if (!this.tree) { box.innerHTML = `<p class="text-terminal-dim">${esc(this.note || '…')}</p>`; return; }
    const role = this.ctx.info()?.assumeRole ?? '';
    const byId = new Map<string, AcctInfo[]>();
    for (const a of this.accounts()) if (a.ok) (byId.get(a.account) ?? byId.set(a.account, []).get(a.account)!).push(a);
    const acc = (x: any) => {
      const mine = byId.get(x.Id) ?? [];
      const st = x.Status === 'ACTIVE' ? 's-ok' : x.Status === 'SUSPENDED' ? 's-bad' : 's-warn';
      return `<li class="flex flex-wrap gap-2 items-center"><span class="${st}">●</span><b class="text-terminal-white">${esc(x.Name ?? '')}</b><span class="text-terminal-dim">${esc(x.Id)} · ${esc(x.Email ?? '')} · ${esc(x.Status ?? '')}</span>
        ${mine.map((a) => `<button type="button" data-use="${esc(a.key)}" class="${btn}" title="${esc(a.arn)}">${a.readonly ? '🔒 ' : ''}${esc(a.key)}</button>`).join('')}
        ${!mine.length && x.Status === 'ACTIVE' ? (role ? `<button type="button" data-assume="${esc(x.Id)}" class="border border-terminal-yellow/50 text-terminal-yellow hover:bg-terminal-yellow/10 rounded px-2 text-xs">${esc(this.T.open(role))}</button>` : '') : ''}</li>`;
    };
    const node = (n: Node): string => `<li class="mt-1"><b class="text-terminal-yellow">${n.type === 'root' ? '⌂' : '▸'} ${esc(n.name)}</b> <span class="text-terminal-dim">${esc(n.id)}</span>
      <ul class="ml-5">${n.accounts.sort((a, b) => String(a.Name).localeCompare(String(b.Name))).map(acc).join('')}${n.children.sort((a, b) => a.name.localeCompare(b.name)).map(node).join('')}</ul></li>`;
    box.innerHTML = `<ul>${node(this.tree)}</ul>${role ? '' : `<p class="text-terminal-dim mt-2">${this.T.noRole}</p>`}`;
  }

  private async click(e: Event) {
    const t = e.target as HTMLElement;
    const b = this.ctx.bridge();
    if (!b) return;
    const use = t.closest('[data-use]') as HTMLElement | null;
    if (use) { this.ctx.useAccount?.(use.dataset.use!); this.renderAccts(); return; }
    if (t.closest('[data-o="reload"]')) return this.load();
    if (t.closest('[data-o="recheck"]')) {
      try { await this.ctx.reloadInfo?.(true); } catch (x) { this.ctx.msg((x as Error).message); }
      this.renderAccts(); this.renderTree();
      return;
    }
    const as = t.closest('[data-assume]') as HTMLElement | null;
    if (as) {
      (as as HTMLButtonElement).disabled = true;
      try {
        const a = await post<AcctInfo>(b, '/assume', { account: as.dataset.assume, via: this.from });
        await this.ctx.reloadInfo?.();
        this.ctx.msg(this.T.opened(a.key));
        this.renderAccts(); this.renderTree();
      } catch (x) {
        (as as HTMLButtonElement).disabled = false;
        this.ctx.msg((x as Error).message);
      }
    }
  }
}
