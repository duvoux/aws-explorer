// What the AWS calls of the page cost: the bridge (and the demo) count the billed ones per service:operation,
// this applies AWS's public us-east-1 prices. An estimate: free tiers are not deducted, other regions may cost a bit more.

/** "service:op" -> [calls, units]; units = metrics asked for by cloudwatch:GetMetricData, else the calls */
export type OpCount = Record<string, [number, number]>;

/** read calls AWS bills per request (beyond free tiers) or per data scanned / minute; same list as the bridge's BILLED */
const BILLED = new Set(['secretsmanager', 'kms', 's3', 'sqs', 'cloudwatch', 'ce', 'pricing', 'athena', 'logs:StartQuery',
  'logs:StartLiveTail', 'cloudtrail:StartQuery', 's3control', 'macie2', 'comprehend', 'translate',
  'ec2:StartNetworkInsightsAnalysis', 'ec2:StartNetworkInsightsAccessScopeAnalysis']);
export const isBilled = (service: string, op: string) => BILLED.has(service) || BILLED.has(`${service}:${op}`);

/** scan: priced by the data scanned; minute: by the minute; usage: by what is processed, the call itself is free */
export type Variable = 'scan' | 'minute' | 'usage' | 'eni';
export interface Price { usd: number; perUnit?: boolean; variable?: Variable; rate: string }

const S3_LIST = /^(List|Put|Copy|Post|Create|Restore)/;
/** us-east-1 public prices (checked December 2026) */
export function priceOf(service: string, op: string): Price {
  switch (service) {
    case 'secretsmanager': return { usd: 0.05 / 10_000, rate: '$0.05 / 10k' };
    case 'kms': return { usd: 0.03 / 10_000, rate: '$0.03 / 10k' };
    case 's3': case 's3control':
      if (/^(Delete|Abort)/.test(op)) return { usd: 0, rate: 'DELETE: $0' };
      return S3_LIST.test(op) ? { usd: 0.005 / 1000, rate: 'LIST/PUT $0.005 / 1k' } : { usd: 0.0004 / 1000, rate: 'GET $0.0004 / 1k' };
    case 'sqs': return { usd: 0.4 / 1_000_000, rate: '$0.40 / M' };
    case 'cloudwatch':
      if (op === 'GetMetricData' || op === 'GetInsightRuleReport') return { usd: 0.01 / 1000, perUnit: true, rate: '$0.01 / 1k metrics' };
      if (op === 'GetMetricWidgetImage') return { usd: 0.02 / 1000, perUnit: true, rate: '$0.02 / 1k metrics' };
      return { usd: 0.01 / 1000, rate: '$0.01 / 1k' };
    case 'ce': return { usd: 0.01, rate: '$0.01 / call' };
    case 'pricing': return { usd: 0, rate: 'Price List API: $0' };
    case 'athena': return op === 'StartQueryExecution' ? { usd: 5 * 10 / 1_000_000, variable: 'scan', rate: '$5 / TB, 10 MB min' } : { usd: 0, rate: '$0' };
    case 'logs':
      if (op === 'StartQuery') return { usd: 0, variable: 'scan', rate: '$0.005 / GB' };
      if (op === 'StartLiveTail') return { usd: 0.01, variable: 'minute', rate: '$0.01 / min' };
      return { usd: 0, rate: '$0' };
    case 'cloudtrail': return op === 'StartQuery' ? { usd: 0, variable: 'scan', rate: '$0.005 / GB' } : { usd: 0, rate: '$0' };
    case 'ec2':
      if (op === 'StartNetworkInsightsAnalysis') return { usd: 0.1, rate: '$0.10 / analysis' };
      if (op === 'StartNetworkInsightsAccessScopeAnalysis') return { usd: 0, variable: 'eni', rate: '$0.002 / ENI' };
      return { usd: 0, rate: '$0' };
    default: return { usd: 0, variable: 'usage', rate: '—' };
  }
}

export interface CostLine { key: string; n: number; u: number; usd: number; price: Price }
export interface Cost { usd: number; billed: number; lines: CostLine[]; variable: boolean }

export function estimate(ops: OpCount | undefined): Cost {
  const lines: CostLine[] = [];
  for (const [key, [n, u]] of Object.entries(ops ?? {})) {
    if (!n) continue;
    const i = key.indexOf(':');
    const price = priceOf(key.slice(0, i), key.slice(i + 1));
    lines.push({ key, n, u, usd: price.usd * (price.perUnit ? u : n), price });
  }
  lines.sort((a, b) => b.usd - a.usd || b.n - a.n);
  return { usd: lines.reduce((s, l) => s + l.usd, 0), billed: lines.reduce((s, l) => s + (l.usd > 0 || l.price.variable ? l.n : 0), 0), lines, variable: lines.some((l) => !!l.price.variable) };
}

/** what was counted between two snapshots */
export function since(now: OpCount | undefined, before: OpCount | undefined): OpCount {
  const out: OpCount = {};
  for (const [k, [n, u]] of Object.entries(now ?? {})) {
    const [n0, u0] = before?.[k] ?? [0, 0];
    if (n - n0 > 0) out[k] = [n - n0, u - u0];
  }
  return out;
}

/** the cost of calls about to be made (the inventory's plan); pages and retries can add a few */
export function plan(calls: { service: string; op: string }[]): { cost: Cost; total: number } {
  const ops: OpCount = {};
  for (const c of calls) {
    if (!isBilled(c.service, c.op)) continue;
    const k = `${c.service}:${c.op}`;
    const v = (ops[k] ??= [0, 0]);
    v[0]++; v[1]++;
  }
  return { cost: estimate(ops), total: calls.length };
}

/** "≈ 0.0004 $": two significant digits, the page's language for the decimal sign */
export function usd(x: number, lang: string): string {
  if (x === 0) return '0 $';
  const d = x >= 1 ? 2 : Math.min(8, 1 - Math.floor(Math.log10(x)));
  return `${x.toLocaleString(lang === 'en' ? 'en-US' : lang, { minimumFractionDigits: 0, maximumFractionDigits: d })} $`;
}

const VAR: Record<string, Record<Variable, string>> = {
  fr: { scan: 'selon les données parcourues', minute: 'à la minute', usage: 'au volume traité', eni: 'par interface analysée' },
  en: { scan: 'by the data scanned', minute: 'by the minute', usage: 'by the volume processed', eni: 'per interface analysed' },
  es: { scan: 'según los datos recorridos', minute: 'por minuto', usage: 'según el volumen procesado', eni: 'por interfaz analizada' },
};
const NOTE: Record<string, string> = {
  fr: 'estimation : prix publics us-east-1, offres gratuites non déduites',
  en: 'estimate: us-east-1 public prices, free tiers not deducted',
  es: 'estimación: precios públicos de us-east-1, niveles gratuitos no descontados',
};

/** detail as plain text lines, for a tooltip or a small panel */
export function detail(c: Cost, lang: string): string {
  const v = VAR[lang] ?? VAR.en;
  const rows = c.lines.map((l) => `${l.key} ×${l.n}${l.price.perUnit ? ` (${l.u} metrics)` : ''} · ${l.price.rate} · ${usd(l.usd, lang)}${l.price.variable ? ` + ${v[l.price.variable]}` : ''}`);
  return [...rows, `— ${NOTE[lang] ?? NOTE.en}`].join('\n');
}
