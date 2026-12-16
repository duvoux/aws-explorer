// /aws changes (bridge started with --write, --ssm for Run Command, --delete for deletions): the actions offered on
// each kind of resource, and the confirmation dialog every change goes through (operation, region, parameters, CLI
// equivalent). A deletion is confirmed by typing the resource's name again. The bridge prints every change.

import { cliLine, escapeHtml as esc, write, AwsError, type Bridge, type BridgeInfo, type CallResult, type Inventory, type Res } from './aws';
import type { Relations } from './awsRelations';

export type Lang = 'fr' | 'en' | 'es';

/** What the views of /aws share with the page */
export interface Ctx {
  lang: Lang;
  bridge: () => Bridge | null;
  info: () => BridgeInfo | null;
  /** region of the region selector (the bridge's own when "all regions" is picked) */
  region: () => string;
  inv: () => Inventory | null;
  rel: () => Relations | null;
  /** opens a resource of the inventory (detail panel) */
  openRes: (key: string) => void;
  msg: (text: string) => void;
  /** reloads the inventory (after a change) */
  refresh: () => void;
  /** works with this bridge account from now on (Organizations view), and re-reads the bridge's accounts */
  useAccount?: (key: string) => void;
  reloadInfo?: (recheck?: boolean) => Promise<void>;
}

type Tr = Record<Lang, string>;
interface Field { k: string; label: Tr; def: (r: Res) => string; type?: 'number' | 'text' | 'json' | 'bool' }
export interface Action {
  id: string; label: Tr; kinds: string[]; service: string; op: string;
  when?: (r: Res) => boolean;
  fields?: Field[];
  params: (r: Res, v: Record<string, string>) => Record<string, unknown>;
  /** runs code on instances: bridge --ssm */
  exec?: boolean;
}

const tr = (fr: string, en: string, es: string): Tr => ({ fr, en, es });
const today = () => new Date().toISOString().slice(0, 16).replace(/\D/g, '');
const num = (s: string) => Number(s);
const clusterOf = (r: Res) => r.raw.clusterArn as string;
const st = (r: Res) => r.status.toLowerCase();

export const ACTIONS: Action[] = [
  // EC2
  { id: 'start', label: tr('▶ démarrer', '▶ start', '▶ iniciar'), kinds: ['ec2 instance'], service: 'ec2', op: 'StartInstances', when: (r) => st(r) === 'stopped', params: (r) => ({ InstanceIds: [r.id] }) },
  { id: 'stop', label: tr('■ arrêter', '■ stop', '■ detener'), kinds: ['ec2 instance'], service: 'ec2', op: 'StopInstances', when: (r) => st(r) === 'running', params: (r) => ({ InstanceIds: [r.id] }) },
  { id: 'reboot', label: tr('↻ redémarrer', '↻ reboot', '↻ reiniciar'), kinds: ['ec2 instance'], service: 'ec2', op: 'RebootInstances', when: (r) => st(r) === 'running', params: (r) => ({ InstanceIds: [r.id] }) },
  {
    id: 'type', label: tr('type d’instance', 'instance type', 'tipo de instancia'), kinds: ['ec2 instance'], service: 'ec2', op: 'ModifyInstanceAttribute', when: (r) => st(r) === 'stopped',
    fields: [{ k: 'type', label: tr('nouveau type', 'new type', 'nuevo tipo'), def: (r) => r.raw.InstanceType }], params: (r, v) => ({ InstanceId: r.id, InstanceType: { Value: v.type } }),
  },
  {
    id: 'ami', label: tr('créer une AMI', 'create an AMI', 'crear una AMI'), kinds: ['ec2 instance'], service: 'ec2', op: 'CreateImage',
    fields: [{ k: 'name', label: tr('nom', 'name', 'nombre'), def: (r) => `${r.name}-${today()}` }, { k: 'noreboot', label: tr('sans redémarrer', 'no reboot', 'sin reiniciar'), def: () => 'true', type: 'bool' }],
    params: (r, v) => ({ InstanceId: r.id, Name: v.name, NoReboot: v.noreboot === 'true' }),
  },
  { id: 'snap', label: tr('snapshot', 'snapshot', 'snapshot'), kinds: ['ebs volume'], service: 'ec2', op: 'CreateSnapshot', fields: [{ k: 'd', label: tr('description', 'description', 'descripción'), def: (r) => `${r.name} ${today()}` }], params: (r, v) => ({ VolumeId: r.id, Description: v.d }) },
  { id: 'resize', label: tr('agrandir', 'resize', 'ampliar'), kinds: ['ebs volume'], service: 'ec2', op: 'ModifyVolume', fields: [{ k: 'size', label: tr('taille (GiB)', 'size (GiB)', 'tamaño (GiB)'), def: (r) => String(r.raw.Size), type: 'number' }], params: (r, v) => ({ VolumeId: r.id, Size: num(v.size) }) },
  // Auto Scaling
  { id: 'desired', label: tr('capacité voulue', 'desired capacity', 'capacidad deseada'), kinds: ['auto scaling group'], service: 'autoscaling', op: 'SetDesiredCapacity', fields: [{ k: 'n', label: tr('instances', 'instances', 'instancias'), def: (r) => String(r.raw.DesiredCapacity), type: 'number' }], params: (r, v) => ({ AutoScalingGroupName: r.name, DesiredCapacity: num(v.n) }) },
  {
    id: 'minmax', label: tr('min / max', 'min / max', 'mín / máx'), kinds: ['auto scaling group'], service: 'autoscaling', op: 'UpdateAutoScalingGroup',
    fields: [{ k: 'min', label: tr('min', 'min', 'mín'), def: (r) => String(r.raw.MinSize), type: 'number' }, { k: 'max', label: tr('max', 'max', 'máx'), def: (r) => String(r.raw.MaxSize), type: 'number' }],
    params: (r, v) => ({ AutoScalingGroupName: r.name, MinSize: num(v.min), MaxSize: num(v.max) }),
  },
  { id: 'refresh', label: tr('instance refresh', 'instance refresh', 'instance refresh'), kinds: ['auto scaling group'], service: 'autoscaling', op: 'StartInstanceRefresh', params: (r) => ({ AutoScalingGroupName: r.name }) },
  { id: 'suspend', label: tr('suspendre les processus', 'suspend processes', 'suspender procesos'), kinds: ['auto scaling group'], service: 'autoscaling', op: 'SuspendProcesses', when: (r) => !(r.raw.SuspendedProcesses ?? []).length, params: (r) => ({ AutoScalingGroupName: r.name }) },
  { id: 'resume', label: tr('reprendre les processus', 'resume processes', 'reanudar procesos'), kinds: ['auto scaling group'], service: 'autoscaling', op: 'ResumeProcesses', when: (r) => (r.raw.SuspendedProcesses ?? []).length > 0, params: (r) => ({ AutoScalingGroupName: r.name }) },
  // ECS / EKS
  { id: 'scale', label: tr('nombre de tâches', 'task count', 'número de tareas'), kinds: ['ecs service'], service: 'ecs', op: 'UpdateService', fields: [{ k: 'n', label: tr('tâches', 'tasks', 'tareas'), def: (r) => String(r.raw.desiredCount), type: 'number' }], params: (r, v) => ({ cluster: clusterOf(r), service: r.name, desiredCount: num(v.n) }) },
  { id: 'redeploy', label: tr('redéployer', 'force new deployment', 'redesplegar'), kinds: ['ecs service'], service: 'ecs', op: 'UpdateService', params: (r) => ({ cluster: clusterOf(r), service: r.name, forceNewDeployment: true }) },
  { id: 'stoptask', label: tr('arrêter la tâche', 'stop task', 'detener la tarea'), kinds: ['ecs task'], service: 'ecs', op: 'StopTask', when: (r) => r.raw.lastStatus !== 'STOPPED', fields: [{ k: 'why', label: tr('raison', 'reason', 'motivo'), def: () => 'duvoux.net/aws' }], params: (r, v) => ({ cluster: clusterOf(r), task: r.id, reason: v.why }) },
  {
    id: 'ngscale', label: tr('taille du node group', 'node group size', 'tamaño del node group'), kinds: ['eks nodegroup'], service: 'eks', op: 'UpdateNodegroupConfig',
    fields: [{ k: 'min', label: tr('min', 'min', 'mín'), def: (r) => String(r.raw.scalingConfig?.minSize), type: 'number' }, { k: 'max', label: tr('max', 'max', 'máx'), def: (r) => String(r.raw.scalingConfig?.maxSize), type: 'number' }, { k: 'n', label: tr('voulu', 'desired', 'deseado'), def: (r) => String(r.raw.scalingConfig?.desiredSize), type: 'number' }],
    params: (r, v) => ({ clusterName: r.raw.clusterName, nodegroupName: r.raw.nodegroupName, scalingConfig: { minSize: num(v.min), maxSize: num(v.max), desiredSize: num(v.n) } }),
  },
  // EventBridge, Lambda
  { id: 'enable', label: tr('activer', 'enable', 'activar'), kinds: ['eventbridge rule'], service: 'events', op: 'EnableRule', when: (r) => r.status !== 'ENABLED', params: (r) => ({ Name: r.name, EventBusName: r.raw.EventBusName ?? 'default' }) },
  { id: 'disable', label: tr('désactiver', 'disable', 'desactivar'), kinds: ['eventbridge rule'], service: 'events', op: 'DisableRule', when: (r) => r.status === 'ENABLED', params: (r) => ({ Name: r.name, EventBusName: r.raw.EventBusName ?? 'default' }) },
  { id: 'esmon', label: tr('activer', 'enable', 'activar'), kinds: ['event source mapping'], service: 'lambda', op: 'UpdateEventSourceMapping', when: (r) => r.status === 'Disabled', params: (r) => ({ UUID: r.id, Enabled: true }) },
  { id: 'esmoff', label: tr('désactiver', 'disable', 'desactivar'), kinds: ['event source mapping'], service: 'lambda', op: 'UpdateEventSourceMapping', when: (r) => r.status === 'Enabled', params: (r) => ({ UUID: r.id, Enabled: false }) },
  {
    id: 'invoke', label: tr('invoquer', 'invoke', 'invocar'), kinds: ['lambda function'], service: 'lambda', op: 'Invoke',
    fields: [{ k: 'p', label: tr('payload (JSON)', 'payload (JSON)', 'payload (JSON)'), def: () => '{}', type: 'json' }], params: (r, v) => ({ FunctionName: r.name, Payload: v.p, LogType: 'Tail' }),
  },
  { id: 'conc', label: tr('concurrence réservée', 'reserved concurrency', 'concurrencia reservada'), kinds: ['lambda function'], service: 'lambda', op: 'PutFunctionConcurrency', fields: [{ k: 'n', label: tr('exécutions (0 = coupée)', 'executions (0 = off)', 'ejecuciones (0 = cortada)'), def: () => '10', type: 'number' }], params: (r, v) => ({ FunctionName: r.name, ReservedConcurrentExecutions: num(v.n) }) },
  // RDS, Redshift
  { id: 'dbstart', label: tr('▶ démarrer', '▶ start', '▶ iniciar'), kinds: ['rds instance'], service: 'rds', op: 'StartDBInstance', when: (r) => r.status === 'stopped', params: (r) => ({ DBInstanceIdentifier: r.name }) },
  { id: 'dbstop', label: tr('■ arrêter', '■ stop', '■ detener'), kinds: ['rds instance'], service: 'rds', op: 'StopDBInstance', when: (r) => r.status === 'available', params: (r) => ({ DBInstanceIdentifier: r.name }) },
  { id: 'dbreboot', label: tr('↻ redémarrer', '↻ reboot', '↻ reiniciar'), kinds: ['rds instance'], service: 'rds', op: 'RebootDBInstance', when: (r) => r.status === 'available', params: (r) => ({ DBInstanceIdentifier: r.name }) },
  { id: 'dbsnap', label: tr('snapshot', 'snapshot', 'snapshot'), kinds: ['rds instance'], service: 'rds', op: 'CreateDBSnapshot', fields: [{ k: 'id', label: tr('nom du snapshot', 'snapshot name', 'nombre del snapshot'), def: (r) => `${r.name}-${today()}` }], params: (r, v) => ({ DBInstanceIdentifier: r.name, DBSnapshotIdentifier: v.id }) },
  { id: 'clstart', label: tr('▶ démarrer', '▶ start', '▶ iniciar'), kinds: ['rds cluster'], service: 'rds', op: 'StartDBCluster', when: (r) => r.status === 'stopped', params: (r) => ({ DBClusterIdentifier: r.name }) },
  { id: 'clstop', label: tr('■ arrêter', '■ stop', '■ detener'), kinds: ['rds cluster'], service: 'rds', op: 'StopDBCluster', when: (r) => r.status === 'available', params: (r) => ({ DBClusterIdentifier: r.name }) },
  { id: 'rspause', label: tr('pause', 'pause', 'pausa'), kinds: ['redshift cluster'], service: 'redshift', op: 'PauseCluster', when: (r) => r.status === 'available', params: (r) => ({ ClusterIdentifier: r.name }) },
  { id: 'rsresume', label: tr('reprendre', 'resume', 'reanudar'), kinds: ['redshift cluster'], service: 'redshift', op: 'ResumeCluster', when: (r) => r.status === 'paused', params: (r) => ({ ClusterIdentifier: r.name }) },
  // Edge, monitoring, messaging, workflows
  {
    id: 'invalidate', label: tr('invalider le cache', 'invalidate cache', 'invalidar la caché'), kinds: ['cloudfront distribution'], service: 'cloudfront', op: 'CreateInvalidation',
    fields: [{ k: 'paths', label: tr('chemins (séparés par des virgules)', 'paths (comma-separated)', 'rutas (separadas por comas)'), def: () => '/*' }],
    params: (r, v) => { const items = v.paths.split(',').map((x) => x.trim()).filter(Boolean); return { DistributionId: r.id, InvalidationBatch: { Paths: { Quantity: items.length, Items: items }, CallerReference: `duvoux-${Date.now()}` } }; },
  },
  { id: 'alon', label: tr('activer les actions', 'enable actions', 'activar acciones'), kinds: ['cloudwatch alarm'], service: 'cloudwatch', op: 'EnableAlarmActions', when: (r) => r.raw.ActionsEnabled === false, params: (r) => ({ AlarmNames: [r.name] }) },
  { id: 'aloff', label: tr('couper les actions', 'disable actions', 'desactivar acciones'), kinds: ['cloudwatch alarm'], service: 'cloudwatch', op: 'DisableAlarmActions', when: (r) => r.raw.ActionsEnabled !== false, params: (r) => ({ AlarmNames: [r.name] }) },
  { id: 'sfn', label: tr('lancer une exécution', 'start execution', 'iniciar ejecución'), kinds: ['state machine'], service: 'stepfunctions', op: 'StartExecution', fields: [{ k: 'input', label: tr('entrée (JSON)', 'input (JSON)', 'entrada (JSON)'), def: () => '{}', type: 'json' }], params: (r, v) => ({ stateMachineArn: r.id, input: v.input }) },
  {
    id: 'publish', label: tr('publier', 'publish', 'publicar'), kinds: ['sns topic'], service: 'sns', op: 'Publish',
    fields: [{ k: 's', label: tr('sujet', 'subject', 'asunto'), def: () => 'test' }, { k: 'm', label: tr('message', 'message', 'mensaje'), def: () => 'duvoux.net/aws' }], params: (r, v) => ({ TopicArn: r.id, Subject: v.s, Message: v.m }),
  },
  { id: 'send', label: tr('envoyer un message', 'send a message', 'enviar un mensaje'), kinds: ['sqs queue'], service: 'sqs', op: 'SendMessage', fields: [{ k: 'm', label: tr('corps', 'body', 'cuerpo'), def: () => '{}' }], params: (r, v) => ({ QueueUrl: r.id, MessageBody: v.m, ...(r.name.endsWith('.fifo') ? { MessageGroupId: 'duvoux', MessageDeduplicationId: String(Date.now()) } : {}) }) },
  { id: 'drift', label: tr('détecter la dérive', 'detect drift', 'detectar deriva'), kinds: ['cloudformation stack'], service: 'cloudformation', op: 'DetectStackDrift', params: (r) => ({ StackName: r.name }) },
  { id: 'build', label: tr('lancer un build', 'start build', 'iniciar build'), kinds: ['codebuild project'], service: 'codebuild', op: 'StartBuild', params: (r) => ({ projectName: r.name }) },
  { id: 'pipeline', label: tr('relancer', 'release change', 'relanzar'), kinds: ['pipeline'], service: 'codepipeline', op: 'StartPipelineExecution', params: (r) => ({ name: r.name }) },
  { id: 'glue', label: tr('lancer le job', 'run job', 'ejecutar el job'), kinds: ['glue job'], service: 'glue', op: 'StartJobRun', params: (r) => ({ JobName: r.name }) },
  { id: 'ebrestart', label: tr('redémarrer l’app', 'restart app servers', 'reiniciar la app'), kinds: ['beanstalk environment'], service: 'elasticbeanstalk', op: 'RestartAppServer', params: (r) => ({ EnvironmentName: r.name }) },
  { id: 'apprun', label: tr('redéployer', 'deploy', 'redesplegar'), kinds: ['app runner service'], service: 'apprunner', op: 'StartDeployment', params: (r) => ({ ServiceArn: r.id }) },
  { id: 'nbstart', label: tr('▶ démarrer', '▶ start', '▶ iniciar'), kinds: ['sagemaker notebook'], service: 'sagemaker', op: 'StartNotebookInstance', when: (r) => r.status === 'Stopped', params: (r) => ({ NotebookInstanceName: r.name }) },
  { id: 'nbstop', label: tr('■ arrêter', '■ stop', '■ detener'), kinds: ['sagemaker notebook'], service: 'sagemaker', op: 'StopNotebookInstance', when: (r) => r.status === 'InService', params: (r) => ({ NotebookInstanceName: r.name }) },
  {
    id: 'retention', label: tr('rétention', 'retention', 'retención'), kinds: ['log group'], service: 'logs', op: 'PutRetentionPolicy',
    fields: [{ k: 'd', label: tr('jours (1, 3, 7, 14, 30, 60, 90, 180, 365…)', 'days (1, 3, 7, 14, 30, 60, 90, 180, 365…)', 'días (1, 3, 7, 14, 30, 60, 90, 180, 365…)'), def: (r) => String(r.raw.retentionInDays ?? 30), type: 'number' }],
    params: (r, v) => ({ logGroupName: r.name, retentionInDays: num(v.d) }),
  },
];

export const actionsFor = (r: Res) => ACTIONS.filter((a) => a.kinds.includes(r.kind) && (!a.when || a.when(r)));
export const regionOf = (r: Res) => (r.region === 'global' ? 'us-east-1' : r.region);

const L = {
  fr: {
    title: 'Confirmer la modification', exec: 'Confirmer l’exécution sur l’instance', region: 'région', params: 'Paramètres (JSON, modifiables)', cli: 'Équivalent AWS CLI :',
    ok: 'Exécuter', cancel: 'Annuler', close: 'Fermer', running: 'appel en cours…', done: (ms: number) => `fait en ${ms} ms`, badJson: 'JSON invalide :',
    noWrite: 'Pont en lecture seule : relancez-le avec --write pour modifier vos ressources.',
    noSsm: 'Relancez le pont avec --ssm pour exécuter des commandes dans les instances.',
    noDel: 'Suppression : relancez le pont avec --delete pour l’autoriser.', del: 'Confirmer la SUPPRESSION',
    delWarn: 'Irréversible : la ressource et ses données sont supprimées.', retype: (n: string) => `Tapez « ${n} » pour confirmer :`, delOk: 'Supprimer',
    roAcct: 'Compte ouvert par --assume-role : lecture seule, quelles que soient les options du pont.',
    printed: 'L’appel est affiché dans le terminal du pont.',
  },
  en: {
    title: 'Confirm the change', exec: 'Confirm running on the instance', region: 'region', params: 'Parameters (JSON, editable)', cli: 'AWS CLI equivalent:',
    ok: 'Run', cancel: 'Cancel', close: 'Close', running: 'calling…', done: (ms: number) => `done in ${ms} ms`, badJson: 'invalid JSON:',
    noWrite: 'Read-only bridge: restart it with --write to change your resources.',
    noSsm: 'Restart the bridge with --ssm to run commands in instances.',
    noDel: 'Deletion: restart the bridge with --delete to allow it.', del: 'Confirm the DELETION',
    delWarn: 'Irreversible: the resource and its data are deleted.', retype: (n: string) => `Type “${n}” to confirm:`, delOk: 'Delete',
    roAcct: 'Account opened with --assume-role: read-only, whatever the bridge options.',
    printed: 'The call is printed in the bridge’s terminal.',
  },
  es: {
    title: 'Confirmar el cambio', exec: 'Confirmar la ejecución en la instancia', region: 'región', params: 'Parámetros (JSON, editables)', cli: 'Equivalente AWS CLI:',
    ok: 'Ejecutar', cancel: 'Cancelar', close: 'Cerrar', running: 'llamando…', done: (ms: number) => `hecho en ${ms} ms`, badJson: 'JSON no válido:',
    noWrite: 'Puente en solo lectura: reinícielo con --write para modificar sus recursos.',
    noSsm: 'Reinicie el puente con --ssm para ejecutar comandos en las instancias.',
    noDel: 'Eliminación: reinicie el puente con --delete para permitirla.', del: 'Confirmar la ELIMINACIÓN',
    delWarn: 'Irreversible: el recurso y sus datos se eliminan.', retype: (n: string) => `Escriba «${n}» para confirmar:`, delOk: 'Eliminar',
    roAcct: 'Cuenta abierta con --assume-role: solo lectura, sean cuales sean las opciones del puente.',
    printed: 'La llamada se muestra en el terminal del puente.',
  },
};

/** Can this bridge run it? (else a message saying which flag is missing) */
export function canRun(ctx: Ctx, exec: boolean, del = false): string {
  const info = ctx.info();
  const T = L[ctx.lang];
  if (info?.readonly) return T.roAcct;
  if (exec) return info?.ssm ? '' : T.noSsm;
  if (del) return info?.delete ? '' : T.noDel;
  return info?.write ? '' : T.noWrite;
}

let dialog: HTMLDialogElement | null = null;

/** The confirmation dialog: fields (if any), editable parameters, CLI line; runs the call on confirm.
 *  Resolves with the answer, or null when cancelled. */
export function confirmCall(ctx: Ctx, o: {
  service: string; op: string; region: string; title?: string; exec?: boolean; doc?: string;
  /** deletes: bridge --delete, and the user types `retype` (the resource's name) again */
  del?: boolean; retype?: string;
  params?: Record<string, unknown>; fields?: { k: string; label: string; def: string; type?: string }[];
  build?: (v: Record<string, string>) => Record<string, unknown>;
}): Promise<CallResult | null> {
  const T = L[ctx.lang];
  const why = canRun(ctx, !!o.exec, !!o.del);
  if (why) { ctx.msg(why); return Promise.resolve(null); }
  dialog?.remove();
  const d = (dialog = document.createElement('dialog'));
  d.className = `bg-terminal-bg text-terminal-white border ${o.del ? 'border-terminal-red' : 'border-terminal-yellow/60'} rounded p-4 font-mono text-xs w-[min(46rem,95vw)] backdrop:bg-black/60`;
  const fields = o.fields ?? [];
  const retype = o.retype || o.op;
  d.innerHTML = `
    <h3 class="${o.del ? 'text-terminal-red' : 'text-terminal-yellow'} font-bold text-sm mb-2">${o.del ? '🗑' : '⚠'} ${esc(o.del ? T.del : o.exec ? T.exec : T.title)}</h3>
    ${o.del ? `<p class="text-terminal-red mb-2">${T.delWarn}</p>` : ''}
    ${o.title ? `<p class="text-terminal-cyan mb-2">${esc(o.title)}</p>` : ''}
    ${o.doc ? `<details class="mb-2"><summary class="text-terminal-dim cursor-pointer">doc</summary><p class="text-terminal-dim max-h-32 overflow-auto whitespace-pre-wrap">${esc(o.doc)}</p></details>` : ''}
    <p class="mb-2"><b class="text-terminal-white">${esc(o.service)}:${esc(o.op)}</b> · ${T.region} <b>${esc(o.region)}</b></p>
    ${fields.map((f) => `<label class="flex items-center gap-2 mb-1"><span class="text-terminal-dim w-56 shrink-0">${esc(f.label)}</span>${f.type === 'bool'
      ? `<input data-f="${esc(f.k)}" type="checkbox" ${f.def === 'true' ? 'checked' : ''} />`
      : f.type === 'json' ? `<textarea data-f="${esc(f.k)}" rows="3" class="grow bg-black/40 border border-terminal-green/30 rounded px-1">${esc(f.def)}</textarea>`
      : `<input data-f="${esc(f.k)}" ${f.type === 'number' ? 'type="number"' : ''} value="${esc(f.def)}" class="grow bg-black/40 border border-terminal-green/30 rounded px-1" />`}</label>`).join('')}
    <label class="block text-terminal-dim mt-2 mb-1">${T.params}</label>
    <textarea data-params rows="7" spellcheck="false" class="w-full bg-black/40 border border-terminal-green/30 rounded p-2"></textarea>
    <p class="text-terminal-dim mt-1">${T.cli} <code data-cli class="text-terminal-cyan break-all"></code></p>
    <p class="text-terminal-dim mt-1">${T.printed}</p>
    ${o.del ? `<label class="block text-terminal-red mt-2 mb-1">${esc(T.retype(retype))}</label>
      <input data-retype autocomplete="off" spellcheck="false" class="w-full bg-black/40 border border-terminal-red/60 rounded px-1" />` : ''}
    <div data-out class="mt-2 max-h-64 overflow-auto"></div>
    <div class="flex justify-end gap-2 mt-3">
      <button data-cancel type="button" class="border border-terminal-green/40 rounded px-3 py-0.5">${T.cancel}</button>
      <button data-ok type="button" class="${o.del ? 'border-terminal-red text-terminal-red hover:bg-terminal-red/10 disabled:opacity-40' : 'border-terminal-yellow text-terminal-yellow hover:bg-terminal-yellow/10'} border rounded px-3 py-0.5">${o.del ? '🗑 ' + T.delOk : '⚠ ' + T.ok}</button>
    </div>`;
  document.getElementById('aws')!.appendChild(d);
  const ta = d.querySelector<HTMLTextAreaElement>('[data-params]')!;
  const cli = d.querySelector<HTMLElement>('[data-cli]')!;
  const out = d.querySelector<HTMLElement>('[data-out]')!;
  const values = () => Object.fromEntries([...d.querySelectorAll<HTMLInputElement>('[data-f]')].map((i) => [i.dataset.f!, i.type === 'checkbox' ? String(i.checked) : i.value]));
  let edited = false;
  const fill = () => {
    if (!edited) ta.value = JSON.stringify(o.build ? o.build(values()) : o.params ?? {}, null, 2);
    showCli();
  };
  const showCli = () => { try { cli.textContent = cliLine(o.service, o.op, o.region, JSON.parse(ta.value || '{}'), ctx.info()?.profile ?? ''); } catch { /* typing */ } };
  d.querySelectorAll('[data-f]').forEach((i) => i.addEventListener('input', fill));
  ta.addEventListener('input', () => { edited = true; showCli(); });
  fill();
  d.showModal();
  return new Promise((resolve) => {
    let result: CallResult | null = null;
    const end = () => { d.close(); d.remove(); resolve(result); };
    d.addEventListener('cancel', () => { d.remove(); resolve(result); });
    d.querySelector('[data-cancel]')!.addEventListener('click', end);
    const ok = d.querySelector<HTMLButtonElement>('[data-ok]')!;
    const rt = d.querySelector<HTMLInputElement>('[data-retype]');
    if (rt) {
      ok.disabled = true;
      rt.addEventListener('input', () => { if (!result) ok.disabled = rt.value.trim() !== retype; });
      rt.focus();
    }
    ok.addEventListener('click', async () => {
      if (result) return end();
      if (rt && rt.value.trim() !== retype) return;
      let params: Record<string, unknown>;
      try { params = JSON.parse(ta.value || '{}'); } catch (e) { out.innerHTML = `<p class="text-terminal-red">${T.badJson} ${esc((e as Error).message)}</p>`; return; }
      ok.disabled = true;
      out.innerHTML = `<p class="text-terminal-dim">${T.running}</p>`;
      try {
        result = await write(ctx.bridge()!, o.service, o.op, o.region, params, o.del ? o.op : undefined);
        out.innerHTML = `<p class="text-terminal-green">✓ ${T.done(result.ms)}</p><pre class="whitespace-pre-wrap break-all text-terminal-white">${esc(JSON.stringify(result.result, null, 2).slice(0, 20000))}</pre>`;
        ok.textContent = T.close;
        ok.disabled = false;
        d.querySelector<HTMLElement>('[data-cancel]')!.hidden = true;
      } catch (e) {
        const err = e as AwsError;
        out.innerHTML = `<p class="text-terminal-red">✗ ${esc(err.code || String(err.status))}: ${esc(err.message)}</p>`;
        ok.disabled = false;
      }
    });
  });
}

/** One of the actions above, on one resource */
export async function runAction(ctx: Ctx, a: Action, r: Res): Promise<CallResult | null> {
  const res = await confirmCall(ctx, {
    service: a.service, op: a.op, region: regionOf(r), exec: a.exec, title: `${a.label[ctx.lang]} · ${r.kind} · ${r.name}`,
    fields: (a.fields ?? []).map((f) => ({ k: f.k, label: f.label[ctx.lang], def: f.def(r) ?? '', type: f.type })),
    build: (v) => a.params(r, v),
  });
  if (res) setTimeout(() => ctx.refresh(), 2500);
  return res;
}
