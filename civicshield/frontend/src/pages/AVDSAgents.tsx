import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowUpCircle, Ban, Check, Download, KeyRound, Maximize2, Minimize2, Pause, Play, Plus, RefreshCw, RotateCcw,
  ScrollText, ShieldAlert, Terminal, Trash2, Upload, X,
} from 'lucide-react';
import { api } from '../api';
import { Err, Page, download } from '../components/ui';

const TONE: Record<string, string> = {
  online: '#22c55e', offline: '#94a3b8', revoked: '#ef4444', uninstalled: '#64748b',
  queued: '#60a5fa', pending_approval: '#f59e0b', dispatched: '#a78bfa',
  succeeded: '#22c55e', failed: '#ef4444', rejected: '#ef4444', cancelled: '#64748b',
  active: '#22c55e', paused: '#f59e0b', completed: '#22c55e',
  activated: '#22c55e', rolled_back: '#f59e0b',
  error: '#ef4444', warning: '#f59e0b', info: '#60a5fa', debug: '#94a3b8',
  linux: '#60a5fa', windows: '#38bdf8',
};

function Pill({ text }: { text: string }) {
  const c = TONE[text] ?? '#94a3b8';
  return <span className="badge shrink-0" style={{ background: c + '1f', color: c, border: `1px solid ${c}4d` }}>{text}</span>;
}

function fmt(ts?: number | null) {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString();
}

function ago(ts?: number | null) {
  if (!ts) return 'never';
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

function pretty(v: unknown) {
  try { return JSON.stringify(v, null, 2); } catch { return String(v); }
}

const JOB_TYPES = [
  'INVENTORY_REFRESH', 'EVIDENCE_COLLECTION', 'VULNERABILITY_ASSESSMENT', 'POLICY_SYNC', 'POLICY_VALIDATE',
  'POLICY_APPLY', 'POLICY_VERIFY', 'HEALTH_CHECK', 'CONFIGURATION_UPDATE',
  'AGENT_UPGRADE', 'AGENT_RESTART', 'POLICY_ROLLBACK', 'AGENT_ROLLBACK', 'AGENT_UNINSTALL',
];

export default function AVDSAgents() {
  const role = localStorage.getItem('cs_role') ?? 'admin';
  const isAdmin = role === 'admin';
  const [overview, setOverview] = useState<any>(null);
  const [agents, setAgents] = useState<any[]>([]);
  const [assets, setAssets] = useState<any[]>([]);
  const [releases, setReleases] = useState<any[]>([]);
  const [rollouts, setRollouts] = useState<any[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [err, setErr] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState('');

  // enrollment
  const [tokLabel, setTokLabel] = useState('new-agent');
  const [tokTtl, setTokTtl] = useState('900');
  const [tokUses, setTokUses] = useState('1');
  const [tokGroup, setTokGroup] = useState('default');
  const [issued, setIssued] = useState<any>(null);
  const [showEnroll, setShowEnroll] = useState(false);
  const [termInput, setTermInput] = useState('');
  const [termBusy, setTermBusy] = useState(false);
  const [termLines, setTermLines] = useState<{ id: string; command: string; status: 'running' | 'done' | 'error'; stdout?: string; stderr?: string; exitCode?: number; durationMs?: number; error?: string }[]>([]);
  const [termFull, setTermFull] = useState(false);
  const termEndRef = useRef<HTMLDivElement | null>(null);
  const [agentVersions, setAgentVersions] = useState<{ version: string; latest?: boolean }[]>([{ version: '1.0.0' }]);
  const [agentVersion, setAgentVersion] = useState('1.0.0');
  const [agentOs, setAgentOs] = useState<'linux' | 'windows'>('linux');

  // config editor
  const [cfg, setCfg] = useState<any>({ heartbeat_interval_seconds: 30, poll_interval_seconds: 3, log_level: 'info', telemetry_upload: true, enforcement_actions: [] });

  // jobs
  const [jobType, setJobType] = useState('INVENTORY_REFRESH');
  const [jobRelease, setJobRelease] = useState('');
  const [jobDelay, setJobDelay] = useState('0');
  const [jobIdem, setJobIdem] = useState('');

  // release form
  const [rel, setRel] = useState({ version: '1.1.0', os: 'linux', arch: 'x86_64', notes: '', compatible_from: '', compatible_to: '' });

  // rollout form
  const [ro, setRo] = useState<any>({ name: '', release_id: '', mode: 'single', agent_ids: [], group_name: '', canary_count: 1 });
  const [bindAssetId, setBindAssetId] = useState('');

  const loadAll = async (keep?: string | null) => {
    try {
      const [ov, ag, rl, ros, assetList] = await Promise.all([
        api.get('/api/avds/overview'),
        api.get('/api/avds/agents'),
        api.get('/api/avds/releases'),
        api.get('/api/avds/rollouts'),
        api.get('/api/assets').catch(() => []),
      ]);
      setOverview(ov); setAgents(ag ?? []); setReleases(rl ?? []); setRollouts(ros ?? []);
      setAssets(Array.isArray(assetList) ? assetList : (assetList?.items ?? []));
      const id = keep !== undefined ? keep : selected;
      if (id) {
        try { setDetail(await api.get(`/api/avds/agents/${id}`)); } catch { setDetail(null); }
      }
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const loadDetail = async (id: string | null) => {
    if (!id) { setDetail(null); return; }
    try { setDetail(await api.get(`/api/avds/agents/${id}`)); } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  useEffect(() => { loadAll(); }, []);
  useEffect(() => { setTermLines([]); setTermFull(false); }, [selected]);
  useEffect(() => {
    if (!termFull) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setTermFull(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [termFull]);
  useEffect(() => { termEndRef.current?.scrollIntoView({ block: 'nearest' }); }, [termLines]);
  useEffect(() => {
    api.get('/api/avds/agent-versions').then((list: any) => {
      if (Array.isArray(list) && list.length) {
        setAgentVersions(list);
        setAgentVersion((cur) => cur || list[0].version);
      }
    }).catch(() => {});
  }, []);
  useEffect(() => {
    if (selected) loadDetail(selected);
  }, [selected]);

  useEffect(() => {
    if (!detail) return;
    const c = detail.config ?? {};
    setCfg({
      heartbeat_interval_seconds: c.heartbeat_interval_seconds ?? 30,
      poll_interval_seconds: c.poll_interval_seconds ?? 10,
      log_level: c.log_level ?? 'info',
      telemetry_upload: !!c.telemetry_upload,
      enforcement_actions: c.enforcement_actions ?? [],
    });
  }, [detail?.id, detail?.desired_config_version]);

  const act = async (key: string, fn: () => Promise<any>, okMsg?: string) => {
    setErr(''); setNotice(''); setBusy(key);
    try {
      const res = await fn();
      if (okMsg) setNotice(okMsg);
      await loadAll();
      if (selected) await loadDetail(selected);
      return res;
    } catch (e: any) {
      setErr(String(e?.message ?? e));
      return null;
    } finally { setBusy(''); }
  };

  const createToken = () => act('token', async () => {
    const r = await api.post('/api/avds/enrollment-tokens', {
      label: tokLabel, ttl_seconds: Number(tokTtl) || 900, max_uses: Number(tokUses) || 1, group_name: tokGroup || 'default',
    });
    setIssued(r);
    setShowEnroll(true);
    return r;
  });

  const saveConfig = () => act('config', () => api.patch(`/api/avds/agents/${selected}/config`, {
    config: {
      heartbeat_interval_seconds: Number(cfg.heartbeat_interval_seconds),
      poll_interval_seconds: Number(cfg.poll_interval_seconds),
      log_level: cfg.log_level,
      telemetry_upload: !!cfg.telemetry_upload,
      enforcement_actions: cfg.enforcement_actions ?? [],
    },
  }), 'Approved configuration updated and a new signed policy bundle issued. Request a policy refresh to push it.');

  const toggleModule = (mid: string, enabled: boolean) => act('mod-' + mid, () =>
    api.patch(`/api/avds/agents/${selected}/modules`, { modules: { [mid]: enabled } }),
    `Module ${mid} ${enabled ? 'enabled' : 'disabled'}; signed policy reissued.`);

  const buildJobParams = () => {
    if (jobType === 'AGENT_UPGRADE') return { release_id: jobRelease };
    if (jobType === 'AGENT_RESTART') return { delay_seconds: Number(jobDelay) || 0 };
    if (jobType === 'AGENT_UNINSTALL') return { confirm: true };
    if (jobType === 'VULNERABILITY_ASSESSMENT') return { scope: 'packages' };
    if (jobType === 'EVIDENCE_COLLECTION') return { quick: false };
    return {};
  };

  const bindAsset = () => act('bind', async () => {
    const r = await api.post(`/api/avds/agents/${selected}/bind-asset`, { asset_id: Number(bindAssetId) });
    setBindAssetId('');
    return r;
  }, 'Agent linked to CivicShield asset. Evidence collection will now feed detection and findings.');

  const collectEvidence = () => act('evidence', () => api.post(`/api/avds/agents/${selected}/jobs`, {
    job_type: 'EVIDENCE_COLLECTION', params: { quick: false },
    idempotency_key: `evidence-${Date.now()}`,
  }), 'Evidence collection job queued — the agent will feed the linked CivicShield asset and run detection.');

  const runTerminalCommand = async () => {
    const command = termInput.trim();
    if (!command || termBusy || !selected) return;
    setErr(''); setNotice('');
    const entryId = 'term-' + Date.now();
    setTermLines((lines) => [...lines, { id: entryId, command, status: 'running' }]);
    setTermInput('');
    setTermBusy(true);
    try {
      const job: any = await api.post(`/api/avds/agents/${selected}/terminal`, { command, timeout_seconds: 30 });
      let final: any = job;
      const deadline = Date.now() + 55000;
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 1200));
        final = await api.get(`/api/avds/jobs/${job.id}`);
        if (['succeeded', 'failed', 'cancelled', 'rejected'].includes(String(final?.status))) break;
      }
      const result = final?.result ?? {};
      setTermLines((lines) => lines.map((line) => line.id === entryId ? {
        ...line,
        status: final?.status === 'succeeded' ? 'done' : 'error',
        stdout: result.stdout ?? '',
        stderr: result.stderr ?? '',
        exitCode: result.exit_code,
        durationMs: result.duration_ms,
        error: final?.status === 'succeeded' ? undefined : (final?.error || final?.status || 'no response from agent'),
      } : line));
      if (selected) await loadDetail(selected);
    } catch (e: any) {
      setTermLines((lines) => lines.map((line) => line.id === entryId ? { ...line, status: 'error', error: String(e?.message ?? e) } : line));
    } finally {
      setTermBusy(false);
    }
  };

  const requestJob = () => act('job', () => api.post(`/api/avds/agents/${selected}/jobs`, {
    job_type: jobType, params: buildJobParams(), idempotency_key: jobIdem.trim(),
  }), 'Job submitted. Sensitive jobs wait for administrator approval.');

  const createRelease = () => act('release', () => api.post('/api/avds/releases', {
    version: rel.version.trim(), os: rel.os, arch: rel.arch, notes: rel.notes,
    compatible_from: rel.compatible_from.trim(), compatible_to: rel.compatible_to.trim(),
  }), 'Signed release created.');

  const createRollout = () => act('rollout', () => api.post('/api/avds/rollouts', {
    name: ro.name, release_id: ro.release_id, mode: ro.mode, agent_ids: ro.agent_ids,
    group_name: ro.group_name, canary_count: Number(ro.canary_count) || 1,
  }), 'Rollout created; AGENT_UPGRADE jobs queued for compatible targets.');

  const toggleAgentId = (id: string) => {
    setRo((p: any) => ({ ...p, agent_ids: p.agent_ids.includes(id) ? p.agent_ids.filter((x: string) => x !== id) : [...p.agent_ids, id] }));
  };

  const modules = useMemo(() => {
    if (!overview?.module_registry) return [];
    return Object.values(overview.module_registry) as any[];
  }, [overview]);

  const apiBase = (typeof window !== 'undefined' && window.location.protocol === 'https:')
    ? window.location.origin
    : ((overview?.public_url && String(overview.public_url).replace(/\/$/, ''))
      || (typeof window !== 'undefined' && window.location.hostname === '84.12.76.63'
        ? 'https://84.12.76.63.sslip.io'
        : (typeof window !== 'undefined' ? window.location.origin : 'https://your-server')));
  const enrollCmd = issued ? `python -m avds_agent enroll --api ${apiBase} --token ${issued.token} --name ${tokLabel} --group ${tokGroup}` : '';

  return (
    <Page title="AVDS Endpoint Agents" crumb="CivicShield / Endpoint Agents / AVDS"
      actions={<button className="btn-sec" onClick={() => loadAll()} disabled={busy === 'reload'}>
        <RefreshCw size={14} aria-hidden="true" /> Refresh
      </button>}>
      {err && <Err msg={err} />}
      {notice && <div role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/[0.07] p-2.5 text-[12px] text-emerald-200">{notice}</div>}

      {/* Summary */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        {[
          ['Agents', overview?.agents?.total ?? agents.length],
          ['Online', overview?.agents?.online ?? 0],
          ['Offline', overview?.agents?.offline ?? 0],
          ['Prod approvals', overview?.jobs?.pending_approval ?? 0],
          ['Queued jobs', overview?.jobs?.queued ?? 0],
          ['Failed jobs', overview?.jobs?.failed ?? 0],
        ].map(([label, value]) => (
          <div key={label as string} className="card !p-3">
            <div className="text-[10px] uppercase tracking-wide text-slate-500">{label}</div>
            <div className="kpi-value mt-0.5 font-mono text-[20px] font-semibold text-slate-100">{value}</div>
          </div>
        ))}
      </div>

      <div className="card grid gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="min-w-0">
            <h2 className="text-[13px]">Enroll an AVDS agent</h2>
            <p className="mt-0.5 text-[11px] text-slate-500">
              <div className="mt-0.5 text-[10.5px] text-slate-500">
              Short-lived single-use tokens (TTL 60–3600s). The agent generates its own Ed25519 keypair; its private key never leaves the host.
              AVDS is an add-on to CivicShield: enrolled agents can also collect evidence for assets, assessments, findings and recovery readiness via the read-only civicshield.assist capability. Agents connect outbound over HTTPS — no inbound ports on managed hosts.
            </div>
            </p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <select className="input w-auto py-1.5 text-[12px]" aria-label="Agent version" value={agentVersion}
              onChange={(e) => setAgentVersion(e.target.value)}>
              {agentVersions.map((v) => <option key={v.version} value={v.version}>v{v.version}{v.latest ? ' (latest)' : ''}</option>)}
            </select>
            <select className="input w-auto py-1.5 text-[12px]" aria-label="Agent platform" value={agentOs}
              onChange={(e) => setAgentOs(e.target.value as 'linux' | 'windows')}>
              <option value="linux">Linux (.sh)</option>
              <option value="windows">Windows (.exe)</option>
            </select>
            <button className="btn-sec" onClick={async () => {
              if (!issued?.token) return;
              setErr('');
              const ext = agentOs === 'windows' ? 'exe' : 'sh';
              const filename = `civicshield-avds-agent-${agentVersion}-${agentOs}-x86_64.${ext}`;
              const q = new URLSearchParams({
                os: agentOs, version: agentVersion, token: issued.token,
                agent_name: tokLabel, group: tokGroup,
              });
              try { await download(`/api/avds/agent-installer?${q.toString()}`, filename); }
              catch (e: any) { setErr(String(e?.message ?? e)); }
            }} disabled={!agentVersion || !issued?.token}
              title={issued?.token ? 'Download preconfigured installer with embedded API URL, token, name and group' : 'Generate an enrollment token first'}>
              <Download size={14} aria-hidden="true" /> Download configured {agentOs === 'windows' ? '.exe' : '.sh'}
            </button>
            <button className="btn" onClick={() => setShowEnroll((v) => !v)} aria-expanded={showEnroll}>
              <KeyRound size={14} aria-hidden="true" /> {showEnroll ? 'Close' : 'Enroll new agent'}
            </button>
            {!issued?.token && (
              <span className="w-full text-right text-[10.5px] text-amber-300">Generate an enrollment token to enable a preconfigured installer download.</span>
            )}
          </div>
        </div>
        {showEnroll && (
          <div className="grid gap-2 rounded-md border border-line/70 bg-raised/30 p-3">
            {!isAdmin && <div className="text-[11px] text-amber-300">Administrator role is required to create enrollment tokens.</div>}
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              <label className="grid gap-1 text-[11px] text-slate-500">Agent name / label
                <input className="input" value={tokLabel} onChange={(e) => setTokLabel(e.target.value)} placeholder="plant-ubuntu-01" />
              </label>
              <label className="grid gap-1 text-[11px] text-slate-500">Group
                <input className="input" value={tokGroup} onChange={(e) => setTokGroup(e.target.value)} placeholder="plant" />
              </label>
              <label className="grid gap-1 text-[11px] text-slate-500">Token TTL (seconds)
                <input className="input font-mono" inputMode="numeric" value={tokTtl} onChange={(e) => setTokTtl(e.target.value)} />
              </label>
              <label className="grid gap-1 text-[11px] text-slate-500">Max uses
                <input className="input font-mono" inputMode="numeric" value={tokUses} onChange={(e) => setTokUses(e.target.value)} />
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button className="btn" onClick={createToken} disabled={!isAdmin || busy === 'token'}>
                {busy === 'token' ? 'Generating…' : 'Generate enrollment token'}
              </button>
              <span className="text-[10.5px] text-slate-500">Tokens are stored hashed and cannot be recovered later.</span>
            </div>
            {issued && (
              <div className="grid gap-1.5 rounded-md border border-accent/30 bg-accent/[0.05] p-2.5 text-[11px]">
                <div className="font-semibold text-emerald-200">Token issued once — copy now (expires {fmt(issued.expires_at)})</div>
                <code className="block break-all rounded bg-ink/60 px-2 py-1.5 font-mono text-[11px] text-emerald-200">{issued.token}</code>
                <div className="font-medium text-emerald-100">Preconfigured download: choose version + platform above, then click <strong>Download configured</strong>. The installer contains the API URL, token, agent name and group — just run it after downloading (no arguments or prompts).</div>
                <div className="text-slate-400">Or run manually on a Linux or Windows host (Python 3.10+ with <code>cryptography</code>):</div>
                <code className="block break-all rounded bg-ink/60 px-2 py-1.5 font-mono text-[10.5px] text-slate-300">{enrollCmd}</code>
                <code className="block break-all rounded bg-ink/60 px-2 py-1.5 font-mono text-[10.5px] text-slate-300">python -m avds_agent run --api {apiBase}</code>
                <div className="text-slate-400">Simulated agent (no host changes, safe for demos/tests):</div>
                <code className="block break-all rounded bg-ink/60 px-2 py-1.5 font-mono text-[10.5px] text-slate-300">{enrollCmd} --simulate --os linux --arch x86_64 --hostname demo-01 &amp;&amp; python -m avds_agent run --api {apiBase} --simulate --os linux --arch x86_64 --hostname demo-01</code>
                <div className="text-slate-500">Signing public key (pinned by agents after enrollment): <span className="break-all font-mono text-slate-400">{overview?.signing_public_key}</span></div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Agent fleet */}
      <div className="card grid gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-[13px]">Enrolled agents</h2>
          <span className="ml-auto text-[10.5px] text-slate-500">
            min supported v{overview?.min_supported_agent_version ?? '1.0.0'} · offline after {overview?.offline_after_seconds ?? 90}s · policy TTL {overview?.policy_ttl_seconds ?? 86400}s
          </span>
        </div>
        {agents.length === 0 ? (
          <div className="text-[12px] text-slate-500">No agents enrolled yet. Generate a token above and run the agent on a host (or the simulated agent).</div>
        ) : (
          <div className="tblwrap overflow-x-auto">
            <table className="tbl w-full min-w-[860px] text-[11.5px]">
              <thead>
                <tr>
                  {['Agent', 'OS / Arch', 'Version', 'Group', 'Status', 'Last heartbeat', 'Policy / Config', 'Update', ''].map((h) => (
                    <th key={h} className="px-2 py-1.5 text-left text-[10px] uppercase tracking-wide text-slate-500">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {agents.map((a) => {
                  const enabledCount = Object.values(a.enabled_modules ?? {}).filter(Boolean).length;
                  return (
                    <tr key={a.id} className={selected === a.id ? 'bg-accent/[0.06]' : ''}>
                      <td className="px-2 py-2">
                        <div className="font-semibold text-slate-100">{a.name || a.hostname}</div>
                        <div className="font-mono text-[10px] text-slate-500">{a.id}</div>
                      </td>
                      <td className="px-2 py-2"><Pill text={a.os} /> <span className="ml-1 font-mono text-[10.5px] text-slate-400">{a.arch}</span></td>
                      <td className="px-2 py-2 font-mono">v{a.agent_version}</td>
                      <td className="px-2 py-2">{a.group_name}</td>
                      <td className="px-2 py-2"><Pill text={a.status} /></td>
                      <td className="px-2 py-2 text-slate-400" title={fmt(a.last_heartbeat)}>{ago(a.last_heartbeat)}</td>
                      <td className="px-2 py-2 font-mono text-[10.5px] text-slate-400">
                        p{a.reported_policy_version}/{a.desired_policy_version} · c{a.reported_config_version}/{a.desired_config_version}
                        <div className="text-[10px] text-slate-500">{enabledCount} module{enabledCount === 1 ? '' : 's'}</div>
                      </td>
                      <td className="px-2 py-2">
                        {a.update_status ? <Pill text={a.update_status} /> : <span className="text-slate-500">—</span>}
                        {a.last_update_error && <div className="mt-0.5 max-w-[140px] truncate font-mono text-[10px] text-red-300" title={a.last_update_error}>{a.last_update_error}</div>}
                      </td>
                      <td className="px-2 py-2 text-right">
                        <button className="btn-sec !py-1" onClick={() => setSelected(a.id)}>Inspect</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Agent detail */}
      {detail && (
        <div className="grid gap-3">
          <div className="card grid gap-2">
            <div className="flex flex-wrap items-start gap-2">
              <div className="min-w-0">
                <h2 className="break-all text-[14px]">{detail.name} <span className="font-mono text-[11px] text-slate-500">{detail.id}</span></h2>
                <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                  <Pill text={detail.status} /><Pill text={detail.os} />
                  <span className="font-mono">{detail.arch}</span>
                  <span>· v{detail.agent_version}</span>
                  <span>· group {detail.group_name}</span>
                  <span>· last heartbeat {ago(detail.last_heartbeat)}</span>
                </div>
              </div>
              <div className="ml-auto flex flex-wrap gap-1.5">
                <button className="btn-sec !py-1" disabled={busy === 'refresh'} onClick={() => act('refresh', () => api.post(`/api/avds/agents/${detail.id}/policy/refresh`, {}), 'Policy sync job queued.')}>
                  <RefreshCw size={13} aria-hidden="true" /> Request policy refresh
                </button>
                <button className="btn-sec !py-1" disabled={busy === 'restart'} onClick={() => act('restart', () => api.post(`/api/avds/agents/${detail.id}/restart`, {}), 'Restart job submitted according to your role\'s approval authority.')}>
                  <RotateCcw size={13} aria-hidden="true" /> Request restart
                </button>
                <button className="btn-sec !py-1" disabled={!isAdmin || busy === 'rollback'} onClick={() => act('rollback', () => api.post(`/api/avds/agents/${detail.id}/rollback`, {}), 'Signed rollback job queued.')}>
                  <ArrowUpCircle size={13} aria-hidden="true" /> Roll back version
                </button>
                <button className="btn-sec !py-1 text-red-300" disabled={!isAdmin || busy === 'revoke'} onClick={() => { if (window.confirm(`Revoke identity ${detail.id}? Queued jobs will be cancelled and the agent must re-enroll.`)) act('revoke', () => api.post(`/api/avds/agents/${detail.id}/revoke`, {}), 'Agent identity revoked.'); }}>
                  <Ban size={13} aria-hidden="true" /> Revoke identity
                </button>
                <button className="btn-sec !py-1 text-red-300" disabled={!isAdmin || busy === 'uninstall'} onClick={() => { if (window.confirm(`Uninstall agent ${detail.id} through the controlled process?`)) act('uninstall', () => api.post(`/api/avds/agents/${detail.id}/uninstall`, {}), 'Controlled uninstall job queued.'); }}>
                  <Trash2 size={13} aria-hidden="true" /> Uninstall
                </button>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-4">
              <div className="rounded-md border border-line/60 bg-raised/20 px-2 py-1.5"><div className="text-slate-500">Desired policy</div><div className="font-mono text-slate-200">v{detail.desired_policy_version} · config v{detail.desired_config_version}</div></div>
              <div className="rounded-md border border-line/60 bg-raised/20 px-2 py-1.5"><div className="text-slate-500">Reported policy / config</div><div className="font-mono text-slate-200">v{detail.reported_policy_version} / v{detail.reported_config_version}</div></div>
              <div className="rounded-md border border-line/60 bg-raised/20 px-2 py-1.5"><div className="text-slate-500">Applied policy</div><div className="font-mono text-slate-200">v{detail.applied_policy_version}</div></div>
              <div className="rounded-md border border-line/60 bg-raised/20 px-2 py-1.5"><div className="text-slate-500">Enrolled</div><div className="text-slate-200">{fmt(detail.enrolled_at)}</div></div>
            </div>
            {detail.last_update_error && <div className="rounded-md border border-red-500/30 bg-red-500/[0.06] px-2.5 py-1.5 text-[11px] text-red-200">Deployment error: {detail.last_update_error}</div>}
          </div>

          {/* CivicShield assistance: AVDS is an add-on feeding the core platform */}
          <div className="card grid gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-[12px] font-semibold text-slate-100">CivicShield assistance</h3>
              <span className="text-[10.5px] text-slate-500">AVDS is an add-on: this agent also collects read-only evidence for CivicShield assets, assessments, findings and recovery readiness.</span>
            </div>
            {detail.asset?.linked ? (
              <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                <span className="text-slate-400">Linked CivicShield asset:</span>
                <span className="font-semibold text-slate-100">{detail.asset.asset_name}</span>
                <span className="font-mono text-[10.5px] text-slate-500">#{detail.asset.asset_id} · {detail.asset.asset_hostname || 'no hostname'}</span>
                <button className="btn ml-auto" onClick={collectEvidence} disabled={busy === 'evidence' || detail.revoked || detail.status === 'uninstalled'}>
                  <ScrollText size={13} aria-hidden="true" /> {busy === 'evidence' ? 'Queueing…' : 'Collect evidence & run detection'}
                </button>
              </div>
            ) : (
              <div className="flex flex-wrap items-end gap-2">
                <span className="text-[11.5px] text-amber-300">No CivicShield asset linked yet. Evidence collection needs a linked asset to feed detection and recovery readiness.</span>
                <label className="ml-auto grid gap-1 text-[10.5px] text-slate-500">Bind to asset
                  <select className="input sm:max-w-[260px]" value={bindAssetId} onChange={(e) => setBindAssetId(e.target.value)} disabled={!isAdmin}>
                    <option value="">Select asset…</option>
                    {assets.map((a: any) => <option key={a.id} value={a.id}>#{a.id} {a.name} {a.hostname ? `(${a.hostname})` : ''}</option>)}
                  </select>
                </label>
                <button className="btn" onClick={bindAsset} disabled={!isAdmin || !bindAssetId || busy === 'bind'}>Bind asset</button>
                <button className="btn-sec" disabled={!isAdmin || busy === 'create-asset'}
                  onClick={() => act('create-asset', () => api.post(`/api/avds/agents/${detail.id}/create-asset`, {}), 'New asset created and linked to this agent. Collect evidence to populate IP/MAC and OS details.')}>
                  {busy === 'create-asset' ? 'Creating…' : 'Create & bind new asset'}
                </button>
                <button className="btn-sec" onClick={collectEvidence} disabled={busy === 'evidence' || detail.revoked || detail.status === 'uninstalled'}>Collect evidence</button>
              </div>
            )}
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            {/* Config */}
            <div className="card grid content-start gap-2">
              <h3 className="text-[12px] font-semibold text-slate-100">Approved configuration <span className="font-mono text-[10px] text-slate-500">(signed policy, never executable code)</span></h3>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <label className="grid gap-1 text-[11px] text-slate-500">Heartbeat interval (s)
                  <input className="input font-mono" inputMode="numeric" value={cfg.heartbeat_interval_seconds ?? ''} onChange={(e) => setCfg({ ...cfg, heartbeat_interval_seconds: e.target.value })} disabled={!isAdmin} />
                </label>
                <label className="grid gap-1 text-[11px] text-slate-500">Poll interval (s)
                  <input className="input font-mono" inputMode="numeric" value={cfg.poll_interval_seconds ?? ''} onChange={(e) => setCfg({ ...cfg, poll_interval_seconds: e.target.value })} disabled={!isAdmin} />
                </label>
                <label className="grid gap-1 text-[11px] text-slate-500">Log level
                  <select className="input" value={cfg.log_level} onChange={(e) => setCfg({ ...cfg, log_level: e.target.value })} disabled={!isAdmin}>
                    {['debug', 'info', 'warning', 'error'].map((x) => <option key={x} value={x}>{x}</option>)}
                  </select>
                </label>
                <label className="flex items-center gap-2 pt-4 text-[11px] text-slate-400">
                  <input type="checkbox" checked={!!cfg.telemetry_upload} onChange={(e) => setCfg({ ...cfg, telemetry_upload: e.target.checked })} disabled={!isAdmin} /> Upload agent telemetry
                </label>
              </div>
              <div className="grid gap-1">
                <div className="text-[11px] text-slate-500">Allowlisted enforcement actions (require enforce.host + admin approval per job)</div>
                <div className="flex flex-wrap gap-2">
                  {(overview?.enforcement_actions ?? []).map((a: string) => (
                    <label key={a} className="flex items-center gap-1.5 rounded-md border border-line/60 px-2 py-1 font-mono text-[10.5px] text-slate-300">
                      <input type="checkbox" checked={(cfg.enforcement_actions ?? []).includes(a)} disabled={!isAdmin}
                        onChange={(e) => setCfg({ ...cfg, enforcement_actions: e.target.checked ? [...(cfg.enforcement_actions ?? []), a] : (cfg.enforcement_actions ?? []).filter((x: string) => x !== a) })} />
                      {a}
                    </label>
                  ))}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button className="btn" onClick={saveConfig} disabled={!isAdmin || busy === 'config'}>{busy === 'config' ? 'Saving…' : 'Save approved configuration'}</button>
                <span className="text-[10.5px] text-slate-500">Configuration changes are separate from executable upgrades.</span>
              </div>
            </div>

            {/* Modules */}
            <div className="card grid content-start gap-2">
              <h3 className="text-[12px] font-semibold text-slate-100">Capabilities <span className="font-mono text-[10px] text-slate-500">(compiled registry — no dynamic plugins)</span></h3>
              <div className="grid gap-1.5">
                {modules.map((m: any) => {
                  const enabled = !!detail.enabled_modules?.[m.module_id];
                  const supported = detail.capabilities?.[m.module_id]?.supported !== false && (m.supported_os ?? []).includes(detail.os);
                  return (
                    <div key={m.module_id} className="rounded-md border border-line/60 bg-raised/20 p-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] font-semibold text-slate-100">{m.module_id}</span>
                        <span className="font-mono text-[10px] text-slate-500">v{m.version}</span>
                        <Pill text={enabled ? 'active' : 'disabled'} />
                        {m.can_enforce && <span className="text-[10px] text-amber-300">can enforce</span>}
                        {m.requires_approval && <span className="text-[10px] text-amber-300">approval required</span>}
                        <button
                          className={`ml-auto ${enabled ? 'btn-sec' : 'btn'} !py-1 !text-[10.5px]`}
                          disabled={!isAdmin || !supported || busy === 'mod-' + m.module_id}
                          onClick={() => toggleModule(m.module_id, !enabled)}
                        >{enabled ? 'Disable' : 'Enable'}</button>
                      </div>
                      <div className="mt-1 text-[10.5px] text-slate-500">{m.description}</div>
                      <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500">
                        <span>os: {(m.supported_os ?? []).join(',')}</span>
                        <span>perms: {(m.required_permissions ?? []).join(',') || 'none'}</span>
                        <span>deps: {(m.dependencies ?? []).join(',') || 'none'}</span>
                        <span>ops: {(m.operations ?? []).join(',')}</span>
                        {!supported && <span className="text-red-300">not supported on this host</span>}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Live Terminal */}
          <div className={termFull
            ? 'fixed inset-0 z-[85] flex flex-col gap-3 overflow-hidden rounded-none border-0 bg-[#050912] p-4 shadow-none sm:p-6'
            : 'card grid gap-2'}>
            <div className="flex flex-wrap items-center gap-2">
              <Terminal size={14} className="text-accent-soft" aria-hidden="true" />
              <h3 className="text-[12px] font-semibold text-slate-100">Live Terminal</h3>
              <span className="text-[10.5px] text-slate-500">Admin-only command execution on {detail.hostname || detail.name} — runs as the agent service account and is audit-logged</span>
              {(isAdmin && detail.capabilities?.['terminal.remote']?.supported && detail.enabled_modules?.['terminal.remote']) && (
                <span className="ml-auto flex items-center gap-1.5">
                  {termLines.length > 0 && (
                    <button className="btn-sec !py-1" onClick={() => setTermLines([])}>Clear</button>
                  )}
                  <button className="btn-sec !py-1" onClick={() => setTermFull((v) => !v)}
                    aria-label={termFull ? 'Exit full screen' : 'Full screen'} title={termFull ? 'Exit full screen (Esc)' : 'Full screen'}>
                    {termFull ? <Minimize2 size={13} aria-hidden="true" /> : <Maximize2 size={13} aria-hidden="true" />}
                    {termFull ? 'Exit full screen' : 'Full screen'}
                  </button>
                </span>
              )}
            </div>
            {!isAdmin ? (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[11.5px] text-amber-200">
                Administrator role is required to use the Live Terminal.
              </div>
            ) : !detail.capabilities?.['terminal.remote']?.supported ? (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[11.5px] text-amber-200">
                This agent does not advertise the Live Terminal capability yet. Install the new agent package on the host and restart the agent service.
              </div>
            ) : !detail.enabled_modules?.['terminal.remote'] ? (
              <div className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[11.5px] text-amber-200">
                Live Terminal capability is disabled on this agent.
                <button className="btn ml-auto !py-1" disabled={busy === 'mod-terminal.remote'}
                  onClick={() => toggleModule('terminal.remote', true)}>Enable Live Terminal</button>
              </div>
            ) : (
              <>
                <div className={`${termFull ? 'min-h-0 flex-1 max-h-none' : 'max-h-80 min-h-[150px]'} overflow-y-auto rounded-lg border border-line/70 bg-[#050912] p-3 font-mono text-[12px] leading-relaxed`} aria-live="polite">
                  {termLines.length === 0 && (
                    <div className="text-slate-600">No commands yet. Try <span className="text-slate-400">hostname</span>, <span className="text-slate-400">whoami</span> or <span className="text-slate-400">uname -a</span>.</div>
                  )}
                  {termLines.map((line) => (
                    <div key={line.id} className="mb-2 last:mb-0">
                      <div className="flex items-start gap-2">
                        <span className="text-teal-300">$</span>
                        <span className="break-all text-slate-100">{line.command}</span>
                      </div>
                      {line.status === 'running' ? (
                        <div className="pl-4 text-slate-500">running on agent…</div>
                      ) : (
                        <>
                          {line.stdout && <pre className="m-0 whitespace-pre-wrap break-words pl-4 text-slate-300">{line.stdout}</pre>}
                          {line.stderr && <pre className="m-0 whitespace-pre-wrap break-words pl-4 text-rose-300">{line.stderr}</pre>}
                          {line.error && <div className="pl-4 text-rose-300">{line.error}</div>}
                          {line.exitCode !== undefined && (
                            <div className="pl-4 text-[10.5px] text-slate-500">
                              exit {line.exitCode}{line.durationMs != null ? ` · ${line.durationMs}ms` : ''}
                            </div>
                          )}
                        </>
                      )}
                    </div>
                  ))}
                  <div ref={termEndRef} />
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[13px] text-teal-300">$</span>
                  <input className="input min-w-0 flex-1 font-mono text-[12.5px]" value={termInput}
                    onChange={(e) => setTermInput(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); runTerminalCommand(); } }}
                    placeholder={termBusy ? 'Waiting for agent response…' : 'Enter command (admin only)'}
                    aria-label="Live terminal command"
                    disabled={termBusy || detail.revoked || detail.status === 'uninstalled'} />
                  <button className="btn" onClick={runTerminalCommand} disabled={termBusy || !termInput.trim() || detail.revoked || detail.status === 'uninstalled'}>
                    {termBusy ? 'Running…' : 'Run'}
                  </button>
                </div>
              </>
            )}
          </div>

          {/* Jobs */}
          <div className="card grid min-w-0 gap-2 content-start">
            <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
              <h3 className="text-[12px] font-semibold text-slate-100">Typed jobs <span className="font-mono text-[10px] text-slate-500">(allowlisted operations only — use Live Terminal for shell commands)</span></h3>
              <span className="ml-auto font-mono text-[10px] text-slate-500">{(detail.jobs ?? []).length} recent · scroll table</span>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <label className="grid gap-1 text-[11px] text-slate-500">Job type
                <select className="input sm:max-w-[230px]" value={jobType} onChange={(e) => setJobType(e.target.value)}>
                  {JOB_TYPES.map((j) => <option key={j} value={j}>{j}{(overview?.sensitive_job_types ?? []).includes(j) ? ' · sensitive' : ''}</option>)}
                </select>
              </label>
              {jobType === 'AGENT_UPGRADE' && (
                <label className="grid gap-1 text-[11px] text-slate-500">Signed release
                  <select className="input sm:max-w-[230px]" value={jobRelease} onChange={(e) => setJobRelease(e.target.value)}>
                    <option value="">Select release…</option>
                    {releases.map((r: any) => <option key={r.id} value={r.id}>v{r.version} · {r.os}/{r.arch}</option>)}
                  </select>
                </label>
              )}
              {jobType === 'AGENT_RESTART' && (
                <label className="grid gap-1 text-[11px] text-slate-500">Delay seconds
                  <input className="input w-24 font-mono" inputMode="numeric" value={jobDelay} onChange={(e) => setJobDelay(e.target.value)} />
                </label>
              )}
              <label className="grid gap-1 text-[11px] text-slate-500">Idempotency key (optional)
                <input className="input sm:max-w-[180px]" value={jobIdem} onChange={(e) => setJobIdem(e.target.value)} placeholder="change-12345" />
              </label>
              <button className="btn" onClick={requestJob} disabled={busy === 'job' || (jobType === 'AGENT_UPGRADE' && !jobRelease)}>
                <Plus size={13} aria-hidden="true" /> {busy === 'job' ? 'Submitting…' : 'Submit job'}
              </button>
              {(overview?.sensitive_job_types ?? []).includes(jobType) && (
                <span className="text-[10.5px] text-amber-300">Sensitive job: an administrator must approve it before the agent will accept it.</span>
              )}
            </div>
            <div className="tblwrap tbl-scroll max-h-[340px] min-w-0 overflow-auto">
              <table className="tbl w-full min-w-[780px] text-[11px]">
                <thead><tr>{['Job', 'Type', 'Status', 'Approval', 'Attempts', 'Result / Error', 'Created', ''].map((h) => <th key={h} className="px-2 py-1.5 text-left text-[10px] uppercase tracking-wide text-slate-500">{h}</th>)}</tr></thead>
                <tbody>
                  {(detail.jobs ?? []).map((j: any) => (
                    <tr key={j.id}>
                      <td className="px-2 py-1.5 font-mono text-[10px] text-slate-400">{j.id}</td>
                      <td className="px-2 py-1.5 font-mono text-[10.5px]">{j.job_type}{j.requires_approval && <span className="ml-1 text-amber-300">*</span>}</td>
                      <td className="px-2 py-1.5"><Pill text={j.status} /></td>
                      <td className="px-2 py-1.5 text-slate-400">{j.requires_approval ? (j.approved_by ? `approved by ${j.approved_by}` : 'pending admin') : 'not required'}</td>
                      <td className="px-2 py-1.5 font-mono text-slate-400">{j.attempts}/{j.max_attempts}</td>
                      <td className="max-w-[280px] px-2 py-1.5">
                        {j.error && <div className="font-mono text-[10px] text-red-300">{j.error}</div>}
                        {j.result && Object.keys(j.result).length > 0 && (
                          <details><summary className="cursor-pointer text-[10px] text-slate-500">view result</summary>
                            <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-ink/60 p-1.5 font-mono text-[9.5px] text-slate-400">{pretty(j.result)}</pre>
                          </details>
                        )}
                      </td>
                      <td className="px-2 py-1.5 text-slate-500" title={fmt(j.created_at)}>{ago(j.created_at)}</td>
                      <td className="px-2 py-1.5 text-right">
                        <div className="flex justify-end gap-1">
                          {isAdmin && j.status === 'pending_approval' && (
                            <>
                              <button className="btn !py-0.5 !px-2 !text-[10px]" disabled={busy === 'approve'} onClick={() => act('approve', () => api.post(`/api/avds/jobs/${j.id}/approve`, {}), 'Job approved and queued.')}><Check size={11} /> Approve</button>
                              <button className="btn-sec !py-0.5 !px-2 !text-[10px]" disabled={busy === 'reject'} onClick={() => act('reject', () => api.post(`/api/avds/jobs/${j.id}/reject`, {}), 'Job rejected.')}><X size={11} /> Reject</button>
                            </>
                          )}
                          {isAdmin && (j.status === 'pending_approval' || j.status === 'queued') && (
                            <button className="btn-sec !py-0.5 !px-2 !text-[10px]" disabled={busy === 'cancel'} onClick={() => act('cancel', () => api.post(`/api/avds/jobs/${j.id}/cancel`, {}), 'Job cancelled.')}>Cancel</button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {(detail.jobs ?? []).length === 0 && <tr><td colSpan={8} className="px-2 py-3 text-center text-slate-500">No jobs yet for this agent.</td></tr>}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            {/* Update history */}
            <div className="card grid content-start gap-2">
              <h3 className="text-[12px] font-semibold text-slate-100">Update history & rollbacks</h3>
              {(detail.updates ?? []).length === 0 ? <div className="text-[11.5px] text-slate-500">No updates yet.</div> : (
                <div className="tblwrap overflow-x-auto">
                  <table className="tbl w-full min-w-[420px] text-[11px]">
                    <thead><tr>{['Status', 'From → To', 'Release', 'Error', 'When'].map((h) => <th key={h} className="px-2 py-1.5 text-left text-[10px] uppercase tracking-wide text-slate-500">{h}</th>)}</tr></thead>
                    <tbody>
                      {detail.updates.map((u: any) => (
                        <tr key={u.id}>
                          <td className="px-2 py-1.5"><Pill text={u.status} /></td>
                          <td className="px-2 py-1.5 font-mono text-[10.5px]">v{u.from_version} → v{u.to_version}</td>
                          <td className="px-2 py-1.5 font-mono text-[10px] text-slate-500">{u.release_id || '—'}</td>
                          <td className="px-2 py-1.5 font-mono text-[10px] text-red-300">{u.error || '—'}</td>
                          <td className="px-2 py-1.5 text-slate-500" title={fmt(u.created_at)}>{ago(u.created_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Telemetry */}
            <div className="card grid content-start gap-2">
              <div className="flex items-center gap-2">
                <ScrollText size={14} aria-hidden="true" className="text-slate-500" />
                <h3 className="text-[12px] font-semibold text-slate-100">Agent telemetry & logs</h3>
                <span className="ml-auto text-[10px] text-slate-500">newest last · {(detail.telemetry ?? []).length} events</span>
              </div>
              <div className="max-h-72 overflow-auto rounded-md border border-line/60 bg-ink/40 p-2 font-mono text-[10.5px]">
                {(detail.telemetry ?? []).length === 0 && <div className="p-2 text-slate-500">No telemetry received yet.</div>}
                {(detail.telemetry ?? []).map((t: any) => (
                  <div key={t.id} className="flex gap-2 border-b border-line/30 py-1 last:border-0">
                    <span className="shrink-0 text-slate-600">{new Date(t.created_at * 1000).toLocaleTimeString()}</span>
                    <span className="shrink-0 uppercase" style={{ color: TONE[t.level] ?? '#94a3b8' }}>{t.level}</span>
                    <span className="shrink-0 text-slate-500">[{t.kind}]</span>
                    <span className="break-words text-slate-300">{t.message}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="card grid gap-2">
            <h3 className="text-[12px] font-semibold text-slate-100">Signed policy bundles <span className="font-mono text-[10px] text-slate-500">(Ed25519 over canonical JSON)</span></h3>
            <div className="grid gap-1.5">
              {(detail.policies ?? []).slice(0, 5).map((p: any) => (
                <details key={p.version + p.bundle_id} className="rounded-md border border-line/60 bg-raised/20 px-2 py-1.5 text-[10.5px]">
                  <summary className="cursor-pointer font-mono text-slate-300">v{p.version} · {p.bundle_id} · signed {fmt(p.signed_at)} · expires {fmt(p.expires_at)}</summary>
                  <div className="mt-1 font-mono text-[9.5px] text-slate-500">signature {p.signature.slice(0, 48)}…</div>
                  <pre className="mt-1 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-ink/60 p-1.5 font-mono text-[9.5px] text-slate-400">{pretty(p.bundle)}</pre>
                </details>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Releases & rollouts */}
      <div className="grid gap-3 lg:grid-cols-2">
        <div className="card grid content-start gap-2">
          <h3 className="text-[12px] font-semibold text-slate-100">Signed releases</h3>
          <p className="text-[10.5px] text-slate-500">Manifests are signed with the external Ed25519 control-plane key. The private key never leaves the server; agents pin the public key and verify signature, SHA-256, OS/arch and compatible version range.</p>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <label className="grid gap-1 text-[10.5px] text-slate-500">Version<input className="input font-mono" value={rel.version} onChange={(e) => setRel({ ...rel, version: e.target.value })} /></label>
            <label className="grid gap-1 text-[10.5px] text-slate-500">OS<select className="input" value={rel.os} onChange={(e) => setRel({ ...rel, os: e.target.value })}><option value="linux">linux</option><option value="windows">windows</option></select></label>
            <label className="grid gap-1 text-[10.5px] text-slate-500">Arch<select className="input" value={rel.arch} onChange={(e) => setRel({ ...rel, arch: e.target.value })}><option value="x86_64">x86_64</option><option value="arm64">arm64</option></select></label>
            <label className="grid gap-1 text-[10.5px] text-slate-500">Compat from<input className="input font-mono" value={rel.compatible_from} onChange={(e) => setRel({ ...rel, compatible_from: e.target.value })} placeholder="1.0.0" /></label>
            <label className="grid gap-1 text-[10.5px] text-slate-500 sm:col-span-2">Notes<input className="input" value={rel.notes} onChange={(e) => setRel({ ...rel, notes: e.target.value })} placeholder="Security fixes…" /></label>
            <label className="grid gap-1 text-[10.5px] text-slate-500">Compat to<input className="input font-mono" value={rel.compatible_to} onChange={(e) => setRel({ ...rel, compatible_to: e.target.value })} placeholder="optional" /></label>
            <div className="flex items-end">
              <button className="btn w-full" onClick={createRelease} disabled={!isAdmin || busy === 'release'}><Upload size={13} aria-hidden="true" /> {busy === 'release' ? 'Signing…' : 'Create release'}</button>
            </div>
          </div>
          <div className="grid gap-1.5">
            {releases.length === 0 && <div className="text-[11.5px] text-slate-500">No releases created yet.</div>}
            {releases.map((r: any) => (
              <details key={r.id} className="rounded-md border border-line/60 bg-raised/20 px-2 py-1.5 text-[11px]">
                <summary className="flex cursor-pointer flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-slate-100">v{r.version}</span>
                  <Pill text={r.os} /><span className="font-mono text-[10px] text-slate-400">{r.arch}</span>
                  <span className="font-mono text-[10px] text-slate-500">{r.size} bytes</span>
                  <span className="ml-auto font-mono text-[10px] text-slate-600">{r.id}</span>
                </summary>
                <div className="mt-1 grid gap-0.5 font-mono text-[10px] text-slate-500">
                  <div className="break-all">sha256 {r.sha256}</div>
                  <div>compat: {r.compatible_from || 'any'} → {r.compatible_to || 'any'} · created {fmt(r.created_at)} by {r.created_by}</div>
                  <div className="break-all">signature {r.signature.slice(0, 64)}…</div>
                  {r.notes && <div className="font-sans text-[10.5px] text-slate-400">{r.notes}</div>}
                </div>
              </details>
            ))}
          </div>
        </div>

        <div className="card grid content-start gap-2">
          <h3 className="text-[12px] font-semibold text-slate-100">Staged rollouts</h3>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <label className="grid gap-1 text-[10.5px] text-slate-500">Name<input className="input" value={ro.name} onChange={(e) => setRo({ ...ro, name: e.target.value })} placeholder="plant canary" /></label>
            <label className="grid gap-1 text-[10.5px] text-slate-500">Signed release
              <select className="input" value={ro.release_id} onChange={(e) => setRo({ ...ro, release_id: e.target.value })}>
                <option value="">Select release…</option>
                {releases.map((r: any) => <option key={r.id} value={r.id}>v{r.version} · {r.os}/{r.arch}</option>)}
              </select>
            </label>
            <label className="grid gap-1 text-[10.5px] text-slate-500">Rollout mode
              <select className="input" value={ro.mode} onChange={(e) => setRo({ ...ro, mode: e.target.value, agent_ids: [] })}>
                {['single', 'selected', 'group', 'canary', 'full'].map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
            </label>
            {ro.mode === 'group' && <label className="grid gap-1 text-[10.5px] text-slate-500">Group name<input className="input" value={ro.group_name} onChange={(e) => setRo({ ...ro, group_name: e.target.value })} placeholder="plant" /></label>}
            {ro.mode === 'canary' && <label className="grid gap-1 text-[10.5px] text-slate-500">Canary count (auto-pick)<input className="input font-mono" inputMode="numeric" value={ro.canary_count} onChange={(e) => setRo({ ...ro, canary_count: e.target.value })} /></label>}
          </div>
          {['single', 'selected', 'canary'].includes(ro.mode) && (
            <div className="grid gap-1">
              <div className="text-[10.5px] text-slate-500">{ro.mode === 'single' ? 'Target agent (pick one)' : 'Target agents (optional for canary — leave empty to auto-pick)'}</div>
              <div className="flex flex-wrap gap-1.5">
                {agents.filter((a) => a.status !== 'revoked' && a.status !== 'uninstalled').map((a) => (
                  <label key={a.id} className="flex items-center gap-1 rounded-md border border-line/60 px-2 py-1 font-mono text-[10px] text-slate-300">
                    <input type={ro.mode === 'single' ? 'radio' : 'checkbox'} checked={ro.agent_ids.includes(a.id)}
                      onChange={() => ro.mode === 'single' ? setRo({ ...ro, agent_ids: [a.id] }) : toggleAgentId(a.id)} />
                    {a.name} <span className="text-slate-500">v{a.agent_version}</span>
                  </label>
                ))}
              </div>
            </div>
          )}
          <button className="btn w-fit" onClick={createRollout} disabled={!isAdmin || !ro.release_id || busy === 'rollout' || (ro.mode === 'single' && ro.agent_ids.length !== 1)}>
            <Play size={13} aria-hidden="true" /> {busy === 'rollout' ? 'Creating…' : 'Start rollout'}
          </button>
          <div className="grid gap-1.5">
            {rollouts.length === 0 && <div className="text-[11.5px] text-slate-500">No rollouts yet.</div>}
            {rollouts.map((r: any) => (
              <div key={r.id} className="rounded-md border border-line/60 bg-raised/20 p-2 text-[11px]">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-slate-100">{r.name || r.id}</span>
                  <Pill text={r.status} /><span className="font-mono text-[10px] text-slate-500">{r.mode}</span>
                  <span className="font-mono text-[10px] text-slate-500">{r.progress.done}/{r.progress.total} done · ok {r.progress.succeeded} · failed {r.progress.failed} · cancelled {r.progress.cancelled}</span>
                  <div className="ml-auto flex flex-wrap gap-1">
                    {isAdmin && r.status === 'active' && <button className="btn-sec !py-0.5 !px-2 !text-[10px]" onClick={() => act('pause', () => api.post(`/api/avds/rollouts/${r.id}/pause`, {}), 'Rollout paused; queued upgrades held.')}><Pause size={11} /> Pause</button>}
                    {isAdmin && r.status === 'paused' && <button className="btn-sec !py-0.5 !px-2 !text-[10px]" onClick={() => act('resume', () => api.post(`/api/avds/rollouts/${r.id}/resume`, {}), 'Rollout resumed.')}><Play size={11} /> Resume</button>}
                    {isAdmin && ['canary', 'group', 'selected'].includes(r.mode) && !r.selector?.promoted && ['active', 'paused'].includes(r.status) && <button className="btn-sec !py-0.5 !px-2 !text-[10px]" onClick={() => act('promote', () => api.post(`/api/avds/rollouts/${r.id}/promote`, {}), 'Rollout promoted to remaining compatible agents.')}><ArrowUpCircle size={11} /> Promote</button>}
                    {isAdmin && ['active', 'paused'].includes(r.status) && <button className="btn-sec !py-0.5 !px-2 !text-[10px] text-red-300" onClick={() => act('rocancel', () => api.post(`/api/avds/rollouts/${r.id}/cancel`, {}), 'Rollout cancelled; queued jobs cancelled.')}><Ban size={11} /> Cancel</button>}
                  </div>
                </div>
                <div className="mt-1 font-mono text-[10px] text-slate-500">release {r.release_id} · targets {(r.targets ?? []).length}: {(r.targets ?? []).join(', ') || '—'}</div>
                {Array.isArray(r.skipped) && r.skipped.length > 0 && <div className="mt-0.5 text-[10px] text-amber-300">skipped: {r.skipped.map((s: any) => `${s.agent_id} (${s.reason})`).join(', ')}</div>}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Deployment errors */}
      {((overview?.recent_update_failures ?? []).length > 0 || (overview?.recent_errors ?? []).length > 0) && (
        <div className="card grid gap-2">
          <div className="flex items-center gap-2"><ShieldAlert size={14} aria-hidden="true" className="text-red-400" /><h3 className="text-[12px] font-semibold text-slate-100">Deployment errors & recent agent errors</h3></div>
          <div className="grid gap-1 text-[11px]">
            {(overview?.recent_update_failures ?? []).map((u: any) => (
              <div key={`u${u.id}`} className="flex flex-wrap gap-2 rounded border border-red-500/25 bg-red-500/[0.05] px-2 py-1 font-mono text-[10.5px] text-red-200">
                <span>{u.agent_id}</span><span>v{u.from_version} → v{u.to_version}</span><Pill text={u.status} /><span>{u.error || 'failed'}</span><span className="ml-auto text-slate-500">{ago(u.created_at)}</span>
              </div>
            ))}
            {(overview?.recent_errors ?? []).map((e: any) => (
              <div key={`e${e.id}`} className="flex flex-wrap gap-2 rounded border border-line/60 bg-raised/20 px-2 py-1 font-mono text-[10.5px] text-slate-400">
                <span>{e.agent_id}</span><span>[{e.kind}]</span><span className="text-slate-300">{e.message}</span><span className="ml-auto text-slate-600">{ago(e.created_at)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </Page>
  );
}
