import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Activity, Ban, Check, ChevronDown, ChevronRight, Clock, Eye, FileSearch, Flame, Gauge, Lock, Minus,
  Pause, Play, Plus, RefreshCw, RotateCcw, Save, ScanSearch, Search, ShieldAlert, ShieldBan,
  ShieldCheck, Siren, SlidersHorizontal, Trash2, Unlock, Wifi, X, Zap,
} from 'lucide-react';
import { api } from '../api';
import { Badge, Empty, Err, Loading, Page } from '../components/ui';

type Tab = 'overview' | 'readiness' | 'events' | 'incidents' | 'detections' | 'response' | 'firewall' | 'enforcement';
const TABS: { id: Tab; label: string; icon: typeof Activity }[] = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'readiness', label: 'Readiness', icon: Gauge },
  { id: 'events', label: 'Events', icon: FileSearch },
  { id: 'incidents', label: 'Incidents & AI', icon: Siren },
  { id: 'detections', label: 'Detections', icon: ScanSearch },
  { id: 'response', label: 'Response', icon: ShieldBan },
  { id: 'firewall', label: 'Host Firewall', icon: Flame },
  { id: 'enforcement', label: 'Enforcement', icon: SlidersHorizontal },
];
const STAGE_ORDER: { id: 'detect' | 'triage' | 'respond' | 'verify'; label: string }[] = [
  { id: 'detect', label: 'Detect' },
  { id: 'triage', label: 'Triage' },
  { id: 'respond', label: 'Respond' },
  { id: 'verify', label: 'Verify' },
];
const CUSTOM_ACTION_LABELS: Record<string, string> = {
  block_ip: 'Block IP', kill_process: 'Kill process',
  quarantine_file: 'Quarantine file', isolate_host: 'Isolate host',
};

const SEV_TONE: Record<string, string> = {
  critical: '#f43f5e', high: '#fb923c', medium: '#facc15', moderate: '#facc15',
  low: '#38bdf8', info: '#94a3b8', informational: '#94a3b8',
};
const STATUS_TONE: Record<string, string> = {
  open: '#fb923c', contained: '#facc15', resolved: '#2dd4bf', closed: '#64748b',
  pending_approval: '#f59e0b', queued: '#60a5fa', succeeded: '#22c55e', failed: '#ef4444',
  rejected: '#ef4444', reverted: '#94a3b8', pending: '#f59e0b', reviewed: '#2dd4bf',
  online: '#22c55e', offline: '#94a3b8', allow: '#2dd4bf', block: '#f43f5e',
  inbound: '#60a5fa', outbound: '#a78bfa', propose: '#60a5fa', auto_block: '#f43f5e',
  connected: '#22c55e', partial: '#facc15', missing: '#64748b', gap: '#f43f5e',
  operational: '#22c55e',
};
function Pill({ text }: { text: string }) {
  const t = String(text || '');
  const c = SEV_TONE[t.toLowerCase()] ?? STATUS_TONE[t.toLowerCase()] ?? '#94a3b8';
  return <span className="badge shrink-0" style={{ background: c + '1f', color: c, border: `1px solid ${c}4d` }}>{t}</span>;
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
function hostLabel(host: any) {
  return host?.hostname || host?.agent_name || host?.agent_id || 'host';
}

/** Normalize Linux iptables / Windows netsh observed rules for the NGFW policy table. */
function observedFirewallRow(r: any, idx: number) {
  const raw = String(r.rule || '');
  const tokens = raw.split(/\s+/).filter(Boolean);
  const opt = (flag: string) => {
    const i = tokens.indexOf(flag);
    return i >= 0 ? (tokens[i + 1] || '') : '';
  };
  const chain = String(r.chain || '');
  const winAction = String(r.action || '').toLowerCase();
  const rawAction = opt('-j').toLowerCase();
  let action = winAction || (rawAction === 'accept' ? 'allow' : (rawAction === 'drop' || rawAction === 'reject') ? 'block' : rawAction) || '—';
  if (action === 'accept') action = 'allow';
  if (action === 'drop' || action === 'reject') action = 'block';
  let direction = String(r.direction || '').toLowerCase();
  if (!direction) {
    if (chain === 'OUTPUT' || chain.includes('OUT') || chain === 'PREROUTING' || chain === 'POSTROUTING') direction = 'outbound';
    else if (chain === 'INPUT' || chain.includes('IN') || chain === 'FORWARD') direction = 'inbound';
    else direction = chain || '—';
  }
  const protocol = String(r.protocol || opt('-p') || 'any').toLowerCase();
  const port = String(r.port || opt('--dport') || '');
  const remote = String(r.remote || opt('-s') || opt('-d') || 'any');
  const name = String(r.name || chain || `rule-${idx + 1}`);
  return {
    name, direction, action, protocol, port, remote, raw,
    family: String(r.family || ''), chain, managed: !!r.managed,
  };
}

export default function AiDR() {
  const [tab, setTab] = useState<Tab>(() => {
    const t = new URLSearchParams(window.location.search).get('tab') as Tab | null;
    return t && TABS.some((x) => x.id === t) ? t : 'overview';
  });
  const [err, setErr] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState('');
  const [loading, setLoading] = useState(true);

  const [overview, setOverview] = useState<any>(null);
  const [readiness, setReadiness] = useState<any>(null);
  const [readyLoading, setReadyLoading] = useState(false);
  const [assets, setAssets] = useState<any[]>([]);
  const [agents, setAgents] = useState<any[]>([]);
  const [settings, setSettings] = useState<any>(null);

  // Events state
  const [events, setEvents] = useState<any[]>([]);
  const [evTotal, setEvTotal] = useState(0);
  const [evFacets, setEvFacets] = useState<any>({ severity: {}, category: {}, source: {} });
  const [evFilters, setEvFilters] = useState({ q: '', severity: '', category: '', source: '', asset_id: '', hours: '' });
  const [evLimit, setEvLimit] = useState(100);
  const [evLive, setEvLive] = useState(true);
  const [evDetail, setEvDetail] = useState<any>(null);
  const [evLoading, setEvLoading] = useState(false);

  // Incidents state
  const [incidents, setIncidents] = useState<any[]>([]);
  const [incFilter, setIncFilter] = useState('');
  const [selInc, setSelInc] = useState<number | null>(null);
  const [incDetail, setIncDetail] = useState<any>(null);
  const [incLoading, setIncLoading] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const [newInc, setNewInc] = useState({ open: false, title: '', severity: 'medium', commander: '' });
  const [incAssign, setIncAssign] = useState('');
  const [actionForm, setActionForm] = useState({ action_type: 'block_ip', target: '', reason: '' });

  // Response state
  const [actions, setActions] = useState<any[]>([]);
  const [actionStatusFilter, setActionStatusFilter] = useState('');

  // Detections state
  const [yaraRules, setYaraRules] = useState<any[]>([]);
  const [corrRules, setCorrRules] = useState<any[]>([]);
  const [yaraEditor, setYaraEditor] = useState<any | null>(null);
  const [yaraSample, setYaraSample] = useState('');
  const [yaraTest, setYaraTest] = useState<any>(null);
  const [yaraMatchEvents, setYaraMatchEvents] = useState<any[]>([]);
  const [scanForm, setScanForm] = useState({ agent_id: '', paths: '', max_files: '1000' });
  const [detectionsLoading, setDetectionsLoading] = useState(false);

  // Firewall state (Palo Alto NGFW-style policy console)
  const [firewall, setFirewall] = useState<any>(null);
  const [fwAgent, setFwAgent] = useState('');
  const [fwPane, setFwPane] = useState<'policy' | 'observed' | 'defaults'>('policy');
  const [fwAddOpen, setFwAddOpen] = useState(false);
  const [fwChecked, setFwChecked] = useState<string[]>([]);
  const [fwFilter, setFwFilter] = useState('');
  const [fwVisible, setFwVisible] = useState(80);
  const [fwForm, setFwForm] = useState({
    name: '', action: 'block', direction: 'inbound', protocol: 'any', port: '', remote: 'any', reason: '',
  });

  const timerRef = useRef<number | null>(null);

  const act = useCallback(async (key: string, fn: () => Promise<any>, okMsg?: string) => {
    setErr(''); setNotice(''); setBusy(key);
    try {
      const res = await fn();
      if (okMsg) setNotice(typeof okMsg === 'string' ? okMsg : okMsg);
      return res;
    } catch (e: any) {
      setErr(String(e?.message ?? e));
      return null;
    } finally { setBusy(''); }
  }, []);

  const loadOverview = useCallback(async () => {
    try { setOverview(await api.get('/api/aidr/overview')); } catch (e: any) { setErr(String(e?.message ?? e)); }
  }, []);

  const loadReadiness = useCallback(async () => {
    setReadyLoading(true);
    try { setReadiness(await api.get('/api/aidr/readiness')); }
    catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setReadyLoading(false); }
  }, []);

  const dispatchMode = (mode: string) => {
    try {
      localStorage.setItem('cs_aidr_mode', mode);
      window.dispatchEvent(new CustomEvent('cs-aidr-mode', { detail: mode }));
    } catch { /* ignore */ }
  };

  const loadEvents = useCallback(async (filters = evFilters, limit = evLimit) => {
    setEvLoading(true);
    try {
      const p = new URLSearchParams();
      Object.entries(filters).forEach(([k, v]) => { if (v) p.set(k, String(v)); });
      p.set('limit', String(limit));
      const d: any = await api.get(`/api/aidr/events?${p.toString()}`);
      setEvents(d.items ?? []); setEvTotal(d.total ?? 0); setEvFacets(d.facets ?? { severity: {}, category: {}, source: {} });
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setEvLoading(false); }
  }, [evFilters, evLimit]);

  const loadIncidents = useCallback(async (keepSel = true) => {
    try {
      const list: any = await api.get('/api/incidents');
      const items = Array.isArray(list) ? list : (list.items ?? []);
      setIncidents(items);
      if (keepSel && selInc) {
        try { setIncDetail(await api.get(`/api/incidents/${selInc}`)); } catch { /* selected may be gone */ }
      }
      return items;
    } catch (e: any) { setErr(String(e?.message ?? e)); return []; }
  }, [selInc]);

  const loadActions = useCallback(async () => {
    try {
      const p = new URLSearchParams();
      if (actionStatusFilter) p.set('status', actionStatusFilter);
      p.set('limit', '200');
      const rows: any = await api.get(`/api/aidr/actions?${p.toString()}`);
      setActions(Array.isArray(rows) ? rows : []);
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  }, [actionStatusFilter]);

  const loadYara = useCallback(async () => {
    setDetectionsLoading(true);
    try {
      const [y, d, ev] = await Promise.all([
        api.get('/api/aidr/yara'),
        api.get('/api/aidr/detections'),
        api.get('/api/aidr/events?category=yara&limit=10').catch(() => ({ items: [] })),
      ]);
      setYaraRules((y as any).rules ?? []);
      setCorrRules((d as any).correlation ?? []);
      setYaraMatchEvents((ev as any).items ?? []);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setDetectionsLoading(false); }
  }, []);

  const loadFirewall = useCallback(async () => {
    try {
      const f: any = await api.get('/api/aidr/firewall');
      setFirewall(f);
      if (f?.hosts?.length) {
        setFwAgent((cur) => (cur && f.hosts.some((h: any) => h.agent_id === cur) ? cur : f.hosts[0].agent_id));
      }
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  }, []);

  const loadBase = useCallback(async () => {
    try {
      const [ov, ast, ag, st, actRows, fw] = await Promise.all([
        api.get('/api/aidr/overview').catch(() => null),
        api.get('/api/assets').catch(() => []),
        api.get('/api/avds/agents').catch(() => []),
        api.get('/api/aidr/settings').catch(() => null),
        api.get('/api/aidr/actions?limit=200').catch(() => []),
        api.get('/api/aidr/firewall').catch(() => null),
      ]);
      setOverview(ov);
      setAssets(Array.isArray(ast) ? ast : (ast as any)?.items ?? []);
      setAgents(Array.isArray(ag) ? ag : []);
      setSettings(st);
      setActions(Array.isArray(actRows) ? actRows : []);
      if (fw) {
        setFirewall(fw);
        if (fw.hosts?.length) setFwAgent((cur) => (cur && fw.hosts.some((h: any) => h.agent_id === cur) ? cur : fw.hosts[0].agent_id));
      }
      await loadIncidents(false);
      const y: any = await api.get('/api/aidr/yara').catch(() => ({ rules: [] }));
      setYaraRules(y.rules ?? []);
      const d: any = await api.get('/api/aidr/detections').catch(() => ({ correlation: [] }));
      setCorrRules(d.correlation ?? []);
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    } finally { setLoading(false); }
  }, [loadIncidents]);

  useEffect(() => { loadBase(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Events filter reload
  useEffect(() => {
    if (tab === 'events') loadEvents(evFilters, evLimit);
  }, [tab, evFilters, evLimit]); // eslint-disable-line react-hooks/exhaustive-deps

  // Light live refresh for overview + events
  useEffect(() => {
    if (timerRef.current) window.clearInterval(timerRef.current);
    if (!evLive) return;
    timerRef.current = window.setInterval(() => {
      if (tab === 'events') loadEvents(evFilters, evLimit);
      else if (tab === 'overview') loadOverview();
    }, 10000);
    return () => { if (timerRef.current) window.clearInterval(timerRef.current); };
  }, [evLive, tab, evFilters, evLimit, loadEvents, loadOverview]);

  // Ensure tab-specific data is fresh on switch
  useEffect(() => {
    if (tab === 'events') loadEvents(evFilters, evLimit);
    if (tab === 'detections') loadYara();
    if (tab === 'firewall') loadFirewall();
    if (tab === 'response') loadActions();
    if (tab === 'overview') loadOverview();
    if (tab === 'readiness') loadReadiness();
  }, [tab]); // eslint-disable-line react-hooks/exhaustive-deps

  const openIncident = async (id: number) => {
    setSelInc(id); setIncLoading(true); setIncDetail(null);
    try { setIncDetail(await api.get(`/api/incidents/${id}`)); }
    catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setIncLoading(false); }
  };

  const collectNow = () => act('collect', async () => {
    const res: any = await api.post('/api/aidr/collect', { limit: 150 });
    const n = (res.queued ?? []).length;
    const s = (res.skipped ?? []).length;
    setNotice(`Queued event collection on ${n} agent${n === 1 ? '' : 's'}${s ? ` (${s} skipped)` : ''}. Events appear after the next agent poll.`);
    await Promise.all([loadOverview(), loadEvents(evFilters, evLimit), loadIncidents(false)]);
  });

  const triageNow = () => act('triage', async () => {
    const res: any = await api.post('/api/aidr/triage', { limit: 3 });
    setNotice(`AI triage reviewed ${res.count ?? 0} incident${(res.count ?? 0) === 1 ? '' : 's'}.${(res.errors ?? []).length ? ` ${res.errors.length} error(s).` : ''}`);
    await Promise.all([loadOverview(), loadIncidents(), loadActions()]);
  });

  const createIncident = () => act('newinc', async () => {
    const row: any = await api.post('/api/incidents', { title: newInc.title, severity: newInc.severity, commander: newInc.commander });
    setNewInc({ open: false, title: '', severity: 'medium', commander: '' });
    await loadIncidents(false);
    setSelInc(row.id);
    setIncDetail(await api.get(`/api/incidents/${row.id}`));
  });

  const patchIncident = (body: any) => act('incpatch', async () => {
    if (!selInc) return;
    await api.patch(`/api/incidents/${selInc}`, body);
    await Promise.all([loadIncidents(), loadOverview()]);
  });

  const reviewIncident = () => act('review', async () => {
    if (!selInc) return;
    setReviewing(true);
    try {
      const res: any = await api.post(`/api/aidr/incidents/${selInc}/review`, {});
      setNotice(`AI review complete (${res.review?.model ?? 'fallback'}): severity ${res.review?.severity}, confidence ${Math.round((res.review?.confidence ?? 0) * 100)}%.${(res.created_actions ?? []).length ? ` ${res.created_actions.length} action(s) proposed.` : ''}`);
      await Promise.all([loadIncidents(), loadActions(), loadOverview()]);
    } finally { setReviewing(false); }
  });

  const createAction = () => act('action', async () => {
    if (!selInc || !actionForm.target.trim()) return;
    const ev = incDetail?.ai_events?.[0];
    const body: any = {
      action_type: actionForm.action_type, target: actionForm.target.trim(),
      reason: actionForm.reason.trim() || `Manual response for incident #${selInc}`,
      incident_id: selInc, agent_id: ev?.agent_id || '', asset_id: ev?.asset_id || '',
    };
    const row: any = await api.post('/api/aidr/actions', body);
    setActionForm({ action_type: 'block_ip', target: '', reason: '' });
    setNotice(`Response action #${row.id} (${row.action_type}) created and pending approval.`);
    await Promise.all([loadIncidents(), loadActions(), loadOverview()]);
  });

  const actionOp = (id: number, op: 'approve' | 'reject' | 'revert') => act(`act-${op}-${id}`, async () => {
    const row: any = await api.post(`/api/aidr/actions/${id}/${op}`, op === 'revert' ? { auto_approve: false } : {});
    if (op === 'approve') setNotice(`Action #${row.id} approved and queued for ${row.agent_id || 'the host agent'}.`);
    else if (op === 'reject') setNotice(`Action #${row.id} rejected.`);
    else setNotice(`Revert action #${row.id} created and pending approval.`);
    await Promise.all([loadIncidents(), loadActions(), loadOverview(), loadFirewall()]);
  });

  const applyMode = (mode: string) => act(`mode-${mode}`, async () => {
    if (mode === 'custom') {
      const wasCustom = settings?.mode === 'custom';
      const st: any = await api.patch('/api/aidr/settings', {
        mode: 'custom',
        auto_review: wasCustom ? !!settings?.auto_review : !!settings?.auto_review,
        auto_response: wasCustom ? settings?.auto_response : 'propose',
        custom_actions: settings?.custom_actions ?? ['block_ip', 'quarantine_file'],
        custom_min_severity: settings?.custom_min_severity ?? 'high',
      });
      setSettings(st);
      dispatchMode(st.mode);
      setNotice('Custom enforcement mode active — adjust the controls and save.');
    } else {
      const st: any = await api.patch('/api/aidr/settings', { mode });
      setSettings(st);
      dispatchMode(st.mode);
      setNotice(`Enforcement mode set to ${st.mode_label}.${st.high_alert ? ' High-alert: AI actions execute without approval (audited & reversible).' : ''}`);
    }
    await Promise.all([loadOverview(), tab === 'readiness' ? loadReadiness() : Promise.resolve()]);
  });

  const toggleCustomAction = (action: string) => {
    setSettings((cur: any) => {
      const next = new Set<string>(cur?.custom_actions ?? []);
      if (next.has(action)) next.delete(action); else next.add(action);
      return { ...cur, custom_actions: Array.from(next) };
    });
  };

  const saveSettings = () => act('settings', async () => {
    const st: any = await api.patch('/api/aidr/settings', {
      mode: settings.mode || 'moderate',
      auto_review: !!settings.auto_review,
      auto_response: settings.auto_response,
      custom_actions: settings.custom_actions ?? [],
      custom_min_severity: settings.custom_min_severity || 'high',
      collect_interval_seconds: Number(settings.collect_interval_seconds),
      yara_scan_interval_seconds: Number(settings.yara_scan_interval_seconds ?? 43200),
      retention_days: Number(settings.retention_days),
    });
    setSettings(st);
    dispatchMode(st.mode || 'moderate');
    setNotice(`AiDR settings saved · enforcement mode ${st.mode_label || st.mode}.`);
    await Promise.all([loadOverview(), loadReadiness()]);
  });

  const validateYara = () => act('yvalidate', async () => {
    if (!yaraEditor) return;
    const res: any = await api.post('/api/aidr/yara/validate', { source: yaraEditor.source });
    setYaraTest({ mode: 'validate', ...res });
    if (res.ok) setNotice(`Valid YARA rule${res.rules?.length === 1 ? '' : 's'}: ${(res.rules ?? []).join(', ')}`);
  });

  const testYara = () => act('ytest', async () => {
    if (!yaraEditor) return;
    const res: any = await api.post('/api/aidr/yara/test', { source: yaraEditor.source, sample: yaraSample });
    setYaraTest({ mode: 'test', ...res });
  });

  const saveYara = () => act('ysave', async () => {
    if (!yaraEditor) return;
    const payload = {
      name: yaraEditor.name.trim(), description: yaraEditor.description,
      severity: yaraEditor.severity, source: yaraEditor.source,
      tags: String(yaraEditor.tags || '').split(',').map((s: string) => s.trim()).filter(Boolean),
      enabled: !!yaraEditor.enabled,
    };
    if (yaraEditor.id) await api.patch(`/api/aidr/yara/${yaraEditor.id}`, payload);
    else await api.post('/api/aidr/yara', payload);
    setNotice(`YARA rule '${payload.name}' saved.`);
    setYaraEditor(null); setYaraTest(null); setYaraSample('');
    await loadYara();
  });

  const closeYaraEditor = () => { setYaraEditor(null); setYaraTest(null); setYaraSample(''); };
  const yaraEditorOpen = !!yaraEditor;
  useEffect(() => {
    if (!yaraEditorOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { setYaraEditor(null); setYaraTest(null); setYaraSample(''); }
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [yaraEditorOpen]);

  const toggleYara = (rule: any) => act(`ytoggle-${rule.id}`, async () => {
    await api.patch(`/api/aidr/yara/${rule.id}`, { enabled: !rule.enabled });
    await loadYara();
  });

  const deleteYara = (rule: any) => act(`ydel-${rule.id}`, async () => {
    await api.del(`/api/aidr/yara/${rule.id}`);
    setNotice(`Deleted YARA rule '${rule.name}'.`);
    await loadYara();
  });

  const runYaraScan = () => act('yscan', async () => {
    const paths = scanForm.paths.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
    const res: any = await api.post('/api/aidr/yara/scan', {
      agent_id: scanForm.agent_id, paths: paths.length ? paths : undefined,
      max_files: Number(scanForm.max_files) || 1000,
    });
    setNotice(`Queued YARA scan (job ${res.job_id}) on agent with ${res.rules} rule(s). Matches become events/incidents automatically.`);
    await loadEvents(evFilters, evLimit);
  });

  const addFirewallRule = () => act('fwadd', async () => {
    const host = firewall?.hosts?.find((h: any) => h.agent_id === fwAgent);
    if (!host) return;
    const row: any = await api.post('/api/aidr/firewall/rules', {
      agent_id: host.agent_id, asset_id: host.asset_id || '',
      name: fwForm.name.trim(), action: fwForm.action, direction: fwForm.direction,
      protocol: fwForm.protocol, port: fwForm.port.trim(), remote: fwForm.remote.trim() || 'any',
      reason: fwForm.reason.trim() || `Host firewall ${fwForm.action} rule`,
    });
    setFwForm({ name: '', action: 'block', direction: 'inbound', protocol: 'any', port: '', remote: 'any', reason: '' });
    setNotice(`Firewall rule action #${row.id} created and pending approval. Approve it in the policy table to apply on ${hostLabel(host)}.`);
    await Promise.all([loadFirewall(), loadActions(), loadOverview()]);
    return row;
  });

  const removeSelectedFirewallRules = (host: any) => act('fwrm-selected', async () => {
    const names = fwChecked.filter((n) => (host?.managed_rules ?? []).some((r: any) => r.name === n));
    if (!names.length) return;
    let created = 0;
    for (const name of names) {
      try {
        await api.post('/api/aidr/firewall/rules/remove', {
          agent_id: host.agent_id, asset_id: host.asset_id || '', name,
          reason: `Remove managed rule ${name}`,
        });
        created += 1;
      } catch (e: any) { setErr(String(e?.message ?? e)); }
    }
    setFwChecked([]);
    setNotice(`${created} removal action${created === 1 ? '' : 's'} pending approval. Approve them in the policy table to apply.`);
    await Promise.all([loadFirewall(), loadActions(), loadOverview()]);
  });

  const removeFirewallRule = (host: any, name: string) => act(`fwrm-${name}`, async () => {
    const row: any = await api.post('/api/aidr/firewall/rules/remove', {
      agent_id: host.agent_id, asset_id: host.asset_id || '', name, reason: `Remove managed rule ${name}`,
    });
    setNotice(`Removal of '${name}' created as action #${row.id}; approve it below to apply.`);
    await Promise.all([loadFirewall(), loadActions(), loadOverview()]);
  });

  const refreshFirewall = (agentId: string) => act(`fwref-${agentId}`, async () => {
    const res: any = await api.post('/api/aidr/firewall/refresh', { agent_id: agentId });
    setNotice(res.existing ? `Firewall list already queued (job ${res.job_id}).` : `Requested host firewall list (job ${res.job_id}).`);
    await loadFirewall();
  });

  const filteredIncidents = useMemo(() => {
    const q = incFilter.trim().toLowerCase();
    return incidents.filter((i) => !q || `${i.id} ${i.title} ${i.severity} ${i.status} ${i.category ?? ''} ${i.ai_status ?? ''}`.toLowerCase().includes(q));
  }, [incidents, incFilter]);

  const filteredEvents = events;
  const selectedHost = firewall?.hosts?.find((h: any) => h.agent_id === fwAgent);
  const fwRules: any[] = selectedHost?.snapshot?.rules ?? [];
  const filteredFwRules = useMemo(() => {
    const q = fwFilter.trim().toLowerCase();
    return fwRules.filter((r) => !q || JSON.stringify(r).toLowerCase().includes(q));
  }, [fwRules, fwFilter]);
  const observedRows = useMemo(() => filteredFwRules.map((r: any, i: number) => ({ ...observedFirewallRow(r, i), idx: i })), [filteredFwRules]);
  const policyRows = useMemo(() => {
    if (!selectedHost) return [] as any[];
    const rows: any[] = [];
    for (const a of (selectedHost.pending_actions ?? [])) {
      const p = a.params ?? {};
      const at = String(a.action_type || '');
      const desired = at === 'firewall_allow' ? 'allow' : at === 'firewall_block' ? 'block' : at === 'block_ip' ? 'block' : at === 'unblock_ip' ? 'allow' : at === 'firewall_remove' ? 'remove' : at.replace('firewall_', '');
      rows.push({
        key: `pending-${a.id}`, kind: 'pending', actionId: a.id, name: a.target || '—',
        desired, action: at === 'firewall_remove' ? 'remove' : desired,
        direction: p.direction || (at === 'block_ip' || at === 'unblock_ip' ? 'both' : '—'),
        protocol: p.protocol || 'any', port: p.port || '', remote: p.remote || (at === 'block_ip' || at === 'unblock_ip' ? a.target : 'any'),
        status: a.status, mode: a.mode, reason: a.reason, error: a.error,
        created_at: a.created_at, completed_at: a.completed_at || 0, actionType: at,
      });
    }
    for (const r of (selectedHost.managed_rules ?? [])) {
      rows.push({
        key: `managed-${r.name}`, kind: 'managed', name: r.name, action: r.action, desired: r.action,
        direction: r.direction || '—', protocol: r.protocol || 'any', port: r.port || '', remote: r.remote || 'any',
        status: 'applied', mode: 'managed', actionId: r.action_id, created_at: r.created_at,
        completed_at: r.completed_at || 0, reason: '', error: '',
      });
    }
    const q = fwFilter.trim().toLowerCase();
    return rows.filter((r) => !q || JSON.stringify(r).toLowerCase().includes(q));
  }, [selectedHost, fwFilter]);
  const activeBlocks = actions.filter((a) => a.action_type === 'block_ip' && a.status === 'succeeded' && !actions.some((x) => x.revert_of === a.id && x.status === 'succeeded'));

  const kc = overview?.counts ?? {};
  const kpis = [
    { label: 'Events (24h)', value: kc.events_24h ?? 0, tone: '#38bdf8' },
    { label: 'High / critical (24h)', value: kc.high_critical_24h ?? 0, tone: (kc.high_critical_24h ?? 0) ? '#f43f5e' : '#2dd4bf' },
    { label: 'Open incidents', value: kc.open_incidents ?? 0, tone: (kc.open_incidents ?? 0) ? '#fb923c' : '#2dd4bf' },
    { label: 'Pending AI reviews', value: kc.pending_reviews ?? 0, tone: (kc.pending_reviews ?? 0) ? '#f59e0b' : '#2dd4bf' },
    { label: 'Pending actions', value: kc.pending_actions ?? 0, tone: (kc.pending_actions ?? 0) ? '#f59e0b' : '#2dd4bf' },
    { label: 'Active block rules', value: kc.active_blocks ?? 0, tone: (kc.active_blocks ?? 0) ? '#f43f5e' : '#2dd4bf' },
    { label: 'YARA rules enabled', value: `${kc.yara_enabled ?? 0}/${kc.yara_total ?? 0}`, tone: '#a78bfa' },
    { label: 'Agents reporting (24h)', value: kc.agents_reporting_24h ?? 0, tone: (kc.agents_reporting_24h ?? 0) ? '#2dd4bf' : '#94a3b8' },
  ];
  const maxHour = Math.max(1, ...(overview?.hourly ?? []).map((h: any) => h.count));
  const sevRows = Object.entries(overview?.severity_24h ?? {}).sort((a: any, b: any) => {
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    return order.indexOf(a[0]) - order.indexOf(b[0]);
  });

  if (loading) return <Page title="AiDR" crumb="CivicShield / Detect & Respond / AiDR"><Loading msg="Loading AiDR" /></Page>;

  return (
    <Page
      title="AiDR"
      crumb="CivicShield / Detect & Respond / AiDR"
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <span className="console-pill"><ShieldAlert size={12} className="text-accent-soft" aria-hidden="true" /> AI Detection &amp; Response</span>
          <button className="btn-sec" onClick={collectNow} disabled={busy === 'collect'}>
            <RefreshCw size={13} aria-hidden="true" /> {busy === 'collect' ? 'Queuing…' : 'Collect events'}
          </button>
          <button className="btn" onClick={triageNow} disabled={busy === 'triage'}>
            <ShieldAlert size={13} aria-hidden="true" /> {busy === 'triage' ? 'Reviewing…' : 'Triage pending'}
          </button>
        </div>
      }
    >
      {err && <Err msg={err} retry={() => { setErr(''); loadOverview(); }} />}
      {notice && (
        <div className="card flex items-start gap-2 border border-accent/30 bg-accent/[0.06] text-[13px] text-slate-200" role="status">
          <Check size={15} className="mt-0.5 shrink-0 text-accent-soft" aria-hidden="true" />
          <span className="min-w-0 break-words">{notice}</span>
          <button className="ml-auto shrink-0 text-slate-400 hover:text-white" onClick={() => setNotice('')} aria-label="Dismiss notice"><X size={14} /></button>
        </div>
      )}

      <div className="card flex flex-wrap items-center gap-1 p-1.5" role="tablist" aria-label="AiDR sections">
        {TABS.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={tab === t.id}
            onClick={() => { setTab(t.id); window.history.replaceState(null, '', `/aidr?tab=${t.id}`); }}
            className={`inline-flex min-h-[36px] items-center gap-1 rounded-md px-2.5 py-1.5 text-[12.5px] transition-colors ${tab === t.id ? 'bg-accent/20 font-medium text-white' : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'}`}>
            <t.icon size={14} aria-hidden="true" className={tab === t.id ? 'text-accent-soft' : ''} />
            {t.label}
          </button>
        ))}
      </div>

      {/* ------------------------------------------------------------- OVERVIEW */}
      {tab === 'overview' && (
        <div className="grid min-w-0 gap-3">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-8">
            {kpis.map((k) => (
              <div key={k.label} className="kpi min-w-0">
                <div className="kpi-label break-words">{k.label}</div>
                <div className="kpi-value" style={{ color: k.tone }}>{k.value}</div>
              </div>
            ))}
          </div>
          <div className="grid min-w-0 gap-3 lg:grid-cols-[1.25fr_1fr]">
            <div className="card grid min-w-0 content-start gap-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Recent incidents</h3>
                <button className="text-[11.5px] text-accent-soft hover:underline" onClick={() => setTab('incidents')}>Open incident desk</button>
              </div>
              {(overview?.recent_incidents ?? []).length === 0 && <div className="text-[12.5px] text-slate-500">No incidents yet. Collected events are correlated automatically.</div>}
              <div className="grid gap-1.5">
                {(overview?.recent_incidents ?? []).map((inc: any) => (
                  <button key={inc.id} type="button" onClick={() => { setTab('incidents'); openIncident(inc.id); }}
                    className="flex min-w-0 flex-wrap items-center gap-2 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-left hover:border-accent/40">
                    <span className="font-mono text-[11px] text-slate-500">#{inc.id}</span>
                    <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium text-slate-100">{inc.title}</span>
                    <Pill text={String(inc.severity ?? 'medium')} />
                    <Pill text={String(inc.status ?? 'open')} />
                    {inc.ai_status === 'pending' ? <Pill text="ai pending" /> : inc.ai_status === 'reviewed' ? <Pill text="ai reviewed" /> : null}
                    <span className="text-[10.5px] text-slate-500">{ago(inc.last_event_at ?? inc.created_at)}</span>
                  </button>
                ))}
              </div>
            </div>
            <div className="grid min-w-0 gap-3">
              <div className="card grid min-w-0 content-start gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Event volume · last 12 hours</h3>
                <div className="flex h-24 items-end gap-1" aria-label="Hourly event volume">
                  {(overview?.hourly ?? []).map((h: any) => (
                    <div key={h.hour} className="group relative flex min-w-0 flex-1 flex-col items-center justify-end" title={`${new Date(h.hour * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} · ${h.count} events`}>
                      <div className="w-full rounded-t bg-accent/50 transition-colors group-hover:bg-accent" style={{ height: `${Math.max(2, Math.round((h.count / maxHour) * 82))}px` }} />
                    </div>
                  ))}
                </div>
                <div className="flex items-center justify-between text-[10px] text-slate-500"><span>-11h</span><span>now</span></div>
              </div>
              <div className="card grid min-w-0 content-start gap-1.5">
                <h3 className="text-[13px] font-semibold text-slate-100">Severity · last 24 hours</h3>
                {sevRows.length === 0 && <div className="text-[12px] text-slate-500">No events in the last 24 hours.</div>}
                {sevRows.map(([sev, count]: any) => (
                  <div key={sev} className="flex items-center gap-2 text-[12px]">
                    <Pill text={sev} />
                    <div className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-white/[0.06]">
                      <div className="h-full rounded-full" style={{ width: `${Math.min(100, (count / Math.max(1, kc.events_24h)) * 100)}%`, background: SEV_TONE[sev] ?? '#94a3b8' }} />
                    </div>
                    <span className="w-10 shrink-0 text-right font-mono text-[11px] text-slate-400">{count}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
          <div className="grid min-w-0 gap-3 lg:grid-cols-2">
            <div className="card grid min-w-0 content-start gap-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Recent events</h3>
                <button className="text-[11.5px] text-accent-soft hover:underline" onClick={() => setTab('events')}>Open event stream</button>
              </div>
              {(overview?.recent_events ?? []).length === 0 && <div className="text-[12.5px] text-slate-500">No events collected yet. Use “Collect events” or wait for the automatic collection interval.</div>}
              <div className="grid gap-1.5">
                {(overview?.recent_events ?? []).slice(0, 8).map((ev: any) => (
                  <button key={ev.id} type="button" onClick={() => { setTab('events'); setEvDetail(ev); }}
                    className="flex min-w-0 items-center gap-2 rounded-md border border-line/50 px-2 py-1.5 text-left hover:border-accent/30">
                    <Pill text={ev.severity} />
                    <span className="min-w-0 flex-1 truncate text-[12px] text-slate-300">{ev.message || ev.action}</span>
                    <span className="shrink-0 font-mono text-[10.5px] text-slate-500">{ev.hostname || ev.source}</span>
                    <span className="shrink-0 text-[10.5px] text-slate-500">{ago(ev.ts)}</span>
                  </button>
                ))}
              </div>
            </div>
            <div className="card grid min-w-0 content-start gap-2">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Pending response actions</h3>
                <button className="text-[11.5px] text-accent-soft hover:underline" onClick={() => setTab('response')}>Open response desk</button>
              </div>
              {(overview?.pending_actions ?? []).length === 0 && <div className="text-[12.5px] text-slate-500">No actions awaiting approval.</div>}
              <div className="grid gap-1.5">
                {(overview?.pending_actions ?? []).map((a: any) => (
                  <div key={a.id} className="flex min-w-0 flex-wrap items-center gap-2 rounded-md border border-line/50 px-2 py-1.5">
                    <span className="font-mono text-[11px] text-slate-500">#{a.id}</span>
                    <Pill text={a.action_type} />
                    <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-slate-200">{a.target}</span>
                    <Pill text={a.mode} />
                    <button className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" disabled={busy === `act-approve-${a.id}`} onClick={() => actionOp(a.id, 'approve')}>Approve</button>
                    <button className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" disabled={busy === `act-reject-${a.id}`} onClick={() => actionOp(a.id, 'reject')}>Reject</button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ------------------------------------------------------------ READINESS */}
      {tab === 'readiness' && (
        <div className="grid min-w-0 gap-3">
          {readyLoading && !readiness && <Loading msg="Computing AiDR control readiness" />}
          {!readyLoading && !readiness && (
            <div className="card flex flex-wrap items-center gap-2 text-[12.5px] text-slate-400">
              <span>Readiness could not be loaded.</span>
              <button className="btn-sec !min-h-[30px] !px-2.5 !py-1 text-[11px]" onClick={loadReadiness}>Retry</button>
            </div>
          )}
          {readiness && (
            <>
              <div className="card grid min-w-0 gap-3 lg:grid-cols-[250px_1fr]">
                <div className="flex flex-col justify-between gap-3 rounded-lg border border-line/60 bg-white/[0.02] p-3">
                  <div>
                    <div className="text-[10px] font-semibold uppercase tracking-[0.09em] text-slate-500">AiDR control coverage</div>
                    <div className="mt-1 flex items-end gap-1.5">
                      <span className="font-display text-[44px] font-semibold leading-none" style={{ color: readiness.overall.tone }}>{readiness.overall.score}</span>
                      <span className="pb-1.5 text-[12px] text-slate-500">/ 100</span>
                    </div>
                    <div className="mt-2"><Pill text={String(readiness.overall.grade)} /></div>
                  </div>
                  <div className="grid gap-1 text-[11.5px] text-slate-400">
                    <div><b className="text-slate-200">{readiness.overall.connected}</b> connected · <b className="text-slate-200">{readiness.overall.partial}</b> partial · <b className="text-slate-200">{readiness.overall.missing}</b> gaps</div>
                    <div>Enforcement: <span className="font-medium" style={{ color: readiness.mode.tone }}>{readiness.mode.label}</span></div>
                    <div>{readiness.mode.high_alert ? 'Autonomous actions armed' : 'Human approval required for actions'}</div>
                    <div className="text-[10.5px] text-slate-500">Evaluated {ago(readiness.generated_at)} · {readiness.events_24h} events / 24h</div>
                  </div>
                </div>
                <div className="grid min-w-0 content-start gap-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-[13px] font-semibold text-slate-100">Control across integrations</h3>
                      <p className="text-[11px] text-slate-500">Live blend of enrolled agents, event flow, firewall snapshots, response actions, YARA, AI review, threat feeds and audit trail.</p>
                    </div>
                    <button type="button" className="btn-sec !min-h-[30px] !px-2.5 !py-1 text-[11px]" onClick={loadReadiness} disabled={readyLoading}>
                      <RefreshCw size={12} aria-hidden="true" className={readyLoading ? 'animate-spin' : ''} /> Recompute
                    </button>
                  </div>
                  <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                    {STAGE_ORDER.map((st) => {
                      const layer = readiness.overall.layers?.[st.id] ?? { score: 0, ready: 0, relevant: 0, status: 'missing' };
                      const tone = layer.score >= 80 ? '#2dd4bf' : layer.score > 0 ? '#facc15' : '#64748b';
                      return (
                        <div key={st.id} className="min-w-0 rounded-lg border border-line/60 bg-white/[0.02] p-2.5">
                          <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
                            <span className="truncate">{layer.label}</span>
                            <span className="font-mono text-slate-100">{layer.score}%</span>
                          </div>
                          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                            <div className="h-full rounded-full" style={{ width: `${layer.score}%`, background: tone }} />
                          </div>
                          <div className="mt-1 text-[10.5px] text-slate-500">{layer.ready}/{layer.relevant} integrations cover this stage</div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="card grid min-w-0 gap-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-[13px] font-semibold text-slate-100">Integration control matrix</h3>
                  <span className="text-[11px] text-slate-500">Shows which controls AiDR actually holds for each integration.</span>
                </div>
                <div className="tblwrap min-w-0 overflow-x-auto">
                  <table className="tbl w-full min-w-[860px] text-[11.5px]">
                    <thead>
                      <tr>
                        <th>Integration</th><th>Control</th>
                        {STAGE_ORDER.map((st) => <th key={st.id}>{st.label}</th>)}
                        <th>Status</th><th>Key evidence / gap</th>
                      </tr>
                    </thead>
                    <tbody>
                      {readiness.integrations.map((it: any) => (
                        <tr key={it.id}>
                          <td>
                            <div className="font-medium text-slate-100">{it.name}</div>
                            <div className="text-[10.5px] text-slate-500">{it.category}</div>
                          </td>
                          <td>
                            <div className="flex items-center gap-2">
                              <div className="h-1.5 w-16 overflow-hidden rounded-full bg-white/[0.06]">
                                <div className="h-full rounded-full" style={{ width: `${it.score}%`, background: it.status === 'missing' ? '#64748b' : it.score >= 80 ? '#2dd4bf' : '#facc15' }} />
                              </div>
                              <span className="font-mono text-slate-200">{it.score}%</span>
                            </div>
                          </td>
                          {STAGE_ORDER.map((st) => (
                            <td key={st.id}>
                              {it.capabilities?.[st.id]
                                ? <Check size={14} className="text-accent-soft" aria-label={`${st.label} covered`} />
                                : <Minus size={14} className="text-slate-600" aria-label={`${st.label} not covered`} />}
                            </td>
                          ))}
                          <td><Pill text={String(it.status)} /></td>
                          <td>
                            <div className="max-w-[300px] whitespace-normal text-[11px] leading-snug text-slate-400">
                              {it.gaps?.length ? <span className="text-amber-200/90">{it.gaps[0]}</span> : it.evidence?.[0]}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="grid min-w-0 gap-3 lg:grid-cols-2">
                <div className="card grid min-w-0 content-start gap-2">
                  <h3 className="text-[13px] font-semibold text-slate-100">Integration detail ({readiness.integrations.length})</h3>
                  <div className="grid max-h-[430px] gap-2 overflow-y-auto pr-1">
                    {readiness.integrations.map((it: any) => (
                      <div key={it.id} className="min-w-0 rounded-md border border-line/60 p-2.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] text-slate-500">{it.score}%</span>
                          <span className="min-w-0 text-[12.5px] font-medium text-slate-100">{it.name}</span>
                          <Pill text={String(it.status)} />
                          <span className="ml-auto text-[10.5px] text-slate-500">{it.category}</span>
                        </div>
                        <div className="mt-1 text-[11.5px] leading-snug text-slate-400">{it.description}</div>
                        <ul className="mt-1.5 list-disc space-y-0.5 pl-4 text-[11px] text-slate-400">
                          {(it.evidence ?? []).map((e: string, i: number) => <li key={i}>{e}</li>)}
                        </ul>
                        {(it.gaps ?? []).length > 0 && (
                          <div className="mt-1.5 rounded border border-amber-400/25 bg-amber-400/[0.05] px-2 py-1.5 text-[11px] leading-snug text-amber-200/90">
                            {it.gaps.join(' · ')}
                          </div>
                        )}
                        <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                          <span className="min-w-0 flex-1">{it.next_step}</span>
                          <button type="button" className="shrink-0 text-accent-soft hover:underline"
                            onClick={() => { setTab(it.tab as Tab); window.history.replaceState(null, '', `/aidr?tab=${it.tab}`); loadReadiness(); }}>
                            Open {it.tab} →
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
                <div className="grid min-w-0 content-start gap-3">
                  <div className="card grid min-w-0 content-start gap-2">
                    <h3 className="text-[13px] font-semibold text-slate-100">Next control priorities</h3>
                    {(readiness.priorities ?? []).length === 0 && <div className="text-[12px] text-slate-500">All integrations are operating at full control.</div>}
                    <div className="grid gap-2">
                      {(readiness.priorities ?? []).map((pr: any) => (
                        <div key={pr.id} className="min-w-0 rounded-md border border-line/60 px-2.5 py-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-[12px] font-medium text-slate-100">{pr.name}</span>
                            <Pill text={String(pr.status)} />
                            <span className="ml-auto font-mono text-[11px] text-slate-400">{pr.score}%</span>
                          </div>
                          <div className="mt-1 text-[11px] leading-snug text-amber-200/85">{pr.gap}</div>
                          <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
                            <span className="min-w-0 flex-1">{pr.next_step}</span>
                            <button type="button" className="shrink-0 text-accent-soft hover:underline"
                              onClick={() => { setTab(pr.tab as Tab); window.history.replaceState(null, '', `/aidr?tab=${pr.tab}`); }}>
                              Open →
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                  <div className="card grid min-w-0 content-start gap-2">
                    <h3 className="text-[13px] font-semibold text-slate-100">Agent control coverage ({readiness.agents?.length ?? 0})</h3>
                    {(readiness.agents ?? []).length === 0 && <div className="text-[12px] text-slate-500">No AVDS agents enrolled. Enroll an agent to give AiDR endpoint visibility and response control.</div>}
                    {(readiness.agents ?? []).length > 0 && (
                      <div className="tblwrap min-w-0 overflow-x-auto">
                        <table className="tbl w-full min-w-[520px] text-[11px]">
                          <thead><tr><th>Host</th><th>OS</th><th>State</th><th>Events 24h</th><th>EDR</th><th>Respond</th><th>Firewall</th></tr></thead>
                          <tbody>
                            {(readiness.agents ?? []).map((ag: any) => (
                              <tr key={ag.id}>
                                <td className="font-mono text-slate-200">{ag.hostname}</td>
                                <td>{ag.os}</td>
                                <td>{ag.online ? <span className="text-emerald-300">online</span> : <span className="text-slate-500">offline</span>}</td>
                                <td className="font-mono">{ag.events_24h}</td>
                                <td>{ag.edr ? <Check size={13} className="text-accent-soft" aria-label="enabled" /> : <Minus size={13} className="text-slate-600" aria-label="disabled" />}</td>
                                <td>{ag.response ? <Check size={13} className="text-accent-soft" aria-label="enabled" /> : <Minus size={13} className="text-slate-600" aria-label="disabled" />}</td>
                                <td>{ag.firewall ? <Check size={13} className="text-accent-soft" aria-label="enabled" /> : <Minus size={13} className="text-slate-600" aria-label="disabled" />}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* --------------------------------------------------------------- EVENTS */}
      {tab === 'events' && (
        <div className="grid min-w-0 gap-3">
          <div className="card grid min-w-0 gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-0 flex-1 basis-[220px]">
                <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" aria-hidden="true" />
                <input className="input w-full pl-8" placeholder="Search message, host, user, IP, process, file, rule…"
                  value={evFilters.q} onChange={(e) => { setEvLimit(100); setEvFilters({ ...evFilters, q: e.target.value }); }} aria-label="Search events" />
              </div>
              <select className="input w-full sm:w-auto" value={evFilters.severity}
                onChange={(e) => { setEvLimit(100); setEvFilters({ ...evFilters, severity: e.target.value }); }} aria-label="Filter by severity">
                <option value="">All severities</option>
                {['critical', 'high', 'medium', 'low', 'info'].map((s) => <option key={s} value={s}>{s}{evFacets.severity?.[s] != null ? ` (${evFacets.severity[s]})` : ''}</option>)}
              </select>
              <select className="input w-full sm:w-auto" value={evFilters.category}
                onChange={(e) => { setEvLimit(100); setEvFilters({ ...evFilters, category: e.target.value }); }} aria-label="Filter by category">
                <option value="">All categories</option>
                {Object.keys(evFacets.category ?? {}).sort().map((c) => <option key={c} value={c}>{c} ({evFacets.category[c]})</option>)}
              </select>
              <select className="input w-full sm:w-auto" value={evFilters.source}
                onChange={(e) => { setEvLimit(100); setEvFilters({ ...evFilters, source: e.target.value }); }} aria-label="Filter by source">
                <option value="">All sources</option>
                {Object.keys(evFacets.source ?? {}).sort().map((s) => <option key={s} value={s}>{s} ({evFacets.source[s]})</option>)}
              </select>
              <select className="input w-full sm:w-auto" value={evFilters.asset_id}
                onChange={(e) => { setEvLimit(100); setEvFilters({ ...evFilters, asset_id: e.target.value }); }} aria-label="Filter by asset">
                <option value="">All assets</option>
                {assets.map((a: any) => <option key={a.id} value={String(a.id)}>{a.name || a.hostname}</option>)}
              </select>
              <select className="input w-full sm:w-auto" value={evFilters.hours}
                onChange={(e) => { setEvLimit(100); setEvFilters({ ...evFilters, hours: e.target.value }); }} aria-label="Filter by time range">
                <option value="">All time</option>
                <option value="1">Last 1 hour</option>
                <option value="6">Last 6 hours</option>
                <option value="24">Last 24 hours</option>
                <option value="72">Last 3 days</option>
                <option value="168">Last 7 days</option>
              </select>
              <button className={`btn-sec ${evLive ? '!border-accent/40 !text-accent-soft' : ''}`}
                onClick={() => setEvLive((v) => !v)} title={evLive ? 'Pause auto-refresh' : 'Resume auto-refresh'}>
                {evLive ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />} {evLive ? 'Live' : 'Paused'}
              </button>
              <button className="btn-sec" onClick={() => loadEvents(evFilters, evLimit)} disabled={evLoading}>
                <RefreshCw size={13} aria-hidden="true" className={evLoading ? 'animate-spin' : ''} /> Refresh
              </button>
              <button className="btn-sec" onClick={() => { setEvFilters({ q: '', severity: '', category: '', source: '', asset_id: '', hours: '' }); setEvLimit(100); }}>Clear</button>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-slate-500">
              <span>Showing {filteredEvents.length} of {evTotal} matching events</span>
              <span>·</span>
              <span>Stream auto-collected from AVDS agents (Linux journald/syslog, Windows Event Log) and console auth events</span>
            </div>
          </div>

          {evDetail && (
            <div className="card grid min-w-0 gap-2 border-accent/30">
              <div className="flex flex-wrap items-start gap-2">
                <Pill text={evDetail.severity} />
                <span className="font-mono text-[11.5px] text-slate-400">event #{evDetail.id} · {fmt(evDetail.ts)}</span>
                <span className="text-[11.5px] text-slate-500">{evDetail.source} / {evDetail.category} / {evDetail.action || '—'}</span>
                {evDetail.incident_id ? <Pill text={`incident #${evDetail.incident_id}`} /> : null}
                <button className="ml-auto text-slate-400 hover:text-white" onClick={() => setEvDetail(null)} aria-label="Close event detail"><X size={15} /></button>
              </div>
              <div className="grid gap-1 text-[12px] sm:grid-cols-2 lg:grid-cols-3">
                {[
                  ['host', evDetail.hostname], ['asset', evDetail.asset_id], ['agent', evDetail.agent_id],
                  ['user', evDetail.username], ['src_ip', evDetail.src_ip], ['dst', evDetail.dst_ip ? `${evDetail.dst_ip}${evDetail.dst_port ? ':' + evDetail.dst_port : ''}` : ''],
                  ['process', evDetail.process], ['file', evDetail.file_path], ['sha256', evDetail.file_hash],
                  ['rule', evDetail.rule_name || evDetail.rule_id], ['outcome', evDetail.outcome],
                ].filter(([, v]) => v).map(([k, v]) => (
                  <div key={String(k)} className="min-w-0 break-words"><span className="text-slate-500">{k}: </span><span className="font-mono text-slate-200">{String(v)}</span></div>
                ))}
              </div>
              <p className="min-w-0 break-words whitespace-pre-wrap rounded-md border border-line/60 bg-black/20 p-2 text-[12px] text-slate-200">{evDetail.message}</p>
              {evDetail.raw && Object.keys(evDetail.raw).length > 0 && (
                <details>
                  <summary className="cursor-pointer text-[11.5px] text-slate-400 hover:text-slate-200">Raw event payload</summary>
                  <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md border border-line/60 bg-black/30 p-2 font-mono text-[11px] text-slate-300">{pretty(evDetail.raw)}</pre>
                </details>
              )}
            </div>
          )}

          {evLoading && events.length === 0 ? <Loading msg="Loading events" /> : events.length === 0 ? <Empty msg="No events match these filters. Collect host events or widen the filters." /> : (
            <div className="grid min-w-0 gap-1.5">
              {filteredEvents.map((ev: any) => (
                <button key={ev.id} type="button" onClick={() => setEvDetail(ev)}
                  className={`grid min-w-0 grid-cols-[auto_1fr] items-start gap-x-2 gap-y-1 rounded-lg border px-2.5 py-2 text-left transition-colors sm:grid-cols-[auto_auto_1fr_auto] ${evDetail?.id === ev.id ? 'border-accent/50 bg-accent/[0.05]' : 'border-line/50 bg-white/[0.015] hover:border-line'}`}>
                  <span className="flex items-center gap-1.5">
                    <Pill text={ev.severity} />
                    <span className="hidden font-mono text-[10.5px] text-slate-500 sm:inline">{new Date(ev.ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
                  </span>
                  <span className="hidden min-w-0 items-center gap-1 sm:flex">
                    <span className="badge max-w-[150px] truncate border border-line/60 text-[10.5px] text-slate-400">{ev.category}</span>
                    <span className="hidden font-mono text-[10.5px] text-slate-500 lg:inline">{ev.source}</span>
                  </span>
                  <span className="col-span-2 min-w-0 break-words text-[12.5px] text-slate-200 sm:col-span-1">
                    <span className="mr-1.5 font-mono text-[11px] text-accent-soft/90">{ev.action || ev.category}</span>
                    {ev.message || '—'}
                    {ev.incident_id ? <span className="ml-1.5 font-mono text-[10.5px] text-amber-300">→ incident #{ev.incident_id}</span> : null}
                  </span>
                  <span className="col-span-2 flex min-w-0 flex-wrap items-center gap-1.5 text-[10.5px] text-slate-500 sm:col-span-1 sm:justify-end">
                    {ev.src_ip && <span className="font-mono">{ev.src_ip}</span>}
                    {ev.username && <span>@{ev.username}</span>}
                    <span className="max-w-[160px] truncate font-mono">{ev.hostname || `asset ${ev.asset_id || '-'}`}</span>
                    <span className="whitespace-nowrap">{ago(ev.ts)}</span>
                  </span>
                </button>
              ))}
              {evTotal > events.length && (
                <button className="btn-sec mx-auto" onClick={() => setEvLimit((n) => Math.min(500, n + 100))}>Load more ({evTotal - events.length} remaining)</button>
              )}
            </div>
          )}
        </div>
      )}

      {/* ------------------------------------------------------------ INCIDENTS */}
      {tab === 'incidents' && (
        <div className="grid min-w-0 items-start gap-3 lg:grid-cols-[300px_1fr]">
          <div className="grid min-w-0 gap-2">
            <div className="card grid min-w-0 gap-2">
              <div className="flex items-center gap-2">
                <input className="input min-w-0 flex-1" placeholder="Search incidents…" value={incFilter} onChange={(e) => setIncFilter(e.target.value)} aria-label="Search incidents" />
                <button className="btn-sec shrink-0" onClick={() => setNewInc({ ...newInc, open: !newInc.open })} aria-label="New incident"><Plus size={14} /></button>
              </div>
              {newInc.open && (
                <div className="grid gap-1.5 border-t border-line/60 pt-2">
                  <input className="input" placeholder="Incident title" value={newInc.title} onChange={(e) => setNewInc({ ...newInc, title: e.target.value })} aria-label="New incident title" />
                  <div className="flex gap-1.5">
                    <select className="input min-w-0 flex-1" value={newInc.severity} onChange={(e) => setNewInc({ ...newInc, severity: e.target.value })} aria-label="New incident severity">
                      {['critical', 'high', 'medium', 'low'].map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                    <input className="input min-w-0 flex-1" placeholder="Commander" value={newInc.commander} onChange={(e) => setNewInc({ ...newInc, commander: e.target.value })} aria-label="New incident commander" />
                  </div>
                  <button className="btn" disabled={!newInc.title.trim() || busy === 'newinc'} onClick={createIncident}>Create incident</button>
                </div>
              )}
              <div className="text-[11px] text-slate-500">{filteredIncidents.length} incidents · AI-reviewed automatically when enabled</div>
            </div>
            <div className="grid max-h-[70vh] gap-1.5 overflow-y-auto pr-0.5">
              {filteredIncidents.length === 0 && <Empty msg="No incidents match." />}
              {filteredIncidents.map((inc: any) => (
                <button key={inc.id} onClick={() => openIncident(inc.id)}
                  className={`grid min-w-0 gap-1.5 rounded-lg border p-2.5 text-left transition-colors ${selInc === inc.id ? 'border-accent/60 bg-accent/[0.05]' : 'border-line/60 bg-white/[0.015] hover:border-line'}`}>
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="shrink-0 font-mono text-[11px] text-slate-500">#{inc.id}</span>
                    <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium text-slate-100">{inc.title}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Pill text={String(inc.severity ?? 'medium')} />
                    <Pill text={String(inc.status ?? 'open')} />
                    {inc.ai_status === 'pending' ? <Pill text="ai pending" /> : inc.ai_status === 'reviewed' ? <Pill text={`ai ${inc.ai_severity || 'reviewed'}`} /> : null}
                    {inc.source && inc.source !== 'manual' ? <span className="text-[10px] text-slate-500">{inc.source}</span> : null}
                    <span className="ml-auto text-[10px] text-slate-500">{inc.event_count ? `${inc.event_count} ev` : ''} {ago(inc.last_event_at ?? inc.created_at)}</span>
                  </div>
                </button>
              ))}
            </div>
          </div>

          {!selInc ? <Empty msg="Select an incident to review its events, AI triage, and response actions." /> : incLoading ? <Loading msg="Loading incident" /> : !incDetail ? <Empty msg="Incident could not be loaded." /> : (
            <div className="grid min-w-0 gap-2">
              <div className="card grid min-w-0 gap-2">
                <div className="flex flex-wrap items-start gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[12px] text-slate-500">#{incDetail.id}</span>
                      <h2 className="min-w-0 break-words text-[15px] font-semibold text-slate-100">{incDetail.title}</h2>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                      <Pill text={String(incDetail.severity ?? 'medium')} />
                      <Pill text={String(incDetail.status ?? 'open')} />
                      {incDetail.category && <span className="badge border border-line/60 text-slate-400">{incDetail.category}</span>}
                      <span className="text-[11px] text-slate-500">source: {incDetail.source || 'manual'}</span>
                      {incDetail.ai_status ? <Pill text={`ai ${incDetail.ai_status}`} /> : null}
                      <span className="text-[11px] text-slate-500">{incDetail.event_count ?? 0} linked events · created {fmt(incDetail.created_at)}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {['open', 'contained', 'resolved'].map((s) => (
                      <button key={s} className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" disabled={incDetail.status === s || busy === 'incpatch'} onClick={() => patchIncident({ status: s })}>{s}</button>
                    ))}
                    <button className="btn" disabled={reviewing || busy === 'review'} onClick={reviewIncident}>
                      <ShieldAlert size={13} aria-hidden="true" /> {reviewing ? 'AI reviewing…' : 'Run AI review'}
                    </button>
                  </div>
                </div>
                <div className="flex flex-col gap-1.5 sm:flex-row">
                  <input className="input min-w-0 flex-1" placeholder="Assignee / commander" value={incAssign || incDetail.commander || incDetail.assignee || ''}
                    onChange={(e) => setIncAssign(e.target.value)} aria-label="Incident commander or assignee" />
                  <button className="btn-sec" disabled={!incAssign.trim() || busy === 'incpatch'}
                    onClick={() => { patchIncident({ commander: incAssign.trim(), assignee: incAssign.trim() }); setIncAssign(''); }}>Assign</button>
                </div>
              </div>

              {/* AI review */}
              <div className="card grid min-w-0 gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-[13px] font-semibold text-slate-100">AI triage</h3>
                  {incDetail.reviews?.[0] && (
                    <>
                      <span className="font-mono text-[10.5px] text-slate-500">model: {incDetail.reviews[0].model}</span>
                      <Pill text={incDetail.reviews[0].severity} />
                      <span className="text-[11px] text-slate-400">confidence {Math.round((incDetail.reviews[0].confidence ?? 0) * 100)}%</span>
                      <span className="text-[11px] text-slate-500">{ago(incDetail.reviews[0].created_at)}</span>
                    </>
                  )}
                </div>
                {!incDetail.reviews?.[0] ? (
                  <div className="text-[12.5px] text-slate-500">
                    {incDetail.ai_status === 'pending' ? 'AI review is queued. It runs automatically in the background, or click “Run AI review” now.' : 'No AI review yet. Run one to get a grounded summary, ATT&CK techniques and proposed response actions.'}
                  </div>
                ) : (
                  <>
                    <p className="min-w-0 whitespace-pre-wrap break-words text-[13px] text-slate-200">{incDetail.reviews[0].summary}</p>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(incDetail.reviews[0].mitre_techniques ?? []).map((m: string) => <span key={m} className="badge border border-violet-400/30 bg-violet-400/10 text-violet-200">{m}</span>)}
                      {incDetail.reviews[0].false_positive_likelihood && <span className="text-[11px] text-slate-500">false-positive likelihood: {incDetail.reviews[0].false_positive_likelihood}</span>}
                    </div>
                    {(incDetail.reviews[0].next_steps ?? []).length > 0 && (
                      <ul className="grid list-disc gap-1 pl-5 text-[12.5px] text-slate-300">
                        {incDetail.reviews[0].next_steps.map((s: string, i: number) => <li key={i} className="min-w-0 break-words">{s}</li>)}
                      </ul>
                    )}
                  </>
                )}
              </div>

              {/* Incident actions */}
              <div className="card grid min-w-0 gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Response actions ({incDetail.actions?.length ?? 0})</h3>
                {(incDetail.actions ?? []).length === 0 && <div className="text-[12px] text-slate-500">No response actions for this incident yet.</div>}
                <div className="grid gap-1.5">
                  {(incDetail.actions ?? []).map((a: any) => (
                    <div key={a.id} className="flex min-w-0 flex-wrap items-center gap-2 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2">
                      <span className="font-mono text-[11px] text-slate-500">#{a.id}</span>
                      <Pill text={a.action_type} />
                      <span className="min-w-0 flex-1 break-all font-mono text-[11.5px] text-slate-200">{a.target}</span>
                      <Pill text={a.status} />
                      <Pill text={a.mode} />
                      {a.status === 'pending_approval' && (
                        <>
                          <button className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" disabled={!!busy} onClick={() => actionOp(a.id, 'approve')}>Approve</button>
                          <button className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" disabled={!!busy} onClick={() => actionOp(a.id, 'reject')}>Reject</button>
                        </>
                      )}
                      {a.status === 'succeeded' && a.reversible && !actions.some((x) => x.revert_of === a.id && x.status !== 'failed' && x.status !== 'rejected') && (
                        <button className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" disabled={!!busy} onClick={() => actionOp(a.id, 'revert')}><RotateCcw size={11} aria-hidden="true" /> Revert</button>
                      )}
                      {a.error && <span className="basis-full text-[11px] text-red-300 break-words">Error: {a.error}</span>}
                      {a.reason && <span className="basis-full text-[11px] text-slate-500 break-words">{a.reason}</span>}
                    </div>
                  ))}
                </div>
                <div className="mt-1 grid gap-1.5 border-t border-line/60 pt-2 sm:grid-cols-[150px_1fr_auto]">
                  <select className="input" value={actionForm.action_type} onChange={(e) => setActionForm({ ...actionForm, action_type: e.target.value })} aria-label="Action type">
                    <option value="block_ip">block_ip</option>
                    <option value="kill_process">kill_process</option>
                    <option value="quarantine_file">quarantine_file</option>
                    <option value="isolate_host">isolate_host</option>
                    <option value="restore_host">restore_host</option>
                  </select>
                  <input className="input min-w-0" placeholder={actionForm.action_type === 'isolate_host' || actionForm.action_type === 'restore_host' ? 'host' : 'Target IP, PID/process name, or file path'}
                    value={actionForm.target} onChange={(e) => setActionForm({ ...actionForm, target: e.target.value })} aria-label="Action target" />
                  <button className="btn" disabled={!actionForm.target.trim() || (actionForm.action_type !== 'isolate_host' && actionForm.action_type !== 'restore_host' && !actionForm.target.trim()) || busy === 'action'} onClick={createAction}>Propose action</button>
                  <input className="input sm:col-span-3" placeholder="Reason (optional)" value={actionForm.reason} onChange={(e) => setActionForm({ ...actionForm, reason: e.target.value })} aria-label="Action reason" />
                </div>
              </div>

              {/* Correlated AiDR events */}
              <div className="card grid min-w-0 gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Correlated events ({(incDetail.ai_events ?? []).length})</h3>
                {(incDetail.ai_events ?? []).length === 0 && <div className="text-[12px] text-slate-500">No linked SIEM events recorded for this incident.</div>}
                <div className="grid max-h-[360px] gap-1.5 overflow-y-auto pr-0.5">
                  {(incDetail.ai_events ?? []).slice(0, 80).map((ev: any) => (
                    <button key={ev.id} type="button" onClick={() => { setEvDetail(ev); setTab('events'); }}
                      className="grid min-w-0 gap-0.5 rounded-md border border-line/50 px-2 py-1.5 text-left hover:border-accent/30">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <Pill text={ev.severity} />
                        <span className="font-mono text-[10.5px] text-slate-500">{fmt(ev.ts)}</span>
                        <span className="font-mono text-[10.5px] text-accent-soft/90">{ev.action || ev.category}</span>
                        <span className="text-[10.5px] text-slate-500">{ev.source}</span>
                        {ev.src_ip && <span className="font-mono text-[10.5px] text-slate-400">{ev.src_ip}</span>}
                        {ev.username && <span className="text-[10.5px] text-slate-400">@{ev.username}</span>}
                      </div>
                      <div className="min-w-0 break-words text-[12px] text-slate-300">{ev.message || '—'}</div>
                    </button>
                  ))}
                </div>
              </div>

              {/* Analyst timeline */}
              <div className="card grid min-w-0 gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Analyst timeline ({(incDetail.events ?? []).length})</h3>
                <div className="grid max-h-[240px] gap-1.5 overflow-y-auto">
                  {(incDetail.events ?? []).map((e: any) => (
                    <div key={e.id} className="flex min-w-0 flex-wrap items-baseline gap-2 text-[12px]">
                      <span className="badge border border-line/60 text-[10.5px] text-slate-400">{e.kind}</span>
                      <span className="min-w-0 flex-1 break-words text-slate-300">{e.detail}</span>
                      <span className="shrink-0 text-[10.5px] text-slate-500">{fmt(e.ts)}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ----------------------------------------------------------- DETECTIONS */}
      {tab === 'detections' && (
        <div className="grid min-w-0 gap-3">
          <div className="grid min-w-0 gap-3 xl:grid-cols-[1.15fr_1fr]">
            <div className="card grid min-w-0 gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">YARA rules ({yaraRules.length})</h3>
                <span className="text-[11px] text-slate-500">Scanned on hosts by the AVDS agent (pure-Python YARA-subset engine) · every rule match auto-creates an incident</span>
                <button className="btn ml-auto" onClick={() => { setYaraEditor({ name: '', description: '', severity: 'high', tags: '', source: 'rule NewRule {\n  meta:\n    severity = "high"\n  strings:\n    $a = "suspicious_string"\n  condition:\n    $a\n}', enabled: true }); setYaraTest(null); setYaraSample(''); }}>
                  <Plus size={13} aria-hidden="true" /> New rule
                </button>
              </div>
              {detectionsLoading && yaraRules.length === 0 ? <Loading msg="Loading YARA rules" /> : (
                <div className="grid gap-1.5">
                  {yaraRules.map((r: any) => (
                    <div key={r.id} className={`grid min-w-0 gap-1.5 rounded-lg border p-2.5 ${yaraEditor?.id === r.id ? 'border-accent/50' : 'border-line/60'}`}>
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="min-w-0 break-all font-mono text-[12.5px] font-medium text-slate-100">{r.name}</span>
                        <Pill text={r.severity} />
                        {r.builtin ? <span className="badge border border-line/60 text-[10.5px] text-slate-400">builtin</span> : <span className="badge border border-blue-400/30 text-[10.5px] text-blue-200">custom</span>}
                        <Pill text={r.enabled ? 'enabled' : 'disabled'} />
                        {r.match_count > 0 && <span className="text-[10.5px] text-amber-300">{r.match_count} match(es)</span>}
                        <span className="ml-auto flex items-center gap-1">
                          <button className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px]" onClick={() => toggleYara(r)} disabled={busy === `ytoggle-${r.id}`}>{r.enabled ? 'Disable' : 'Enable'}</button>
                          <button className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px]" onClick={() => { setYaraEditor({ ...r, tags: (r.tags ?? []).join(', ') }); setYaraTest(null); setYaraSample(''); }}>Edit</button>
                          {!r.builtin && <button className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px] !text-red-300" onClick={() => deleteYara(r)} disabled={busy === `ydel-${r.id}`} aria-label={`Delete ${r.name}`}><Trash2 size={12} /></button>}
                        </span>
                      </div>
                      {r.description && <div className="min-w-0 break-words text-[12px] text-slate-400">{r.description}</div>}
                      <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] text-slate-500">
                        {(r.tags ?? []).map((t: string) => <span key={t} className="badge border border-line/50">{t}</span>)}
                        <span>by {r.author || 'system'} · {r.last_matched_at ? `last match ${ago(r.last_matched_at)}` : 'never matched'}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="grid min-w-0 content-start gap-3">
              <div className="card grid min-w-0 gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Run YARA scan on a host</h3>
                <div className="grid gap-1.5 sm:grid-cols-2">
                  <label className="grid gap-1 text-[11px] text-slate-500">Agent / asset
                    <select className="input min-w-0" value={scanForm.agent_id} onChange={(e) => setScanForm({ ...scanForm, agent_id: e.target.value })} aria-label="Agent for YARA scan">
                      <option value="">Select online agent</option>
                      {agents.map((a: any) => <option key={a.id} value={a.id}>{a.name || a.hostname} ({a.os}, {a.status})</option>)}
                    </select>
                  </label>
                  <label className="grid gap-1 text-[11px] text-slate-500">Max files
                    <input className="input min-w-0" type="number" min={1} max={5000} value={scanForm.max_files} onChange={(e) => setScanForm({ ...scanForm, max_files: e.target.value })} aria-label="Max files to scan" />
                  </label>
                  <label className="grid gap-1 text-[11px] text-slate-500 sm:col-span-2">Paths (optional, comma or newline separated; defaults per OS)
                    <input className="input min-w-0" placeholder="e.g. /tmp, /var/www or C:\\Users\\Public" value={scanForm.paths} onChange={(e) => setScanForm({ ...scanForm, paths: e.target.value })} aria-label="Scan paths" />
                  </label>
                </div>
                <button className="btn" onClick={runYaraScan} disabled={!scanForm.agent_id || busy === 'yscan'}><ScanSearch size={13} aria-hidden="true" /> Queue scan with enabled rules</button>
                <div className="text-[11px] text-slate-500">Scans use bounded local files only. Matches become YARA events and high/critical incidents, and propose quarantine actions.</div>
                {(yaraMatchEvents ?? []).length > 0 && (
                  <div className="grid gap-1 border-t border-line/60 pt-2">
                    <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Recent YARA match events</div>
                    {yaraMatchEvents.slice(0, 6).map((ev: any) => (
                      <div key={ev.id} className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11.5px]">
                        <Pill text={ev.severity} />
                        <span className="min-w-0 flex-1 truncate font-mono text-slate-300">{ev.file_path || ev.message}</span>
                        <span className="text-[10.5px] text-slate-500">{ev.hostname} · {ago(ev.ts)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="card grid min-w-0 gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Correlation detections ({corrRules.length})</h3>
                <div className="grid max-h-[300px] gap-1.5 overflow-y-auto">
                  {corrRules.map((r: any) => (
                    <div key={r.id} className="grid min-w-0 gap-1 rounded-md border border-line/50 px-2.5 py-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[11px] text-slate-500">{r.id}</span>
                        <span className="min-w-0 break-words text-[12.5px] font-medium text-slate-100">{r.name}</span>
                        <Pill text={r.severity} />
                      </div>
                      <div className="min-w-0 break-words text-[11.5px] text-slate-400">{r.description}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ------------------------------------------------------------- RESPONSE */}
      {tab === 'response' && (
        <div className="grid min-w-0 gap-3">
          {activeBlocks.length > 0 && (
            <div className="card grid min-w-0 gap-2">
              <h3 className="text-[13px] font-semibold text-slate-100">Active IP blocks ({activeBlocks.length})</h3>
              <div className="grid gap-1.5">
                {activeBlocks.map((a: any) => (
                  <div key={a.id} className="flex min-w-0 flex-wrap items-center gap-2 rounded-md border border-line/60 px-2.5 py-2 text-[12px]">
                    <Pill text="blocked" />
                    <span className="font-mono text-slate-100">{a.target}</span>
                    <span className="text-slate-500">on {a.agent_id}</span>
                    <span className="text-slate-500">{ago(a.completed_at)}</span>
                    <button className="btn-sec ml-auto !min-h-[30px] !px-2 !py-1 text-[11px]" disabled={!!busy} onClick={() => actionOp(a.id, 'revert')}><Unlock size={12} aria-hidden="true" /> Unblock (approval)</button>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="card grid min-w-0 gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-[13px] font-semibold text-slate-100">Response actions</h3>
              <select className="input w-full sm:w-auto" value={actionStatusFilter} onChange={(e) => setActionStatusFilter(e.target.value)} aria-label="Filter actions by status">
                <option value="">All statuses</option>
                {['pending_approval', 'queued', 'succeeded', 'failed', 'rejected', 'reverted'].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <button className="btn-sec" onClick={loadActions} disabled={busy !== ''}><RefreshCw size={13} aria-hidden="true" /> Refresh</button>
              <span className="ml-auto text-[11px] text-slate-500">{actions.length} actions</span>
            </div>
            {actions.length === 0 ? <Empty msg="No response actions yet. Actions proposed by AI or created manually appear here for approval." /> : (
              <div className="grid gap-1.5">
                {actions.map((a: any) => (
                  <div key={a.id} className="grid min-w-0 gap-1 rounded-lg border border-line/60 bg-white/[0.015] p-2.5">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[11px] text-slate-500">#{a.id}</span>
                      <Pill text={a.action_type} />
                      <span className="min-w-0 flex-1 break-all font-mono text-[12px] text-slate-100">{a.target}</span>
                      <Pill text={a.status} />
                      <Pill text={a.mode} />
                      {a.incident_id ? <button className="text-[11px] text-accent-soft hover:underline" onClick={() => { setTab('incidents'); openIncident(a.incident_id); }}>incident #{a.incident_id}</button> : null}
                      <span className="text-[10.5px] text-slate-500">{ago(a.created_at)}</span>
                    </div>
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11px] text-slate-500">
                      <span>agent: <span className="font-mono text-slate-400">{a.agent_id || '—'}</span></span>
                      {a.asset_id && <span>asset #{a.asset_id}</span>}
                      {a.reason && <span className="min-w-0 break-words">· {a.reason}</span>}
                      {a.job_id && <span className="font-mono">· job {a.job_id} {a.job_status ? `(${a.job_status})` : ''}</span>}
                      {a.approved_by && <span>· approved by {a.approved_by}</span>}
                    </div>
                    {a.params && Object.keys(a.params).length > 0 && (
                      <div className="flex flex-wrap gap-1.5 text-[10.5px] text-slate-400">
                        {Object.entries(a.params).map(([k, v]) => (String(v) !== '' && String(v) !== 'undefined') ? <span key={k} className="badge border border-line/50 font-mono">{k}={Array.isArray(v) ? (v as any[]).join(',') : String(v)}</span> : null)}
                      </div>
                    )}
                    {a.error && <div className="min-w-0 break-words text-[11.5px] text-red-300">Error: {a.error}</div>}
                    {a.status === 'succeeded' && a.result && Object.keys(a.result).length > 0 && (
                      <details>
                        <summary className="cursor-pointer text-[11px] text-slate-400 hover:text-slate-200">Execution result</summary>
                        <pre className="mt-1 max-h-52 overflow-auto whitespace-pre-wrap break-words rounded-md border border-line/60 bg-black/30 p-2 font-mono text-[10.5px] text-slate-300">{pretty(a.result)}</pre>
                      </details>
                    )}
                    <div className="flex flex-wrap items-center gap-1.5">
                      {a.status === 'pending_approval' && (
                        <>
                          <button className="btn !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" disabled={!!busy} onClick={() => actionOp(a.id, 'approve')}><Check size={12} aria-hidden="true" /> Approve &amp; execute</button>
                          <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" disabled={!!busy} onClick={() => actionOp(a.id, 'reject')}><X size={12} aria-hidden="true" /> Reject</button>
                        </>
                      )}
                      {a.status === 'succeeded' && a.reversible && !actions.some((x) => x.revert_of === a.id && x.status !== 'failed' && x.status !== 'rejected') && (
                        <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" disabled={!!busy} onClick={() => actionOp(a.id, 'revert')}><RotateCcw size={12} aria-hidden="true" /> Revert</button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ---------------------------------------------------------- ENFORCEMENT */}
      {tab === 'enforcement' && (
        <div className="grid min-w-0 gap-3">
          {!settings && <Loading msg="Loading enforcement settings" />}
          {settings && (
            <div className="card grid min-w-0 gap-3"
              style={settings.high_alert ? {
                borderColor: 'rgba(248,113,113,0.55)',
                background: 'linear-gradient(135deg, rgba(220,38,38,0.10), rgba(25,33,52,0.86) 55%)',
              } : undefined}>
              <div className="flex flex-wrap items-center gap-2">
                <ShieldCheck size={16} aria-hidden="true" style={{ color: settings.mode_tone || '#facc15' }} />
                <h3 className="text-[13px] font-semibold text-slate-100">AI enforcement mode</h3>
                <span className="min-w-0 text-[11px] text-slate-500">How much autonomy the AI has over response actions</span>
                <span className="badge shrink-0" style={{
                  background: (settings.mode_tone || '#facc15') + '1f',
                  color: settings.mode_tone || '#facc15',
                  border: `1px solid ${(settings.mode_tone || '#facc15')}66`,
                }}>{settings.mode_short || settings.mode} mode</span>
                {settings.high_alert && (
                  <span className="badge shrink-0 border border-red-400/60 bg-red-500/15 text-red-200">
                    <Zap size={11} aria-hidden="true" /> HIGH-ALERT ARMED
                  </span>
                )}
                <div className="ml-auto flex flex-wrap items-center gap-1.5">
                  <button type="button" className="btn-sec !min-h-[30px] !px-2.5 !py-1 text-[11px]"
                    onClick={() => { setTab('readiness'); window.history.replaceState(null, '', '/aidr?tab=readiness'); }}>
                    <Gauge size={12} aria-hidden="true" /> Readiness
                  </button>
                  <button type="button" className="btn-sec !min-h-[30px] !px-2.5 !py-1 text-[11px]"
                    onClick={() => { setTab('response'); window.history.replaceState(null, '', '/aidr?tab=response'); }}>
                    <ShieldBan size={12} aria-hidden="true" /> Response desk
                  </button>
                </div>
              </div>
                <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                  {(settings.modes ?? []).map((m: any) => {
                    const active = settings.mode === m.id;
                    return (
                      <button key={m.id} type="button" aria-pressed={active} disabled={!!busy}
                        onClick={() => applyMode(m.id)}
                        className={`min-w-0 rounded-lg border p-2.5 text-left transition-colors ${active ? 'bg-white/[0.06]' : 'border-line/60 hover:border-line'} disabled:opacity-60`}
                        style={active ? { borderColor: m.tone + '99', boxShadow: `inset 0 0 0 1px ${m.tone}30` } : undefined}>
                        <div className="flex items-center gap-2">
                          <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: m.tone }} aria-hidden="true" />
                          <span className="min-w-0 truncate text-[12.5px] font-medium text-slate-100">{m.label}</span>
                          {active && <Check size={13} className="ml-auto shrink-0" style={{ color: m.tone }} aria-hidden="true" />}
                        </div>
                        <div className="mt-1 text-[11px] leading-snug text-slate-400">{m.description}</div>
                      </button>
                    );
                  })}
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-[11px] text-slate-400">
                  <span>Auto AI review: <b className="text-slate-200">{settings.auto_review ? 'on' : 'off'}</b></span>
                  <span>Action approval: <b className="text-slate-200">{settings.auto_approve_enabled ? 'autonomous' : 'human required'}</b></span>
                  {settings.auto_approve_enabled ? (
                    <span>Auto-execute: <b className="text-slate-200">{(settings.auto_approve_actions ?? []).join(', ') || 'none'}</b> · min severity <b className="text-slate-200">{settings.auto_approve_min_severity}</b></span>
                  ) : (
                    <span>AI proposes validated actions; an operator approves or rejects each one.</span>
                  )}
                </div>
                {settings.high_alert && (
                  <div className="flex items-start gap-2 rounded-md border border-red-400/50 bg-red-500/10 px-2.5 py-2 text-[11.5px] leading-snug text-red-100" role="alert">
                    <Zap size={14} className="mt-0.5 shrink-0 text-red-300" aria-hidden="true" />
                    <span><b>High-alert:</b> the AI will take actions without approval — high/critical/low validated proposals ({(settings.auto_approve_actions ?? []).join(', ')}) auto-execute as signed RESPONSE_ACTION jobs. Every action stays auditable and reversible from the Response desk; private and control-plane IPs are never auto-blocked.</span>
                  </div>
                )}
                {settings.mode === 'custom' && (
                  <div className="grid gap-2 rounded-md border border-violet-400/30 bg-violet-400/[0.04] p-2.5 sm:grid-cols-2 xl:grid-cols-4">
                    <label className="grid gap-1 text-[11px] text-slate-400">Auto AI review
                      <select className="input min-w-0" value={settings.auto_review ? '1' : '0'}
                        onChange={(e) => setSettings({ ...settings, auto_review: e.target.value === '1' })} aria-label="Custom auto AI review">
                        <option value="1">Enabled — review new incidents automatically</option>
                        <option value="0">Disabled — manual review only</option>
                      </select>
                    </label>
                    <label className="grid gap-1 text-[11px] text-slate-400">AI action policy
                      <select className="input min-w-0" value={settings.auto_response}
                        onChange={(e) => setSettings({ ...settings, auto_response: e.target.value })} aria-label="Custom AI action policy">
                        <option value="propose">Propose actions for operator approval</option>
                        <option value="auto_block">Auto-execute selected actions without approval</option>
                      </select>
                    </label>
                    <label className="grid gap-1 text-[11px] text-slate-400">Minimum severity for auto-execute
                      <select className="input min-w-0" value={settings.custom_min_severity || 'high'}
                        disabled={settings.auto_response !== 'auto_block'}
                        onChange={(e) => setSettings({ ...settings, custom_min_severity: e.target.value })} aria-label="Custom minimum auto-execute severity">
                        <option value="low">Low and above</option>
                        <option value="medium">Medium and above</option>
                        <option value="high">High and above</option>
                        <option value="critical">Critical only</option>
                      </select>
                    </label>
                    <div className="grid gap-1 text-[11px] text-slate-400">Allowed auto-execute actions
                      <div className="flex flex-wrap gap-1.5">
                        {Object.entries(CUSTOM_ACTION_LABELS).map(([id, label]) => {
                          const checked = (settings.custom_actions ?? []).includes(id);
                          const disabled = settings.auto_response !== 'auto_block';
                          return (
                            <label key={id} className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[10.5px] ${checked ? 'border-accent/50 bg-accent/10 text-slate-100' : 'border-line/60 text-slate-400'} ${disabled ? 'opacity-50' : 'cursor-pointer'}`}>
                              <input type="checkbox" className="h-3 w-3" checked={checked} disabled={disabled}
                                onChange={() => toggleCustomAction(id)} aria-label={`Allow auto-execute ${label}`} />
                              {label}
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  </div>
                )}
                <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                  <label className="grid gap-1 text-[11px] text-slate-500">Event collection interval (seconds, 0 = manual)
                    <input className="input min-w-0" type="number" min={0} max={3600} value={settings.collect_interval_seconds} onChange={(e) => setSettings({ ...settings, collect_interval_seconds: Number(e.target.value) })} aria-label="Event collection interval" />
                  </label>
                  <label className="grid gap-1 text-[11px] text-slate-500">Scheduled YARA scan interval (seconds, 0 = off)
                    <input className="input min-w-0" type="number" min={0} max={604800} value={settings.yara_scan_interval_seconds ?? 43200} onChange={(e) => setSettings({ ...settings, yara_scan_interval_seconds: Number(e.target.value) })} aria-label="YARA scan interval" />
                  </label>
                  <label className="grid gap-1 text-[11px] text-slate-500">Event retention (days)
                    <input className="input min-w-0" type="number" min={1} max={365} value={settings.retention_days} onChange={(e) => setSettings({ ...settings, retention_days: Number(e.target.value) })} aria-label="Event retention days" />
                  </label>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button className="btn" onClick={saveSettings} disabled={busy === 'settings'}><Save size={13} aria-hidden="true" /> {busy === 'settings' ? 'Saving…' : 'Save settings'}</button>
                  <span className="min-w-0 flex-1 basis-[260px] text-[11px] leading-snug text-slate-500">
                    Mode changes are audited. High-alert and custom auto-execute actions are signed, audited and reversible from the Response desk; isolation is reversible with restore_host.
                  </span>
                </div>
            </div>
          )}
        </div>
      )}

      {/* ------------------------------------------------------------- FIREWALL */}
      {tab === 'firewall' && (
        <div className="grid min-w-0 gap-2">
          {!firewall?.hosts?.length ? <Empty msg="No AVDS agents available for host firewall control." /> : (
            <div className="card !p-0 overflow-hidden">
              {/* Palo Alto NGFW-style device header */}
              <div className="flex flex-wrap items-center gap-2 border-b border-line/70 bg-black/25 px-3 py-2.5">
                <div className="flex min-w-0 items-center gap-2.5">
                  <span className="grid h-8 w-8 shrink-0 place-items-center rounded-md border border-orange-400/30 bg-orange-400/10 text-orange-300" aria-hidden="true">
                    <Flame size={16} />
                  </span>
                  <div className="min-w-0">
                    <div className="text-[9.5px] uppercase tracking-[0.14em] text-slate-500">Device › Host Firewall</div>
                    <div className="truncate text-[13.5px] font-semibold text-slate-100">Security Policy</div>
                  </div>
                </div>
                <div className="ml-auto flex flex-wrap items-center gap-2">
                  <label className="flex items-center gap-1.5 text-[9.5px] uppercase tracking-[0.1em] text-slate-500">
                    Managed Host
                    <select
                      className="input !min-h-[30px] !w-auto max-w-[260px] !rounded-md !py-1 font-mono text-[11.5px]"
                      value={fwAgent}
                      onChange={(e) => { setFwAgent(e.target.value); setFwChecked([]); setFwAddOpen(false); setFwFilter(''); }}
                      aria-label="Managed host"
                    >
                      {(firewall?.hosts ?? []).map((h: any) => (
                        <option key={h.agent_id} value={h.agent_id}>{h.hostname || h.agent_name} · {h.online ? 'online' : 'offline'}</option>
                      ))}
                    </select>
                  </label>
                  {selectedHost && (
                    <span className={`inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[10.5px] font-medium ${selectedHost.online ? 'border-emerald-400/30 bg-emerald-400/10 text-emerald-200' : 'border-slate-500/40 bg-slate-500/10 text-slate-400'}`}>
                      <Wifi size={11} aria-hidden="true" /> {selectedHost.online ? 'Connected' : 'Offline'}
                    </span>
                  )}
                </div>
              </div>

              {selectedHost && (
                <div className="flex flex-wrap items-center gap-2 border-b border-line/50 bg-white/[0.02] px-3 py-1.5 text-[10.5px] text-slate-400">
                  <span className="text-slate-500">Host:</span>
                  <span className="font-mono text-slate-200">{hostLabel(selectedHost)}</span>
                  {selectedHost.asset_name && <span>· asset {selectedHost.asset_name}</span>}
                  <span>· engine <span className="font-mono">{selectedHost.snapshot?.engine || 'not synced'}</span></span>
                  <span>· {selectedHost.snapshot?.rule_count ?? 0} observed rules</span>
                  <span>· snapshot {selectedHost.snapshot?.collected_at ? ago(selectedHost.snapshot.collected_at) : 'never'}</span>
                  <span className={`ml-auto inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] ${selectedHost.firewall_module_enabled ? 'border-emerald-400/25 text-emerald-200' : 'border-red-400/30 text-red-300'}`}>
                    aidr.firewall {selectedHost.firewall_module_enabled ? 'enabled' : 'disabled'}
                  </span>
                  <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] ${selectedHost.response_module_enabled ? 'border-emerald-400/25 text-emerald-200' : 'border-amber-400/30 text-amber-200'}`}>
                    aidr.response {selectedHost.response_module_enabled ? 'enabled' : 'disabled'}
                  </span>
                </div>
              )}

              {/* Policy tabs */}
              <div className="flex flex-wrap items-center gap-0 border-b border-line/70 px-3" role="tablist" aria-label="Firewall views">
                {([
                  { id: 'policy', label: `Security Policy (${selectedHost ? (selectedHost.managed_rules?.length ?? 0) + (selectedHost.pending_actions?.length ?? 0) : 0})` },
                  { id: 'observed', label: `Observed Rules (${selectedHost?.snapshot?.rule_count ?? 0})` },
                  { id: 'defaults', label: 'Default Policy' },
                ] as { id: 'policy' | 'observed' | 'defaults'; label: string }[]).map((p) => (
                  <button key={p.id} type="button" role="tab" aria-selected={fwPane === p.id}
                    onClick={() => { setFwPane(p.id); setFwFilter(''); setFwChecked([]); }}
                    className={`-mb-px border-b-2 px-3 py-2 text-[11.5px] transition-colors ${fwPane === p.id ? 'border-accent-soft font-semibold text-white' : 'border-transparent text-slate-400 hover:text-slate-200'}`}>
                    {p.label}
                  </button>
                ))}
              </div>

              {selectedHost && !selectedHost.response_module_enabled && (
                <div className="flex items-start gap-2 border-b border-amber-400/20 bg-amber-400/[0.05] px-3 py-1.5 text-[11px] text-amber-200">
                  <ShieldAlert size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
                  <span className="min-w-0 break-words">The <span className="font-mono">aidr.response</span> module is disabled for this host. Enable it in AVDS Agents before approving policy changes.</span>
                </div>
              )}

              {/* Toolbar */}
              <div className="flex flex-wrap items-center gap-1.5 border-b border-line/50 bg-white/[0.02] px-3 py-2">
                <button type="button" className="btn !min-h-[30px] !rounded-md !px-2.5 !py-1 text-[11.5px]" onClick={() => setFwAddOpen((v) => !v)} disabled={!selectedHost || fwPane !== 'policy'}>
                  <Plus size={12} aria-hidden="true" /> Add Rule
                </button>
                {fwPane === 'policy' && (
                  <button type="button" className="btn-sec !min-h-[30px] !rounded-md !px-2.5 !py-1 text-[11.5px]" disabled={!fwChecked.length || !!busy || !selectedHost}
                    onClick={() => selectedHost && removeSelectedFirewallRules(selectedHost)}>
                    <Trash2 size={12} aria-hidden="true" /> Delete Selected{fwChecked.length ? ` (${fwChecked.length})` : ''}
                  </button>
                )}
                <div className="relative min-w-0 flex-1 basis-[170px] sm:max-w-[340px]">
                  <Search size={12} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" aria-hidden="true" />
                  <input
                    className="input !min-h-[30px] w-full !rounded-md !py-1 pl-7 text-[11.5px]"
                    placeholder={fwPane === 'policy' ? 'Search security policy…' : fwPane === 'observed' ? 'Search observed rules…' : 'Search default policy…'}
                    value={fwFilter}
                    onChange={(e) => { setFwFilter(e.target.value); setFwVisible(80); }}
                    aria-label="Filter firewall table"
                  />
                </div>
                <span className="ml-auto flex items-center gap-1.5">
                  {selectedHost?.snapshot?.error && <span className="text-[10.5px] text-red-300">Snapshot error: {selectedHost.snapshot.error}</span>}
                  <button type="button" className="btn-sec !min-h-[30px] !rounded-md !px-2.5 !py-1 text-[11.5px]"
                    onClick={() => selectedHost && refreshFirewall(selectedHost.agent_id)}
                    disabled={!selectedHost || busy === `fwref-${selectedHost.agent_id}` || !selectedHost.firewall_module_enabled}>
                    <RefreshCw size={12} aria-hidden="true" className={busy === `fwref-${selectedHost?.agent_id}` ? 'animate-spin' : ''} /> Refresh
                  </button>
                </span>
              </div>

              {selectedHost && fwAddOpen && fwPane === 'policy' && (
                <div className="border-b border-orange-400/25 bg-orange-400/[0.025] px-3 py-2.5">
                  <div className="mb-2 flex items-center gap-2">
                    <Plus size={13} className="text-orange-300" aria-hidden="true" />
                    <span className="text-[11.5px] font-semibold uppercase tracking-[0.08em] text-slate-200">Security Policy Rule</span>
                    <span className="text-[10.5px] text-slate-500">Applied as a managed {fwForm.direction === 'inbound' ? 'ingress' : 'egress'} {fwForm.action} rule on {hostLabel(selectedHost)}</span>
                  </div>
                  <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                    <label className="grid gap-1 text-[10px] uppercase tracking-wide text-slate-500">Rule Name
                      <input className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" placeholder="e.g. block-ssh-badnet" value={fwForm.name} onChange={(e) => setFwForm({ ...fwForm, name: e.target.value })} aria-label="Firewall rule name" />
                    </label>
                    <label className="grid gap-1 text-[10px] uppercase tracking-wide text-slate-500">Action
                      <select className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" value={fwForm.action} onChange={(e) => setFwForm({ ...fwForm, action: e.target.value })} aria-label="Firewall rule action">
                        <option value="block">Block</option>
                        <option value="allow">Allow</option>
                      </select>
                    </label>
                    <label className="grid gap-1 text-[10px] uppercase tracking-wide text-slate-500">Zone / Direction
                      <select className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" value={fwForm.direction} onChange={(e) => setFwForm({ ...fwForm, direction: e.target.value })} aria-label="Firewall rule direction">
                        <option value="inbound">Inbound (ingress)</option>
                        <option value="outbound">Outbound (egress)</option>
                      </select>
                    </label>
                    <label className="grid gap-1 text-[10px] uppercase tracking-wide text-slate-500">Application / Protocol
                      <select className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" value={fwForm.protocol} onChange={(e) => setFwForm({ ...fwForm, protocol: e.target.value, port: e.target.value === 'tcp' || e.target.value === 'udp' ? fwForm.port : '' })} aria-label="Firewall rule protocol">
                        <option value="any">Any</option>
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                        <option value="icmp">ICMP</option>
                      </select>
                    </label>
                    <label className="grid gap-1 text-[10px] uppercase tracking-wide text-slate-500">Destination Port
                      <input className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" placeholder="any · e.g. 22 or 8000:8100" value={fwForm.port} disabled={fwForm.protocol !== 'tcp' && fwForm.protocol !== 'udp'} onChange={(e) => setFwForm({ ...fwForm, port: e.target.value })} aria-label="Firewall rule port" />
                    </label>
                    <label className="grid gap-1 text-[10px] uppercase tracking-wide text-slate-500">Source / Destination Address
                      <input className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" placeholder="any or 203.0.113.0/24" value={fwForm.remote} onChange={(e) => setFwForm({ ...fwForm, remote: e.target.value })} aria-label="Firewall rule remote CIDR" />
                    </label>
                    <label className="grid gap-1 text-[10px] uppercase tracking-wide text-slate-500 sm:col-span-2">Description
                      <input className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" placeholder="Why this rule is needed" value={fwForm.reason} onChange={(e) => setFwForm({ ...fwForm, reason: e.target.value })} aria-label="Firewall rule reason" />
                    </label>
                  </div>
                  <div className="mt-2.5 flex flex-wrap items-center justify-end gap-1.5">
                    <span className="mr-auto text-[10.5px] text-slate-500">New rules enter as <span className="text-amber-200">Pending Approval</span>; approve them in the Security Policy table to apply on the host.</span>
                    <button type="button" className="btn-sec !min-h-[30px] !px-3 !py-1 text-[11.5px]" onClick={() => setFwAddOpen(false)}>Cancel</button>
                    <button type="button" className="btn !min-h-[30px] !px-3 !py-1 text-[11.5px]" disabled={fwForm.name.trim().length < 2 || busy === 'fwadd'}
                      onClick={async () => { const row = await addFirewallRule(); if (row) setFwAddOpen(false); }}>
                      <Check size={12} aria-hidden="true" /> {busy === 'fwadd' ? 'Submitting…' : 'OK'}
                    </button>
                  </div>
                </div>
              )}

              {selectedHost && fwPane === 'policy' && (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[720px] border-collapse text-[11.5px]">
                    <thead>
                      <tr className="border-b border-line/70 bg-white/[0.03] text-left text-[9.5px] uppercase tracking-[0.09em] text-slate-500">
                        <th className="w-8 px-2.5 py-2">
                          <input type="checkbox" aria-label="Select all managed rules"
                            checked={!!(selectedHost.managed_rules ?? []).length && (selectedHost.managed_rules ?? []).every((r: any) => fwChecked.includes(r.name))}
                            onChange={(e) => setFwChecked(e.target.checked ? (selectedHost.managed_rules ?? []).map((r: any) => r.name) : [])} />
                        </th>
                        <th className="w-10 px-2 py-2">#</th>
                        <th className="px-2.5 py-2">Name</th>
                        <th className="px-2.5 py-2">Zone / Direction</th>
                        <th className="px-2.5 py-2">Source / Destination</th>
                        <th className="px-2.5 py-2">Service</th>
                        <th className="px-2.5 py-2">Action</th>
                        <th className="px-2.5 py-2">Status</th>
                        <th className="px-2.5 py-2">Last Hit / Applied</th>
                        <th className="px-2.5 py-2 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {policyRows.length === 0 && (
                        <tr>
                          <td colSpan={10} className="px-3 py-6 text-center text-[12px] text-slate-500">
                            No security policy rules. Click <span className="text-slate-300">Add Rule</span> to control ingress or egress traffic on this host.
                          </td>
                        </tr>
                      )}
                      {policyRows.map((r: any, idx: number) => {
                        const actionLabel = r.action === 'allow' ? 'Allow' : r.action === 'block' ? 'Block' : 'Remove';
                        const actionColor = r.action === 'allow' ? '#22c55e' : r.action === 'block' ? '#f43f5e' : '#f59e0b';
                        const statusTone = r.status === 'applied' || r.status === 'succeeded' ? '#22c55e'
                          : r.status === 'pending_approval' ? '#f59e0b'
                            : r.status === 'queued' ? '#60a5fa'
                              : r.status === 'failed' || r.status === 'rejected' ? '#ef4444' : '#94a3b8';
                        const statusLabel = r.status === 'applied' ? 'Applied' : r.status === 'pending_approval' ? 'Pending Approval' : r.status.charAt(0).toUpperCase() + r.status.slice(1);
                        return (
                          <tr key={r.key} className={`border-b border-line/30 align-top transition-colors hover:bg-white/[0.035] ${r.status === 'pending_approval' ? 'bg-amber-400/[0.03]' : ''}`}>
                            <td className="px-2.5 py-2">
                              {r.kind === 'managed'
                                ? <input type="checkbox" aria-label={`Select ${r.name}`} checked={fwChecked.includes(r.name)}
                                    onChange={(e) => setFwChecked(e.target.checked ? [...fwChecked, r.name] : fwChecked.filter((x) => x !== r.name))} />
                                : <Lock size={11} className="mt-0.5 text-slate-600" aria-hidden="true" />}
                            </td>
                            <td className="px-2 py-2 font-mono text-[10.5px] text-slate-500">{idx + 1}</td>
                            <td className="max-w-[240px] px-2.5 py-2">
                              <div className="break-all font-medium text-slate-100">{r.name}</div>
                              {r.reason && <div className="mt-0.5 break-words text-[10.5px] text-slate-500">{r.reason}</div>}
                              {r.kind === 'pending' && <div className="mt-0.5 font-mono text-[10px] text-amber-200/80">action #{r.actionId} · {r.actionType}</div>}
                            </td>
                            <td className="px-2.5 py-2">
                              <span className="inline-flex items-center gap-1 rounded border border-line/60 bg-white/[0.03] px-1.5 py-0.5 text-[10.5px] text-slate-300">
                                {r.direction === 'outbound' ? 'egress' : r.direction === 'inbound' ? 'ingress' : r.direction}
                              </span>
                            </td>
                            <td className="px-2.5 py-2 font-mono text-[11px] text-slate-300">{r.remote}</td>
                            <td className="px-2.5 py-2 font-mono text-[11px] text-slate-300">{r.protocol}{r.port ? `/${r.port}` : ''}</td>
                            <td className="px-2.5 py-2">
                              <span className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10.5px] font-semibold" style={{ color: actionColor, borderColor: actionColor + '55', background: actionColor + '14' }}>
                                {r.action === 'allow' ? <Check size={11} aria-hidden="true" /> : r.action === 'block' ? <Ban size={11} aria-hidden="true" /> : <Trash2 size={11} aria-hidden="true" />}
                                {actionLabel}
                              </span>
                            </td>
                            <td className="px-2.5 py-2">
                              <span className="inline-flex items-center gap-1.5 text-[11px]" style={{ color: statusTone }}>
                                <span className="h-1.5 w-1.5 rounded-full" style={{ background: statusTone }} aria-hidden="true" />
                                {statusLabel}
                              </span>
                              <div className="mt-0.5 text-[10px] text-slate-500">{r.mode === 'auto' ? 'auto' : r.mode === 'ai' ? 'AI proposed' : r.mode === 'managed' ? 'managed' : r.mode}</div>
                              {r.error && <div className="mt-0.5 max-w-[140px] break-words text-[10px] text-red-300">{r.error}</div>}
                            </td>
                            <td className="whitespace-nowrap px-2.5 py-2 text-[10.5px] text-slate-500">
                              {r.completed_at ? ago(r.completed_at) : ago(r.created_at)}
                            </td>
                            <td className="px-2.5 py-2 text-right">
                              <span className="inline-flex flex-wrap items-center justify-end gap-1">
                                {r.kind === 'pending' && r.status === 'pending_approval' && (
                                  <>
                                    <button type="button" className="btn !min-h-[26px] !rounded-md !px-2 !py-0.5 text-[10.5px]" disabled={!!busy} onClick={() => actionOp(r.actionId, 'approve')} title="Approve and apply on host"><Check size={11} aria-hidden="true" /> Approve</button>
                                    <button type="button" className="btn-sec !min-h-[26px] !rounded-md !px-2 !py-0.5 text-[10.5px]" disabled={!!busy} onClick={() => actionOp(r.actionId, 'reject')} title="Reject"><X size={11} aria-hidden="true" /></button>
                                  </>
                                )}
                                {r.kind === 'managed' && (
                                  <button type="button" className="btn-sec !min-h-[26px] !rounded-md !px-2 !py-0.5 text-[10.5px] !text-red-300" disabled={!!busy} onClick={() => removeFirewallRule(selectedHost, r.name)} title="Create removal action">
                                    <Trash2 size={11} aria-hidden="true" /> Remove
                                  </button>
                                )}
                                {r.kind === 'pending' && r.status !== 'pending_approval' && <span className="text-[10px] text-slate-500">action #{r.actionId}</span>}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              {selectedHost && fwPane === 'observed' && (
                <div className="overflow-x-auto">
                  {!selectedHost.snapshot ? (
                    <div className="px-3 py-6 text-center text-[12px] text-slate-500">No host firewall snapshot yet. Click <span className="text-slate-300">Refresh</span> to pull the host ruleset.</div>
                  ) : !selectedHost.snapshot.supported ? (
                    <div className="px-3 py-6 text-center text-[12px] text-slate-500">Host firewall listing is not supported: {selectedHost.snapshot.error || 'unavailable'}</div>
                  ) : observedRows.length === 0 ? (
                    <div className="px-3 py-6 text-center text-[12px] text-slate-500">No observed firewall rules match.</div>
                  ) : (
                    <>
                      <table className="w-full min-w-[720px] border-collapse text-[11.5px]">
                        <thead>
                          <tr className="border-b border-line/70 bg-white/[0.03] text-left text-[9.5px] uppercase tracking-[0.09em] text-slate-500">
                            <th className="w-10 px-2.5 py-2">#</th>
                            <th className="px-2.5 py-2">Name / Chain</th>
                            <th className="px-2.5 py-2">Zone / Direction</th>
                            <th className="px-2.5 py-2">Source / Destination</th>
                            <th className="px-2.5 py-2">Service</th>
                            <th className="px-2.5 py-2">Action</th>
                            <th className="px-2.5 py-2">Type</th>
                            <th className="px-2.5 py-2">Rule Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {observedRows.slice(0, fwVisible).map((r: any) => {
                            const actionColor = r.action === 'allow' ? '#22c55e' : r.action === 'block' ? '#f43f5e' : '#94a3b8';
                            return (
                              <tr key={r.idx} className="border-b border-line/30 align-top hover:bg-white/[0.035]">
                                <td className="px-2.5 py-2 font-mono text-[10.5px] text-slate-500">{r.idx + 1}</td>
                                <td className="max-w-[200px] px-2.5 py-2">
                                  <div className="break-all font-mono text-[11px] text-slate-200">{r.name}</div>
                                  {r.chain && r.chain !== r.name && <div className="text-[10px] text-slate-500">chain {r.chain}</div>}
                                </td>
                                <td className="px-2.5 py-2">
                                  <span className="inline-flex items-center rounded border border-line/60 bg-white/[0.03] px-1.5 py-0.5 text-[10.5px] text-slate-300">{r.direction}</span>
                                </td>
                                <td className="px-2.5 py-2 font-mono text-[11px] text-slate-300">{r.remote}</td>
                                <td className="px-2.5 py-2 font-mono text-[11px] text-slate-300">{r.protocol}{r.port ? `:${r.port}` : ''}</td>
                                <td className="px-2.5 py-2">
                                  <span className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10.5px] font-semibold" style={{ color: actionColor, borderColor: actionColor + '55', background: actionColor + '14' }}>
                                    {r.action === 'allow' ? <Check size={11} aria-hidden="true" /> : r.action === 'block' ? <Ban size={11} aria-hidden="true" /> : null}
                                    {r.action === 'allow' ? 'Allow' : r.action === 'block' ? 'Block' : r.action}
                                  </span>
                                </td>
                                <td className="px-2.5 py-2">
                                  {r.managed
                                    ? <span className="rounded border border-accent/40 bg-accent/10 px-1.5 py-0.5 text-[10px] font-medium text-accent-soft">AiDR Managed</span>
                                    : <span className="rounded border border-line/60 bg-white/[0.03] px-1.5 py-0.5 text-[10px] text-slate-400">Host Rule</span>}
                                  {r.family && <div className="mt-0.5 text-[10px] text-slate-500">{r.family}</div>}
                                </td>
                                <td className="max-w-[300px] px-2.5 py-2">
                                  <span className="block truncate font-mono text-[10.5px] text-slate-400" title={r.raw}>{r.raw || '—'}</span>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                      {observedRows.length > fwVisible && (
                        <div className="flex justify-center border-t border-line/40 px-3 py-2">
                          <button type="button" className="btn-sec !min-h-[30px] !px-3 !py-1 text-[11px]" onClick={() => setFwVisible((n) => n + 120)}>Show more ({observedRows.length - fwVisible} remaining)</button>
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {selectedHost && fwPane === 'defaults' && (
                <div className="overflow-x-auto">
                  {Object.keys(selectedHost.snapshot?.policy ?? {}).length === 0 ? (
                    <div className="px-3 py-6 text-center text-[12px] text-slate-500">No default policy snapshot yet. Click <span className="text-slate-300">Refresh</span> to pull host default policies.</div>
                  ) : (
                    <table className="w-full min-w-[680px] border-collapse text-[11.5px]">
                      <thead>
                        <tr className="border-b border-line/70 bg-white/[0.03] text-left text-[9.5px] uppercase tracking-[0.09em] text-slate-500">
                          <th className="px-2.5 py-2">Policy / Profile</th>
                          <th className="px-2.5 py-2">Enabled</th>
                          <th className="px-2.5 py-2">Default Inbound</th>
                          <th className="px-2.5 py-2">Default Outbound</th>
                          <th className="px-2.5 py-2">Notes</th>
                        </tr>
                      </thead>
                      <tbody>
                        {Object.entries(selectedHost.snapshot.policy).map(([k, v]: any) => {
                          const isObj = v && typeof v === 'object';
                          const inbound = isObj ? String(v.inbound ?? '—') : String(k).toLowerCase().includes('output') ? '—' : String(v ?? '—');
                          const outbound = isObj ? String(v.outbound ?? '—') : String(k).toLowerCase().includes('output') ? String(v ?? '—') : '—';
                          const enabled = isObj ? (v.enabled ? 'Yes' : 'No') : 'Active chain';
                          const policyTone = (val: string) => /accept|allow/i.test(val) ? '#22c55e' : /drop|block|deny/i.test(val) ? '#f43f5e' : '#94a3b8';
                          return (
                            <tr key={k} className="border-b border-line/30 hover:bg-white/[0.035]">
                              <td className="px-2.5 py-2 font-mono text-[11.5px] text-slate-100">{k}</td>
                              <td className="px-2.5 py-2 text-slate-300">{enabled}</td>
                              <td className="px-2.5 py-2"><span className="rounded border px-2 py-0.5 text-[10.5px] font-semibold" style={{ color: policyTone(inbound), borderColor: policyTone(inbound) + '55', background: policyTone(inbound) + '14' }}>{inbound}</span></td>
                              <td className="px-2.5 py-2"><span className="rounded border px-2 py-0.5 text-[10.5px] font-semibold" style={{ color: policyTone(outbound), borderColor: policyTone(outbound) + '55', background: policyTone(outbound) + '14' }}>{outbound}</span></td>
                              <td className="px-2.5 py-2 text-[10.5px] text-slate-500">{isObj ? 'Host firewall profile default action' : 'Host firewall chain default policy'}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 border-t border-line/50 bg-black/15 px-3 py-2 text-[10.5px] text-slate-500">
                <Lock size={11} aria-hidden="true" />
                <span>Policy changes require operator approval before execution on the host. Control-plane traffic to the CivicShield server is always allowed during isolation.</span>
                <span className="ml-auto">Observed rules are read from the host firewall; AiDR managed rules are applied as a dedicated chain/prefix.</span>
              </div>
            </div>
          )}
        </div>
      )}
      {yaraEditor && createPortal(
        <div className="fixed inset-0 z-[90] flex items-stretch justify-center bg-black/80 p-0 backdrop-blur-sm sm:items-center sm:p-4"
          role="dialog" aria-modal="true" aria-labelledby="yara-editor-title"
          onMouseDown={(e) => { if (e.target === e.currentTarget) closeYaraEditor(); }}>
          <div className="flex h-[100dvh] w-full min-w-0 flex-col overflow-hidden border border-line/70 bg-surface shadow-2xl sm:h-[min(94vh,940px)] sm:max-w-[1440px] sm:rounded-xl">
            <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line/70 bg-raised/70 px-4 py-3">
              <ScanSearch size={16} className="text-accent-soft" aria-hidden="true" />
              <h3 id="yara-editor-title" className="min-w-0 break-all text-[14px] font-semibold text-slate-100">{yaraEditor.id ? `Edit ${yaraEditor.name}` : 'New YARA rule'}</h3>
              {yaraEditor.builtin && <span className="badge border border-line/60 text-[10.5px] text-slate-400">builtin — name locked</span>}
              <span className="hidden text-[11px] text-slate-500 sm:inline">Full-screen rule editor · Esc to close</span>
              <button type="button" className="btn-sec ml-auto !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={closeYaraEditor}>
                <X size={14} aria-hidden="true" /> Close
              </button>
            </div>
            <div className="grid min-h-0 flex-1 gap-4 overflow-y-auto p-4 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.25fr)]">
              <div className="grid min-w-0 content-start gap-3">
                <div className="grid gap-2 sm:grid-cols-2">
                  <label className="grid gap-1 text-[11px] text-slate-500">Rule name
                    <input className="input min-w-0" value={yaraEditor.name} onChange={(e) => setYaraEditor({ ...yaraEditor, name: e.target.value })} disabled={!!yaraEditor.builtin} aria-label="YARA rule name" />
                  </label>
                  <label className="grid gap-1 text-[11px] text-slate-500">Severity
                    <select className="input min-w-0" value={yaraEditor.severity} onChange={(e) => setYaraEditor({ ...yaraEditor, severity: e.target.value })} aria-label="YARA rule severity">
                      {['critical', 'high', 'medium', 'low'].map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                  </label>
                  <label className="grid gap-1 text-[11px] text-slate-500 sm:col-span-2">Description
                    <input className="input min-w-0" value={yaraEditor.description} onChange={(e) => setYaraEditor({ ...yaraEditor, description: e.target.value })} aria-label="YARA rule description" />
                  </label>
                  <label className="grid gap-1 text-[11px] text-slate-500 sm:col-span-2">Tags (comma-separated)
                    <input className="input min-w-0" value={yaraEditor.tags} onChange={(e) => setYaraEditor({ ...yaraEditor, tags: e.target.value })} aria-label="YARA rule tags" />
                  </label>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <label className="inline-flex items-center gap-1.5 text-[12px] text-slate-300">
                    <input type="checkbox" checked={!!yaraEditor.enabled} onChange={(e) => setYaraEditor({ ...yaraEditor, enabled: e.target.checked })} /> Enabled
                  </label>
                  <button className="btn-sec" onClick={validateYara} disabled={busy === 'yvalidate'}>Validate syntax</button>
                  <button className="btn ml-auto" onClick={saveYara} disabled={busy === 'ysave' || !yaraEditor.name.trim() || !yaraEditor.source.trim()}><Save size={13} aria-hidden="true" /> Save rule</button>
                </div>
                <div className="rounded-md border border-line/60 bg-white/[0.02] p-2.5 text-[11px] leading-snug text-slate-500">
                  {yaraEditor.id
                    ? 'Changes apply when you save. Built-in rule names are locked; description, severity, tags, source and enabled state can be edited.'
                    : 'New rules become available to agent scans immediately when enabled. Validate syntax before saving.'}
                </div>
              </div>
              <div className="grid min-w-0 content-start gap-3">
                <label className="grid gap-1 text-[11px] text-slate-500">Rule source
                  <textarea className="input min-h-[320px] w-full min-w-0 font-mono text-[12px] leading-relaxed" spellCheck={false}
                    value={yaraEditor.source} onChange={(e) => setYaraEditor({ ...yaraEditor, source: e.target.value })} aria-label="YARA rule source" />
                </label>
                <div className="grid gap-2 border-t border-line/60 pt-3">
                  <label className="grid gap-1 text-[11px] text-slate-500">Test sample content (never stored)
                    <textarea className="input min-h-[90px] w-full min-w-0 font-mono text-[11.5px]" value={yaraSample} onChange={(e) => setYaraSample(e.target.value)} placeholder="Paste sample text to test the rule before saving" aria-label="YARA test sample" />
                  </label>
                  <button className="btn-sec justify-self-start" onClick={testYara} disabled={busy === 'ytest' || !yaraEditor.source.trim()}><ScanSearch size={13} aria-hidden="true" /> Test against sample</button>
                  {yaraTest && (
                    <div className={`rounded-md border p-2 text-[12px] ${yaraTest.ok ? 'border-accent/30 bg-accent/[0.05]' : 'border-red-400/30 bg-red-400/[0.06]'}`}>
                      {yaraTest.mode === 'validate' ? (
                        yaraTest.ok ? <span>Valid rule(s): <span className="font-mono">{yaraTest.rules?.join(', ')}</span></span>
                          : <span className="text-red-200">Invalid: {(yaraTest.errors ?? []).join('; ')}</span>
                      ) : (
                        <>
                          <div>Matches: {yaraTest.matches?.length ?? 0}{yaraTest.errors?.length ? ` · errors: ${yaraTest.errors.join('; ')}` : ''}</div>
                          {(yaraTest.matches ?? []).map((m: any, i: number) => (
                            <div key={i} className="mt-1 font-mono text-[11px] text-slate-300">{m.rule}: {(m.matched_strings ?? []).map((s: any) => `${s.id}@${s.offset}`).join(', ')}</div>
                          ))}
                        </>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>,
        document.body
      )}
    </Page>
  );
}
