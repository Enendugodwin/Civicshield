import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Activity, AlertTriangle, Bot, Check, ChevronRight, Clock, Copy, Download, FileSearch, Flame,
  Loader2, Lock, Maximize2, MessageSquare, Minimize2, Pause, Pencil, Play, Plus, RefreshCw, RotateCcw, ScanSearch, Search, Send, Server,
  ShieldAlert, ShieldCheck, Siren, Sparkles, Square, Terminal, Trash2, Unlock, Upload, X,
} from 'lucide-react';
import { api } from '../api';
import { Badge, Err, Page, download } from '../components/ui';

const SUGGESTIONS = [
  'Give me an overview of my environment.',
  'What are the top EPSS vulnerabilities?',
  'Is threat intelligence up to date?',
  'Show recent security events.',
  'Show pending response actions.',
  'What firewall rules are on my hosts?',
  'Which assets require attention?',
  'What can I ask you to do?',
];

const PROMPT_CARDS = [
  { text: SUGGESTIONS[0], label: 'Estate overview', hint: 'Posture, exposure and open risk', icon: Activity },
  { text: SUGGESTIONS[1], label: 'Top EPSS risk', hint: 'Highest exploitation likelihood', icon: AlertTriangle },
  { text: SUGGESTIONS[2], label: 'Threat feed health', hint: 'OSV, NVD, KEV and EPSS freshness', icon: ShieldCheck },
  { text: SUGGESTIONS[3], label: 'AiDR events', hint: 'Recent host and console telemetry', icon: FileSearch },
  { text: SUGGESTIONS[4], label: 'Pending actions', hint: 'Response actions awaiting approval', icon: Siren },
  { text: SUGGESTIONS[5], label: 'Host firewall', hint: 'Observed and managed host rules', icon: Flame },
  { text: SUGGESTIONS[6], label: 'Assets needing attention', hint: 'Outdated OS, evidence gaps, risk', icon: Server },
  { text: SUGGESTIONS[7], label: 'What can you do?', hint: 'Read tools and approval-gated actions', icon: MessageSquare },
];

const SIDE_PROMPTS = [
  { text: 'Summarize the latest AiDR incidents and their status.', label: 'Summarize incidents' },
  { text: 'Which response actions are waiting for approval?', label: 'Approval queue' },
  { text: 'Check YARA rules and recent file scan results.', label: 'YARA status' },
  { text: 'Are there any exposed attack paths I should fix first?', label: 'Attack surface' },
];

const WAR_PROMPTS = [
  { text: 'What happened? Give me the incident timeline and key evidence.', label: 'What happened?', hint: 'Timeline and key evidence', icon: FileSearch },
  { text: 'What is the attacker doing and which hosts are affected?', label: 'Attacker activity', hint: 'Hosts, tactics and scope', icon: AlertTriangle },
  { text: 'What should we do first? Draft a containment plan.', label: 'Containment plan', hint: 'Prioritized next actions', icon: ShieldCheck },
  { text: 'Summarize this incident for handoff.', label: 'Handoff summary', hint: 'Decision-ready brief', icon: MessageSquare },
];

const WAR_SEV_TONE: Record<string, string> = {
  critical: '#f43f5e', high: '#fb923c', medium: '#facc15', low: '#38bdf8', info: '#94a3b8',
};

function relTime(ts?: number) {
  if (!ts) return '';
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - Number(ts)));
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
  if (seconds < 86400 * 14) return `${Math.round(seconds / 86400)}d ago`;
  return new Date(Number(ts) * 1000).toLocaleDateString();
}

function esc(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function inlineMd(s: string): string {
  return esc(s)
    .replace(/\*\*(.+?)\*\*/g, '<strong class="font-semibold">$1</strong>')
    .replace(/`([^`]+?)`/g, '<code class="rounded bg-black/30 px-1 font-mono text-[0.95em]">$1</code>');
}

/** Minimal safe markdown: escaped HTML, fenced code, headings, lists, paragraphs. */
function renderMd(text: string): string {
  const parts = String(text ?? '').split(/```/);
  return parts.map((part, i) => {
    if (i % 2 === 1) {
      const nl = part.indexOf('\n');
      const lang = nl >= 0 ? part.slice(0, nl).trim() : '';
      const code = (nl >= 0 ? part.slice(nl + 1) : part).replace(/\n$/, '');
      return `<div class="my-1.5 overflow-hidden rounded-md border border-line/70">` +
        (lang ? `<div class="bg-black/30 px-2 py-1 font-mono text-[10px] text-slate-500">${esc(lang)}</div>` : '') +
        `<pre class="max-w-full overflow-x-auto whitespace-pre-wrap break-words bg-black/30 p-2 font-mono text-[12px] leading-relaxed text-slate-200">${esc(code) || ' '}</pre></div>`;
    }
    return part.split('\n').map((line) => {
      const t = line.trimEnd();
      if (!t.trim()) return '';
      if (/^#{1,3}\s/.test(t)) {
        return `<div class="mb-1 mt-2 first:mt-0 text-[13px] font-semibold text-slate-100">${inlineMd(t.replace(/^#{1,3}\s/, ''))}</div>`;
      }
      if (/^(\d+[.)]|[-*])\s/.test(t)) {
        return `<div class="flex gap-2 break-words py-0.5"><span class="mt-[0.42rem] h-1.5 w-1.5 shrink-0 rounded-full bg-accent-soft" aria-hidden="true"></span><span class="min-w-0">${inlineMd(t.replace(/^(\d+[.)]|[-*])\s/, ''))}</span></div>`;
      }
      return `<p class="mb-1.5 last:mb-0 break-words">${inlineMd(t)}</p>`;
    }).join('');
  }).join('');
}

type Msg = { id: number; role: string; content: string; meta: any };
type Conv = { id: number; title: string; preview: string; updated_at: number; incident_id?: number };

export default function AIAssistant() {
  const [convs, setConvs] = useState<Conv[]>([]);
  const [cid, setCid] = useState<number | null>(null);
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [q, setQ] = useState('');
  const [editing, setEditing] = useState<number | null>(null);
  const [editTitle, setEditTitle] = useState('');
  const [sideOpen, setSideOpen] = useState(false);
  const [copied, setCopied] = useState<number | null>(null);
  const [gone, setGone] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  const [mode, setMode] = useState<'chat' | 'war'>(() => new URLSearchParams(window.location.search).get('mode') === 'war' ? 'war' : 'chat');
  const [warIncidents, setWarIncidents] = useState<any[]>([]);
  const [warIncidentId, setWarIncidentId] = useState<number | null>(() => {
    const v = Number(new URLSearchParams(window.location.search).get('incident'));
    return Number.isFinite(v) && v > 0 ? v : null;
  });
  const [warDetail, setWarDetail] = useState<any>(null);
  const [warLoading, setWarLoading] = useState(false);
  const [warLive, setWarLive] = useState(true);
  const [warUpdatedAt, setWarUpdatedAt] = useState<number | null>(null);
  const [warBusy, setWarBusy] = useState<string | null>(null);
  const [warNotice, setWarNotice] = useState('');
  const [warSettings, setWarSettings] = useState<any>(null);
  const [warNotes, setWarNotes] = useState('');
  const [warReadiness, setWarReadiness] = useState<any>(null);
  const [warHandoff, setWarHandoff] = useState<any>(null);
  const [warHandoffOpen, setWarHandoffOpen] = useState(false);
  const [warHandoffBusy, setWarHandoffBusy] = useState(false);
  const [warHandoffCopied, setWarHandoffCopied] = useState(false);
  const warClientRef = useRef<string>(`war-${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`);
  const warSeenIdsRef = useRef<Set<number>>(new Set());
  const [warPresence, setWarPresence] = useState<any[]>([]);
  const [warAlert, setWarAlert] = useState('');
  const [warAlertTone, setWarAlertTone] = useState<'info' | 'critical'>('info');
  const [warDevices, setWarDevices] = useState<any[]>([]);
  const [warDeviceId, setWarDeviceId] = useState<string>('');
  const [warTermInput, setWarTermInput] = useState('');
  const [warTermBusy, setWarTermBusy] = useState(false);
  const [warTermLines, setWarTermLines] = useState<{ id: string; command: string; status: 'running' | 'done' | 'error'; stdout?: string; stderr?: string; exitCode?: number; durationMs?: number; error?: string }[]>([]);
  const [warTermFull, setWarTermFull] = useState(false);
  const warTermEndRef = useRef<HTMLDivElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  const fileRef = useRef<HTMLInputElement | null>(null);
  const qOnce = useRef(false);

  const loadConvs = useCallback(async (select?: number) => {
    try {
      const list = await api.get('/api/ai/conversations');
      setConvs(list ?? []);
      if (select != null) setCid(select);
      else if (list?.length && select === undefined) { /* keep current */ }
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  }, []);

  const loadConv = useCallback(async (id: number) => {
    try {
      const d = await api.get(`/api/ai/conversations/${id}`);
      setCid(id);
      setMsgs(d.messages ?? []);
      setGone(!!d.expired);
      setErr('');
      setSideOpen(false);
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  }, []);

  useEffect(() => { loadConvs(); }, [loadConvs]);
  useEffect(() => { bottomRef.current?.scrollIntoView({ block: 'end' }); }, [msgs, busy]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
      } else if (e.key === 'Escape') {
        if (sideOpen) setSideOpen(false);
        else abortRef.current?.abort();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [sideOpen]);

  const newChat = async () => {
    try {
      const c = await api.post('/api/ai/conversations', { title: '' });
      setConvs((l) => [c, ...l]);
      setCid(c.id);
      setMsgs([]);
      setGone(false);
      setErr('');
      setSideOpen(false);
      inputRef.current?.focus();
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const removeConv = async (id: number) => {
    if (!window.confirm('Delete this conversation and its task history?')) return;
    try {
      await api.del(`/api/ai/conversations/${id}`);
      setConvs((l) => l.filter((c) => c.id !== id));
      if (cid === id) { setCid(null); setMsgs([]); }
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const saveTitle = async (id: number) => {
    const title = editTitle.trim();
    setEditing(null);
    if (!title) return;
    try {
      const c = await api.patch(`/api/ai/conversations/${id}`, { title });
      setConvs((l) => l.map((x) => (x.id === id ? c : x)));
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const streamMessage = async (id: number, text: string, signal: AbortSignal,
    onChunk: (full: string) => void): Promise<{ full: string; meta: any }> => {
    const url = `/api/ai/conversations/${id}/stream?message=${encodeURIComponent(text)}`;
    const res = await fetch(url, { signal, headers: { 'X-Tenant': localStorage.getItem('cs_tenant') ?? 'live', 'X-Role': localStorage.getItem('cs_role') ?? 'admin', ...(localStorage.getItem('cs_token') ? { Authorization: `Bearer ${localStorage.getItem('cs_token')}` } : {}) } });
    if (!res.ok || !res.body) throw new Error(`${res.status} ${res.statusText}`);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '', full = '', meta: any = {};
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const frames = buf.split('\n\n');
      buf = frames.pop() ?? '';
      for (const f of frames) {
        const m = f.match(/^data: (.*)$/m);
        if (!m) continue;
        try {
          const d = JSON.parse(m[1]);
          if (d.chunk) { full += d.chunk; onChunk(full); }
          if (d.meta) meta = d.meta;
        } catch { /* ignore partial frame */ }
      }
    }
    if (!full) throw new Error('empty stream');
    return { full, meta };
  };

  const streamWarRoom = useCallback(async (id: number, signal: AbortSignal,
    onSnapshot: (payload: any) => void): Promise<void> => {
    const headers: Record<string, string> = {
      'X-Tenant': localStorage.getItem('cs_tenant') ?? 'live',
      'X-Role': localStorage.getItem('cs_role') ?? 'admin',
      'X-War-Client': warClientRef.current,
    };
    const tok = localStorage.getItem('cs_token');
    if (tok) headers.Authorization = `Bearer ${tok}`;
    const res = await fetch(`/api/incidents/${id}/stream`, { signal, headers });
    if (!res.ok || !res.body) throw new Error(`${res.status} ${res.statusText}`);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const frames = buf.split('\n\n');
      buf = frames.pop() ?? '';
      for (const frame of frames) {
        const lines = frame.split('\n').filter((l) => l.startsWith('data:'));
        if (!lines.length) continue;
        try {
          const data = JSON.parse(lines.map((l) => l.slice(5).trim()).join('\n'));
          if (data?.incident) onSnapshot(data);
        } catch { /* ignore partial frames */ }
      }
    }
  }, []);

  const handleWarSnapshot = useCallback((payload: any) => {
    const d = payload?.incident;
    if (!d) return;
    const events = Array.isArray(d.ai_events) ? d.ai_events : [];
    const prev = warSeenIdsRef.current;
    const fresh = prev.size ? events.filter((e: any) => !prev.has(e.id)) : [];
    if (fresh.length) {
      const high = fresh.some((e: any) => ['high', 'critical'].includes(String(e.severity || '').toLowerCase()));
      setWarAlert(`${fresh.length} new correlated event${fresh.length === 1 ? '' : 's'} arrived${high ? ' (high/critical)' : ''}.`);
      setWarAlertTone(high ? 'critical' : 'info');
    }
    warSeenIdsRef.current = new Set(events.map((e: any) => e.id));
    setWarDetail(d);
    setWarUpdatedAt(Date.now());
    setWarIncidents((list) => list.map((x: any) => x.id === d.id ? {
      ...x, title: d.title, status: d.status, severity: d.severity, ai_status: d.ai_status,
      last_event_at: d.last_event_at ?? x.last_event_at, affected_hosts: d.affected_hosts ?? x.affected_hosts,
    } : x));
    if (Array.isArray(payload.presence)) setWarPresence(payload.presence);
    if (payload.settings) setWarSettings(payload.settings);
  }, []);

  const send = async (text: string) => {
    const body = (text ?? '').trim();
    if (!body || busy) return;
    setErr('');
    let id = cid;
    const boundIncident = mode === 'war' ? warIncidentId : null;
    const boundConv = convs.find((c) => c.id === id);
    const needsNew = id == null || (boundIncident != null && Number(boundConv?.incident_id || 0) !== boundIncident);
    if (needsNew) {
      try {
        const c: any = await api.post('/api/ai/conversations', boundIncident != null
          ? { title: `War Room · incident #${boundIncident}`, incident_id: boundIncident }
          : { title: body.slice(0, 60) });
        setConvs((l) => [c, ...l]);
        id = c.id;
        setCid(c.id);
        setMsgs([]);
      } catch (e: any) { setErr(String(e?.message ?? e)); return; }
    }
    const userMsg: Msg = { id: -Date.now(), role: 'user', content: body, meta: {} };
    if (id == null) return;
    setMsgs((l) => [...l, userMsg]);
    setInput('');
    if (inputRef.current) inputRef.current.style.height = 'auto';
    setBusy(true);
    const ac = new AbortController();
    abortRef.current = ac;
    const tmpId = -Date.now() - 1;
    setMsgs((l) => [...l, { id: tmpId, role: 'assistant', content: '', meta: { streaming: true } }]);
    try {
      const { full, meta } = await streamMessage(id, body, ac.signal,
        (chunk) => setMsgs((l) => l.map((m) => (m.id === tmpId ? { ...m, content: chunk } : m))));
      setMsgs((l) => l.map((m) => (m.id === tmpId ? { ...m, content: full, meta } : m)));
      loadConvs();
    } catch (e: any) {
      if (/^410\b/.test(String(e?.message ?? e))) {
        setGone(true);
        setMsgs((l) => l.filter((m) => m.id !== tmpId));
        setErr('This conversation expired after 24 hours of inactivity. Start a new chat to continue.');
      } else if (ac.signal.aborted) {
        setMsgs((l) => l.map((m) => (m.id === tmpId ? { ...m, content: m.content || '*Response stopped — reload the conversation to see the full answer.*', meta: {} } : m)));
      } else {
        // Streaming failed (proxy/offline): fall back to the plain JSON endpoint.
        try {
          const r = await api.post(`/api/ai/conversations/${id}/messages`, { content: body });
          setMsgs((l) => l.map((m) => (m.id === tmpId ? { id: r.message.id, role: 'assistant', content: r.message.content, meta: r.message.meta } : m)));
          loadConvs();
        } catch (e2: any) {
          setMsgs((l) => l.filter((m) => m.id !== tmpId));
          setErr(String(e2?.message ?? e?.message ?? e2 ?? e));
        }
      }
    } finally {
      setBusy(false);
      abortRef.current = null;
    }
  };

  const retry = () => {
    const lastUser = [...msgs].reverse().find((m) => m.role === 'user');
    if (lastUser) send(lastUser.content);
  };

  const sendRef = useRef(send);
  sendRef.current = send;
  useEffect(() => {
    const initial = searchParams.get('q');
    if (!qOnce.current && initial) {
      qOnce.current = true;
      setSearchParams({}, { replace: true });
      void sendRef.current(initial);
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps — deep-link handoff, mount only

  const exportConv = async () => {
    if (cid == null) return;
    try {
      const d = await api.get(`/api/ai/conversations/${cid}/export`);
      const blob = new Blob([JSON.stringify(d, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `assistant-chat-${cid}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const importConv = async (file: File) => {
    setErr('');
    try {
      const parsed = JSON.parse(await file.text());
      const c = await api.post('/api/ai/conversations/import', { export: parsed });
      setConvs((l) => [c, ...l]);
      loadConv(c.id);
    } catch (e: any) { setErr(`Import failed: ${String(e?.message ?? e)}`); }
  };

  const followups = useMemo(() => {
    if (busy || gone) return [];
    for (let i = msgs.length - 1; i >= 0; i--) {
      const f = msgs[i]?.meta?.followups;
      if (Array.isArray(f) && f.length) {
        // Only offer follow-ups for the latest assistant answer.
        const laterUser = msgs.slice(i + 1).some((m) => m.role === 'user');
        return laterUser ? [] : f.slice(0, 3);
      }
    }
    return [];
  }, [msgs, busy, gone]);

  const actTask = async (taskId: number, action: 'approve' | 'cancel') => {
    setErr('');
    try {
      const res: any = await api.post(`/api/ai/tasks/${taskId}/${action}`, {});
      // The card embeds a snapshot of the task and the reload below restores
      // that snapshot, so stamp the terminal state AFTER reloading.
      const done = String(res?.status ?? (action === 'approve' ? 'completed' : 'cancelled'));
      if (cid != null) await loadConv(cid);
      setMsgs((prev) => prev.map((m) => m.meta?.task?.id === taskId
        ? { ...m, meta: { ...m.meta, task: { ...m.meta.task, status: done } } }
        : m));
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const copy = async (id: number, text: string) => {
    try { await navigator.clipboard.writeText(text); setCopied(id); setTimeout(() => setCopied(null), 1200); }
    catch { setErr('Clipboard unavailable in this browser.'); }
  };

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return convs;
    return convs.filter((c) => c.title.toLowerCase().includes(needle) || c.preview.toLowerCase().includes(needle));
  }, [convs, q]);

  const lastAsset = useMemo(() => {
    for (let i = msgs.length - 1; i >= 0; i--) {
      const r = msgs[i]?.meta?.refs?.asset_id;
      if (r != null) return r;
    }
    return null;
  }, [msgs]);

  const lastTask = (m: Msg) => m.meta?.task as { id: number; type: string; status: string; correlation_id: string } | undefined;

  const loadWarIncidents = useCallback(async () => {
    try {
      const list: any = await api.get('/api/incidents');
      const arr = Array.isArray(list) ? list : (list?.items ?? []);
      const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
      const sorted = [...arr].sort((a: any, b: any) => {
        const aa = ['open', 'contained'].includes(String(a.status)) ? 0 : 1;
        const bb = ['open', 'contained'].includes(String(b.status)) ? 0 : 1;
        if (aa !== bb) return aa - bb;
        const sr = (rank[String(a.severity).toLowerCase()] ?? 9) - (rank[String(b.severity).toLowerCase()] ?? 9);
        if (sr !== 0) return sr;
        return Number(b.last_event_at ?? b.updated_at ?? b.created_at ?? 0) - Number(a.last_event_at ?? a.updated_at ?? a.created_at ?? 0);
      });
      setWarIncidents(sorted);
      setWarIncidentId((cur) => {
        if (cur != null && sorted.some((x: any) => x.id === cur)) return cur;
        const preferred = sorted.find((x: any) => ['open', 'contained'].includes(String(x.status))) ?? sorted[0];
        return preferred ? preferred.id : null;
      });
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  }, []);

  const loadWarDetail = useCallback(async (id: number, silent = false) => {
    if (!silent) setWarLoading(true);
    try {
      const d: any = await api.get(`/api/incidents/${id}`);
      setWarDetail(d);
      setWarUpdatedAt(Date.now());
      const st: any = await api.get('/api/aidr/settings').catch(() => null);
      if (st) setWarSettings(st);
    } catch (e: any) { if (!silent) setErr(String(e?.message ?? e)); }
    finally { if (!silent) setWarLoading(false); }
  }, []);

  const loadWarReadiness = useCallback(async () => {
    try { setWarReadiness(await api.get('/api/aidr/readiness')); } catch { /* optional */ }
  }, []);

  const loadWarDevices = useCallback(async () => {
    try {
      const ag: any = await api.get('/api/avds/agents');
      setWarDevices(Array.isArray(ag) ? ag : (ag?.items ?? []));
    } catch { /* optional */ }
  }, []);

  useEffect(() => { loadWarIncidents(); }, [loadWarIncidents]);
  useEffect(() => {
    if (mode !== 'war') return;
    api.get('/api/aidr/settings').then(setWarSettings).catch(() => {});
    loadWarReadiness();
  }, [mode, loadWarReadiness]);

  useEffect(() => {
    if (mode !== 'war' || !warIncidentId) return;
    let cancelled = false;
    setWarDetail(null); setWarNotice(''); setWarNotes(''); setMsgs([]); setGone(false); setErr('');
    setWarHandoff(null); setWarHandoffOpen(false); setWarHandoffCopied(false);
    setWarPresence([]); setWarAlert(''); warSeenIdsRef.current = new Set();
    loadWarDetail(warIncidentId, false);
    loadWarReadiness();
    (async () => {
      try {
        const list: any = await api.get('/api/ai/conversations');
        if (cancelled) return;
        const all = Array.isArray(list) ? list : [];
        setConvs(all);
        const existing = all.find((c: any) => Number(c.incident_id || 0) === warIncidentId);
        if (existing) {
          const d: any = await api.get(`/api/ai/conversations/${existing.id}`);
          if (cancelled) return;
          setCid(existing.id); setMsgs(d.messages ?? []); setGone(!!d.expired);
        } else {
          const c: any = await api.post('/api/ai/conversations', { title: `War Room · incident #${warIncidentId}`, incident_id: warIncidentId });
          if (cancelled) return;
          setConvs((l) => [c, ...l]);
          setCid(c.id); setMsgs([]); setGone(false);
        }
      } catch (e: any) { if (!cancelled) setErr(String(e?.message ?? e)); }
    })();
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, warIncidentId]);

  useEffect(() => {
    if (mode !== 'war' || !warIncidentId || !warLive) return;
    const ac = new AbortController();
    let retry: number | undefined;
    const connect = async () => {
      try {
        await streamWarRoom(warIncidentId, ac.signal, handleWarSnapshot);
      } catch {
        if (ac.signal.aborted) return;
        retry = window.setTimeout(() => { if (!ac.signal.aborted) connect(); }, 3000);
      }
    };
    connect();
    return () => { ac.abort(); if (retry) window.clearTimeout(retry); };
  }, [mode, warIncidentId, warLive, streamWarRoom, handleWarSnapshot]);

  useEffect(() => {
    if (mode !== 'war' || !warIncidentId) return;
    const timer = window.setInterval(() => loadWarReadiness(), 30000);
    return () => window.clearInterval(timer);
  }, [mode, warIncidentId, loadWarReadiness]);

  useEffect(() => {
    if (mode !== 'war') return;
    loadWarDevices();
    const timer = window.setInterval(() => loadWarDevices(), 15000);
    return () => window.clearInterval(timer);
  }, [mode, loadWarDevices]);

  useEffect(() => {
    if (!warDevices.length) return;
    setWarDeviceId((cur) => {
      if (cur && warDevices.some((d: any) => d.id === cur)) return cur;
      const hosts = (warDetail?.affected_hosts ?? []).map((h: any) => String(h).toLowerCase());
      const match = warDevices.find((d: any) => hosts.includes(String(d.hostname || '').toLowerCase()));
      const pick = match ?? warDevices.find((d: any) => d.online) ?? warDevices[0];
      return pick?.id ?? '';
    });
  }, [warDevices, warDetail?.id]);

  useEffect(() => { setWarTermLines([]); }, [warDeviceId]);
  useEffect(() => { warTermEndRef.current?.scrollIntoView({ block: 'nearest' }); }, [warTermLines]);
  useEffect(() => {
    if (!warTermFull) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setWarTermFull(false); };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [warTermFull]);

  useEffect(() => {
    if (!warHandoffOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setWarHandoffOpen(false); };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [warHandoffOpen]);

  const switchMode = (next: 'chat' | 'war') => {
    if (next === mode) return;
    setMode(next); setErr(''); setWarNotice('');
    const params = new URLSearchParams(window.location.search);
    params.delete('q');
    if (next === 'war') {
      if (warIncidentId) params.set('incident', String(warIncidentId));
      params.set('mode', 'war');
    } else {
      params.delete('mode'); params.delete('incident');
      const normal = convs.find((c) => !Number(c.incident_id || 0));
      if (normal) loadConv(normal.id);
      else { setCid(null); setMsgs([]); setGone(false); }
    }
    window.history.replaceState(null, '', `/assistant${params.toString() ? `?${params.toString()}` : ''}`);
  };

  const selectWarIncident = (id: number | null) => {
    setWarIncidentId(id);
    const params = new URLSearchParams(window.location.search);
    params.set('mode', 'war');
    if (id) params.set('incident', String(id)); else params.delete('incident');
    window.history.replaceState(null, '', `/assistant?${params.toString()}`);
  };

  const warActionOp = async (id: number, op: 'approve' | 'reject' | 'revert') => {
    if (warBusy) return;
    setErr(''); setWarNotice(''); setWarBusy(`${op}-${id}`);
    try {
      const row: any = await api.post(`/api/aidr/actions/${id}/${op}`, op === 'revert' ? { auto_approve: false } : {});
      setWarNotice(op === 'approve' ? `Action #${row.id} approved and queued for execution.` : op === 'reject' ? `Action #${row.id} rejected.` : `Revert action #${row.id} created and awaiting approval.`);
      if (warIncidentId) await loadWarDetail(warIncidentId, true);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setWarBusy(null); }
  };

  const warReview = async () => {
    if (!warIncidentId || warBusy) return;
    setErr(''); setWarNotice(''); setWarBusy('review');
    try {
      const res: any = await api.post(`/api/aidr/incidents/${warIncidentId}/review`, {});
      const rev = res.review || {};
      setWarNotice(`AI review complete (${rev.model || 'fallback'}): severity ${rev.severity || '—'}, confidence ${Math.round((rev.confidence ?? 0) * 100)}%.${(res.created_actions ?? []).length ? ` ${res.created_actions.length} action(s) proposed.` : ''}`);
      await loadWarDetail(warIncidentId, true);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setWarBusy(null); }
  };

  const warSetStatus = async (status: string) => {
    if (!warIncidentId || warBusy) return;
    setErr(''); setWarNotice(''); setWarBusy(`status-${status}`);
    try {
      await api.patch(`/api/incidents/${warIncidentId}`, { status });
      setWarNotice(`Incident #${warIncidentId} marked ${status}.`);
      await loadWarDetail(warIncidentId, true);
      await loadWarIncidents();
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setWarBusy(null); }
  };

  const addWarNote = async () => {
    const text = warNotes.trim();
    if (!text || !warIncidentId || warBusy) return;
    setErr(''); setWarNotice(''); setWarBusy('note');
    try {
      await api.post(`/api/incidents/${warIncidentId}/events`, { kind: 'note', detail: text });
      setWarNotes('');
      setWarNotice('Note added to the incident timeline.');
      await loadWarDetail(warIncidentId, true);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setWarBusy(null); }
  };

  const proposeWarAction = async (action_type: string, target: string, reason: string) => {
    if (!warIncidentId || warBusy) return;
    setErr(''); setWarNotice(''); setWarBusy('propose');
    try {
      const row: any = await api.post('/api/aidr/actions', {
        action_type, target, reason, incident_id: warIncidentId, asset_id: '', agent_id: '',
      });
      setWarNotice(`Action #${row.id} (${row.action_type} ${row.target}) proposed and pending approval.`);
      await loadWarDetail(warIncidentId, true);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setWarBusy(null); }
  };

  const generateWarHandoff = async () => {
    if (!warIncidentId || warHandoffBusy) return;
    setErr(''); setWarHandoffBusy(true); setWarHandoffCopied(false);
    try {
      const d: any = await api.get(`/api/incidents/${warIncidentId}/handoff`);
      setWarHandoff(d);
      setWarHandoffOpen(true);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setWarHandoffBusy(false); }
  };

  const downloadWarHandoff = () => {
    if (!warHandoff) return;
    const blob = new Blob([warHandoff.markdown || ''], { type: 'text/markdown;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `incident-${warHandoff.incident_id ?? warIncidentId}-handoff.md`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const copyWarHandoff = async () => {
    if (!warHandoff?.markdown) return;
    try {
      await navigator.clipboard.writeText(warHandoff.markdown);
      setWarHandoffCopied(true);
      setTimeout(() => setWarHandoffCopied(false), 1400);
    } catch { setErr('Clipboard unavailable in this browser.'); }
  };

  const warNotesList = useMemo(
    () => (warDetail?.events ?? []).filter((e: any) => e.kind === 'note').slice(-6).reverse(),
    [warDetail]);
  const warQuickActions = useMemo(() => {
    const out: { action_type: string; target: string; reason: string }[] = [];
    const seen = new Set<string>();
    const actions = warDetail?.actions ?? [];
    const isExternal = (ip: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)
      && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(ip)
      && ip !== '84.12.76.63';
    const add = (t: string, target: string, reason: string) => {
      if (!t || !target) return;
      const key = `${t}:${target}`;
      if (seen.has(key)) return;
      if (actions.some((a: any) => a.action_type === t && String(a.target).toLowerCase() === target.toLowerCase()
        && ['pending_approval', 'queued', 'succeeded'].includes(a.status))) return;
      if (t === 'block_ip' && !isExternal(target)) return;
      seen.add(key);
      out.push({ action_type: t, target, reason });
    };
    const events = warDetail?.ai_events ?? [];
    const ips: string[] = [];
    for (const ev of events) {
      if (ev.src_ip && isExternal(String(ev.src_ip)) && !ips.includes(String(ev.src_ip))) {
        if (ips.length < 2) ips.push(String(ev.src_ip));
      }
      if ((ev.category === 'yara' || ev.source === 'yara') && ev.file_path) {
        add('quarantine_file', String(ev.file_path), `YARA match ${ev.rule_name || ''}`);
      }
    }
    for (const ip of ips) add('block_ip', ip, 'Source IP observed in incident evidence');
    for (const rec of (warDetail?.reviews?.[0]?.recommended_actions ?? []).slice(0, 4)) {
      if (rec?.action_type === 'block_ip' && rec.target) add('block_ip', String(rec.target), rec.reason || 'AI recommended');
      if (rec?.action_type === 'quarantine_file' && rec.target) add('quarantine_file', String(rec.target), rec.reason || 'AI recommended');
    }
    if ((warDetail?.affected_hosts ?? []).length > 0) add('isolate_host', 'host', 'Isolate affected host via AVDS response module');
    return out.slice(0, 6);
  }, [warDetail]);

  const runWarTerminalCommand = async () => {
    const command = warTermInput.trim();
    if (!command || warTermBusy || !warDeviceId) return;
    setErr(''); setWarNotice('');
    const entryId = 'wterm-' + Date.now();
    setWarTermLines((lines) => [...lines, { id: entryId, command, status: 'running' }]);
    setWarTermInput('');
    setWarTermBusy(true);
    try {
      const job: any = await api.post(`/api/avds/agents/${warDeviceId}/terminal`, { command, timeout_seconds: 30 });
      let final: any = job;
      const deadline = Date.now() + 55000;
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 1200));
        final = await api.get(`/api/avds/jobs/${job.id}`);
        if (['succeeded', 'failed', 'cancelled', 'rejected'].includes(String(final?.status))) break;
      }
      const result = final?.result ?? {};
      setWarTermLines((lines) => lines.map((line) => line.id === entryId ? {
        ...line,
        status: final?.status === 'succeeded' ? 'done' : 'error',
        stdout: result.stdout ?? '', stderr: result.stderr ?? '',
        exitCode: result.exit_code, durationMs: result.duration_ms,
        error: final?.status === 'succeeded' ? undefined : (final?.error || final?.status || 'no response from agent'),
      } : line));
    } catch (e: any) {
      setWarTermLines((lines) => lines.map((line) => line.id === entryId ? { ...line, status: 'error', error: String(e?.message ?? e) } : line));
    } finally { setWarTermBusy(false); }
  };

  const warIsAdmin = useMemo(() => {
    try {
      const u = JSON.parse(localStorage.getItem('cs_user') || 'null');
      return (u?.role ?? localStorage.getItem('cs_role') ?? 'admin') === 'admin';
    } catch { return (localStorage.getItem('cs_role') ?? 'admin') === 'admin'; }
  }, []);
  const warDevice = useMemo(
    () => warDevices.find((d: any) => d.id === warDeviceId) || null,
    [warDevices, warDeviceId]);
  const warDeviceTerminalOk = !!warDevice
    && !!warDevice.capabilities?.['terminal.remote']?.supported
    && !!warDevice.enabled_modules?.['terminal.remote'];
  const activeWarCount = warIncidents.filter((i: any) => ['open', 'contained'].includes(String(i.status))).length;

  const chatPanel = (
        <section className={`card flex min-w-0 flex-col overflow-hidden !p-0 ${mode === 'war' ? 'h-[calc(100dvh-13.5rem)] min-h-[560px]' : 'h-[calc(100dvh-10.5rem)] min-h-[560px]'}`} aria-label="Assistant chat">
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line/70 bg-raised/50 px-3 py-2.5 sm:px-4">
            <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px] lg:hidden" onClick={() => setSideOpen(true)} aria-label="Open history"><MessageSquare size={13} aria-hidden="true" /> History</button>
            <div className="flex min-w-0 items-center gap-2">
              <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-accent/30 bg-accent/10 text-accent-soft" aria-hidden="true">
                <Bot size={16} />
              </span>
              <div className="min-w-0">
                <h2 className="truncate text-[13px] font-semibold text-slate-100">
                  {cid != null ? (convs.find((c) => c.id === cid)?.title || 'Assistant thread') : mode === 'war' ? `War Room${warIncidentId ? ` · incident #${warIncidentId}` : ''}` : 'CivicShield Assistant'}
                </h2>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10.5px] text-slate-500">
                  <span className="inline-flex items-center gap-1">
                    <span className={`h-1.5 w-1.5 rounded-full ${busy ? 'animate-pulse bg-amber-400' : 'bg-emerald-400'}`} aria-hidden="true" />
                    {busy ? 'Working on your request…' : 'Ready'}
                  </span>
                  {mode === 'war' && warIncidentId != null && <span className="rounded border border-rose-400/40 bg-rose-500/10 px-1.5 py-px font-mono text-rose-200">incident #{warIncidentId}</span>}
                  {lastAsset != null && <span className="rounded border border-line/70 bg-black/20 px-1.5 py-px font-mono text-slate-400">context asset #{lastAsset}</span>}
                </div>
              </div>
            </div>
            <div className="ml-auto flex items-center gap-1.5">
              <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={exportConv} disabled={cid == null} aria-label="Export conversation as JSON">
                <Download size={13} aria-hidden="true" /> <span className="hidden sm:inline">Export</span>
              </button>
            </div>
          </div>

          {gone && (
            <div className="mx-3 mt-3 flex items-start gap-2 rounded-lg border border-amber-300/30 bg-amber-500/[0.07] px-2.5 py-2 text-[12px] text-amber-200 sm:mx-4" role="status">
              <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>This conversation expired after 24 hours of inactivity — history stays readable, but no new messages. Start a new chat to continue.</span>
            </div>
          )}

          <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden px-3 py-3 sm:px-4" aria-live="polite" aria-label="Messages">
            {msgs.length === 0 && (
              <div className="grid h-full min-h-[320px] place-items-center">
                <div className="mx-auto grid w-full max-w-[46rem] gap-4 py-2 text-center">
                  <div className={`mx-auto grid h-14 w-14 place-items-center rounded-2xl border shadow-[0_0_36px_rgba(45,212,191,0.12)] ${mode === 'war' ? 'border-rose-400/40 bg-rose-500/10 text-rose-300' : 'border-accent/30 bg-accent/10 text-accent-soft'}`} aria-hidden="true">
                    {mode === 'war' ? <Siren size={24} /> : <Sparkles size={24} />}
                  </div>
                  <div className="grid gap-1.5">
                    <h3 className="text-[18px] font-semibold tracking-tight text-slate-100">{mode === 'war' ? 'War Room assistant ready' : 'Ask your security console anything'}</h3>
                    <p className="mx-auto max-w-[36rem] text-[12.5px] leading-relaxed text-slate-400">
                      {mode === 'war'
                        ? 'Ask about this incident’s evidence, affected hosts, attacker activity, containment options or handoff summary. Answers are grounded in the selected incident and live records; reviews and response actions still require approval.'
                        : 'I investigate live assets, findings, AiDR events, incidents, threat feeds, host firewall and YARA scans. Write actions create an approval task first and only run after you approve them.'}
                    </p>
                  </div>
                  <div className="grid gap-2 text-left sm:grid-cols-2">
                    {(mode === 'war' ? WAR_PROMPTS : PROMPT_CARDS).map((p) => (
                      <button key={p.text} type="button" disabled={busy} onClick={() => send(p.text)}
                        className="group flex min-w-0 items-start gap-2.5 rounded-xl border border-line/70 bg-white/[0.02] p-2.5 text-left transition-colors hover:border-accent/40 hover:bg-accent/[0.05] disabled:opacity-50">
                        <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-line/60 bg-black/20 text-accent-soft" aria-hidden="true">
                          <p.icon size={14} />
                        </span>
                        <span className="min-w-0">
                          <span className="block text-[12px] font-medium text-slate-100">{p.label}</span>
                          <span className="block text-[11px] leading-snug text-slate-500">{p.hint}</span>
                        </span>
                        <ChevronRight size={13} className="ml-auto mt-0.5 shrink-0 text-slate-600 transition-colors group-hover:text-accent-soft" aria-hidden="true" />
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            <div className="grid min-w-0 gap-3">
              {msgs.map((m) => {
                const task = lastTask(m);
                const isUser = m.role === 'user';
                return (
                  <div key={m.id} className={`flex min-w-0 items-start gap-2.5 ${isUser ? 'flex-row-reverse' : 'flex-row'}`}>
                    <span className={`mt-0.5 grid h-7 w-7 shrink-0 place-items-center rounded-lg border text-[9px] font-semibold ${isUser ? 'border-line/70 bg-raised text-slate-400' : 'border-accent/30 bg-accent/10 text-accent-soft'}`} aria-hidden="true">
                      {isUser ? 'YOU' : m.role === 'tool' ? 'TOOL' : <Bot size={14} />}
                    </span>
                    <div className={`min-w-0 ${isUser ? 'max-w-[min(88%,42rem)]' : 'max-w-[min(100%,52rem)] flex-1'}`}>
                      <div className={`mb-1 flex min-w-0 flex-wrap items-center gap-2 ${isUser ? 'justify-end' : ''}`}>
                        <span className="font-mono text-[10.5px] uppercase tracking-[0.08em] text-slate-500">{isUser ? 'You' : m.role === 'tool' ? 'Tool result' : 'CivicShield AI'}</span>
                        {m.role === 'assistant' && m.meta?.model_used && !m.meta?.streaming && (
                          <span className="rounded border border-line/70 bg-black/20 px-1.5 py-px font-mono text-[10px] text-slate-400" title={m.meta.model_used === 'fallback' ? 'Answered from the offline deterministic template' : 'Drafted by the live model from verified records'}>
                            {m.meta.model_used === 'fallback' ? 'offline template' : m.meta.model_used === 'policy' ? 'access policy' : `model: ${m.meta.model_used}`}
                          </span>
                        )}
                        {m.meta?.streaming && <Loader2 size={11} className="animate-spin text-accent-soft" aria-hidden="true" />}
                        <span className={`flex items-center gap-0.5 ${isUser ? '' : 'ml-auto'}`}>
                          <button className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-slate-200" aria-label="Copy message"
                            onClick={() => copy(m.id, m.content)}>{copied === m.id ? <Check size={12} className="text-emerald-300" aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}</button>
                          {m.role === 'assistant' && !m.meta?.streaming && (
                            <button className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-slate-200" aria-label="Retry response" onClick={retry} disabled={busy}><RotateCcw size={12} aria-hidden="true" /></button>
                          )}
                        </span>
                      </div>
                      <div className={`min-w-0 overflow-hidden rounded-xl border px-3 py-2.5 text-[13px] leading-relaxed [overflow-wrap:anywhere] ${isUser ? 'border-accent/30 bg-accent/[0.09] text-slate-100' : 'border-line/70 bg-raised/35 text-slate-200'}`}>
                        {isUser
                          ? <p className="whitespace-pre-wrap">{m.content}</p>
                          : m.meta?.streaming && !m.content
                            ? <span className="inline-flex items-center gap-2 text-[12px] text-slate-400"><Loader2 size={13} className="animate-spin text-accent-soft" aria-hidden="true" /> Gathering grounded context…</span>
                            : <div dangerouslySetInnerHTML={{ __html: renderMd(m.content) }} />}
                        {task && (
                          <div className="mt-2.5 flex flex-wrap items-center gap-2 rounded-lg border border-amber-400/30 bg-amber-400/[0.05] px-2.5 py-2 text-[11.5px]">
                            <Lock size={12} className="text-amber-300" aria-hidden="true" />
                            <Badge text={task.status.replace(/_/g, ' ')} />
                            <span className="min-w-0 break-all font-mono text-slate-400">{task.type} · {task.correlation_id}</span>
                            {task.status === 'pending_approval' && (
                              <span className="ml-auto flex gap-1.5">
                                <button className="btn px-2 py-1 text-[12px]" style={{ minHeight: 30 }} disabled={busy}
                                  onClick={() => actTask(task.id, 'approve')}>Approve</button>
                                <button className="btn-sec px-2 py-1 text-[12px]" style={{ minHeight: 30 }} disabled={busy}
                                  onClick={() => actTask(task.id, 'cancel')}>Cancel</button>
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
              <div ref={bottomRef} />
            </div>
          </div>

          <div className="shrink-0 border-t border-line/70 bg-surface/95 px-3 pb-3 pt-2.5 sm:px-4">
            {followups.length > 0 && (
              <div className="mb-2 flex flex-wrap items-center gap-1.5" aria-label="Suggested follow-ups">
                <Sparkles size={12} className="text-accent-soft" aria-hidden="true" />
                {followups.map((s) => (
                  <button key={s} type="button"
                    className="rounded-full border border-accent/30 bg-accent/[0.06] px-2.5 py-1 text-[11.5px] leading-snug text-slate-200 transition-colors hover:border-accent/60 hover:bg-accent/10 disabled:opacity-50"
                    disabled={busy || gone} onClick={() => send(s)}>{s}</button>
                ))}
              </div>
            )}
            <div className="rounded-xl border border-line/80 bg-field/70 p-1.5 transition-colors focus-within:border-accent/50">
              <textarea ref={inputRef} className="max-h-36 min-h-[40px] w-full min-w-0 resize-none bg-transparent px-2 py-1.5 text-[13px] leading-relaxed text-slate-100 outline-none placeholder:text-slate-600"
                rows={1}
                placeholder={gone ? 'Conversation expired — start a new chat' : mode === 'war' ? 'Ask about this incident — what happened, containment, hosts, handoff… (Ctrl+K)' : 'Ask about assets, findings, events, incidents, threats, firewall, YARA… (Ctrl+K to focus)'}
                aria-label="Message the assistant" disabled={gone}
                value={input}
                onChange={(e) => { setInput(e.target.value); e.target.style.height = 'auto'; e.target.style.height = `${Math.min(e.target.scrollHeight, 144)}px`; }}
                onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(input); } }} />
              <div className="flex items-center justify-between gap-2 px-1">
                <span className="hidden items-center gap-1.5 text-[10.5px] text-slate-500 sm:flex">
                  <kbd className="rounded border border-line/70 bg-black/20 px-1 font-mono text-[10px]">Enter</kbd> send
                  <span className="text-slate-700">·</span>
                  <kbd className="rounded border border-line/70 bg-black/20 px-1 font-mono text-[10px]">Shift+Enter</kbd> new line
                </span>
                <span className="text-[10.5px] text-slate-500 sm:hidden">{input.length > 0 ? `${input.length} chars` : ''}</span>
                <div className="flex items-center gap-1.5">
                  {busy
                    ? <button className="btn-sec !min-h-[34px] !px-2.5" aria-label="Stop generating (Esc)" onClick={() => abortRef.current?.abort()}><Square size={13} aria-hidden="true" /> Stop</button>
                    : <button className="btn !min-h-[34px] !px-3" aria-label="Send message" disabled={!input.trim() || gone} onClick={() => send(input)}><Send size={13} aria-hidden="true" /> Send</button>}
                </div>
              </div>
            </div>
            <p className="mt-1.5 flex items-center gap-1.5 text-[10.5px] text-slate-600">
              <ShieldCheck size={11} aria-hidden="true" /> Answers cite live records; write actions create an approval task and always ask first.
            </p>
          </div>
        </section>
  );

  return (
    <Page title="AI Assistant" crumb="CivicShield / Security Workflow / AI Assistant">
      {err && <Err msg={err} retry={() => setErr('')} />}

      <div className="card flex flex-wrap items-center gap-1.5 p-1.5" role="tablist" aria-label="Assistant mode">
        <button type="button" role="tab" aria-selected={mode === 'chat'} onClick={() => switchMode('chat')}
          className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-md px-3 py-1.5 text-[12.5px] transition-colors ${mode === 'chat' ? 'bg-accent/20 font-medium text-white' : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'}`}>
          <MessageSquare size={14} aria-hidden="true" /> Chat
        </button>
        <button type="button" role="tab" aria-selected={mode === 'war'} onClick={() => switchMode('war')}
          className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-md px-3 py-1.5 text-[12.5px] transition-colors ${mode === 'war' ? 'bg-accent/20 font-medium text-white' : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'}`}>
          <Siren size={14} aria-hidden="true" /> War Room
          {activeWarCount > 0 && <span className="rounded-full bg-rose-500/20 px-1.5 text-[10.5px] text-rose-200">{activeWarCount}</span>}
        </button>
        <span className="ml-auto hidden items-center gap-1.5 text-[10.5px] text-slate-500 sm:flex">
          <Lock size={11} aria-hidden="true" />
          {mode === 'war' ? 'Incident-scoped AI · actions require approval unless High-alert is armed' : 'Grounded in live records · writes need approval'}
        </span>
      </div>

      {mode === 'chat' && (
      <div className="grid min-w-0 items-start gap-3 lg:grid-cols-[17rem_minmax(0,1fr)] xl:grid-cols-[17rem_minmax(0,1fr)_16rem]">
        {sideOpen && <div className="fixed inset-0 z-30 bg-black/70 backdrop-blur-sm lg:hidden" onClick={() => setSideOpen(false)} aria-hidden="true" />}

        <aside className={`${sideOpen ? 'fixed inset-y-0 left-0 z-40 flex w-[min(20rem,88vw)]' : 'hidden'} min-w-0 flex-col overflow-hidden rounded-xl border border-line/80 bg-surface/95 p-3 shadow-2xl lg:static lg:flex lg:h-[calc(100dvh-10.5rem)] lg:min-h-[560px] lg:shadow-none`} aria-label="Conversation history">
          <div className="mb-2.5 flex items-center gap-2">
            <MessageSquare size={14} className="text-accent-soft" aria-hidden="true" />
            <h2 className="text-[13px] font-semibold text-slate-100">Conversations</h2>
            <span className="ml-auto text-[10.5px] text-slate-500">{convs.length} thread{convs.length === 1 ? '' : 's'}</span>
            <button className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px] lg:hidden" onClick={() => setSideOpen(false)} aria-label="Close history"><X size={13} aria-hidden="true" /></button>
          </div>
          <div className="flex items-center gap-1.5">
            <button className="btn min-w-0 flex-1 !min-h-[34px] text-[12px]" onClick={newChat}><Plus size={14} aria-hidden="true" /> New chat</button>
            <button className="btn-sec !min-h-[34px] !px-2.5" aria-label="Import conversation from JSON file"
              title="Import a previously exported chat (JSON)"
              onClick={() => fileRef.current?.click()}><Upload size={14} aria-hidden="true" /></button>
            <input ref={fileRef} type="file" accept="application/json,.json" className="hidden" aria-hidden="true" tabIndex={-1}
              onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) importConv(f); }} />
          </div>
          <div className="relative mt-2">
            <Search size={12} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" aria-hidden="true" />
            <input className="input !min-h-[34px] py-1.5 pl-7 text-[12px]" placeholder="Search conversations" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search conversations" />
          </div>
          <div className="mt-2 min-h-0 flex-1 overflow-y-auto pr-0.5" role="list" aria-label="Conversation history">
            {filtered.length === 0 && (
              <div className="grid place-items-center gap-1.5 py-8 text-center">
                <MessageSquare size={18} className="text-slate-600" aria-hidden="true" />
                <p className="text-[12px] text-slate-500">{q.trim() ? 'No conversations match your search.' : 'No conversations yet. Start a new chat.'}</p>
              </div>
            )}
            <div className="grid gap-1">
              {filtered.map((c) => (
                <div key={c.id} role="listitem"
                  className={`group relative flex min-w-0 items-start gap-1 rounded-lg border px-2 py-2 transition-colors ${c.id === cid ? 'border-accent/35 bg-accent/[0.08]' : 'border-transparent hover:border-line/70 hover:bg-white/[0.025]'}`}>
                  {c.id === cid && <span className="absolute left-0 top-2 h-[calc(100%-1rem)] w-[2px] rounded-full bg-accent-soft" aria-hidden="true" />}
                  {editing === c.id ? (
                    <input className="input min-w-0 flex-1 py-1 text-[12px]" value={editTitle}
                      onChange={(e) => setEditTitle(e.target.value)}
                      onKeyDown={(e) => { if (e.key === 'Enter') saveTitle(c.id); if (e.key === 'Escape') setEditing(null); }}
                      onBlur={() => saveTitle(c.id)} autoFocus aria-label="Conversation title" />
                  ) : (
                    <button className="min-w-0 flex-1 text-left" onClick={() => loadConv(c.id)} title={c.title || c.preview}>
                      <span className="block break-words text-[12.5px] font-medium leading-snug text-slate-100"
                        style={{ display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>
                        {c.title || 'New conversation'}
                      </span>
                      <span className="mt-1 flex items-center gap-1.5 text-[10.5px] text-slate-500">
                        <Clock size={10} aria-hidden="true" />
                        {relTime(c.updated_at) || 'recently'}
                        {Number(c.incident_id || 0) > 0 && <span className="rounded border border-rose-400/35 px-1 font-mono text-[9px] text-rose-200/90">incident #{c.incident_id}</span>}
                        {c.preview && <span className="min-w-0 flex-1 truncate">· {c.preview}</span>}
                      </span>
                    </button>
                  )}
                  <div className="flex shrink-0 items-center gap-0.5 lg:opacity-60 lg:group-hover:opacity-100">
                    <button className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-slate-200" aria-label={`Rename conversation ${c.title}`}
                      onClick={() => { setEditing(c.id); setEditTitle(c.title); }}><Pencil size={11} aria-hidden="true" /></button>
                    <button className="rounded p-1 text-slate-600 hover:bg-white/5 hover:text-red-300" aria-label={`Delete conversation ${c.title}`}
                      onClick={() => removeConv(c.id)}><Trash2 size={11} aria-hidden="true" /></button>
                  </div>
                </div>
              ))}
            </div>
          </div>
          <div className="mt-2 border-t border-line/60 pt-2 text-[10.5px] leading-snug text-slate-500">
            Threads expire after 24h of inactivity; exported history stays readable in Reports.
          </div>
        </aside>

        {chatPanel}

        <aside className="hidden min-w-0 flex-col gap-2 xl:flex xl:h-[calc(100dvh-10.5rem)] xl:min-h-[560px] xl:overflow-y-auto" aria-label="Assistant context">
          <div className="card grid min-w-0 gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck size={14} className="text-accent-soft" aria-hidden="true" />
              <h3 className="text-[12.5px] font-semibold text-slate-100">Grounded in live records</h3>
            </div>
            <p className="text-[11.5px] leading-snug text-slate-400">Answers come from the current tenant records — never invented. Every claim cites the data it was built from.</p>
            <div className="grid gap-1.5 text-[11.5px] text-slate-300">
              {[
                'Assets, findings, assessments & attack paths',
                'AiDR events, incidents, firewall & response actions',
                'Threat feeds: OSV, NVD, CISA KEV and FIRST EPSS',
                'YARA rules, file scans and endpoint agents',
              ].map((t) => (
                <div key={t} className="flex items-start gap-2">
                  <span className="mt-[0.42rem] h-1.5 w-1.5 shrink-0 rounded-full bg-accent-soft" aria-hidden="true" />
                  <span className="min-w-0 leading-snug">{t}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="card grid min-w-0 gap-1.5">
            <div className="flex items-center gap-2">
              <Sparkles size={14} className="text-accent-soft" aria-hidden="true" />
              <h3 className="text-[12.5px] font-semibold text-slate-100">Shortcuts</h3>
            </div>
            {SIDE_PROMPTS.map((p) => (
              <button key={p.text} type="button" disabled={busy || gone} onClick={() => send(p.text)}
                className="flex min-w-0 items-center gap-2 rounded-lg border border-line/60 bg-white/[0.02] px-2.5 py-2 text-left text-[11.5px] text-slate-300 transition-colors hover:border-accent/40 hover:text-slate-100 disabled:opacity-50">
                <span className="min-w-0 flex-1 break-words">{p.label}</span>
                <ChevronRight size={12} className="shrink-0 text-slate-600" aria-hidden="true" />
              </button>
            ))}
          </div>

          <div className="card grid min-w-0 gap-2">
            <div className="flex items-center gap-2">
              <Lock size={14} className="text-amber-300" aria-hidden="true" />
              <h3 className="text-[12.5px] font-semibold text-slate-100">Approval-gated writes</h3>
            </div>
            <p className="text-[11.5px] leading-snug text-slate-400">Read questions run immediately. Changes — assessments, scans, incident review, actions — create a pending task you approve in chat.</p>
            <div className="flex flex-wrap gap-1.5">
              <Link to="/aidr?tab=response" className="rounded-md border border-line/60 px-2 py-1 text-[11px] text-slate-300 hover:border-accent/40 hover:text-white">Response desk</Link>
              <Link to="/incidents" className="rounded-md border border-line/60 px-2 py-1 text-[11px] text-slate-300 hover:border-accent/40 hover:text-white">Incidents</Link>
              <Link to="/aidr?tab=detections" className="rounded-md border border-line/60 px-2 py-1 text-[11px] text-slate-300 hover:border-accent/40 hover:text-white">YARA</Link>
            </div>
          </div>
        </aside>
      </div>
      )}

      {mode === 'war' && (
        <div className="grid min-w-0 gap-3">
          {warAlert && (
            <div role="alert" className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-[12px] ${warAlertTone === 'critical' ? 'border-rose-400/60 bg-rose-500/10 text-rose-100' : 'border-amber-400/40 bg-amber-400/[0.07] text-amber-100'}`}>
              <ShieldAlert size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span className="min-w-0 flex-1 break-words">{warAlert}</span>
              <button type="button" className="btn-sec !min-h-[28px] !px-2 !py-0.5 text-[11px]" onClick={() => setWarAlert('')}>Dismiss</button>
            </div>
          )}
          {warNotice && (
            <div role="status" className="flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-[12.5px] text-emerald-200">
              <Check size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span className="min-w-0 break-words">{warNotice}</span>
              <button type="button" className="ml-auto shrink-0 text-slate-400 hover:text-white" onClick={() => setWarNotice('')} aria-label="Dismiss notice"><X size={13} aria-hidden="true" /></button>
            </div>
          )}
          <div className="card grid min-w-0 gap-2.5 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-rose-400/40 bg-rose-500/10 text-rose-300" aria-hidden="true"><Siren size={16} /></span>
              <div className="min-w-0">
                <h2 className="text-[14px] font-semibold text-slate-100">War Room</h2>
                <div className="text-[10.5px] text-slate-500">Incident command · live telemetry · incident-scoped AI</div>
              </div>
              <div className="ml-auto flex flex-wrap items-center gap-1.5">
                {warSettings?.high_alert ? (
                  <span className="badge border border-red-400/60 bg-red-500/15 text-red-200"><ShieldAlert size={11} aria-hidden="true" /> High-alert armed</span>
                ) : (
                  <span className="badge border border-line/60 text-slate-400">Mode: {warSettings?.mode_short || warSettings?.mode || 'moderate'}</span>
                )}
                <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => setWarLive((v) => !v)} aria-pressed={warLive} title={warLive ? 'Pause live updates' : 'Resume live updates'}>
                  {warLive ? <Pause size={12} aria-hidden="true" /> : <Play size={12} aria-hidden="true" />} {warLive ? 'Live' : 'Paused'}
                </button>
                <button type="button" className="btn-sec !min-h-[32px] !px-2 !py-1" onClick={() => { if (warIncidentId) { loadWarDetail(warIncidentId); loadWarReadiness(); } }} aria-label="Refresh incident"><RefreshCw size={12} aria-hidden="true" /></button>
              </div>
            </div>
            <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
              <label className="grid min-w-0 gap-1 text-[10.5px] text-slate-500">Incident
                <select className="input min-w-0 py-1.5 text-[12px]" value={warIncidentId ?? ''} onChange={(e) => selectWarIncident(Number(e.target.value) || null)} aria-label="Select war room incident">
                  {warIncidents.length === 0 && <option value="">No incidents recorded</option>}
                  {warIncidents.map((inc: any) => (
                    <option key={inc.id} value={inc.id}>#{inc.id} · {String(inc.severity || 'medium').toUpperCase()} · {String(inc.status || 'open')} · {inc.title}</option>
                  ))}
                </select>
              </label>
              {warIncidentId != null && (
                <div className="flex flex-wrap items-center gap-1.5 sm:justify-end">
                  <button type="button" className="btn !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={warReview} disabled={!!warBusy}>
                    <ShieldAlert size={13} aria-hidden="true" /> {warBusy === 'review' ? 'Reviewing…' : 'Run AI review'}
                  </button>
                  {warDetail && warDetail.status !== 'contained' && warDetail.status !== 'resolved' && (
                    <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => warSetStatus('contained')} disabled={!!warBusy}>Mark contained</button>
                  )}
                  {warDetail && warDetail.status !== 'resolved' && (
                    <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => warSetStatus('resolved')} disabled={!!warBusy}>Resolve</button>
                  )}
                  {warDetail && warDetail.status === 'resolved' && (
                    <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => warSetStatus('open')} disabled={!!warBusy}>Reopen</button>
                  )}
                </div>
              )}
            </div>
            {warDetail && (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
                {(() => { const sev = String(warDetail.severity || 'medium').toLowerCase(); const tone = WAR_SEV_TONE[sev] || '#94a3b8'; return (
                  <span className="inline-flex items-center gap-1.5">
                    <span className="badge" style={{ background: tone + '20', color: tone, border: `1px solid ${tone}55` }}>{sev}</span>
                    <Badge text={String(warDetail.status || 'open')} />
                  </span>
                ); })()}
                <span>Commander: <span className="text-slate-300">{warDetail.commander || 'unassigned'}</span></span>
                <span>{warDetail.affected_hosts?.length ? <>Hosts: <span className="font-mono text-slate-300">{warDetail.affected_hosts.join(', ')}</span></> : 'No hosts identified'}</span>
                <span>{warDetail.ai_events?.length ?? 0} event(s) · {warDetail.events?.length ?? 0} timeline entr{(warDetail.events?.length ?? 0) === 1 ? 'y' : 'ies'}</span>
                <span className="ml-auto">{warUpdatedAt ? `Updated ${new Date(warUpdatedAt).toLocaleTimeString()}` : ''}{warLive ? ' · live push' : ' · paused'}</span>
              </div>
            )}
          </div>

          {warPresence.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] text-slate-500" aria-label="Responders online">
              <span className="inline-flex items-center gap-1.5 font-semibold uppercase tracking-wide text-slate-500">
                <ShieldCheck size={11} aria-hidden="true" /> Responders
              </span>
              {warPresence.map((p: any) => (
                <span key={p.client_id} className="inline-flex items-center gap-1.5 rounded-full border border-line/60 bg-white/[0.03] px-2 py-0.5 text-slate-300">
                  <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" aria-hidden="true" />
                  {p.username || 'responder'}{p.client_id === warClientRef.current ? ' (you)' : ''}
                  {p.role && p.role !== 'admin' ? <span className="text-slate-500">· {p.role}</span> : null}
                </span>
              ))}
            </div>
          )}



          {warIncidents.length === 0 && !warLoading ? (
            <div className="card grid place-items-center gap-2 py-10 text-center">
              <Siren size={22} className="text-slate-600" aria-hidden="true" />
              <p className="text-[13px] text-slate-300">No incidents recorded yet.</p>
              <p className="max-w-[30rem] text-[11.5px] text-slate-500">Incidents are created automatically when AiDR rules match. Once an incident exists it appears here with live telemetry and incident-scoped AI chat.</p>
              <Link to="/incidents" className="text-[12px] text-accent-soft hover:underline">Open Incident Response</Link>
            </div>
          ) : warLoading && !warDetail ? (
            <div className="card grid place-items-center gap-2 py-10 text-[12.5px] text-slate-400"><Loader2 size={18} className="animate-spin text-accent-soft" aria-hidden="true" /> Loading incident telemetry…</div>
          ) : (
            <div className="grid min-w-0 items-start gap-3 min-[1200px]:grid-cols-[250px_minmax(0,1fr)_250px]">
              <div className="order-2 grid min-w-0 gap-3 min-[1200px]:sticky min-[1200px]:top-[3.25rem] min-[1200px]:order-1 min-[1200px]:max-h-[calc(100dvh-11rem)] min-[1200px]:overflow-y-auto">
                <div className="card grid min-w-0 gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Server size={14} className="text-accent-soft" aria-hidden="true" />
                    <h3 className="text-[13px] font-semibold text-slate-100">Devices</h3>
                    <span className="ml-auto text-[10.5px] text-slate-500">
                      {warDevices.filter((d: any) => d.online).length}/{warDevices.length} online
                    </span>
                    <button type="button" className="btn-sec !min-h-[28px] !px-2 !py-1" onClick={loadWarDevices} aria-label="Refresh devices"><RefreshCw size={11} aria-hidden="true" /></button>
                  </div>
                  <div className="text-[10.5px] leading-snug text-slate-500">Whole-device visibility: agents, modules, 24h telemetry and remote terminal.</div>
                  {warDevices.length === 0 && <div className="rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-[11.5px] text-slate-500">No AVDS agents enrolled.</div>}
                  <div className="grid max-h-[230px] gap-1 overflow-y-auto pr-0.5">
                    {warDevices.map((d: any) => {
                      const sel = d.id === warDeviceId;
                      const mods = d.enabled_modules ?? {};
                      const events24 = (warReadiness?.agents ?? []).find((a: any) => a.id === d.id)?.events_24h ?? 0;
                      return (
                        <button key={d.id} type="button" onClick={() => setWarDeviceId(d.id)}
                          aria-pressed={sel}
                          className={`grid min-w-0 gap-1 rounded-lg border p-2 text-left transition-colors ${sel ? 'border-accent/45 bg-accent/[0.08]' : 'border-line/60 bg-white/[0.02] hover:border-line'}`}>
                          <div className="flex min-w-0 items-center gap-1.5">
                            <span className={`h-2 w-2 shrink-0 rounded-full ${d.online ? 'bg-emerald-400' : 'bg-slate-600'}`} aria-hidden="true" />
                            <span className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-slate-100">{d.hostname || d.name || d.id}</span>
                            <span className="badge shrink-0 border border-line/60 text-[9.5px] text-slate-400">{d.os || 'host'}</span>
                          </div>
                          <div className="flex flex-wrap items-center gap-1 text-[9.5px] text-slate-500">
                            <span>{d.online ? 'online' : 'offline'} · hb {d.last_heartbeat_age_seconds != null ? `${Math.round(d.last_heartbeat_age_seconds)}s` : '—'}</span>
                            {d.asset?.asset_name && <span className="min-w-0 truncate">· {d.asset.asset_name}</span>}
                            <span className="ml-auto font-mono">{events24} ev/24h</span>
                          </div>
                          <div className="flex flex-wrap items-center gap-1.5 text-[9px] font-mono text-slate-600">
                            <span className={mods['aidr.edr'] ? 'text-emerald-300' : ''}>EDR</span>
                            <span className={mods['aidr.response'] ? 'text-emerald-300' : ''}>RESP</span>
                            <span className={mods['aidr.firewall'] ? 'text-emerald-300' : ''}>FW</span>
                            <span className={mods['terminal.remote'] ? 'text-emerald-300' : ''}>TERM</span>
                            <span className="ml-auto">{d.agent_version}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className={warTermFull
                  ? 'fixed inset-0 z-[95] flex flex-col gap-2 overflow-hidden bg-[#050912] p-3 sm:p-5'
                  : 'card grid min-w-0 gap-2'}>
                  <div className="flex flex-wrap items-center gap-2">
                    <Terminal size={14} className="text-accent-soft" aria-hidden="true" />
                    <h3 className="text-[13px] font-semibold text-slate-100">Live Terminal</h3>
                    {warDevice && <span className="min-w-0 truncate font-mono text-[10.5px] text-slate-400">{warDevice.hostname || warDevice.name}</span>}
                    {warDeviceTerminalOk && warIsAdmin && (
                      <span className="ml-auto flex items-center gap-1.5">
                        {warTermLines.length > 0 && (
                          <button type="button" className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px]" onClick={() => setWarTermLines([])}>Clear</button>
                        )}
                        <button type="button" className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px]" onClick={() => setWarTermFull((v) => !v)}
                          aria-label={warTermFull ? 'Exit full screen' : 'Full screen'} title={warTermFull ? 'Exit full screen (Esc)' : 'Full screen'}>
                          {warTermFull ? <Minimize2 size={12} aria-hidden="true" /> : <Maximize2 size={12} aria-hidden="true" />} {warTermFull ? 'Exit' : 'Full screen'}
                        </button>
                      </span>
                    )}
                  </div>
                  {!warDevice ? (
                    <div className="rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-[11.5px] text-slate-500">Select a device above to open a Live Terminal.</div>
                  ) : !warIsAdmin ? (
                    <div className="rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[11.5px] text-amber-200">Administrator role is required to use the Live Terminal.</div>
                  ) : !warDevice.capabilities?.['terminal.remote']?.supported ? (
                    <div className="rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[11.5px] text-amber-200">This agent does not advertise the Live Terminal capability yet.</div>
                  ) : !warDevice.enabled_modules?.['terminal.remote'] ? (
                    <div className="rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[11.5px] text-amber-200">Live Terminal capability is disabled on this agent. Enable terminal.remote in AVDS Agents.</div>
                  ) : (
                    <>
                      <div className={`${warTermFull ? 'min-h-0 flex-1 max-h-none' : 'max-h-[240px] min-h-[140px]'} overflow-y-auto rounded-lg border border-line/70 bg-[#050912] p-2.5 font-mono text-[11.5px] leading-relaxed`} aria-live="polite">
                        {warTermLines.length === 0 && (
                          <div className="text-slate-600">No commands yet on {warDevice.hostname || warDevice.name}. Try <span className="text-slate-400">hostname</span>, <span className="text-slate-400">whoami</span> or <span className="text-slate-400">uname -a</span>.</div>
                        )}
                        {warTermLines.map((line) => (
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
                                {line.error && <div className="break-words pl-4 text-rose-300">{line.error}</div>}
                                {line.exitCode !== undefined && (
                                  <div className="pl-4 text-[10px] text-slate-500">exit {line.exitCode}{line.durationMs != null ? ` · ${line.durationMs}ms` : ''}</div>
                                )}
                              </>
                            )}
                          </div>
                        ))}
                        <div ref={warTermEndRef} />
                      </div>
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-[12px] text-teal-300">$</span>
                        <input className="input min-w-0 flex-1 py-1.5 font-mono text-[12px]" value={warTermInput}
                          onChange={(e) => setWarTermInput(e.target.value)}
                          onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); runWarTerminalCommand(); } }}
                          placeholder={warTermBusy ? 'Waiting for agent response…' : `Command on ${warDevice.hostname || warDevice.name} (admin only)`}
                          aria-label="War room live terminal command"
                          disabled={warTermBusy || !!warDevice.revoked || warDevice.status === 'uninstalled'} />
                        <button type="button" className="btn !min-h-[32px] !px-3 !py-1 text-[11.5px]" onClick={runWarTerminalCommand}
                          disabled={warTermBusy || !warTermInput.trim() || !!warDevice.revoked || warDevice.status === 'uninstalled'}>
                          {warTermBusy ? 'Running…' : 'Run'}
                        </button>
                      </div>
                      <div className="text-[10px] leading-snug text-slate-500">Runs as the agent service account via signed jobs and is audit-logged. Full screen supports long output; Esc exits.</div>
                    </>
                  )}
                </div>
              </div>
              <div className="order-1 min-w-0 min-[1200px]:order-2">
                {chatPanel}
              </div>
              <div className="order-3 grid min-w-0 gap-3 min-[1200px]:sticky min-[1200px]:top-[3.25rem] min-[1200px]:max-h-[calc(100dvh-11rem)] min-[1200px]:overflow-y-auto">
{warReadiness && (
                  <div className="grid gap-2 rounded-lg border border-line/60 bg-white/[0.02] p-2.5">
                    <div className="flex flex-wrap items-center gap-2 text-[11px]">
                      <ShieldCheck size={13} className="text-accent-soft" aria-hidden="true" />
                      <span className="font-semibold uppercase tracking-wide text-slate-400">Control readiness</span>
                      <span className="font-mono text-[12px] text-slate-100">{warReadiness.overall?.score ?? 0}/100</span>
                      <span className="text-[10.5px] text-slate-500">{warReadiness.overall?.grade} · {warReadiness.overall?.connected} connected · {warReadiness.overall?.missing} gaps</span>
                      <Link to="/aidr?tab=readiness" className="ml-auto text-[10.5px] text-accent-soft hover:underline">Open readiness</Link>
                    </div>
                    <div className="grid gap-1.5 sm:grid-cols-4">
                      {Object.entries(warReadiness.overall?.layers ?? {}).map(([key, layer]: any) => (
                        <div key={key} className="min-w-0">
                          <div className="flex items-center justify-between gap-1 text-[10px] text-slate-500"><span className="truncate">{layer.label}</span><span className="font-mono text-slate-300">{layer.score}%</span></div>
                          <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                            <div className="h-full rounded-full" style={{ width: `${layer.score}%`, background: layer.score >= 80 ? '#2dd4bf' : layer.score > 0 ? '#facc15' : '#64748b' }} />
                          </div>
                        </div>
                      ))}
                    </div>
                    {(() => {
                      const hosts = warDetail?.affected_hosts ?? [];
                      const matched = (warReadiness.agents ?? []).filter((a: any) => hosts.includes(a.hostname));
                      return matched.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5 text-[10.5px] text-slate-500">
                          {matched.map((a: any) => (
                            <span key={a.id} className="rounded border border-line/60 px-1.5 py-0.5 font-mono">
                              {a.hostname}: {a.online ? 'online' : 'offline'} · EDR {a.edr ? 'on' : 'off'} · response {a.response ? 'on' : 'off'} · firewall {a.firewall ? 'on' : 'off'}
                            </span>
                          ))}
                        </div>
                      ) : null;
                    })()}
                  </div>
                )}
                <div className="card grid min-w-0 gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Activity size={14} className="text-accent-soft" aria-hidden="true" />
                    <h3 className="text-[13px] font-semibold text-slate-100">Live battleground</h3>
                    <span className="ml-auto text-[10.5px] text-slate-500">{warDetail?.ai_events?.length ?? 0} correlated event(s)</span>
                  </div>
                  {warDetail?.reviews?.[0] ? (
                    <div className="rounded-lg border border-line/60 bg-white/[0.02] p-2.5">
                      <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] text-slate-500">
                        <span className="font-semibold uppercase tracking-wide text-slate-400">AI triage</span>
                        <span className="font-mono">{warDetail.reviews[0].model}</span>
                        <span>confidence {Math.round((warDetail.reviews[0].confidence ?? 0) * 100)}%</span>
                        {(warDetail.reviews[0].mitre_techniques ?? []).slice(0, 5).map((mv: string) => <span key={mv} className="badge border border-violet-400/30 bg-violet-400/10 text-violet-200">{mv}</span>)}
                      </div>
                      <p className="mt-1.5 text-[12px] leading-relaxed text-slate-200">{warDetail.reviews[0].summary}</p>
                    </div>
                  ) : (
                    <div className="rounded-lg border border-amber-400/25 bg-amber-400/[0.04] px-2.5 py-2 text-[11.5px] text-amber-200/85">No AI review yet. Use <b>Run AI review</b> above to triage this incident and propose actions.</div>
                  )}
                  <div>
                    <div className="mb-1.5 flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-wide text-slate-500"><FileSearch size={12} aria-hidden="true" /> Recent events</div>
                    {(warDetail?.ai_events ?? []).length === 0 && <div className="text-[12px] text-slate-500">No correlated security events yet.</div>}
                    <div className="grid max-h-[260px] gap-1 overflow-y-auto pr-0.5">
                      {(warDetail?.ai_events ?? []).map((ev: any) => {
                        const tone = WAR_SEV_TONE[String(ev.severity || 'info').toLowerCase()] || '#94a3b8';
                        return (
                          <div key={ev.id} className="grid min-w-0 gap-0.5 rounded-md border border-line/50 bg-white/[0.015] px-2 py-1.5 text-[11px]">
                            <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                              <span className="badge shrink-0" style={{ background: tone + '1f', color: tone, border: `1px solid ${tone}4d` }}>{ev.severity || 'info'}</span>
                              <span className="font-mono text-[10.5px] text-slate-500">{ev.ts ? new Date(ev.ts * 1000).toLocaleTimeString() : ''}</span>
                              <span className="font-mono text-[10.5px] text-accent-soft">{ev.action || ev.category}</span>
                              <span className="text-[10.5px] text-slate-500">{ev.hostname || ev.source}</span>
                              {ev.src_ip && <span className="font-mono text-[10.5px] text-slate-400">{ev.src_ip}</span>}
                            </div>
                            <div className="min-w-0 break-words text-slate-300">{(ev.message || '').slice(0, 320)}</div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                  <div>
                    <div className="mb-1.5 flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-wide text-slate-500"><Clock size={12} aria-hidden="true" /> Timeline</div>
                    {(warDetail?.events ?? []).length === 0 && <div className="text-[12px] text-slate-500">No timeline entries yet.</div>}
                    <div className="grid max-h-[170px] gap-1 overflow-y-auto pr-0.5">
                      {[...(warDetail?.events ?? [])].slice(-8).reverse().map((ev: any) => (
                        <div key={ev.id} className="flex min-w-0 items-baseline gap-2 rounded border border-line/40 px-2 py-1 text-[11px]">
                          <Badge text={String(ev.kind)} />
                          <span className="min-w-0 flex-1 break-words text-slate-300">{ev.detail}</span>
                          <span className="shrink-0 text-[10px] text-slate-600">{ev.ts ? new Date(ev.ts * 1000).toLocaleTimeString() : ''}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="card grid min-w-0 gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <ShieldAlert size={14} className="text-accent-soft" aria-hidden="true" />
                    <h3 className="text-[13px] font-semibold text-slate-100">Response actions</h3>
                    <span className="ml-auto text-[10.5px] text-slate-500">
                      {(warDetail?.actions ?? []).filter((a: any) => a.status === 'pending_approval').length} pending
                    </span>
                  </div>
                  <div className="grid gap-1.5 rounded-md border border-line/60 bg-white/[0.02] p-2.5">
                    <div className="flex items-center gap-2 text-[10.5px] font-semibold uppercase tracking-wide text-slate-500"><ShieldAlert size={11} aria-hidden="true" /> Quick containment proposals</div>
                    {warQuickActions.length === 0 ? (
                      <div className="text-[11.5px] text-slate-500">No quick proposals from current evidence — ask the War Room AI for a containment plan or run AI review.</div>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {warQuickActions.map((sug) => (
                          <button key={`${sug.action_type}:${sug.target}`} type="button"
                            className={`btn-sec !min-h-[30px] !max-w-full !px-2.5 !py-1 text-left text-[11px] ${sug.action_type === 'isolate_host' ? '!border-rose-400/40 text-rose-200' : ''}`}
                            disabled={!!warBusy} onClick={() => proposeWarAction(sug.action_type, sug.target, sug.reason)} title={sug.reason}>
                            <Plus size={12} className="shrink-0" aria-hidden="true" /> <span className="truncate">{sug.action_type.replace(/_/g, ' ')} {sug.target}</span>
                          </button>
                        ))}
                      </div>
                    )}
                    <div className="text-[10.5px] leading-snug text-slate-500">Quick proposals are added as pending actions — approve them in the list below before execution.</div>
                  </div>
                  {(warDetail?.actions ?? []).filter((a: any) => a.status === 'pending_approval').length === 0 && (
                    <div className="rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-[11.5px] text-slate-500">No actions awaiting approval. Ask the War Room AI to draft a containment plan or run AI review.</div>
                  )}
                  {(warDetail?.actions ?? []).filter((a: any) => a.status === 'pending_approval').map((a: any) => (
                    <div key={a.id} className="grid min-w-0 gap-1.5 rounded-lg border border-amber-400/30 bg-amber-400/[0.04] px-2.5 py-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5 text-[11.5px]">
                        <span className="font-mono text-[10.5px] text-slate-500">#{a.id}</span>
                        <span className="badge border border-line/60 font-mono text-[10.5px] text-slate-200">{a.action_type}</span>
                        <span className="min-w-0 flex-1 break-all font-mono text-slate-100">{a.target}</span>
                        <span className="badge border border-line/60 text-[10px] text-slate-400">{a.mode === 'ai' ? 'AI suggested' : a.requested_by || 'manual'}</span>
                      </div>
                      {a.reason && <div className="break-words text-[11px] text-slate-400">{a.reason}</div>}
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button type="button" className="btn !min-h-[30px] !px-2.5 !py-1 text-[11px]" disabled={!!warBusy} onClick={() => warActionOp(a.id, 'approve')}><Check size={12} aria-hidden="true" /> {warBusy === `approve-${a.id}` ? 'Approving…' : 'Approve & execute'}</button>
                        <button type="button" className="btn-sec !min-h-[30px] !px-2.5 !py-1 text-[11px]" disabled={!!warBusy} onClick={() => warActionOp(a.id, 'reject')}><X size={12} aria-hidden="true" /> {warBusy === `reject-${a.id}` ? 'Rejecting…' : 'Reject'}</button>
                      </div>
                    </div>
                  ))}
                  {(warDetail?.actions ?? []).filter((a: any) => a.status !== 'pending_approval').length > 0 && (
                    <div className="grid gap-1 border-t border-line/60 pt-2">
                      <div className="text-[10.5px] font-semibold uppercase tracking-wide text-slate-500">Action history</div>
                      {(warDetail?.actions ?? []).filter((a: any) => a.status !== 'pending_approval').slice(0, 10).map((a: any) => (
                        <div key={a.id} className="flex min-w-0 flex-wrap items-center gap-1.5 rounded border border-line/50 px-2 py-1.5 text-[11px]">
                          <span className="font-mono text-[10.5px] text-slate-500">#{a.id}</span>
                          <span className="font-mono text-slate-200">{a.action_type}</span>
                          <span className="min-w-0 flex-1 break-all font-mono text-slate-300">{a.target}</span>
                          <Badge text={String(a.status).replace(/_/g, ' ')} />
                          {a.status === 'succeeded' && a.reversible && (
                            <button type="button" className="btn-sec !min-h-[26px] !px-2 !py-0.5 text-[10.5px]" disabled={!!warBusy} onClick={() => warActionOp(a.id, 'revert')}><Unlock size={11} aria-hidden="true" /> Revert</button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="text-[10.5px] leading-snug text-slate-500">Actions execute through the linked AVDS agent as signed jobs. Approvals and reverts are audited; High-alert mode can auto-execute eligible actions.</div>
                </div>

                <div className="card grid min-w-0 gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <FileSearch size={14} className="text-accent-soft" aria-hidden="true" />
                    <h3 className="text-[13px] font-semibold text-slate-100">Handoff &amp; notes</h3>
                    <span className="ml-auto text-[10.5px] text-slate-500">{(warDetail?.events ?? []).filter((e: any) => e.kind === 'note').length} note(s)</span>
                  </div>
                  <div className="grid gap-1.5">
                    <label className="grid gap-1 text-[10.5px] text-slate-500">Add a War Room note (decision, observation, action taken)
                      <textarea className="input min-h-[64px] w-full min-w-0 py-1.5 text-[12px]" value={warNotes} onChange={(e) => setWarNotes(e.target.value)} placeholder="e.g. Confirmed source IP blocked at edge; monitoring for re-entry…" aria-label="War Room note" />
                    </label>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={addWarNote} disabled={!warNotes.trim() || !!warBusy}><Plus size={12} aria-hidden="true" /> {warBusy === 'note' ? 'Adding…' : 'Add note'}</button>
                      <span className="text-[10.5px] text-slate-500">Appended to the incident timeline and included in handoff.</span>
                    </div>
                    {warNotesList.length > 0 && (
                      <div className="grid gap-1 border-t border-line/60 pt-2">
                        {warNotesList.map((e: any) => (
                          <div key={e.id} className="rounded border border-line/50 px-2 py-1.5 text-[11px] text-slate-300">
                            <span className="mr-1.5 font-mono text-[10px] text-slate-500">{e.ts ? new Date(e.ts * 1000).toLocaleTimeString() : ''}</span>{e.detail}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 border-t border-line/60 pt-2">
                    <button type="button" className="btn !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={generateWarHandoff} disabled={!warIncidentId || warHandoffBusy}>
                      <FileSearch size={13} aria-hidden="true" /> {warHandoffBusy ? 'Building handoff…' : 'Generate handoff'}
                    </button>
                    <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => warIncidentId && download(`/api/incidents/${warIncidentId}/report?format=pdf`, `incident-${warIncidentId}.pdf`)}>
                      <Download size={13} aria-hidden="true" /> PDF
                    </button>
                    <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => warIncidentId && download(`/api/incidents/${warIncidentId}/report`, `incident-${warIncidentId}.json`)}>
                      <Download size={13} aria-hidden="true" /> JSON
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {warHandoffOpen && warHandoff && createPortal(
        <div className="fixed inset-0 z-[90] flex items-stretch justify-center bg-black/80 p-0 backdrop-blur-sm sm:items-center sm:p-4"
          role="dialog" aria-modal="true" aria-labelledby="war-handoff-title"
          onMouseDown={(e) => { if (e.target === e.currentTarget) setWarHandoffOpen(false); }}>
          <div className="flex h-[100dvh] w-full min-w-0 flex-col overflow-hidden border border-line/70 bg-surface shadow-2xl sm:h-[min(94vh,940px)] sm:max-w-[1040px] sm:rounded-xl">
            <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line/70 bg-raised/70 px-4 py-3">
              <FileSearch size={16} className="text-accent-soft" aria-hidden="true" />
              <h3 id="war-handoff-title" className="min-w-0 flex-1 text-[14px] font-semibold text-slate-100">Handoff — incident #{warHandoff.incident_id}</h3>
              <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={copyWarHandoff}><Copy size={12} aria-hidden="true" /> {warHandoffCopied ? 'Copied' : 'Copy'}</button>
              <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={downloadWarHandoff}><Download size={12} aria-hidden="true" /> .md</button>
              <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => warIncidentId && download(`/api/incidents/${warIncidentId}/report?format=pdf`, `incident-${warIncidentId}.pdf`)}><Download size={12} aria-hidden="true" /> PDF</button>
              <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => setWarHandoffOpen(false)}><X size={13} aria-hidden="true" /> Close</button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto bg-black/15 p-4">
              <pre className="whitespace-pre-wrap break-words font-mono text-[11.5px] leading-relaxed text-slate-200">{warHandoff.markdown}</pre>
            </div>
          </div>
        </div>,
        document.body
      )}
    </Page>
  );
}
