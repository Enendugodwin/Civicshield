import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Activity, AlertTriangle, Bot, Check, ChevronRight, Clock, Copy, Download, FileSearch, Flame,
  Loader2, Lock, MessageSquare, Pencil, Plus, RotateCcw, ScanSearch, Search, Send, Server,
  ShieldCheck, Siren, Sparkles, Square, Trash2, Upload, X,
} from 'lucide-react';
import { api } from '../api';
import { Badge, Err, Page } from '../components/ui';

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
type Conv = { id: number; title: string; preview: string; updated_at: number };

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

  const send = async (text: string) => {
    const body = (text ?? '').trim();
    if (!body || busy) return;
    setErr('');
    let id = cid;
    if (id == null) {
      try {
        const c = await api.post('/api/ai/conversations', { title: body.slice(0, 60) });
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

  return (
    <Page title="AI Assistant" crumb="CivicShield / Security Workflow / AI Assistant"
      actions={
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="console-pill"><ShieldCheck size={12} className="text-accent-soft" aria-hidden="true" /> Grounded in live records</span>
          <span className="console-pill"><Lock size={12} className="text-accent-soft" aria-hidden="true" /> Writes need approval</span>
        </div>
      }>
      {err && <Err msg={err} retry={() => setErr('')} />}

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

        <section className="card flex h-[calc(100dvh-10.5rem)] min-h-[560px] min-w-0 flex-col overflow-hidden !p-0" aria-label="Assistant chat">
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line/70 bg-raised/50 px-3 py-2.5 sm:px-4">
            <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px] lg:hidden" onClick={() => setSideOpen(true)} aria-label="Open history"><MessageSquare size={13} aria-hidden="true" /> History</button>
            <div className="flex min-w-0 items-center gap-2">
              <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-accent/30 bg-accent/10 text-accent-soft" aria-hidden="true">
                <Bot size={16} />
              </span>
              <div className="min-w-0">
                <h2 className="truncate text-[13px] font-semibold text-slate-100">
                  {cid != null ? (convs.find((c) => c.id === cid)?.title || 'Assistant thread') : 'CivicShield Assistant'}
                </h2>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10.5px] text-slate-500">
                  <span className="inline-flex items-center gap-1">
                    <span className={`h-1.5 w-1.5 rounded-full ${busy ? 'animate-pulse bg-amber-400' : 'bg-emerald-400'}`} aria-hidden="true" />
                    {busy ? 'Working on your request…' : 'Ready'}
                  </span>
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
                  <div className="mx-auto grid h-14 w-14 place-items-center rounded-2xl border border-accent/30 bg-accent/10 text-accent-soft shadow-[0_0_36px_rgba(45,212,191,0.12)]" aria-hidden="true">
                    <Sparkles size={24} />
                  </div>
                  <div className="grid gap-1.5">
                    <h3 className="text-[18px] font-semibold tracking-tight text-slate-100">Ask your security console anything</h3>
                    <p className="mx-auto max-w-[36rem] text-[12.5px] leading-relaxed text-slate-400">
                      I investigate live assets, findings, AiDR events, incidents, threat feeds, host firewall and YARA scans.
                      Write actions create an approval task first and only run after you approve them.
                    </p>
                  </div>
                  <div className="grid gap-2 text-left sm:grid-cols-2">
                    {PROMPT_CARDS.map((p) => (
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
                placeholder={gone ? 'Conversation expired — start a new chat' : 'Ask about assets, findings, events, incidents, threats, firewall, YARA… (Ctrl+K to focus)'}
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
    </Page>
  );
}
