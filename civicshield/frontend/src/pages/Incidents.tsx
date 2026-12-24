import { useEffect, useMemo, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, Plus, RotateCcw, ShieldAlert, Siren, X } from 'lucide-react';
import { Link } from 'react-router-dom';
import { api } from '../api';
import { Badge, Empty, Err, Loading, Page, download } from '../components/ui';

const KINDS = ['observed', 'evidence', 'interpretation', 'suggestion', 'decision', 'note'];
const ACTION_TYPES = [
  'block_ip', 'unblock_ip', 'kill_process', 'quarantine_file', 'restore_file',
  'isolate_host', 'restore_host',
];
const STATUS_TONE: Record<string, string> = {
  pending_approval: '#f59e0b', queued: '#60a5fa', succeeded: '#22c55e', failed: '#ef4444',
  rejected: '#ef4444', reverted: '#94a3b8',
};
const TARGET_HINT: Record<string, string> = {
  block_ip: 'IP address to block',
  unblock_ip: 'IP address to unblock',
  kill_process: 'PID or process name',
  quarantine_file: 'File path to quarantine',
  restore_file: 'Quarantine ID or original file path',
  isolate_host: 'host',
  restore_host: 'host',
};

function Pill({ text }: { text: string }) {
  const c = STATUS_TONE[text] ?? '#94a3b8';
  return <span className="badge shrink-0" style={{ background: c + '1f', color: c, border: `1px solid ${c}4d` }}>{String(text).replace(/_/g, ' ')}</span>;
}

export default function Incidents() {
  const [items, setItems] = useState<any[]>([]);
  const [title, setTitle] = useState('');
  const [sev, setSev] = useState('medium');
  const [commander, setCommander] = useState('');
  const [err, setErr] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [sel, setSel] = useState<number | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [report, setReport] = useState<any>(null);
  const [summary, setSummary] = useState<any>(null);
  const [summarizing, setSummarizing] = useState(false);
  const [reviewBusy, setReviewBusy] = useState(false);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [evKind, setEvKind] = useState('observed');
  const [evText, setEvText] = useState('');
  const [linkFid, setLinkFid] = useState('');
  const [done, setDone] = useState<Record<string, boolean>>({});
  const [sevFilter, setSevFilter] = useState('all');
  const [hostFilter, setHostFilter] = useState('all');
  const [showNew, setShowNew] = useState(false);
  const [actionForm, setActionForm] = useState({ action_type: 'block_ip', target: '', reason: '' });

  const load = () => {
    api.get('/api/incidents').then((d: any) => setItems(d.items ?? d ?? [])).catch((e) => setErr(String(e))).finally(() => setLoading(false));
  };
  useEffect(() => { load(); }, []);

  const loadDetail = async (id: number) => {
    try { setDetail(await api.get(`/api/incidents/${id}`)); }
    catch (e: any) { setErr(String(e)); }
  };

  const open = async (id: number) => {
    setErr(''); setNotice(''); setSel(id); setReport(null); setSummary(null); setDone({}); setDetail(null);
    setActionForm({ action_type: 'block_ip', target: '', reason: '' });
    await loadDetail(id);
  };

  const closeIncident = () => {
    setSel(null); setDetail(null); setReport(null); setSummary(null); setDone({}); setErr('');
  };
  const incidentOpen = sel != null;
  useEffect(() => {
    if (!incidentOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSel(null); setDetail(null); setReport(null); setSummary(null); setDone({}); setErr('');
      }
    };
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [incidentOpen]);

  const refresh = async () => {
    load();
    if (sel != null) await loadDetail(sel);
  };

  const summarize = async () => {
    if (!sel) return;
    setErr(''); setSummarizing(true);
    try { setSummary(await api.post(`/api/incidents/${sel}/summary`, {})); }
    catch (e: any) { setErr(String(e)); } finally { setSummarizing(false); }
  };

  const reviewIncident = async () => {
    if (!sel || reviewBusy) return;
    setErr(''); setNotice(''); setReviewBusy(true);
    try {
      const res: any = await api.post(`/api/aidr/incidents/${sel}/review`, {});
      const rev = res.review || {};
      setNotice(`AI review complete (${rev.model || 'fallback'}): severity ${rev.severity || '—'}, confidence ${Math.round((rev.confidence ?? 0) * 100)}%.${(res.created_actions ?? []).length ? ` ${res.created_actions.length} action(s) suggested.` : ''}`);
      await refresh();
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setReviewBusy(false); }
  };

  const actionOp = async (id: number, op: 'approve' | 'reject' | 'revert') => {
    if (actionBusy) return;
    setErr(''); setNotice(''); setActionBusy(`${op}-${id}`);
    try {
      const row: any = await api.post(`/api/aidr/actions/${id}/${op}`, op === 'revert' ? { auto_approve: false } : {});
      if (op === 'approve') setNotice(`Action #${row.id} (${row.action_type} ${row.target}) approved and queued for execution.`);
      else if (op === 'reject') setNotice(`Action #${row.id} (${row.action_type} ${row.target}) rejected.`);
      else setNotice(`Revert action #${row.id} created and awaiting approval.`);
      await refresh();
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setActionBusy(null); }
  };

  const suggestAction = async (override?: { action_type: string; target: string; reason?: string }) => {
    if (!sel || actionBusy) return;
    const form = override ?? actionForm;
    const target = String(form.target || '').trim();
    if (!form.action_type || !target) { setErr('Action type and target are required to suggest an action.'); return; }
    setErr(''); setNotice(''); setActionBusy('suggest');
    try {
      const reason = String(form.reason || '').trim() || `Suggested by analyst for incident #${sel}`;
      const row: any = await api.post('/api/aidr/actions', {
        action_type: form.action_type, target,
        reason, incident_id: sel, asset_id: '', agent_id: '',
      });
      setActionForm({ action_type: 'block_ip', target: '', reason: '' });
      setNotice(`Suggested action #${row.id} (${row.action_type} ${row.target}) is pending approval. Review it above and approve or reject.`);
      await refresh();
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setActionBusy(null); }
  };

  const create = async () => {
    try { await api.post('/api/incidents', { title, severity: sev, commander }); setTitle(''); setCommander(''); setShowNew(false); load(); }
    catch (e: any) { setErr(String(e)); }
  };
  const assignCommander = async () => {
    if (!sel || !commander) return;
    try { await api.patch(`/api/incidents/${sel}`, { commander }); setCommander(''); await refresh(); }
    catch (e: any) { setErr(String(e)); }
  };
  const addEvent = async () => {
    if (!sel || !evText) return;
    try {
      await api.post(`/api/incidents/${sel}/events`, { kind: evKind, detail: evText });
      setEvText(''); await loadDetail(sel);
    } catch (e: any) { setErr(String(e)); }
  };
  const link = async () => {
    if (!sel || !linkFid) return;
    try {
      await api.post(`/api/incidents/${sel}/findings/${linkFid}`, {});
      setLinkFid(''); setReport(null); await loadDetail(sel);
    } catch (e: any) { setErr(String(e)); }
  };
  const unlink = async (fid: number) => {
    if (!sel) return;
    try { await api.del(`/api/incidents/${sel}/findings/${fid}`); setReport(null); await loadDetail(sel); }
    catch (e: any) { setErr(String(e)); }
  };
  const setStatus = async (status: string) => {
    if (!sel) return;
    try { await api.patch(`/api/incidents/${sel}`, { status }); await refresh(); }
    catch (e: any) { setErr(String(e)); }
  };
  const showReport = async () => {
    if (!sel) return;
    try { setReport(await api.get(`/api/incidents/${sel}/report`)); }
    catch (e: any) { setErr(String(e)); }
  };

  const allHosts = useMemo(() => {
    const set = new Set<string>();
    for (const x of items) for (const h of (x.affected_hosts ?? [])) if (h) set.add(String(h));
    return [...set].sort((a, b) => a.localeCompare(b));
  }, [items]);

  const filteredItems = useMemo(() => items.filter((x) => {
    if (sevFilter !== 'all' && String(x.severity ?? 'medium').toLowerCase() !== sevFilter) return false;
    if (hostFilter !== 'all' && !(x.affected_hosts ?? []).map(String).includes(hostFilter)) return false;
    return true;
  }), [items, sevFilter, hostFilter]);

  const actions: any[] = detail?.actions ?? [];
  const pendingActions = actions.filter((a) => a.status === 'pending_approval');
  const otherActions = actions.filter((a) => a.status !== 'pending_approval');
  const latestReview = detail?.reviews?.[0];
  const recommended: any[] = latestReview?.recommended_actions ?? [];

  const evidenceSuggestions = useMemo(() => {
    const out: { action_type: string; target: string; reason: string }[] = [];
    const seen = new Set<string>();
    const add = (action_type: string, target: string, reason: string) => {
      if (!action_type || !target) return;
      const key = `${action_type}:${target}`;
      if (seen.has(key)) return;
      if (actions.some((a: any) => a.action_type === action_type && String(a.target).toLowerCase() === target.toLowerCase()
        && ['pending_approval', 'queued', 'succeeded'].includes(a.status))) return;
      const existing = detail?.ai_events ?? [];
      const lowered = existing.map((e: any) => `${e.message || ''} ${e.src_ip || ''} ${e.file_path || ''} ${e.process || ''}`).join(' ').toLowerCase();
      if (!lowered.includes(target.toLowerCase())) return;
      if (action_type === 'block_ip' && (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(target) || target === '84.12.76.63')) return;
      seen.add(key);
      out.push({ action_type, target, reason });
    };
    for (const rec of recommended) add(rec.action_type, rec.target, rec.reason || 'Recommended by AI review');
    const events = detail?.ai_events ?? [];
    for (const ev of events) {
      if ((ev.category === 'yara' || ev.source === 'yara') && ev.file_path) add('quarantine_file', ev.file_path, `YARA match ${ev.rule_name || ''}`);
      else if (ev.src_ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(ev.src_ip) && (ev.category === 'auth' || ev.outcome)) add('block_ip', ev.src_ip, `Source IP in incident event: ${ev.action || ev.category || 'event'}`);
    }
    return out.slice(0, 4);
  }, [detail, recommended, actions]);

  const statusBtn = (s: string) => (
    <button key={s} className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" disabled={detail.status === s} onClick={() => setStatus(s)}>{s}</button>
  );

  return (
    <Page title="Incident Response" crumb="CivicShield / Resilience / Incidents"
      actions={<span className="text-[11px] text-slate-500">{filteredItems.length} of {items.length} incidents</span>}>
      {err && <Err msg={err} retry={() => setErr('')} />}
      {notice && (
        <div role="status" className="flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-[12.5px] text-emerald-200">
          <Check size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span className="min-w-0 break-words">{notice}</span>
          <button className="ml-auto shrink-0 text-slate-400 hover:text-white" onClick={() => setNotice('')} aria-label="Dismiss notice"><X size={13} /></button>
        </div>
      )}

      <div className="card grid min-w-0 gap-2">
        <div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
          <label className="grid min-w-0 gap-1 text-[11px] text-slate-500">Severity
            <select className="input min-w-0" value={sevFilter} onChange={(e) => setSevFilter(e.target.value)} aria-label="Severity">
              <option value="all">All</option>
              <option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option>
            </select>
          </label>
          <label className="grid min-w-0 gap-1 text-[11px] text-slate-500">Affected host
            <select className="input min-w-0" value={hostFilter} onChange={(e) => setHostFilter(e.target.value)} aria-label="Affected host">
              <option value="all">All affected hosts</option>
              {allHosts.map((h) => <option key={h} value={h}>{h}</option>)}
            </select>
          </label>
          <button className="btn w-full sm:w-auto" onClick={() => setShowNew((v) => !v)} aria-expanded={showNew}>
            {showNew ? 'Cancel' : '+ New incident'}
          </button>
        </div>
        {showNew && (
          <div className="grid gap-2 border-t border-line/60 pt-2 sm:grid-cols-[1fr_140px_180px_auto]">
            <input className="input" placeholder="New incident title" value={title} onChange={(e) => setTitle(e.target.value)} aria-label="New incident title" />
            <select className="input" value={sev} onChange={(e) => setSev(e.target.value)} aria-label="New incident severity">
              <option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option>
            </select>
            <input className="input" placeholder="Commander (optional)" value={commander} onChange={(e) => setCommander(e.target.value)} aria-label="Commander" />
            <button className="btn" onClick={create} disabled={!title}>Create</button>
          </div>
        )}
        <div className="text-[11px] text-slate-500">
          Showing {filteredItems.length} of {items.length} incident{items.length === 1 ? '' : 's'}
          {allHosts.length > 0 ? ` · affected hosts: ${allHosts.join(', ')}` : ' · no affected hosts recorded'}
        </div>
      </div>

      <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3 items-start">
        <div className="contents">
          {loading ? <Loading msg="Loading incidents" /> : items.length === 0 ? <Empty msg="No incidents recorded." /> : filteredItems.length === 0 ? <Empty msg="No incidents match these filters." /> : filteredItems.map((x: any) => (
            <button key={x.id} onClick={() => open(x.id)}
              className={`card text-left min-w-0 w-full ${sel === x.id ? '!border-emerald-400' : ''}`}>
              <div className="flex items-center gap-2 min-w-0"><span className="text-slate-500 text-[12px] shrink-0">#{x.id}</span>
                <span className="font-semibold text-slate-100 truncate min-w-0">{x.title}</span></div>
              <div className="mt-1 flex gap-1 flex-wrap"><Badge text={String(detail?.id === x.id ? detail.status : x.status)} />
                <Badge text={String(x.severity ?? 'medium')} />
                {x.ai_status === 'reviewed' ? <span className="badge border border-teal-400/30 bg-teal-400/10 text-[10px] text-teal-200">AI reviewed</span> : x.ai_status === 'pending' ? <span className="badge border border-amber-400/30 bg-amber-400/10 text-[10px] text-amber-200">AI pending</span> : null}
                {(x.affected_hosts ?? []).length > 0 && <span className="w-full truncate text-[10px] text-slate-500" title={(x.affected_hosts ?? []).join(', ')}>Hosts: {(x.affected_hosts ?? []).join(', ')}</span>}
                {(detail?.id === x.id ? detail.commander : x.commander) && <span className="text-[10px] text-slate-500">{detail?.id === x.id ? detail.commander : x.commander}</span>}</div>
            </button>
          ))}
        </div>


      </div>
      {sel != null && createPortal(
        <div className="fixed inset-0 z-[90] flex items-stretch justify-center bg-black/80 p-0 backdrop-blur-sm sm:items-center sm:p-4"
          role="dialog" aria-modal="true" aria-labelledby="incident-dialog-title"
          onMouseDown={(e) => { if (e.target === e.currentTarget) closeIncident(); }}>
          <div className="flex h-[100dvh] w-full min-w-0 flex-col overflow-hidden border border-line/70 bg-surface shadow-2xl sm:h-[min(95vh,960px)] sm:max-w-[1440px] sm:rounded-xl">
            <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line/70 bg-raised/70 px-4 py-3">
              <ShieldAlert size={16} className="text-accent-soft" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <h3 id="incident-dialog-title" className="min-w-0 truncate text-[14px] font-semibold text-slate-100">
                  {detail ? `#${detail.id} ${detail.title}` : `#${sel} Loading incident…`}
                </h3>
                <div className="text-[11px] text-slate-500">Incident Response · full-screen review · Esc to close</div>
              </div>
              <Link to={`/assistant?mode=war&incident=${sel}`} className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]">
                <Siren size={13} aria-hidden="true" /> Open War Room
              </Link>
              <button type="button" className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={closeIncident}>
                <X size={14} aria-hidden="true" /> Close
              </button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto p-3 sm:p-4">
              {!detail ? <Loading msg="Loading incident" /> : (
                <div className="mx-auto grid w-full max-w-6xl gap-3">

            <div className="card grid gap-2">
              <div className="flex flex-wrap items-start gap-2">
                <div className="min-w-[min(100%,20rem)] flex-1">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-100">#{detail.id} {detail.title}</span>
                    <Badge text={String(detail.status)} />
                    <Badge text={String(detail.severity ?? 'medium')} />
                    {detail.ai_status === 'reviewed' ? <span className="badge border border-teal-400/30 bg-teal-400/10 text-[11px] text-teal-200">AI reviewed</span> : detail.ai_status === 'pending' ? <span className="badge border border-amber-400/30 bg-amber-400/10 text-[11px] text-amber-200">AI review pending</span> : null}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
                    <span>Commander: {detail.commander || 'unassigned'}</span>
                    {detail.source && <span>Source: {detail.source}</span>}
                    {detail.category && <span>Category: {detail.category}</span>}
                    {(detail.affected_hosts ?? []).length > 0 && <span>Affected hosts: <span className="font-mono text-slate-300">{detail.affected_hosts.join(', ')}</span></span>}
                    <span>{detail.event_count ?? 0} linked event(s)</span>
                  </div>
                </div>
                <div className="flex max-w-full flex-wrap items-center gap-1.5">
                  {['open', 'contained', 'resolved'].map(statusBtn)}
                  <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={showReport}>Report</button>
                  <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={summarize} disabled={summarizing}>{summarizing ? 'Summarizing…' : 'Summary'}</button>
                  <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => download(`/api/incidents/${sel}/report`, `incident-${sel}.json`)}>JSON</button>
                  <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={() => download(`/api/incidents/${sel}/report?format=pdf`, `incident-${sel}.pdf`)}>PDF</button>
                </div>
              </div>
              <div className="flex flex-col gap-1.5 sm:flex-row">
                <input className="input min-w-0 flex-1" placeholder="Assign commander" value={commander} onChange={(e) => setCommander(e.target.value)} aria-label="Assign commander" />
                <button className="btn-sec" onClick={assignCommander} disabled={!commander}>Assign</button>
              </div>
            </div>

            {/* Review + AI triage */}
            <div className="card grid min-w-0 gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldAlert size={15} className="text-accent-soft" aria-hidden="true" />
                <h3 className="text-[13px] font-semibold text-slate-100">Review &amp; AI triage</h3>
                {latestReview && (
                  <>
                    <span className="font-mono text-[10.5px] text-slate-500">model: {latestReview.model}</span>
                    <Badge text={String(latestReview.severity)} />
                    <span className="text-[11px] text-slate-400">confidence {Math.round((latestReview.confidence ?? 0) * 100)}%</span>
                    <span className="text-[10.5px] text-slate-500">{new Date((latestReview.created_at || 0) * 1000).toLocaleString()}</span>
                  </>
                )}
                <button className="btn ml-auto !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" onClick={reviewIncident} disabled={reviewBusy}>
                  <ShieldAlert size={13} aria-hidden="true" /> {reviewBusy ? 'Reviewing…' : latestReview ? 'Re-run AI review' : 'Run AI review'}
                </button>
              </div>
              {!latestReview ? (
                <div className="text-[12.5px] text-slate-500">
                  {detail.ai_status === 'pending' ? 'AI review is queued and will run automatically in the background, or run it now.' : 'No AI review yet. Run AI review to get a grounded summary, MITRE techniques and suggested actions.'}
                </div>
              ) : (
                <>
                  <p className="min-w-0 whitespace-pre-wrap break-words text-[13px] text-slate-200">{latestReview.summary}</p>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(latestReview.mitre_techniques ?? []).map((m: string) => <span key={m} className="badge border border-violet-400/30 bg-violet-400/10 text-violet-200">{m}</span>)}
                    {latestReview.false_positive_likelihood && <span className="text-[11px] text-slate-500">false-positive likelihood: {latestReview.false_positive_likelihood}</span>}
                  </div>
                  {(latestReview.next_steps ?? []).length > 0 && (
                    <ul className="grid list-disc gap-1 pl-5 text-[12.5px] text-slate-300">
                      {latestReview.next_steps.map((s: string, i: number) => <li key={i} className="min-w-0 break-words">{s}</li>)}
                    </ul>
                  )}
                  {recommended.length > 0 && (
                    <div className="grid gap-1.5 border-t border-line/60 pt-2">
                      <div className="text-[10.5px] font-semibold uppercase tracking-wide text-slate-500">AI recommended actions</div>
                      {recommended.map((rec: any, i: number) => {
                        const already = actions.some((a: any) => a.action_type === rec.action_type && String(a.target).toLowerCase() === String(rec.target).toLowerCase() && ['pending_approval', 'queued', 'succeeded'].includes(a.status));
                        return (
                          <div key={i} className="flex min-w-0 flex-wrap items-center gap-2 rounded-md border border-line/60 bg-white/[0.02] px-2 py-1.5 text-[12px]">
                            <span className="badge border border-line/60 font-mono text-[10.5px] text-slate-300">{rec.action_type}</span>
                            <span className="min-w-0 break-all font-mono text-[11.5px] text-slate-100">{rec.target}</span>
                            <span className="min-w-0 flex-1 break-words text-[11px] text-slate-500">{rec.reason}</span>
                            {already ? <span className="text-[10.5px] text-teal-300">already suggested</span> : (
                              <button className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px]" disabled={actionBusy === 'suggest'}
                                onClick={() => suggestAction({ action_type: rec.action_type, target: rec.target, reason: rec.reason || 'AI recommended action' })}>Suggest action</button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </>
              )}
            </div>

            {/* Action decisions: suggested -> approve / reject */}
            <div className="card grid min-w-0 gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-[13px] font-semibold text-slate-100">Action decisions</h3>
                <span className="text-[11px] text-slate-500">{pendingActions.length} awaiting approval · {otherActions.length} completed/history</span>
              </div>

              {pendingActions.length === 0 ? (
                <div className="rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-[12px] text-slate-500">
                  No actions awaiting approval. Use a suggested action or the form below to propose one.
                </div>
              ) : (
                <div className="grid gap-1.5">
                  <div className="text-[10.5px] font-semibold uppercase tracking-wide text-amber-300">Suggested — awaiting your decision</div>
                  {pendingActions.map((a: any) => (
                    <div key={a.id} className="grid min-w-0 gap-1.5 rounded-md border border-amber-400/30 bg-amber-400/[0.04] px-2.5 py-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[11px] text-slate-500">#{a.id}</span>
                        <span className="badge border border-line/60 font-mono text-[10.5px] text-slate-200">{a.action_type}</span>
                        <span className="min-w-0 flex-1 break-all font-mono text-[12px] text-slate-100">{a.target}</span>
                        <Pill text={a.status} />
                        <span className="badge border border-line/60 text-[10px] text-slate-400">{a.mode === 'ai' ? 'AI suggested' : `suggested by ${a.requested_by || 'analyst'}`}</span>
                      </div>
                      {a.reason && <div className="min-w-0 break-words text-[11.5px] text-slate-400">{a.reason}</div>}
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button className="btn !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" disabled={!!actionBusy}
                          onClick={() => actionOp(a.id, 'approve')}><Check size={12} aria-hidden="true" /> {actionBusy === `approve-${a.id}` ? 'Approving…' : 'Approve & execute'}</button>
                        <button className="btn-sec !min-h-[32px] !px-2.5 !py-1 text-[11.5px]" disabled={!!actionBusy}
                          onClick={() => actionOp(a.id, 'reject')}><X size={12} aria-hidden="true" /> {actionBusy === `reject-${a.id}` ? 'Rejecting…' : 'Reject'}</button>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {otherActions.length > 0 && (
                <details className="rounded-md border border-line/60 bg-white/[0.015]">
                  <summary className="cursor-pointer px-2.5 py-2 text-[11.5px] text-slate-400 hover:text-slate-200">Action history ({otherActions.length})</summary>
                  <div className="grid gap-1.5 border-t border-line/60 p-2">
                    {otherActions.map((a: any) => (
                      <div key={a.id} className="grid min-w-0 gap-1 rounded-md border border-line/50 px-2.5 py-2 text-[11.5px]">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                          <span className="font-mono text-[10.5px] text-slate-500">#{a.id}</span>
                          <span className="font-mono text-slate-200">{a.action_type}</span>
                          <span className="min-w-0 flex-1 break-all font-mono text-slate-300">{a.target}</span>
                          <Pill text={a.status} />
                          <span className="text-[10px] text-slate-500">{a.mode === 'ai' ? 'AI' : a.mode === 'auto' ? 'auto' : a.requested_by || 'analyst'}</span>
                          {a.status === 'succeeded' && a.reversible && !actions.some((x: any) => x.revert_of === a.id && x.status !== 'failed' && x.status !== 'rejected') && (
                            <button className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px]" disabled={!!actionBusy}
                              onClick={() => actionOp(a.id, 'revert')}><RotateCcw size={11} aria-hidden="true" /> Revert</button>
                          )}
                        </div>
                        {a.reason && <div className="min-w-0 break-words text-[10.5px] text-slate-500">{a.reason}</div>}
                        {a.error && <div className="min-w-0 break-words text-[11px] text-red-300">Error: {a.error}</div>}
                        {a.status === 'succeeded' && a.result && Object.keys(a.result).length > 0 && (
                          <details>
                            <summary className="cursor-pointer text-[10.5px] text-slate-500 hover:text-slate-300">Execution result</summary>
                            <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded border border-line/50 bg-black/25 p-2 font-mono text-[10px] text-slate-300">{JSON.stringify(a.result, null, 2)}</pre>
                          </details>
                        )}
                      </div>
                    ))}
                  </div>
                </details>
              )}

              <div className="grid gap-2 border-t border-line/60 pt-2">
                <div className="text-[10.5px] font-semibold uppercase tracking-wide text-slate-500">Suggest an action</div>
                {evidenceSuggestions.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-slate-500">From incident evidence:</span>
                    {evidenceSuggestions.map((s) => (
                      <button key={`${s.action_type}:${s.target}`} className="btn-sec !min-h-[28px] !px-2 !py-1 text-[11px]"
                        disabled={actionBusy === 'suggest'} onClick={() => suggestAction(s)} title={s.reason}>
                        + {s.action_type} {s.target}
                      </button>
                    ))}
                  </div>
                )}
                <div className="grid gap-1.5 sm:grid-cols-[150px_1fr_1fr_auto]">
                  <select className="input min-w-0" value={actionForm.action_type}
                    onChange={(e) => setActionForm({ ...actionForm, action_type: e.target.value })}
                    aria-label="Suggested action type">
                    {ACTION_TYPES.map((a) => <option key={a} value={a}>{a}</option>)}
                  </select>
                  <input className="input min-w-0" placeholder={TARGET_HINT[actionForm.action_type] || 'Target'} value={actionForm.target}
                    onChange={(e) => setActionForm({ ...actionForm, target: e.target.value })} aria-label="Suggested action target" />
                  <input className="input min-w-0" placeholder="Reason / evidence (optional)" value={actionForm.reason}
                    onChange={(e) => setActionForm({ ...actionForm, reason: e.target.value })} aria-label="Suggested action reason" />
                  <button className="btn !min-h-[36px]" onClick={() => suggestAction()} disabled={actionBusy === 'suggest' || !actionForm.target.trim()}>
                    <Plus size={13} aria-hidden="true" /> {actionBusy === 'suggest' ? 'Suggesting…' : 'Suggest action'}
                  </button>
                </div>
                <p className="text-[10.5px] text-slate-500">
                  Suggested actions are queued with status <span className="text-amber-300">pending approval</span>. They do not run until an operator approves them above. Approval executes through the AVDS agent with an audit record.
                </p>
              </div>
            </div>

            {/* Correlated security events */}
            {(detail.ai_events ?? []).length > 0 && (
              <div className="card grid min-w-0 gap-2">
                <h3 className="text-[11px] uppercase tracking-wide text-slate-500">Correlated security events ({detail.ai_events.length})</h3>
                <div className="grid max-h-[220px] gap-1 overflow-y-auto pr-0.5">
                  {detail.ai_events.slice(0, 10).map((ev: any) => (
                    <div key={ev.id} className="flex min-w-0 flex-wrap items-baseline gap-2 rounded border border-line/40 px-2 py-1 text-[11.5px]">
                      <Badge text={String(ev.severity)} />
                      <span className="font-mono text-[10.5px] text-slate-500">{new Date((ev.ts || 0) * 1000).toLocaleString()}</span>
                      <span className="font-mono text-[10.5px] text-accent-soft">{ev.action || ev.category}</span>
                      <span className="text-[10.5px] text-slate-500">{ev.hostname || ev.source}</span>
                      {ev.src_ip && <span className="font-mono text-[10.5px] text-slate-400">{ev.src_ip}</span>}
                      <span className="min-w-0 flex-1 break-words text-slate-300">{(ev.message || '').slice(0, 220)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Timeline */}
            <div className="card">
              <h3 className="text-[11px] uppercase tracking-wide text-slate-500 mb-2">Timeline — observed vs interpreted vs suggested</h3>
              <div className="grid gap-1.5 max-h-[260px] overflow-auto">
                {(detail.events ?? []).length === 0 && <div className="text-[12px] text-slate-500">No events yet. Record the first observation below.</div>}
                {(detail.events ?? []).map((e: any) => (
                  <div key={e.id} className="flex gap-2 text-[12px] items-baseline flex-wrap min-w-0">
                    <Badge text={e.kind} />
                    <span className="text-slate-300 flex-1 min-w-0 break-words">{e.detail}</span>
                    <span className="text-slate-600 text-[11px] whitespace-nowrap">{new Date(e.ts * 1000).toLocaleString()}</span>
                  </div>
                ))}
              </div>
              <div className="flex flex-col sm:flex-row gap-2 mt-2">
                <select className="input sm:max-w-[160px]" value={evKind} onChange={(e) => setEvKind(e.target.value)} aria-label="Event kind">
                  {KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
                </select>
                <input className="input" placeholder="Record event (facts only — no invented timestamps)" value={evText} onChange={(e) => setEvText(e.target.value)} aria-label="Event detail" />
                <button className="btn" onClick={addEvent} disabled={!evText}>Record</button>
              </div>
            </div>

            {/* Linked findings */}
            <div className="card">
              <h3 className="text-[11px] uppercase tracking-wide text-slate-500 mb-2">Linked findings ({(detail.findings ?? []).length})</h3>
              {(detail.findings ?? []).map((f: any) => (
                <div key={f.id} className="flex items-center gap-2 text-[12px] py-1 border-t border-line/60 flex-wrap min-w-0">
                  <Badge text={String(f.severity)} />
                  <span className="text-slate-200 break-words min-w-0">{f.rule_id}</span>
                  <span className="text-slate-500 whitespace-nowrap">asset {f.asset_id}</span>
                  <button className="ml-auto text-slate-500 hover:text-red-300 min-h-[44px] px-2" onClick={() => unlink(f.id)}>Unlink</button>
                </div>
              ))}
              <div className="flex flex-col sm:flex-row gap-2 mt-2">
                <input className="input" placeholder="Finding ID to link" value={linkFid} onChange={(e) => setLinkFid(e.target.value)} aria-label="Finding ID to link" />
                <button className="btn-sec" onClick={link} disabled={!linkFid}>Link finding</button>
              </div>
            </div>

            {summary && (
              <div className="card grid gap-2">
                <h3 className="text-[11px] uppercase tracking-wide text-slate-500">AI summary ({summary.model_used}) — grounded in recorded evidence</h3>
                <p className="text-[13px] text-slate-200">{summary.summary}</p>
                {summary.missing_evidence?.length > 0 && (
                  <div className="text-[12px] text-amber-300">Missing evidence: {summary.missing_evidence.join(' · ')}</div>
                )}
                <div className="text-[11px] text-slate-500">{summary.note}</div>
              </div>
            )}
            {report && (
              <div className="card grid gap-2">
                <h3 className="text-[11px] uppercase tracking-wide text-slate-500">Containment checklist (derived, requires human approval)</h3>
                {report.containment.length === 0 && <div className="text-[12px] text-slate-500">Link a finding to generate containment steps.</div>}
                {report.containment.map((s: string) => (
                  <label key={s} className="flex items-start gap-2 text-[13px] text-slate-200 cursor-pointer">
                    <input type="checkbox" className="mt-1" checked={!!done[s]} onChange={() => setDone((d) => ({ ...d, [s]: !d[s] }))} />
                    <span className={done[s] ? 'line-through text-slate-500' : ''}>{s}</span>
                  </label>
                ))}
                <div className="text-[11px] text-slate-500">{report.synthetic_note}</div>
                {report.decisions.length > 0 && (
                  <div className="text-[12px] text-slate-400">Recorded decisions: {report.decisions.join(' · ')}</div>
                )}
              </div>
            )}
                </div>
              )}
            </div>
          </div>
        </div>,
        document.body
      )}
    </Page>
  );
}
