import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bot, ChevronDown, Network, ScanSearch, Wrench } from 'lucide-react';
import { api } from '../api';
import { Badge, Empty, Err, Loading, Page } from '../components/ui';

const PAGE = 25;
type ViewMode = 'compact' | 'expanded';

export default function Findings() {
  const [items, setItems] = useState<any[]>([]);
  const [sev, setSev] = useState('');
  const [status, setStatus] = useState('');
  const [workflow, setWorkflow] = useState('open');
  const [source, setSource] = useState('');
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState<number | null>(null);
  const [risk, setRisk] = useState<any>(null);
  const [impact, setImpact] = useState<any>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [limit, setLimit] = useState(PAGE);
  const [wf, setWf] = useState({ workflow: 'acknowledged', assignee: '', reason: '' });
  const [notice, setNotice] = useState('');
  const [checking, setChecking] = useState(false);
  const [view, setView] = useState<ViewMode>(() => (localStorage.getItem('cs_findings_view') === 'compact' ? 'compact' : 'expanded'));
  const [selectedAssets, setSelectedAssets] = useState<string[]>([]);
  const [assetMenuOpen, setAssetMenuOpen] = useState(false);
  const assetMenuRef = useRef<HTMLDivElement | null>(null);

  const changeView = (next: ViewMode) => {
    setView(next);
    try { localStorage.setItem('cs_findings_view', next); } catch { /* ignore */ }
  };

  useEffect(() => {
    if (!assetMenuOpen) return;
    const close = (e: MouseEvent) => {
      if (assetMenuRef.current && !assetMenuRef.current.contains(e.target as Node)) setAssetMenuOpen(false);
    };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [assetMenuOpen]);
  const toggleAsset = (id: string) => {
    setSelectedAssets((prev) => prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]);
  };
  const assetCounts = useMemo(() => {
    const out: Record<string, number> = {};
    for (const item of items) {
      const key = String(item.asset_id);
      out[key] = (out[key] ?? 0) + 1;
    }
    return out;
  }, [items]);
  const sortedAssets = useMemo(() => [...assets].sort((a, b) =>
    String(a.name || a.hostname || '').localeCompare(String(b.name || b.hostname || ''))), [assets]);

  const runArchChecks = async () => {
    setErr(''); setChecking(true);
    try {
      const r = await api.post('/api/architecture/checks/raise', {});
      setNotice(`Architecture checks: ${r.hit_count} hit${r.hit_count === 1 ? '' : 's'} — +${r.created} new, ${r.reopened} reopened, ${r.resolved_stale} resolved.`);
      load();
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setChecking(false); }
  };
  const load = () => {
    api.get('/api/findings').then((d: any) => setItems(d.items ?? d ?? [])).catch((e) => setErr(String(e))).finally(() => setLoading(false));
  };
  useEffect(() => { load(); api.get('/api/assets').then((d: any) => setAssets(d.items ?? d ?? [])).catch(() => {}); }, []);
  const assetName = (id: any) => {
    const a = assets.find((x) => String(x.id) === String(id));
    return a ? a.name || a.hostname : `Asset ${id}`;
  };
  const sourceOf = (x: any) => x.source ?? (/^(CVE-|UBUNTU-CVE-|DEBIAN-CVE-|USN-|GHSA-|DSA-)/.test(String(x.rule_id)) ? 'vulnerability' : String(x.rule_id).startsWith('AR-') ? 'architecture' : 'configuration');
  const adviseryHref = (rid: string) => /^CVE-/.test(rid) ? `https://nvd.nist.gov/vuln/detail/${rid}` : `https://osv.dev/list?q=${encodeURIComponent(rid)}`;
  const filtered = useMemo(() => items.filter((x) =>
    (!selectedAssets.length || selectedAssets.includes(String(x.asset_id))) &&
    (!sev || (x.priority ?? x.severity ?? '').toLowerCase() === sev) &&
    (!status || (x.status ?? '').toLowerCase() === status) &&
    (!source || sourceOf(x) === source) &&
    (!workflow || (x.workflow ?? 'open') === workflow))
    .sort((a, b) => (b.score ?? 0) - (a.score ?? 0)), [items, selectedAssets, sev, status, source, workflow]);
  useEffect(() => { setLimit(PAGE); setOpen(null); }, [selectedAssets, sev, status, source, workflow]);

  const sel = 'input w-full sm:max-w-[175px]';
  const inspect = async (f: any) => {
    if (open === f.id) { setOpen(null); return; }
    setOpen(f.id); setRisk(null); setImpact(null);
    setWf({ workflow: f.workflow ?? 'open', assignee: f.assignee ?? '', reason: '' });
    try {
      const [r, i] = await Promise.all([
        api.get(`/api/risk/${f.id}`),
        api.get(`/api/impact?asset_id=${f.asset_id}`).catch(() => null),
      ]);
      setRisk(r); setImpact(i);
    } catch (e: any) { setErr(String(e)); }
  };
  const saveWorkflow = async (f: any) => {
    try {
      await api.patch(`/api/findings/${f.id}`, wf);
      setOpen(null); load();
    } catch (e: any) { setErr(String(e)); }
  };
  const shown = filtered.slice(0, limit);

  const actionsFor = (f: any) => (
    <>
      {sourceOf(f) === 'vulnerability' && (
        <a className="btn-sec shrink-0" href={adviseryHref(String(f.rule_id))} target="_blank" rel="noreferrer">{String(f.rule_id).startsWith('CVE-') ? 'NVD advisory' : 'OSV advisory'}</a>
      )}
      <Link className="btn-sec shrink-0" title="Ask the assistant about this finding"
        to={`/assistant?q=${encodeURIComponent(`Tell me about finding #${f.id}`)}`}>
        <Bot size={12} aria-hidden="true" /> Ask AI
      </Link>
      {sourceOf(f) === 'architecture' && (
        <Link className="btn-sec shrink-0" title="Open the dependency graph behind this finding" to="/map">
          <Network size={12} aria-hidden="true" /> Map
        </Link>
      )}
      <Link className="btn-sec shrink-0" to={`/remediation?finding=${f.id}`}>
        <Wrench size={12} aria-hidden="true" /> Remediate
      </Link>
    </>
  );

  return (
    <Page title="Findings and Risk" crumb="CivicShield / Security Workflow / Findings"
      actions={<span className="flex flex-wrap items-center gap-2">
        <span className="text-[12px] text-slate-400">{filtered.length} of {items.length} findings</span>
        <div className="flex rounded-lg border border-line p-0.5" role="group" aria-label="Findings view density">
          {(['compact', 'expanded'] as ViewMode[]).map((mode) => (
            <button key={mode} type="button" onClick={() => changeView(mode)} aria-pressed={view === mode}
              className={`rounded-md px-2.5 py-1 text-[12px] capitalize transition-colors ${view === mode ? 'bg-white/[0.08] text-white' : 'text-slate-400 hover:text-slate-200'}`}>
              {mode}
            </button>
          ))}
        </div>
        <button className="btn-sec" onClick={runArchChecks} disabled={checking} title="Evaluate AR-* structural checks and raise findings">
          <ScanSearch size={12} aria-hidden="true" /> {checking ? 'Checking…' : 'Run checks'}
        </button>
      </span>}>
      {err && <Err msg={err} />}
      {notice && <div className="card border-emerald-500/40 text-[12.5px] text-emerald-200">{notice}</div>}
      <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap">
        <select className={sel} value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Filter by priority">
          <option value="">All priorities</option><option value="critical">Critical</option><option value="high">High</option>
          <option value="moderate">Moderate</option><option value="low">Low</option><option value="informational">Informational</option>
        </select>
        <select className={sel} value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
          <option value="">All statuses</option><option value="confirmed">Confirmed</option><option value="inferred">Inferred</option><option value="simulated">Simulated</option>
        </select>
        <select className={sel} value={workflow} onChange={(e) => setWorkflow(e.target.value)} aria-label="Filter by workflow">
          <option value="">All workflows</option><option value="open">Open</option><option value="acknowledged">Acknowledged</option>
          <option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option>
        </select>
        <select className={sel} value={source} onChange={(e) => setSource(e.target.value)} aria-label="Filter by detection source">
          <option value="">All sources</option><option value="configuration">Configuration checks</option><option value="vulnerability">Known CVEs</option><option value="architecture">Architecture graph</option>
        </select>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-auto" ref={assetMenuRef}>
          <button type="button" className="btn-sec w-full justify-between sm:min-w-[220px]" onClick={() => setAssetMenuOpen((v) => !v)}
            aria-expanded={assetMenuOpen} aria-haspopup="true" aria-label="Filter findings by asset">
            <span className="truncate">
              {selectedAssets.length === 0 ? 'All assets'
                : selectedAssets.length === 1 ? assetName(selectedAssets[0])
                  : `${selectedAssets.length} assets selected`}
            </span>
            <ChevronDown size={14} aria-hidden="true" className={`shrink-0 transition-transform ${assetMenuOpen ? 'rotate-180' : ''}`} />
          </button>
          {assetMenuOpen && (
            <div className="absolute left-0 top-full z-40 mt-1 w-80 max-w-[calc(100vw-2rem)] rounded-lg border border-line bg-surface p-2 shadow-float">
              <div className="mb-1.5 flex items-center justify-between gap-2 px-1">
                <span className="text-[10.5px] font-semibold uppercase tracking-wide text-slate-400">Select assets</span>
                <button type="button" className="text-[11px] text-accent-soft hover:underline" onClick={() => setSelectedAssets([])}>Clear all</button>
              </div>
              <div className="max-h-64 overflow-y-auto">
                {sortedAssets.length === 0 && <div className="px-1.5 py-2 text-[12px] text-slate-500">No assets available.</div>}
                {sortedAssets.map((a: any) => {
                  const id = String(a.id);
                  const checked = selectedAssets.includes(id);
                  return (
                    <label key={id} className="flex cursor-pointer items-center gap-2 rounded-md px-1.5 py-1.5 text-[12.5px] text-slate-200 hover:bg-white/[0.05]">
                      <input type="checkbox" checked={checked} onChange={() => toggleAsset(id)} />
                      <span className="min-w-0 flex-1 truncate">
                        {a.name || a.hostname || `Asset ${id}`}
                        {a.hostname && a.hostname !== a.name && <span className="ml-1.5 font-mono text-[10.5px] text-slate-500">{a.hostname}</span>}
                      </span>
                      <span className="shrink-0 font-mono text-[10.5px] text-slate-500" title="Total findings">{assetCounts[id] ?? 0}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}
        </div>
        {selectedAssets.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {selectedAssets.map((id) => (
              <span key={id} className="inline-flex items-center gap-1 rounded-md border border-accent/30 bg-accent/[0.08] px-2 py-1 text-[11.5px] text-slate-200">
                {assetName(id)}
                <button type="button" onClick={() => toggleAsset(id)} aria-label={`Remove ${assetName(id)} filter`} className="ml-0.5 text-slate-400 hover:text-white">×</button>
              </span>
            ))}
          </div>
        )}
      </div>

      {loading ? <Loading msg="Loading findings" /> : filtered.length === 0 ? <Empty msg="No findings match." /> : (
        <>
          <div className={view === 'compact' ? 'grid gap-1' : 'grid gap-2'}>
            {shown.map((f: any) => {
              const isOpen = open === f.id;
              return (
                <div key={f.id} className={view === 'compact' ? 'rounded-lg border border-line/80 bg-surface/70 px-3 py-1.5' : 'card'}>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
                    <button
                      className="flex min-w-0 flex-1 flex-wrap items-center gap-2 text-left"
                      onClick={() => inspect(f)}
                      aria-expanded={isOpen}
                    >
                      <ChevronDown size={14} aria-hidden="true" className={`shrink-0 text-slate-400 transition-transform ${isOpen ? 'rotate-180' : ''}`} />
                      <span className={`font-mono text-[12.5px] font-semibold ${sourceOf(f) === 'vulnerability' ? 'text-accent-soft' : 'text-slate-100'}`}>{f.rule_id}</span>
                      {sourceOf(f) === 'vulnerability' && <Badge text="CVE" />}
                      <Badge text={String(f.priority ?? f.severity ?? 'unknown')} />
                      {view === 'expanded' && <Badge text={String(f.workflow ?? 'open')} />}
                      {view === 'expanded' && f.assignee && <span className="text-[12px] text-slate-400">→ {f.assignee}</span>}
                      <span className="font-mono text-[11.5px] text-slate-400">
                        score {f.score ?? '—'} · {assetName(f.asset_id)} · {view === 'compact' ? `${f.workflow ?? 'open'} · ` : ''}{f.status}
                      </span>
                    </button>
                    {view === 'expanded' && <span className="ml-auto flex flex-wrap items-center gap-1.5">{actionsFor(f)}</span>}
                  </div>

                  {view === 'expanded' && (
                    <div className="mt-1.5 pl-[22px] text-[12.5px] leading-relaxed text-slate-300">{f.detail || 'No detail recorded.'}</div>
                  )}

                  {isOpen && (
                    <div className="mt-2 grid gap-2.5 border-t border-line/70 pt-2.5">
                      {view === 'compact' && (
                        <>
                          <div className="text-[12.5px] leading-relaxed text-slate-300">{f.detail || 'No detail recorded.'}</div>
                          <div className="flex flex-wrap items-center gap-1.5">{actionsFor(f)}</div>
                        </>
                      )}
                      <div className="text-[12px] text-slate-300">
                        <span className="section-label mr-1.5">Risk factors ({risk?.model ?? '—'})</span>
                        {risk ? Object.entries(risk.factors).map(([k, v]: any) => `${k} ${v}`).join(' · ') : 'loading…'}
                      </div>
                      <div className="rounded-md border border-line/70 bg-raised/30 px-3 py-2 text-[12px] text-slate-300">
                        <span className="section-label mr-1.5">Service impact</span>
                        {impact == null ? 'loading…' : impact.affected_service_count === 0 ? (
                          <span>No mapped essential-service dependency for this asset.</span>
                        ) : (
                          <span>
                            {impact.affected_service_count} service{impact.affected_service_count === 1 ? '' : 's'} affected:{' '}
                            {impact.affected_services.map((s: any) => s.service).join(', ')}
                            {impact.affected_services[0]?.path?.length > 1 && (
                              <span className="ml-1 font-mono text-[11px] text-slate-400">
                                path {impact.affected_services[0].path.join(' → ')}
                              </span>
                            )}
                          </span>
                        )}
                      </div>
                      <div className="grid gap-2 sm:grid-cols-4">
                        <select className="input" value={wf.workflow} onChange={(e) => setWf({ ...wf, workflow: e.target.value })} aria-label="Workflow state">
                          <option value="open">open</option><option value="acknowledged">acknowledged</option>
                          <option value="investigating">investigating</option><option value="resolved">resolved</option>
                          <option value="false_positive">false positive</option>
                        </select>
                        <input className="input" placeholder="Assignee" value={wf.assignee} onChange={(e) => setWf({ ...wf, assignee: e.target.value })} aria-label="Assignee" />
                        <input className="input sm:col-span-2" placeholder="Reason (required to resolve or dismiss)" value={wf.reason} onChange={(e) => setWf({ ...wf, reason: e.target.value })} aria-label="Reason" />
                      </div>
                      <div><button className="btn-sec" onClick={() => saveWorkflow(f)}>Save workflow state</button></div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          {limit < filtered.length && (
            <div className="flex items-center justify-center gap-3">
              <span className="font-mono text-[12px] text-slate-400">Showing {shown.length} of {filtered.length}</span>
              <button className="btn-sec" onClick={() => setLimit((n) => n + PAGE)}>Load {Math.min(PAGE, filtered.length - limit)} more</button>
            </div>
          )}
        </>
      )}
    </Page>
  );
}
