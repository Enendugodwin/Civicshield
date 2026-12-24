import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import { Badge, Empty, Err, Loading, Page } from '../components/ui';

const SRC_LABEL: Record<string, string> = {
  'OSV.dev': 'OSV.dev',
  curated: 'Curated CVE',
};

export default function Threats() {
  const [items, setItems] = useState<any[]>([]);
  const [err, setErr] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [exposure, setExposure] = useState<any>(null);
  const [sync, setSync] = useState<any>(null);
  const [schedule, setSchedule] = useState<any>(null);
  const [schedHours, setSchedHours] = useState('24');
  const [savingSched, setSavingSched] = useState(false);
  const [analyses, setAnalyses] = useState<Record<string, any>>({});
  const [analyzing, setAnalyzing] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [q, setQ] = useState('');
  const [sev, setSev] = useState('all');
  const [kevOnly, setKevOnly] = useState(false);
  const [epssOnly, setEpssOnly] = useState(false);
  const [affectedOnly, setAffectedOnly] = useState(true);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [form, setForm] = useState({ value: '', kind: 'domain', confidence: 'medium', source: '' });
  const [rules, setRules] = useState<any[]>([]);
  const [ruleForm, setRuleForm] = useState({ rule_id: '', name: '', severity: 'medium', kind: 'evidence_missing', path: '', value: '' });
  const [ruleBusy, setRuleBusy] = useState<number | string | null>(null);
  const [previews, setPreviews] = useState<Record<number, any>>({});
  const [visibleCount, setVisibleCount] = useState(60);

  const load = async () => {
    try {
      const [ind, exp, sy, rl, sc] = await Promise.all([
        api.get('/api/threat-indicators').catch(() => []),
        api.get('/api/threats/exposure').catch(() => null),
        api.get('/api/threats/sync-status').catch(() => null),
        api.get('/api/detection/rules').catch(() => ({ rules: [] })),
        api.get('/api/threats/schedule').catch(() => null),
      ]);
      setItems((ind as any).items ?? ind ?? []);
      setExposure(exp);
      setSync(sy);
      setRules((rl as any).rules ?? []);
      if (sc) { setSchedule(sc); setSchedHours(String(sc.interval_hours ?? 24)); }
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => { load(); }, []);
  useEffect(() => { setVisibleCount(60); }, [q, sev, kevOnly, affectedOnly, epssOnly]);

  const reloadRules = () => api.get('/api/detection/rules').then((d: any) => setRules(d.rules ?? [])).catch((e) => setErr(String(e)));
  const buildPredicate = () => {
    const { kind, path, value } = ruleForm;
    if (kind === 'evidence_in') return { kind, path, values: value.split(',').map((s) => s.trim()).filter(Boolean) };
    if (kind === 'evidence_missing') return { kind, path };
    return { kind, path, value };
  };
  const ruleAction = async (key: number | string, fn: () => Promise<any>) => {
    if (ruleBusy) return;
    setErr(''); setRuleBusy(key);
    try { await fn(); await reloadRules(); }
    catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setRuleBusy(null); }
  };
  const addRule = () => ruleAction('new', async () => {
    await api.post('/api/detection/rules', {
      rule_id: ruleForm.rule_id.trim().toUpperCase(), name: ruleForm.name.trim(),
      severity: ruleForm.severity, predicate: buildPredicate(),
    });
    setRuleForm({ rule_id: '', name: '', severity: 'medium', kind: 'evidence_missing', path: '', value: '' });
  });
  const testRule = (id: number) => ruleAction(id, async () => {
    const p = await api.post(`/api/detection/rules/${id}/test`, {});
    setPreviews((m) => ({ ...m, [id]: p }));
  });

  const analyze = async (advisoryId: string) => {
    if (analyzing) return;
    setErr(''); setAnalyzing(advisoryId);
    try {
      const d = await api.post('/api/threats/analysis', { advisory_id: advisoryId });
      setAnalyses((m) => ({ ...m, [advisoryId]: d }));
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setAnalyzing(null); }
  };
  const syncNow = async () => {
    if (syncing) return;
    setErr(''); setNotice(''); setSyncing(true);
    try {
      const d: any = await api.post('/api/threats/sync', {});
      await load();
      const n = d?.osv_advisories ?? d?.osv_findings ?? 0;
      setNotice(`Feeds refreshed: ${d?.packages_queried ?? 0} packages checked, ${n} OSV advisories matched, ${d?.kev_count ?? 0} CISA KEV entries.${d?.vulnerability_findings != null ? ` Detection produced ${d.vulnerability_findings} vulnerability findings.` : ''}`);
      if (!d?.ok) setErr(`Feed sync warning: ${(d?.warnings ?? []).join('; ') || 'some providers were unreachable'}`);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setSyncing(false); }
  };

  const add = async () => {
    setErr('');
    try {
      await api.post('/api/threat-indicators', form);
      setForm({ value: '', kind: 'domain', confidence: 'medium', source: '' });
      load();
    } catch (e: any) { setErr(String(e)); }
  };
  const saveSchedule = async () => {
    setErr(''); setNotice(''); setSavingSched(true);
    try {
      const d: any = await api.patch('/api/threats/schedule', { interval_hours: Number(schedHours) });
      setSchedule(d);
      setNotice(d.enabled
        ? `Scheduled threat sync updated: every ${d.interval_hours} hour${d.interval_hours === 1 ? '' : 's'}.`
        : 'Scheduled threat sync disabled.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setSavingSched(false); }
  };

  const allAdvisories: any[] = exposure?.advisories ?? [];
  const counts = exposure?.counts ?? {
    total_advisories: allAdvisories.length,
    affecting_advisories: allAdvisories.filter((a) => a.confirmed?.length || a.potential?.length).length,
    crit_high_affecting: allAdvisories.filter((a) => (a.confirmed?.length || a.potential?.length) && ['critical', 'high'].includes(String(a.severity).toLowerCase())).length,
    kev_affecting: allAdvisories.filter((a) => (a.confirmed?.length || a.potential?.length) && a.known_exploited).length,
    confirmed_assets: new Set(allAdvisories.flatMap((a) => (a.confirmed ?? []).map((m: any) => m.asset_id))).size,
    potential_assets: new Set(allAdvisories.flatMap((a) => (a.potential ?? []).map((m: any) => m.asset_id))).size,
  };
  const advisories = allAdvisories.filter((a: any) => {
    const matched = (a.confirmed?.length ?? 0) + (a.potential?.length ?? 0) > 0;
    if (affectedOnly && !matched) return false;
    if (sev !== 'all' && String(a.severity).toLowerCase() !== sev) return false;
    if (kevOnly && !a.known_exploited) return false;
    if (epssOnly && !(Number(a.epss ?? 0) >= 0.1)) return false;
    if (q && !`${a.id} ${a.title} ${a.osv_id ?? ''} ${(a.confirmed ?? []).map((m: any) => m.package).join(' ')}`.toLowerCase().includes(q.toLowerCase())) return false;
    return true;
  });
  const last = sync?.last_sync;
  const kpis = [
    { label: 'Critical / high', value: counts.crit_high_affecting, tone: counts.crit_high_affecting ? '#f43f5e' : '#2dd4bf' },
    { label: 'Known exploited', value: counts.kev_affecting, tone: counts.kev_affecting ? '#fb923c' : '#2dd4bf' },
    { label: 'EPSS >= 10%', value: counts.epss_ge_10pct_affecting ?? 0, tone: (counts.epss_ge_10pct_affecting ?? 0) ? '#f43f5e' : '#2dd4bf' },
    { label: 'Confirmed assets', value: counts.confirmed_assets, tone: counts.confirmed_assets ? '#f43f5e' : '#2dd4bf' },
    { label: 'Potential assets', value: counts.potential_assets, tone: counts.potential_assets ? '#facc15' : '#2dd4bf' },
    { label: 'Affected advisories', value: counts.affecting_advisories, tone: '#38bdf8' },
  ];

  return (
    <Page title="Threat Intelligence" crumb="CivicShield / Threat Management / Threat Intelligence"
      actions={<span className="console-pill">
        <ShieldCheck size={12} className="text-accent-soft" aria-hidden="true" />
        OSV.dev + CISA KEV
      </span>}>
      {err && <Err msg={err} />}
      {notice && <div role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-[12.5px] text-emerald-200">{notice}</div>}

      {exposure && (
        <div className="card grid gap-3">
          <div className="flex flex-wrap items-start gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <ShieldAlert size={15} className="text-rose-400" aria-hidden="true" />
                <h2 className="text-[15px]">Vulnerability exposure</h2>
              </div>
              <p className="mt-1 text-[12px] text-slate-400">
                Real feeds matched against collected software from {counts.confirmed_assets + counts.potential_assets || 'your'} asset{counts.confirmed_assets + counts.potential_assets === 1 ? '' : 's'} · catalog {exposure.snapshot}
              </p>
            </div>
            <button className="btn-sec ml-auto" onClick={syncNow} disabled={syncing}>
              <RefreshCw size={13} className={syncing ? 'animate-spin' : ''} aria-hidden="true" />
              {syncing ? 'Scanning feeds…' : 'Scan feeds now'}
            </button>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
            {kpis.map((k) => (
              <div key={k.label} className="kpi" style={{ borderLeftColor: k.tone }}>
                <div className="kpi-label">{k.label}</div>
                <div className="kpi-value" style={{ color: k.tone }}>{k.value}</div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 rounded-lg border border-line/70 bg-field/50 px-3 py-2 text-[11.5px] text-slate-400">
            <span>
              <span className="text-slate-500">Last sync: </span>
              {last ? new Date((last.finished_at ?? last.started_at ?? 0) * 1000).toLocaleString() : 'never'}
            </span>
            {last && <span><span className="text-slate-500">Packages: </span>{last.packages_queried ?? 0}</span>}
            {last && <span><span className="text-slate-500">OSV advisories: </span>{last.osv_advisories ?? last.osv_findings ?? 0}</span>}
            {last?.kev_catalog && <span><span className="text-slate-500">KEV catalog: </span>{last.kev_catalog}</span>}
            <span><span className="text-slate-500">Cached advisories: </span>{sync?.osv_advisories ?? 0}</span>
            {sync?.epss_cached != null && <span><span className="text-slate-500">EPSS scores: </span>{sync.epss_cached}{sync.epss_date ? ` (${sync.epss_date})` : ''}</span>}
            {sync?.freshness?.osv && <span title="Freshness of the on-disk vulnerability cache"><span className="text-slate-500">OSV cache age: </span>{sync.freshness.osv.age_seconds != null ? `${Math.round(Number(sync.freshness.osv.age_seconds) / 60)}m` : 'never'}</span>}
            {sync?.freshness?.osv?.stale && <span className="text-amber-300">Cache stale; run a feed scan.</span>}
            {sync?.never_synced && <span className="text-amber-300">Run a feed scan to populate OSV.dev matches for installed packages.</span>}
            {last?.detection_run_id && <span><span className="text-slate-500">Detection run: </span>#{last.detection_run_id}</span>}
          </div>

          <div className="flex flex-wrap items-end gap-2 rounded-lg border border-line/70 bg-field/40 px-3 py-2">
            <div className="min-w-0 flex-1">
              <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-slate-500">Scheduled feed sync</div>
              <div className="mt-0.5 text-[11.5px] text-slate-400">
                {schedule?.enabled
                  ? `Every ${schedule.interval_hours}h${schedule.next_due_at ? ` · next ${new Date(schedule.next_due_at * 1000).toLocaleString()}` : ''}`
                  : 'Manual only'}
                {' '}· refreshes OSV.dev, NVD and CISA KEV, then re-runs detection in the background.
              </div>
            </div>
            <label className="grid gap-1 text-[11px] text-slate-500">Interval
              <select className="input w-auto py-1.5 text-[12px]" value={schedHours} onChange={(e) => setSchedHours(e.target.value)} aria-label="Scheduled threat sync interval">
                <option value="0">Manual only</option>
                <option value="6">Every 6 hours</option>
                <option value="12">Every 12 hours</option>
                <option value="24">Every 24 hours</option>
                <option value="72">Every 3 days</option>
                <option value="168">Every 7 days</option>
              </select>
            </label>
            <button className="btn-sec" onClick={saveSchedule} disabled={savingSched}>{savingSched ? 'Saving…' : 'Save schedule'}</button>
          </div>

          <div className="flex flex-wrap items-end gap-2">
            <label className="grid min-w-0 flex-1 gap-1 text-[11px] text-slate-500">Search
              <input className="input py-1.5" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE, USN, package or title" aria-label="Search advisories" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Severity
              <select className="input w-auto py-1.5" value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Filter by severity">
                <option value="all">All</option><option value="critical">Critical</option>
                <option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
              </select>
            </label>
            <label className="flex items-center gap-1.5 pb-1.5 text-[11.5px] text-slate-300">
              <input type="checkbox" checked={affectedOnly} onChange={(e) => setAffectedOnly(e.target.checked)} />
              Affecting my assets only
            </label>
            <label className="flex items-center gap-1.5 pb-1.5 text-[11.5px] text-slate-300">
              <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
              Known exploited only
            </label>
            <label className="flex items-center gap-1.5 pb-1.5 text-[11.5px] text-slate-300">
              <input type="checkbox" checked={epssOnly} onChange={(e) => setEpssOnly(e.target.checked)} />
              EPSS &gt;= 10% only
            </label>
          </div>

          <div className="grid gap-2">
            {advisories.length === 0 && (
              <div className="rounded-lg border border-line/70 bg-field/40 px-3 py-6 text-center text-[12.5px] text-slate-400">
                {affectedOnly && allAdvisories.length > 0
                  ? `No advisories from the ${allAdvisories.length}-item catalog currently match your asset software. Uncheck "Affecting my assets only" to see the full catalog.`
                  : 'No advisories match these filters.'}
              </div>
            )}
            {advisories.slice(0, visibleCount).map((a: any) => {
              const analysis = analyses[a.id];
              const open = expanded === a.id;
              const confirmed = a.confirmed ?? [];
              const potential = a.potential ?? [];
              const matched = confirmed.length + potential.length > 0;
              return (
                <div key={a.id} className={`rounded-lg border px-3 py-2 ${matched ? 'border-line/80 bg-raised/30' : 'border-line/50 bg-field/25'}`}>
                  <div className="flex flex-wrap items-baseline gap-2">
                    <button className="font-mono text-[12px] font-semibold text-accent-soft hover:underline"
                      onClick={() => setExpanded(open ? null : a.id)}
                      aria-expanded={open} aria-label={`${open ? 'Collapse' : 'Expand'} ${a.id} details`}>
                      {a.id}
                    </button>
                    <Badge text={String(a.severity)} />
                    {a.known_exploited && <Badge text="known exploited" />}
                    {a.epss != null && (
                      <span className="badge shrink-0"
                        title={`FIRST EPSS exploitation probability ${(Number(a.epss) * 100).toFixed(1)}% · percentile ${(Number(a.epss_percentile ?? 0) * 100).toFixed(0)}% · ${a.epss_date || 'latest'}`}
                        style={{
                          color: Number(a.epss) >= 0.4 ? '#f43f5e' : Number(a.epss) >= 0.1 ? '#fb923c' : '#94a3b8',
                          background: (Number(a.epss) >= 0.4 ? '#f43f5e' : Number(a.epss) >= 0.1 ? '#fb923c' : '#94a3b8') + '18',
                          border: '1px solid ' + (Number(a.epss) >= 0.4 ? '#f43f5e' : Number(a.epss) >= 0.1 ? '#fb923c' : '#94a3b8') + '55',
                        }}>
                        EPSS {(Number(a.epss) * 100).toFixed(1)}%
                      </span>
                    )}
                    <span className="rounded border border-line/70 bg-field/60 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                      {a.source_also ? 'OSV.dev + curated' : (SRC_LABEL[a.source] ?? a.source ?? 'catalog')}
                    </span>
                    <span className="min-w-0 flex-1 text-[12.5px] text-slate-200">{a.title}</span>
                    <span className="ml-auto whitespace-nowrap text-[11px] text-slate-400">
                      {confirmed.length} confirmed · {potential.length} potential
                    </span>
                  </div>
                  {open && (
                    <div className="mt-2 border-t border-line/70 pt-2 text-[12px]">
                      <div className="flex flex-wrap gap-x-4 gap-y-1 text-slate-400">
                        <span>Severity: <b className="text-slate-200">{a.severity}</b></span>
                        {a.epss != null && <span>EPSS: <b className="text-slate-200">{(Number(a.epss) * 100).toFixed(1)}%</b> <span className="text-slate-500">(percentile {(Number(a.epss_percentile ?? 0) * 100).toFixed(0)}%{a.epss_date ? `, ${a.epss_date}` : ''})</span></span>}
                        <span>Fixed in: <b className="font-mono text-slate-200">{a.fixed || 'unknown'}</b></span>
                        {a.osv_id && <span>OSV: <span className="font-mono text-slate-300">{a.osv_id}</span></span>}
                        {a.url && <a className="text-accent-soft hover:underline" href={a.url} target="_blank" rel="noreferrer">Vendor advisory ↗</a>}
                      </div>
                      {a.limitation && <p className="mt-1.5 text-[11.5px] text-slate-500">{a.limitation}</p>}
                      {matched ? (
                        <ul className="mt-2 grid gap-1">
                          {confirmed.concat(potential).map((m: any, i: number) => (
                            <li key={`${m.asset_id}-${m.package}-${i}`} className="flex flex-wrap items-center gap-2 text-[12px]">
                              <Link className="text-accent-soft hover:underline" to="/assets">{m.asset_name || `asset ${m.asset_id}`}</Link>
                              <span className="font-mono text-[11px] text-slate-300">{m.package}@{m.version}</span>
                              <span className="text-[10.5px] text-slate-500">{confirmed.includes(m) ? 'confirmed match' : 'potential match'}</span>
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <p className="mt-2 text-[11.5px] text-slate-500">
                          No collected asset software matches this advisory.
                          {a.unevaluated?.length > 0 && ` ${a.unevaluated.length} asset(s) have no software inventory — scope unconfirmed there.`}
                        </p>
                      )}
                      {a.recommended_action && (
                        <p className="mt-2 text-[12px] text-slate-300">
                          <span className="text-slate-500">Recommended action: </span>{a.recommended_action}
                        </p>
                      )}
                      <button className="btn-sec mt-2" disabled={analyzing === a.id} onClick={() => analyze(a.id)}>
                        {analyzing === a.id ? 'Analyzing…' : analysis ? 'Re-analyze with AI' : 'Generate AI analysis'}
                      </button>
                      {analysis && (
                        <div className="mt-2 border-t border-line/70 pt-2">
                          <div className="flex flex-wrap items-baseline gap-2">
                            <span className="text-[12px] font-medium text-slate-100">AI analysis</span>
                            <span className="font-mono text-[10px] text-slate-500">model: {analysis.model_used}</span>
                            <Link to={`/remediation?finding=${encodeURIComponent(a.id)}`} className="ml-auto text-[11px] text-accent-soft hover:underline">
                              Open plan {analysis.plan_id}
                            </Link>
                          </div>
                          <p className="mt-1 text-[12px] text-slate-300">{analysis.plan?.plain_language}</p>
                          <p className="mt-0.5 text-[11.5px] text-slate-400">{analysis.plan?.corrective_action}</p>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
            {advisories.length > visibleCount && (
              <div className="flex flex-wrap items-center justify-center gap-3 py-1">
                <span className="font-mono text-[11px] text-slate-500">Showing {visibleCount} of {advisories.length}</span>
                <button className="btn-sec" onClick={() => setVisibleCount((n) => n + 60)}>Load 60 more</button>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="card grid gap-2">
        <h3 className="text-[11px] uppercase tracking-wide text-slate-500">Detection drafts — operator-authored controls (draft → active → retired)</h3>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-6">
          <label className="grid gap-1 text-[11px] text-slate-500">Rule ID
            <input className="input font-mono" value={ruleForm.rule_id} onChange={(e) => setRuleForm({ ...ruleForm, rule_id: e.target.value })} placeholder="DR-EOL-01" aria-label="Rule ID" />
          </label>
          <label className="grid gap-1 text-[11px] text-slate-500">Name
            <input className="input" value={ruleForm.name} onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })} placeholder="Unsupported OS build" aria-label="Rule name" />
          </label>
          <label className="grid gap-1 text-[11px] text-slate-500">Predicate
            <select className="input" value={ruleForm.kind} onChange={(e) => setRuleForm({ ...ruleForm, kind: e.target.value })} aria-label="Predicate kind">
              <option value="evidence_missing">missing evidence path</option>
              <option value="evidence_equals">path equals value</option>
              <option value="evidence_in">path in list</option>
              <option value="evidence_gt">path greater than</option>
              <option value="evidence_lt">path less than</option>
              <option value="evidence_contains">path contains text</option>
            </select>
          </label>
          <label className="grid gap-1 text-[11px] text-slate-500">Evidence path
            <input className="input font-mono" value={ruleForm.path} onChange={(e) => setRuleForm({ ...ruleForm, path: e.target.value })} placeholder="os.supported" aria-label="Evidence path" />
          </label>
          <label className="grid gap-1 text-[11px] text-slate-500">Value
            <input className="input" value={ruleForm.value} onChange={(e) => setRuleForm({ ...ruleForm, value: e.target.value })} placeholder="false / comma list" aria-label="Predicate value" />
          </label>
          <label className="grid gap-1 text-[11px] text-slate-500">Severity
            <select className="input" value={ruleForm.severity} onChange={(e) => setRuleForm({ ...ruleForm, severity: e.target.value })} aria-label="Severity">
              <option value="critical">critical</option><option value="high">high</option>
              <option value="medium">medium</option><option value="low">low</option><option value="info">info</option>
            </select>
          </label>
        </div>
        <div>
          <button className="btn" disabled={ruleBusy === 'new' || !ruleForm.rule_id.trim() || !ruleForm.name.trim() || !ruleForm.path.trim()} onClick={addRule}>
            {ruleBusy === 'new' ? 'Saving…' : 'Save draft'}
          </button>
        </div>
        {rules.length === 0 ? (
          <div className="py-2 text-center text-[12.5px] text-slate-500">No custom detection rules yet.</div>
        ) : (
          <div className="tblwrap max-h-72 overflow-y-auto">
            <table className="tbl min-w-[760px]">
              <thead><tr><th>Rule</th><th>Name</th><th>Severity</th><th>Status</th><th>Last test</th><th>Actions</th></tr></thead>
              <tbody>{rules.map((r: any) => {
                const pv = previews[r.id] ?? r.last_test;
                return (
                  <tr key={r.id}>
                    <td className="font-mono text-[11.5px] text-slate-200">{r.rule_id}</td>
                    <td className="max-w-[14rem] truncate text-slate-300" title={r.description}>{r.name}</td>
                    <td><Badge text={String(r.severity)} /></td>
                    <td><Badge text={String(r.status)} /></td>
                    <td className="text-[11.5px] text-slate-400">
                      {pv && typeof pv.fail_count === 'number'
                        ? `${pv.fail_count} fail · ${pv.pass_count} pass · ${pv.unknown_count} unknown of ${pv.assets}`
                        : '—'}
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1">
                        <button className="btn-sec" disabled={ruleBusy === r.id} onClick={() => testRule(r.id)}>Test</button>
                        {r.status === 'draft' && (
                          <button className="btn-sec" disabled={ruleBusy === r.id}
                            onClick={() => ruleAction(r.id, () => api.post(`/api/detection/rules/${r.id}/activate`, {}))}>
                            Activate
                          </button>
                        )}
                        {r.status !== 'retired' && (
                          <button className="btn-sec" disabled={ruleBusy === r.id}
                            onClick={() => ruleAction(r.id, () => api.post(`/api/detection/rules/${r.id}/retire`, {}))}>
                            Retire
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card grid gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-[11px] uppercase tracking-wide text-slate-500">Threat indicators</h3>
          <span className="ml-auto text-[11px] text-slate-500">{items.length} indicators · unverified submissions never auto-block</span>
        </div>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          <label className="grid gap-1 text-[11px] text-slate-500">Value<input className="input" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} placeholder="malicious.example" /></label>
          <label className="grid gap-1 text-[11px] text-slate-500">Kind
            <select className="input" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
              <option value="domain">domain</option><option value="url">url</option><option value="hash">hash</option><option value="campaign">campaign</option><option value="ip">ip</option>
            </select></label>
          <label className="grid gap-1 text-[11px] text-slate-500">Confidence
            <select className="input" value={form.confidence} onChange={(e) => setForm({ ...form, confidence: e.target.value })}>
              <option value="low">low</option><option value="medium">medium</option><option value="high">high</option>
            </select></label>
          <label className="grid gap-1 text-[11px] text-slate-500">Source<input className="input" value={form.source} onChange={(e) => setForm({ ...form, source: e.target.value })} placeholder="reference" /></label>
          <div className="flex items-end"><button className="btn w-full" onClick={add} disabled={!form.value}>Add indicator</button></div>
        </div>
        {loading ? <Loading msg="Loading indicators" /> : items.length === 0 ? <Empty msg="No indicators yet." /> : (
          <div className="tblwrap p-2 overflow-x-auto">
            <table className="tbl min-w-[720px]">
              <thead><tr><th>Indicator</th><th>Kind</th><th>Confidence</th><th>Source</th><th>Expires</th><th>State</th></tr></thead>
              <tbody>{items.map((x: any, i: number) => (
                <tr key={x.value ?? i}><td className="text-slate-100 font-mono text-[12px]">{x.value ?? x.indicator}</td>
                  <td className="text-slate-400">{x.kind ?? x.type}</td>
                  <td><Badge text={String(x.confidence ?? 'unknown')} /></td>
                  <td className="max-w-[16rem] truncate text-slate-400" title={x.source}>{x.source || '—'}</td>
                  <td className="text-[11.5px] text-slate-500">{x.expires_at ? new Date(x.expires_at * 1000).toLocaleDateString() : '—'}</td>
                  <td>{x.expired ? <Badge text="expired" /> : <Badge text="active" />}</td></tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </div>
    </Page>
  );
}
