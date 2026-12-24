import { useEffect, useState } from 'react';
import { ClipboardCheck, Download, RefreshCcw, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import { Badge, Err, Loading, Page, download } from '../components/ui';

export default function Reports() {
  const [err, setErr] = useState('');
  const [review, setReview] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [focus, setFocus] = useState('all');
  const [audience, setAudience] = useState('technical');
  const [note, setNote] = useState('');

  const loadReview = async (nextFocus = focus, nextAudience = audience) => {
    setErr(''); setBusy(true);
    try {
      setReview(await api.get(`/api/review/posture?focus=${encodeURIComponent(nextFocus)}&audience=${encodeURIComponent(nextAudience)}`));
    } catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setBusy(false); setLoading(false); }
  };
  useEffect(() => { loadReview(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);

  const dl = async (path: string, filename: string) => {
    setErr('');
    try { await download(path, filename); } catch (e: any) { setErr(String(e)); }
  };
  const copy = async () => {
    if (!review?.markdown) return;
    try { await navigator.clipboard.writeText(review.markdown); setNote('Review copied to clipboard.'); }
    catch { setNote('Clipboard unavailable; open the full review below.'); }
  };

  const exports = [
    { title: 'Executive posture', detail: 'Top risks, readiness, provenance and metadata', actions: [{ label: 'JSON', path: '/api/reports/posture', file: 'posture-report.json' }, { label: 'PDF', path: '/api/reports/posture?format=pdf', file: 'posture-report.pdf' }] },
    { title: 'Assessment results', detail: 'All runs, every control outcome', actions: [{ label: 'CSV', path: '/api/reports/assessment', file: 'assessment-report.csv' }] },
    { title: 'Recovery runs', detail: 'Scenarios and simulated metrics', actions: [{ label: 'JSON', path: '/api/reports/recovery', file: 'recovery-report.json' }] },
    { title: 'Threat exposure', detail: 'Advisories matched against assets', actions: [{ label: 'JSON', path: '/api/reports/threats', file: 'threats-report.json' }, { label: 'CSV', path: '/api/reports/threats?format=csv', file: 'threats-report.csv' }, { label: 'PDF', path: '/api/reports/threats?format=pdf', file: 'threats-report.pdf' }] },
    { title: 'Audit log', detail: 'Security-relevant changes', actions: [{ label: 'JSON', path: '/api/audit', file: 'audit-log.json' }] },
  ];

  return (
    <Page title="Reports" crumb="CivicShield / Program / Reports"
      actions={<span className="text-[12px] text-slate-400">Live backend records</span>}>
      {err && <Err msg={err} />}
      {note && <p role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-[12.5px] text-emerald-200">{note}</p>}

      <section className="card">
        <div className="flex flex-wrap items-start gap-x-3 gap-y-2">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <ShieldAlert size={16} className="text-accent-soft" aria-hidden="true" />
              <h2 className="text-[15px]">Evidence-grounded security review</h2>
            </div>
            <p className="mt-1 text-[12px] text-slate-400">Live findings, readiness and provenance. No production changes are made.</p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <select aria-label="Review focus" className="input w-auto py-1.5 text-[12px]" value={focus}
              onChange={(e) => { setFocus(e.target.value); loadReview(e.target.value, audience); }}>
              <option value="all">All findings</option>
              <option value="vulnerability">Known vulnerabilities</option>
              <option value="identity">Identity &amp; access</option>
              <option value="backup">Backup &amp; recovery</option>
              <option value="network">Network devices</option>
            </select>
            <select aria-label="Review audience" className="input w-auto py-1.5 text-[12px]" value={audience}
              onChange={(e) => { setAudience(e.target.value); loadReview(focus, e.target.value); }}>
              <option value="technical">Technical</option>
              <option value="executive">Executive</option>
            </select>
            <button className="btn-sec" onClick={() => loadReview()} disabled={busy}>
              <RefreshCcw size={13} aria-hidden="true" /> {busy ? 'Building…' : 'Refresh'}
            </button>
            <button className="btn-sec" onClick={copy} disabled={!review}>
              <ClipboardCheck size={13} aria-hidden="true" /> Copy markdown
            </button>
          </div>
        </div>

        {loading ? <div className="mt-4"><Loading msg="Building evidence review" /></div> : review && (
          <div className="mt-4 grid gap-5">
            <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
              <div className="rounded-lg border border-line/70 bg-raised/40 px-3 py-2.5">
                <div className="kpi-label">Open findings</div>
                <div className="mt-1 font-display text-xl font-semibold tnum text-slate-100">{review.open_findings}</div>
                <div className="mt-0.5 text-[11.5px] text-slate-400">{review.critical_high_findings} critical / high</div>
              </div>
              <div className="rounded-lg border border-line/70 bg-raised/40 px-3 py-2.5">
                <div className="kpi-label">Known vulnerabilities</div>
                <div className="mt-1 font-display text-xl font-semibold tnum text-rose-300">{review.known_vulnerabilities}</div>
                <div className="mt-0.5 text-[11.5px] text-slate-400">{review.critical_vulnerabilities} critical</div>
              </div>
              <div className="rounded-lg border border-line/70 bg-raised/40 px-3 py-2.5">
                <div className="kpi-label">Services ready</div>
                <div className="mt-1 font-display text-xl font-semibold tnum text-slate-100">{review.services_ready}</div>
                <div className="mt-0.5 text-[11.5px] text-slate-400">procedure · backup · RTO</div>
              </div>
              <div className="rounded-lg border border-line/70 bg-raised/40 px-3 py-2.5">
                <div className="kpi-label">Evidence current</div>
                <div className="mt-1 font-display text-xl font-semibold tnum text-slate-100">{review.evidence_current}</div>
                <div className="mt-0.5 text-[11.5px] text-slate-400">{review.assets} active assets</div>
              </div>
            </div>

            <div className="grid gap-5 lg:grid-cols-[1.2fr_1fr]">
              <div className="min-w-0">
                <h3 className="mb-2 flex items-center gap-2 border-b border-line/70 pb-2 text-[12px] font-semibold uppercase tracking-[0.06em] text-slate-400">
                  Priority findings
                </h3>
                <div className="tblwrap">
                  <table className="tbl min-w-[460px]">
                    <thead><tr><th>Finding</th><th>Asset</th><th>Severity</th><th>Source</th></tr></thead>
                    <tbody>
                      {(review.top_findings ?? []).slice(0, 8).map((f: any) => (
                        <tr key={`${f.rule_id}-${f.asset_id}`}>
                          <td className="whitespace-nowrap font-mono text-[12px] text-slate-100">{f.rule_id}</td>
                          <td className="max-w-[11rem] truncate text-slate-300">{f.asset_name ?? f.asset_id}</td>
                          <td><Badge text={String(f.severity)} /></td>
                          <td><Badge text={f.source === 'vulnerability' ? 'CVE' : 'Config'} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {(review.top_findings ?? []).length === 0 && <p className="py-4 text-center text-[12.5px] text-slate-400">No findings match this focus.</p>}
                </div>
              </div>
              <div className="min-w-0">
                <h3 className="mb-2 flex items-center gap-2 border-b border-line/70 pb-2 text-[12px] font-semibold uppercase tracking-[0.06em] text-slate-400">
                  Recommended next actions
                </h3>
                <ol className="grid gap-2.5 text-[12.5px] leading-relaxed text-slate-200">
                  {(review.recommendations ?? []).map((r: string, i: number) => (
                    <li key={i} className="flex gap-2.5">
                      <span className="mt-0.5 inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-md border border-line/70 font-mono text-[11px] text-accent-soft">{i + 1}</span>
                      <span>{r}</span>
                    </li>
                  ))}
                </ol>
              </div>
            </div>

            <details className="group rounded-lg border border-line/70 bg-raised/25">
              <summary className="flex cursor-pointer items-center gap-2 px-3 py-2.5 text-[12.5px] font-medium text-slate-300">
                <span className="transition-transform group-open:rotate-90" aria-hidden="true">›</span>
                Full markdown review
              </summary>
              <pre className="max-h-[28rem] overflow-auto border-t border-line/70 bg-black/25 p-4 font-mono text-[12px] leading-relaxed text-slate-200 whitespace-pre-wrap">{review.markdown}</pre>
            </details>
          </div>
        )}
      </section>

      <section className="grid gap-2.5">
        <div className="flex items-baseline justify-between gap-2">
          <h2 className="text-[13px] uppercase tracking-[0.06em] text-slate-400">Exports</h2>
          <span className="text-[11.5px] text-slate-500">Download raw records</span>
        </div>
        <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
          {exports.map((ex) => (
            <div key={ex.title} className="flex items-start gap-3 rounded-xl border border-line/80 bg-surface/70 px-3.5 py-3">
              <div className="min-w-0 flex-1">
                <div className="text-[13.5px] font-medium text-slate-100">{ex.title}</div>
                <div className="mt-0.5 text-[12px] text-slate-400">{ex.detail}</div>
              </div>
              <div className="flex shrink-0 gap-1.5">
                {ex.actions.map((a) => (
                  <button key={a.label} className="btn-sec px-2.5 py-1 text-[12px]" onClick={() => dl(a.path, a.file)}>{a.label}</button>
                ))}
              </div>
            </div>
          ))}
          <div className="flex items-center justify-between gap-3 rounded-xl border border-accent/25 bg-accent/[0.05] px-3.5 py-3">
            <div className="min-w-0">
              <div className="text-[13.5px] font-medium text-slate-100">Download posture</div>
              <div className="mt-0.5 text-[12px] text-slate-400">Executive JSON snapshot</div>
            </div>
            <button className="btn shrink-0" onClick={() => dl('/api/reports/posture', 'posture-report.json')}>
              <Download size={13} aria-hidden="true" /> Download
            </button>
          </div>
        </div>
      </section>
    </Page>
  );
}
