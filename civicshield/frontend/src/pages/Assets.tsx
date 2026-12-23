import { useEffect, useState } from 'react';
import { Info, Radar, ShieldAlert, Terminal, X } from 'lucide-react';
import { api } from '../api';
import { Badge, Empty, Err, Loading, Page } from '../components/ui';

const SAMPLE = 'name,kind,hostname,owner,os_name,environment,zone,criticality,criticality_reason,status\npump-02,pump,pump02,ops-team,Ubuntu 22.04,operations,central,high,,operational';

function fmtTime(ts?: number) {
  if (!ts) return '—';
  try { return new Date(ts * 1000).toLocaleString(); } catch { return '—'; }
}

export default function Assets() {
  const [items, setItems] = useState<any[]>([]);
  const [q, setQ] = useState('');
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState<any>(null);
  const [csv, setCsv] = useState('');
  const [preview, setPreview] = useState<any>(null);
  const [form, setForm] = useState({ name: '', kind: 'server', hostname: '', owner: '', criticality: 'moderate', zone: 'central' });
  const [posture, setPosture] = useState<any>(null);
  const [detecting, setDetecting] = useState<number | 'all' | null>(null);
  const [result, setResult] = useState<any>(null);
  const [ctx, setCtx] = useState<{ x: number; y: number; asset: any } | null>(null);
  const [info, setInfo] = useState<{ asset: any; detail: any; loading: boolean } | null>(null);
  const isDemoTenant = (localStorage.getItem('cs_tenant') ?? 'live') === 'demo';

  const load = () => {
    setLoading(true);
    api.get('/api/assets').then((d: any) => setItems(d.items ?? d ?? [])).catch((e) => setErr(String(e))).finally(() => setLoading(false));
  };
  const loadPosture = () => api.get('/api/detection/posture').then(setPosture).catch(() => null);
  useEffect(() => { load(); loadPosture(); }, []);

  useEffect(() => {
    if (!ctx) return;
    const close = () => setCtx(null);
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setCtx(null); };
    window.addEventListener('click', close);
    window.addEventListener('scroll', close, true);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', close);
      window.removeEventListener('scroll', close, true);
      window.removeEventListener('keydown', onKey);
    };
  }, [ctx]);

  const copy = async (value?: string) => {
    if (!value) return;
    try { await navigator.clipboard.writeText(value); } catch { /* ignore */ }
    setCtx(null);
  };

  const openInfo = async (asset: any) => {
    setCtx(null);
    setErr('');
    setInfo({ asset, detail: null, loading: true });
    try {
      const detail = await api.get(`/api/assets/${asset.id}`);
      setInfo({ asset, detail, loading: false });
    } catch (e: any) {
      setErr(String(e?.message ?? e));
      setInfo({ asset, detail: null, loading: false });
    }
  };

  const detect = async (id: number | 'all') => {
    setErr(''); setResult(null); setDetecting(id);
    try {
      const r: any = id === 'all'
        ? await api.post('/api/detect', {})
        : await api.post(`/api/assets/${id}/detect`, {});
      setResult(r);
      await loadPosture();
    } catch (e: any) { setErr(String(e?.message ?? e)); }
    finally { setDetecting(null); }
  };
  const evidenceOf = (id: number) => (posture?.assets ?? []).find((x: any) => x.asset_id === id);
  const create = async () => {
    setErr('');
    try {
      await api.post('/api/assets', form);
      setForm({ name: '', kind: 'server', hostname: '', owner: '', criticality: 'moderate', zone: 'central' });
      load();
    } catch (e: any) { setErr(String(e)); }
  };
  const saveEdit = async () => {
    try { await api.patch(`/api/assets/${editing.id}`, editing); setEditing(null); load(); }
    catch (e: any) { setErr(String(e)); }
  };
  const retire = async (id: number) => {
    if (!confirm(`Retire asset ${id}? It stays in history but leaves active inventory.`)) return;
    try { await api.del(`/api/assets/${id}`); load(); } catch (e: any) { setErr(String(e)); }
  };
  const doPreview = async () => {
    setErr(''); setPreview(null);
    try { setPreview(await api.post('/api/assets/import', { csv_text: csv, dry_run: true })); }
    catch (e: any) { setErr(String(e)); }
  };
  const doCommit = async () => {
    try {
      const r = await api.post('/api/assets/import', { csv_text: csv, dry_run: false });
      setPreview(r); setCsv(''); load();
    } catch (e: any) { setErr(String(e)); }
  };
  const filtered = items.filter((x) => JSON.stringify(x).toLowerCase().includes(q.toLowerCase()));

  const ev = info?.detail?.evidence ?? {};
  const software: any[] = Array.isArray(ev.software) ? ev.software : [];
  const network = ev.network && typeof ev.network === 'object' ? ev.network : {};
  const interfaces: any[] = Array.isArray(network.interfaces) ? network.interfaces : [];
  const collector = ev.collector && typeof ev.collector === 'object' ? ev.collector : {};
  const d = info?.detail ?? info?.asset ?? {};

  return (
    <Page title="Asset Inventory" crumb="CivicShield / Infrastructure / Assets"
      actions={<span className="text-[11px] text-slate-500">{filtered.length} of {items.length} assets</span>}>
      {err && <Err msg={err} />}
      <div className="card">
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <Radar size={15} className="text-accent-soft" aria-hidden="true" />
          <h2 className="text-[13px]">Detection</h2>
          <span className="text-[10px] text-slate-500">
            collector coverage {posture ? `${posture.assets_current}/${posture.assets_total}` : '—'}
          </span>
          <button className="btn ml-auto" onClick={() => detect('all')} disabled={detecting !== null}>
            <ShieldAlert size={13} aria-hidden="true" />
            {detecting === 'all' ? 'Detecting…' : 'Detect all assets'}
          </button>
        </div>
        <div className="grid gap-2 sm:grid-cols-3">
          <div className="rounded-md border border-line/70 bg-raised/40 px-2.5 py-2">
            <div className="kpi-label">Evidence current</div>
            <div className="mt-0.5 font-display text-lg font-semibold tnum text-slate-100">
              {posture ? `${posture.assets_current}/${posture.assets_total}` : '—'}
            </div>
            <div className="text-[10px] text-slate-500">
              {posture ? `${posture.assets_stale} stale · ${posture.assets_never} never collected` : 'loading'}
            </div>
          </div>
          <div className="rounded-md border border-line/70 bg-raised/40 px-2.5 py-2">
            <div className="kpi-label">Vulnerability feed</div>
            <div className="mt-0.5 font-display text-lg font-semibold tnum text-slate-100">{posture?.advisories?.osv_advisories ?? posture?.advisories?.count ?? '—'}</div>
            <div className="text-[10px] text-slate-500">OSV.dev cached · catalog {posture?.advisories?.snapshot ?? 'loading'}</div>
          </div>
          <div className="rounded-md border border-line/70 bg-raised/40 px-2.5 py-2">
            <div className="kpi-label">Last detection</div>
            <div className="mt-0.5 font-display text-lg font-semibold tnum text-slate-100">
              {posture?.last_run ? `#${posture.last_run.id}` : '—'}
            </div>
            <div className="text-[10px] text-slate-500">{posture?.last_run?.scope ?? 'no run yet'}</div>
          </div>
        </div>
        {result && (
          <div className="mt-2 rounded-md border border-accent/25 bg-accent/[0.06] px-2.5 py-2 text-[11.5px] text-slate-300">
            Detection {result.scope ? `(${result.scope})` : ''}: {result.outcomes?.FAIL ?? 0} failed checks,{' '}
            <strong className="text-rose-300">{result.vulnerabilities ?? 0} vulnerability matches</strong>{' '}
            ({result.critical_vulnerabilities ?? 0} critical)
            {result.findings?.length > 0 && (
              <span className="text-slate-400"> · top: {result.findings.filter((f: any) => f.source === 'vulnerability').slice(0, 2).map((f: any) => f.rule_id).join(', ') || 'none'}</span>
            )}
          </div>
        )}
        <details className="mt-2">
          <summary className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-400">
            <Terminal size={12} aria-hidden="true" /> Run the read-only collector on an authorized host
          </summary>
          <pre className="mt-1.5 overflow-x-auto rounded-md border border-line/70 bg-black/30 p-2 font-mono text-[10.5px] text-slate-300">{`python backend/agent/civicshield_agent.py collect \\
  --asset-id <asset-id> --push --run-detection \\
  --api http://127.0.0.1:8000 --token operator`}</pre>
        </details>
      </div>

      <input className="input" placeholder="Search / filter" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search assets" />

      {isDemoTenant && (
        <div className="card grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          {(['name', 'kind', 'hostname', 'owner', 'criticality', 'zone'] as const).map((k) => (
            <label key={k} className="grid gap-1 text-[11px] text-slate-500 capitalize">{k}
              <input className="input" value={(form as any)[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} />
            </label>
          ))}
          <div className="flex items-end"><button className="btn w-full" onClick={create} disabled={!form.name}>Create asset</button></div>
        </div>
      )}

      {isDemoTenant && (
        <div className="card grid gap-2">
          <h3 className="text-[11px] uppercase tracking-wide text-slate-500">CSV import (max 200 rows, 256 KB) — preview before accepting</h3>
          <textarea className="input font-mono" rows={4} placeholder={SAMPLE} value={csv} onChange={(e) => setCsv(e.target.value)} aria-label="CSV text" />
          <div className="flex gap-2 flex-wrap">
            <button className="btn-sec" onClick={doPreview} disabled={!csv}>Validate & preview</button>
            {preview && preview.errors.length === 0 && <button className="btn" onClick={doCommit}>Accept {preview.valid} rows</button>}
          </div>
          {preview && (
            <div className="text-[12px] text-slate-300">Valid: {preview.valid} · Errors: {preview.errors.length}
              {preview.errors.slice(0, 5).map((e: any, i: number) => <div key={i} className="text-red-300">Row {e.row}: {e.error}</div>)}
              {preview.created_ids?.length > 0 && <div className="text-emerald-300">Created IDs: {preview.created_ids.join(', ')}</div>}
            </div>
          )}
        </div>
      )}

      {loading ? <Loading msg="Loading assets" /> : filtered.length === 0 ? <Empty msg="No assets match." /> : (
        <div className="tblwrap p-2 overflow-x-auto">
          <p className="mb-2 px-1 text-[11px] text-slate-500">Right-click any asset to view all system information.</p>
          <table className="tbl min-w-[1240px]">
            <thead><tr><th>ID</th><th>Name</th><th>Kind</th><th>IP Address</th><th>MAC Address</th><th>OS Type</th><th>Owner</th><th>Criticality</th><th>Status</th><th>Evidence</th><th>Detection</th><th></th></tr></thead>
            <tbody>{filtered.map((x: any) => (
              editing?.id === x.id ? (
                <tr key={x.id}>
                  <td className="text-slate-500">{x.id}</td>
                  <td className="text-slate-100">{x.hostname || x.name}</td>
                  <td className="text-slate-400">{x.kind}</td>
                  <td className="font-mono text-[11.5px] text-slate-300">{x.ip_address || '—'}</td>
                  <td className="font-mono text-[11.5px] text-slate-300">{x.mac_address || '—'}</td>
                  <td className="text-slate-300">{x.os_name || '—'}</td>
                  <td><input className="input" value={editing.owner ?? ''} onChange={(e) => setEditing({ ...editing, owner: e.target.value })} aria-label="Owner" /></td>
                  <td><select className="input" value={editing.criticality ?? 'low'} onChange={(e) => setEditing({ ...editing, criticality: e.target.value })} aria-label="Criticality">
                    <option value="low">low</option><option value="moderate">moderate</option><option value="high">high</option><option value="critical">critical</option>
                  </select></td>
                  <td><select className="input" value={editing.status ?? 'operational'} onChange={(e) => setEditing({ ...editing, status: e.target.value })} aria-label="Status">
                    <option value="operational">operational</option><option value="degraded">degraded</option><option value="recovering">recovering</option>
                  </select></td>
                  <td><Badge text={evidenceOf(x.id)?.state ?? 'never'} /></td>
                  <td><button className="btn-sec" onClick={() => detect(x.id)} disabled={detecting !== null}>
                    {detecting === x.id ? 'Detecting…' : 'Detect'}
                  </button></td>
                  <td className="whitespace-nowrap"><button className="btn-sec mr-1" onClick={saveEdit}>Save</button>
                    <button className="btn-sec" onClick={() => setEditing(null)}>Cancel</button></td>
                </tr>
              ) : (
                <tr key={x.id}
                  title="Right-click for system information"
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setCtx({ x: Math.min(e.clientX, window.innerWidth - 230), y: Math.min(e.clientY, window.innerHeight - 150), asset: x });
                  }}
                  onDoubleClick={() => openInfo(x)}>
                  <td className="text-slate-500">{x.id}</td>
                  <td className="text-slate-100 font-semibold">
                    <button className="text-left hover:text-accent-soft" onClick={() => openInfo(x)} title="View system information">
                      {x.hostname || x.name}
                    </button>
                  </td>
                  <td className="text-slate-400">{x.kind}</td>
                  <td className="whitespace-nowrap font-mono text-[11.5px] text-slate-200">{x.ip_address || '—'}</td>
                  <td className="whitespace-nowrap font-mono text-[11.5px] text-slate-200">{x.mac_address || '—'}</td>
                  <td className="whitespace-nowrap text-slate-300">{x.os_name || '—'}</td>
                  <td className="text-slate-400">{x.owner || '—'}</td>
                  <td><Badge text={String(x.criticality ?? 'unknown')} /></td>
                  <td><Badge text={String(x.status ?? 'unknown')} /></td>
                  <td>
                    <Badge text={evidenceOf(x.id)?.state ?? 'never'} />
                    <span className="ml-1 text-[10px] text-slate-500">
                      {evidenceOf(x.id)?.age_hours != null ? `${Math.round(evidenceOf(x.id).age_hours)}h` : ''}
                    </span>
                  </td>
                  <td><button className="btn-sec" onClick={() => detect(x.id)} disabled={detecting !== null}>
                    {detecting === x.id ? 'Detecting…' : 'Detect'}
                  </button></td>
                  <td className="whitespace-nowrap">
                    <button className="btn-sec mr-1" onClick={() => openInfo(x)} title="View system information"><Info size={12} aria-hidden="true" /> Info</button>
                    <button className="btn-sec mr-1" onClick={() => setEditing({ id: x.id, owner: x.owner ?? '', criticality: x.criticality ?? 'low', status: x.status ?? 'operational' })}>Edit</button>
                    <button className="btn-sec" onClick={() => retire(x.id)}>Retire</button>
                  </td>
                </tr>
              )
            ))}</tbody>
          </table>
        </div>
      )}

      {/* Right-click context menu */}
      {ctx && (
        <div className="fixed z-[80] min-w-[210px] rounded-lg border border-line bg-surface p-1 shadow-float"
          role="menu" style={{ left: ctx.x, top: ctx.y }} onClick={(e) => e.stopPropagation()}>
          <div className="truncate px-2.5 py-1.5 font-mono text-[10.5px] uppercase tracking-wide text-slate-500">
            {ctx.asset.hostname || ctx.asset.name}
          </div>
          <button role="menuitem" className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-[12.5px] text-slate-200 hover:bg-white/[0.06]"
            onClick={() => openInfo(ctx.asset)}>
            <Info size={13} className="text-accent-soft" aria-hidden="true" /> View system information
          </button>
          <button role="menuitem" disabled={!ctx.asset.ip_address} className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-[12.5px] text-slate-300 hover:bg-white/[0.06] disabled:opacity-40"
            onClick={() => copy(ctx.asset.ip_address)}>Copy IP address</button>
          <button role="menuitem" disabled={!ctx.asset.mac_address} className="flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-[12.5px] text-slate-300 hover:bg-white/[0.06] disabled:opacity-40"
            onClick={() => copy(ctx.asset.mac_address)}>Copy MAC address</button>
        </div>
      )}

      {/* System information drawer */}
      {info && (
        <div className="fixed inset-0 z-[70] flex items-center justify-center bg-black/70 p-4" onClick={() => setInfo(null)}>
          <div className="card max-h-[88vh] w-full max-w-3xl overflow-y-auto" role="dialog" aria-modal="true" aria-label="System information" onClick={(e) => e.stopPropagation()}>
            <div className="mb-3 flex items-start gap-3 border-b border-line/70 pb-3">
              <div className="min-w-0 flex-1">
                <div className="text-[10.5px] font-semibold uppercase tracking-[0.1em] text-slate-500">System information</div>
                <h2 className="truncate text-[17px]">{d.name || info.asset.name}</h2>
                <div className="mt-0.5 font-mono text-[12px] text-slate-400">{d.hostname || info.asset.hostname}</div>
              </div>
              <button className="btn-sec" onClick={() => setInfo(null)} aria-label="Close system information"><X size={14} /></button>
            </div>

            {info.loading ? <Loading msg="Loading system information" /> : (
              <div className="grid gap-4">
                <div className="grid gap-x-6 gap-y-2 text-[12.5px] sm:grid-cols-2">
                  {[
                    ['Asset ID', d.id],
                    ['Kind', d.kind],
                    ['Hostname', d.hostname || '—'],
                    ['IP Address', d.ip_address || '—'],
                    ['MAC Address', d.mac_address || '—'],
                    ['OS Type', d.os_name || ev?.os?.name || '—'],
                    ['Owner', d.owner || '—'],
                    ['Environment', d.environment || '—'],
                    ['Zone', d.zone || '—'],
                    ['Criticality', d.criticality || '—'],
                    ['Status', d.status || '—'],
                    ['Criticality reason', d.criticality_reason || '—'],
                    ['Created', fmtTime(d.created_at)],
                    ['Updated', fmtTime(d.updated_at)],
                  ].map(([label, value]) => (
                    <div key={String(label)} className="flex items-start justify-between gap-3 border-b border-line/40 pb-1.5">
                      <span className="text-slate-500">{label}</span>
                      <span className="min-w-0 break-words text-right text-slate-200">{String(value ?? '—')}</span>
                    </div>
                  ))}
                </div>

                <div>
                  <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500">Evidence collector</h3>
                  <div className="grid gap-1 rounded-lg border border-line/70 bg-field/50 p-3 text-[12px] sm:grid-cols-2">
                    <div><span className="text-slate-500">Source: </span><span className="font-mono text-slate-200">{collector.source || '—'}</span></div>
                    <div><span className="text-slate-500">Version: </span><span className="font-mono text-slate-200">{collector.version || '—'}</span></div>
                    <div><span className="text-slate-500">Collected: </span><span className="text-slate-200">{fmtTime(collector.collected_at)}</span></div>
                    <div><span className="text-slate-500">Platform: </span><span className="font-mono text-slate-200">{collector.platform || '—'}</span></div>
                  </div>
                </div>

                {(network.ip_address || network.mac_address || interfaces.length > 0) && (
                  <div>
                    <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500">Network interfaces</h3>
                    <div className="rounded-lg border border-line/70 bg-field/50 p-3 text-[12px]">
                      {interfaces.length > 0 ? (
                        <div className="grid gap-1 font-mono text-[11.5px]">
                          {interfaces.map((n: any, i: number) => (
                            <div key={i} className="flex flex-wrap gap-x-4 gap-y-0.5">
                              <span className="text-slate-100">{n.name || `if${i}`}</span>
                              <span className="text-slate-300">{n.ip_address || '—'}</span>
                              <span className="text-slate-400">{n.mac_address || '—'}</span>
                            </div>
                          ))}
                        </div>
                      ) : (
                        <div className="font-mono text-[11.5px] text-slate-300">
                          {network.ip_address || '—'} · {network.mac_address || '—'}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                <div>
                  <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                    Installed software ({software.length})
                  </h3>
                  {software.length === 0 ? (
                    <div className="text-[12px] text-slate-500">No software inventory collected yet.</div>
                  ) : (
                    <div className="max-h-56 overflow-auto rounded-lg border border-line/70">
                      <table className="tbl">
                        <thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th></tr></thead>
                        <tbody>
                          {software.map((p: any, i: number) => (
                            <tr key={`${p.name}-${i}`}>
                              <td className="font-mono text-[11.5px] text-slate-100">{p.name}</td>
                              <td className="font-mono text-[11.5px] text-slate-300">{p.version}</td>
                              <td className="text-slate-500">{p.ecosystem || '—'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {Array.isArray(d.relationships) && d.relationships.length > 0 && (
                  <div>
                    <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wide text-slate-500">Relationships</h3>
                    <div className="grid gap-1 text-[12px]">
                      {d.relationships.map((r: any) => (
                        <div key={r.id} className="font-mono text-[11.5px] text-slate-300">
                          {r.source_type}#{r.source_id} · {r.rel} · {r.target_type}#{r.target_id}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <details>
                  <summary className="cursor-pointer text-[11.5px] text-slate-400">Raw evidence JSON</summary>
                  <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line/70 bg-black/30 p-3 font-mono text-[11px] text-slate-300">{JSON.stringify(ev, null, 2)}</pre>
                </details>
              </div>
            )}
          </div>
        </div>
      )}
    </Page>
  );
}
