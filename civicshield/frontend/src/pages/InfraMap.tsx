import { useEffect, useMemo, useState } from 'react';
import ReactFlow, { Background, Controls, MiniMap } from 'reactflow';
import 'reactflow/dist/style.css';
import { Plus, Router, Network, ShieldCheck, Upload } from 'lucide-react';
import { api } from '../api';
import { Err, Loading, Page } from '../components/ui';

const CRIT = '#f43f5e';
const LINE = '#1e2c43';
const KIND_COLOR: Record<string, string> = {
  router: '#38bdf8',
  switch: '#2dd4bf',
  firewall: '#fb923c',
  server: '#a78bfa',
  database: '#60a5fa',
  directory: '#f472b6',
  monitoring: '#22d3ee',
  backup: '#facc15',
  workstation: '#94a3b8',
  external: '#64748b',
};
const KIND_ORDER = Object.keys(KIND_COLOR);
const ZONE_ORDER = ['edge', 'core', 'plant', 'office', 'external'];
const zoneRank = (z: string) => {
  const i = ZONE_ORDER.indexOf(String(z));
  return i < 0 ? ZONE_ORDER.length : i;
};

const REL_COLOR: Record<string, string> = {
  depends_on: '#2dd4bf',
  backed_by: '#facc15',
  authenticates_via: '#c084fc',
  supplies: '#60a5fa',
  failover: '#22d3ee',
};

export default function InfraMap() {
  const [assets, setAssets] = useState<any[]>([]);
  const [services, setServices] = useState<any[]>([]);
  const [rels, setRels] = useState<any[]>([]);
  const [nodes, setNodes] = useState<any[]>([]);
  const [edges, setEdges] = useState<any[]>([]);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(true);
  const [rel, setRel] = useState({ source_type: 'asset', source_id: '', target_type: 'asset', target_id: '', rel: 'depends_on' });
  const [showAdd, setShowAdd] = useState(() => new URLSearchParams(window.location.search).get('add') === '1');
  const [adding, setAdding] = useState(false);
  const [notice, setNotice] = useState('');
  const [showImport, setShowImport] = useState(false);
  const [impFile, setImpFile] = useState('estate.csv');
  const [impText, setImpText] = useState('');
  const [impBatch, setImpBatch] = useState<any>(null);
  const [impBusy, setImpBusy] = useState(false);
  const [device, setDevice] = useState({
    name: '', kind: 'switch', hostname: '', owner: 'net-team', zone: 'core',
    criticality: 'high', status: 'operational', os_name: '',
  });
  const [showSvc, setShowSvc] = useState(false);
  const [addingSvc, setAddingSvc] = useState(false);
  const [svc, setSvc] = useState({
    name: '', zone: 'central', population_served: '', rto_minutes: '240', recovery_procedure: 'backup',
  });

  const load = () => {
    setLoading(true);
    Promise.all([api.get('/api/assets').catch(() => []), api.get('/api/relationships').catch(() => []), api.get('/api/services').catch(() => [])])
      .then(([a, r, s]) => {
        const nextAssets: any[] = a.items ?? a ?? [];
        const nextRels: any[] = r.items ?? r ?? [];
        const nextServices: any[] = s.items ?? s ?? [];
        setAssets(nextAssets); setRels(nextRels); setServices(nextServices);

        const ordered = [...nextAssets].sort((x, y) =>
          zoneRank(x.zone) - zoneRank(y.zone) ||
          (KIND_ORDER.indexOf(x.kind) < 0 ? 99 : KIND_ORDER.indexOf(x.kind)) -
          (KIND_ORDER.indexOf(y.kind) < 0 ? 99 : KIND_ORDER.indexOf(y.kind)));
        const perRow = 4;
        const assetNodes = ordered.map((x: any, i: number) => {
          const accent = KIND_COLOR[x.kind] ?? '#94A3B8';
          const border = (x.criticality === 'critical' || x.status !== 'operational') ? CRIT : accent + '99';
          return {
            id: `a-${x.id}`,
            position: { x: (i % perRow) * 250, y: Math.floor(i / perRow) * 148 },
            data: {
              label: (
                <div className="text-left leading-tight">
                  <div className="text-[10px] font-medium uppercase tracking-[0.08em]" style={{ color: accent }}>{x.kind}</div>
                  <div className="font-mono text-[13px] font-semibold text-slate-100">{x.hostname || x.name || x.id}</div>
                  <div className="text-[10.5px] text-slate-400">{x.zone} · {x.criticality}</div>
                </div>
              ),
            },
            style: {
              border: `${x.criticality === 'critical' ? 2 : 1}px solid ${border}`,
              borderRadius: 8, padding: '8px 10px', background: '#0e1627', color: '#e2e8f0',
              width: 200, boxShadow: '0 1px 0 rgba(255,255,255,0.03)',
            },
          };
        });

        const baseY = Math.ceil(ordered.length / perRow) * 148 + 64;
        const svcNodes = nextServices.map((x: any, i: number) => ({
          id: `s-${x.id}`, position: { x: (i % perRow) * 250, y: baseY },
          data: { label: `${x.name} · essential service` },
          style: { border: '1px dashed #2dd4bf', borderRadius: 8, padding: '8px 10px', background: '#0b2424', color: '#ccfbf1', fontSize: 12.5, width: 200 },
        }));

        const known = new Set([...assetNodes, ...svcNodes].map((n: any) => n.id));
        const nextEdges = nextRels
          .map((e: any, i: number) => ({
            id: String(e.id ?? i),
            source: `${e.source_type === 'service' ? 's' : 'a'}-${e.source_id}`,
            target: `${e.target_type === 'service' ? 's' : 'a'}-${e.target_id}`,
            label: e.rel ?? '',
            animated: ['backed_by', 'depends_on'].includes(e.rel),
            style: { stroke: REL_COLOR[e.rel] ?? '#34D399', strokeWidth: 1.4 },
            labelStyle: { fill: '#CBD5E1', fontSize: 11 },
            labelBgStyle: { fill: '#0e1627', fillOpacity: 0.92 },
          }))
          .filter((e: any) => known.has(e.source) && known.has(e.target));

        setNodes([...assetNodes, ...svcNodes]);
        setEdges(nextEdges);
      })
      .catch((e) => setErr(String(e))).finally(() => setLoading(false));
  };
  useEffect(() => { load(); }, []);

  const addDevice = async () => {
    if (!device.name.trim()) return;
    setErr(''); setNotice(''); setAdding(true);
    try {
      const created: any = await api.post('/api/assets', {
        ...device,
        name: device.name.trim(),
        hostname: device.hostname.trim(),
        owner: device.owner.trim(),
        os_name: device.os_name.trim(),
        environment: device.zone === 'plant' ? 'operations' : device.zone,
        criticality_reason: device.criticality === 'critical'
          ? 'Manually registered critical network or service dependency'
          : 'Manually registered by the network team',
        evidence_json: '{}',
      });
      setNotice(`Added ${device.hostname || device.name} as asset #${created.id}. Collect evidence before treating its posture as current.`);
      setDevice({ name: '', kind: 'switch', hostname: '', owner: 'net-team', zone: 'core',
        criticality: 'high', status: 'operational', os_name: '' });
      setShowAdd(false);
      load();
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    } finally {
      setAdding(false);
    }
  };

  const addService = async () => {
    if (!svc.name.trim()) return;
    setErr(''); setNotice(''); setAddingSvc(true);
    try {
      const created: any = await api.post('/api/services', {
        name: svc.name.trim(),
        zone: svc.zone.trim() || 'central',
        population_served: Number(svc.population_served) || 0,
        rto_minutes: Number(svc.rto_minutes) || 240,
        recovery_procedure: svc.recovery_procedure.trim(),
      });
      setNotice(`Added ${svc.name.trim()} as service #${created.id}. Link it to its assets with the relationship picker below.`);
      setSvc({ name: '', zone: 'central', population_served: '', rto_minutes: '240', recovery_procedure: 'backup' });
      setShowSvc(false);
      load();
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    } finally {
      setAddingSvc(false);
    }
  };

  const addRel = async () => {
    setErr('');
    try {
      await api.post('/api/relationships', { ...rel, source_id: Number(rel.source_id), target_id: Number(rel.target_id) });
      setRel({ source_type: 'asset', source_id: '', target_type: 'asset', target_id: '', rel: 'depends_on' });
      load();
    } catch (e: any) { setErr(String(e)); }
  };
  const delRel = async (id: number) => {
    try { await api.del(`/api/relationships/${id}`); load(); } catch (e: any) { setErr(String(e)); }
  };

  const impUpload = async () => {
    if (!impText.trim()) return;
    setErr(''); setImpBusy(true);
    try {
      const b = await api.post('/api/architecture/import', { filename: impFile.trim() || 'estate.csv', content: impText });
      const detail = await api.get(`/api/architecture/imports/${b.id}`);
      setImpBatch(detail);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setImpBusy(false); }
  };
  const impCommit = async () => {
    if (!impBatch) return;
    setErr(''); setImpBusy(true);
    try {
      const r = await api.post(`/api/architecture/imports/${impBatch.id}/commit`, {});
      setNotice(`Import committed: +${r.created_assets} assets (${r.reused_assets} reused), +${r.created_edges} links.`);
      setImpBatch(null); setImpText(''); setShowImport(false);
      load();
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setImpBusy(false); }
  };
  const impDiscard = async () => {
    if (!impBatch) return;
    try { await api.post(`/api/architecture/imports/${impBatch.id}/discard`, {}); setImpBatch(null); }
    catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const nameOf = (type: string, id: any) => {
    if (type === 'service') {
      const s = services.find((x) => String(x.id) === String(id));
      return s ? s.name : `service ${id}`;
    }
    const a = assets.find((x) => String(x.id) === String(id));
    return a ? (a.hostname || a.name) : `asset ${id}`;
  };

  const networkCounts = useMemo(() => ({
    router: assets.filter((x) => x.kind === 'router').length,
    switch: assets.filter((x) => x.kind === 'switch').length,
    firewall: assets.filter((x) => x.kind === 'firewall').length,
  }), [assets]);

  if (err && nodes.length === 0) return <Page title="Infrastructure Map" crumb="CivicShield / Infrastructure / Map"><Err msg={err} /></Page>;
  return (
    <Page title="Infrastructure Map" crumb="CivicShield / Infrastructure / Map"
      actions={
        <>
          <span className="text-[11px] text-slate-500">{assets.length} assets · {edges.length} relationships</span>
          <button className="btn-sec" onClick={() => { setShowImport((v) => !v); setShowAdd(false); setShowSvc(false); }} aria-expanded={showImport}>
            <Upload size={14} aria-hidden="true" /> {showImport ? 'Close import' : 'Import inventory'}
          </button>
          <button className="btn" onClick={() => { setShowAdd((v) => !v); setShowImport(false); setShowSvc(false); }} aria-expanded={showAdd}>
            <Plus size={14} aria-hidden="true" /> {showAdd ? 'Close form' : 'Add device'}
          </button>
          <button className="btn" onClick={() => { setShowSvc((v) => !v); setShowImport(false); setShowAdd(false); }} aria-expanded={showSvc}>
            <Plus size={14} aria-hidden="true" /> {showSvc ? 'Close form' : 'Add service'}
          </button>
        </>
      }>
      {err && <Err msg={err} />}
      {notice && (
        <div className="rounded-lg border border-accent/30 bg-accent/[0.07] px-3 py-2 text-[12px] text-emerald-200">
          {notice}
        </div>
      )}
      {showAdd && (
        <div className="card grid gap-2">
          <div>
            <h2 className="text-[14px]">Add a device to the map</h2>
            <p className="mt-0.5 text-[11px] text-slate-500">
              Registers an asset in the inventory and draws it on the map. Use the relationship picker below to record its uplink or dependency.
            </p>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <label className="grid gap-1 text-[11px] text-slate-500">Device name *
              <input className="input" value={device.name} onChange={(e) => setDevice({ ...device, name: e.target.value })} placeholder="Access Switch — Plant 2" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Kind
              <select className="input" value={device.kind} onChange={(e) => setDevice({ ...device, kind: e.target.value })}>
                {Object.keys(KIND_COLOR).map((k) => <option key={k} value={k}>{k}</option>)}
              </select>
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Hostname
              <input className="input font-mono" value={device.hostname} onChange={(e) => setDevice({ ...device, hostname: e.target.value })} placeholder="sw-plant02" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Owner
              <input className="input" value={device.owner} onChange={(e) => setDevice({ ...device, owner: e.target.value })} placeholder="net-team" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Zone
              <select className="input" value={device.zone} onChange={(e) => setDevice({ ...device, zone: e.target.value })}>
                {ZONE_ORDER.map((z) => <option key={z} value={z}>{z}</option>)}
              </select>
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Criticality
              <select className="input" value={device.criticality} onChange={(e) => setDevice({ ...device, criticality: e.target.value })}>
                <option value="low">low</option><option value="moderate">moderate</option>
                <option value="high">high</option><option value="critical">critical</option>
              </select>
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Status
              <select className="input" value={device.status} onChange={(e) => setDevice({ ...device, status: e.target.value })}>
                <option value="operational">operational</option><option value="degraded">degraded</option><option value="recovering">recovering</option>
              </select>
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">OS / model
              <input className="input" value={device.os_name} onChange={(e) => setDevice({ ...device, os_name: e.target.value })} placeholder="Cisco IOS 15.2" />
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn" onClick={addDevice} disabled={adding || !device.name.trim()}>
              {adding ? 'Adding…' : 'Add device'}
            </button>
            <button className="btn-sec" onClick={() => setShowAdd(false)} disabled={adding}>Cancel</button>
            <span className="text-[10px] text-slate-500">
              Requires operator or admin role. A new device starts with no evidence, so detection will report UNKNOWN until the collector runs.
            </span>
          </div>
        </div>
      )}

      {showSvc && (
        <div className="card grid gap-2">
          <div>
            <h2 className="text-[14px]">Add an essential service to the map</h2>
            <p className="mt-0.5 text-[11px] text-slate-500">
              Registers an essential service (for example billing, monitoring or shared network) and draws it as a dashed node. Use the relationship picker below to record which assets it depends on.
            </p>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <label className="grid gap-1 text-[11px] text-slate-500">Service name *
              <input className="input" value={svc.name} onChange={(e) => setSvc({ ...svc, name: e.target.value })} placeholder="North Clinic Feeder" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Zone
              <input className="input" value={svc.zone} onChange={(e) => setSvc({ ...svc, zone: e.target.value })} placeholder="central" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">Population served
              <input className="input font-mono" inputMode="numeric" value={svc.population_served} onChange={(e) => setSvc({ ...svc, population_served: e.target.value })} placeholder="3200" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500">RTO (minutes)
              <input className="input font-mono" inputMode="numeric" value={svc.rto_minutes} onChange={(e) => setSvc({ ...svc, rto_minutes: e.target.value })} placeholder="240" />
            </label>
            <label className="grid gap-1 text-[11px] text-slate-500 sm:col-span-2 lg:col-span-4">Recovery procedure
              <input className="input" value={svc.recovery_procedure} onChange={(e) => setSvc({ ...svc, recovery_procedure: e.target.value })} placeholder="backup" />
            </label>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn" onClick={addService} disabled={addingSvc || !svc.name.trim()}>
              {addingSvc ? 'Adding…' : 'Add service'}
            </button>
            <button className="btn-sec" onClick={() => setShowSvc(false)} disabled={addingSvc}>Cancel</button>
            <span className="text-[10px] text-slate-500">
              Requires operator or admin role. New services appear below the asset grid and in blast-radius calculations.
            </span>
          </div>
        </div>
      )}

      {showImport && (
        <div className="card grid gap-2">
          <h3 className="text-[11px] uppercase tracking-wide text-slate-500">
            Import inventory (CSV) — preview first, commit writes only asset records + verified links
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <input
              className="input max-w-56" value={impFile}
              onChange={(e) => setImpFile(e.target.value)}
              aria-label="Filename" placeholder="estate.csv"
            />
            <button className="btn" onClick={impUpload} disabled={impBusy || !impText.trim()}>
              {impBusy ? 'Parsing…' : 'Upload & preview'}
            </button>
            <button className="btn-sec" onClick={() => { setShowImport(false); setImpBatch(null); }}>Close</button>
            <span className="text-[10px] text-slate-500">
              Columns: name, kind (or type), hostname, zone, owner, os_name, criticality, depends_on, authenticates_via, connects_to. Duplicates are matched by name or hostname and reused.
            </span>
          </div>
          <textarea
            className="input font-mono text-[11px]" rows={5} value={impText}
            onChange={(e) => setImpText(e.target.value)}
            placeholder={'name,type,hostname,zone,criticality,os_name,connects_to\nnew-switch-01,switch,sw-new-01,central,high,Cisco IOS 15.2,'}
            aria-label="CSV content"
          />
          {impBatch && (
            <div className="rounded-md border border-line/70 bg-raised/40 p-2.5 text-[12px]">
              <div className="font-semibold text-slate-200">
                Batch {impBatch.id} — {impBatch.status}: {impBatch.nodes?.length ?? 0} nodes, {impBatch.edges?.length ?? 0} links
              </div>
              {(impBatch.warnings?.length ?? 0) > 0 && (
                <ul className="mt-1 list-disc pl-5 text-amber-300">
                  {impBatch.warnings.map((w: string, i: number) => <li key={i}>{w}</li>)}
                </ul>
              )}
              <div className="mt-1 max-h-32 overflow-auto text-slate-400">
                {(impBatch.nodes ?? []).slice(0, 8).map((n: any, i: number) => (
                  <div key={i}>+ {n.name} <span className="text-slate-500">({n.kind}{n.zone ? ` · ${n.zone}` : ''}{n.criticality ? ` · ${n.criticality}` : ''}{n.os_name ? ` · ${n.os_name}` : ''})</span></div>
                ))}
                {(impBatch.edges ?? []).slice(0, 8).map((e: any, i: number) => (
                  <div key={`e${i}`} className="text-slate-500">⤷ {e.source} —{e.rel}→ {e.target}</div>
                ))}
              </div>
              <div className="mt-2 flex gap-2">
                <button className="btn" onClick={impCommit} disabled={impBusy || impBatch.status !== 'preview'}>
                  {impBusy ? 'Committing…' : 'Commit to inventory'}
                </button>
                <button className="btn-sec" onClick={impDiscard} disabled={impBusy}>Discard</button>
              </div>
            </div>
          )}
        </div>
      )}

      <div className="card">
        <div className="grid gap-2 sm:grid-cols-3">
          <div className="flex items-center gap-2 rounded-md border border-line/70 bg-raised/40 px-2.5 py-2">
            <Router size={15} style={{ color: KIND_COLOR.router }} aria-hidden="true" />
            <div>
              <div className="kpi-label">Edge routers</div>
              <div className="font-display text-lg font-semibold tnum text-slate-100">{networkCounts.router}</div>
            </div>
          </div>
          <div className="flex items-center gap-2 rounded-md border border-line/70 bg-raised/40 px-2.5 py-2">
            <Network size={15} style={{ color: KIND_COLOR.switch }} aria-hidden="true" />
            <div>
              <div className="kpi-label">Switches</div>
              <div className="font-display text-lg font-semibold tnum text-slate-100">{networkCounts.switch}</div>
            </div>
          </div>
          <div className="flex items-center gap-2 rounded-md border border-line/70 bg-raised/40 px-2.5 py-2">
            <ShieldCheck size={15} style={{ color: KIND_COLOR.firewall }} aria-hidden="true" />
            <div>
              <div className="kpi-label">Firewalls</div>
              <div className="font-display text-lg font-semibold tnum text-slate-100">{networkCounts.firewall}</div>
            </div>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-[11.5px] text-slate-400">
          {Object.entries(KIND_COLOR).map(([kind, color]) => (
            <span key={kind} className="inline-flex items-center gap-1">
              <span className="h-2 w-2 rounded-sm" style={{ background: color }} aria-hidden="true" />
              {kind}
            </span>
          ))}
        </div>
      </div>

      {loading ? <Loading msg="Loading graph" /> : (
        <div className="card rf-dark p-0 overflow-hidden" style={{ height: '62vh', minHeight: 380 }}>
          <ReactFlow nodes={nodes} edges={edges} fitView minZoom={0.2} maxZoom={1.8}><Background color={LINE} gap={22} /><Controls showInteractive={false} /><MiniMap pannable zoomable nodeStrokeWidth={2} nodeColor={(n: any) => (String(n.id).startsWith('s-') ? '#34D399' : '#60A5FA')} nodeStrokeColor={(n: any) => (n.style?.borderColor as string) ?? '#94A3B8'} maskColor="rgba(6, 10, 16, 0.62)" style={{ width: 168, height: 112, background: '#070c16' }} /></ReactFlow>
        </div>
      )}

      <div className="card grid gap-2">
        <h3 className="text-[11px] uppercase tracking-wide text-slate-500">Relationships (verified links only — hypothetical edges are not drawn)</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2">
          <select className="input" value={rel.source_type} onChange={(e) => setRel({ ...rel, source_type: e.target.value, source_id: '' })} aria-label="Source type">
            <option value="asset">asset</option><option value="service">service</option>
          </select>
          <select className="input" value={rel.source_id} onChange={(e) => setRel({ ...rel, source_id: e.target.value })} aria-label="Source endpoint">
            <option value="">Source…</option>
            {(rel.source_type === 'asset' ? assets : services).map((x: any) => (
              <option key={x.id} value={x.id}>#{x.id} {x.name || x.hostname}</option>
            ))}
          </select>
          <select className="input" value={rel.target_type} onChange={(e) => setRel({ ...rel, target_type: e.target.value, target_id: '' })} aria-label="Target type">
            <option value="asset">asset</option><option value="service">service</option>
          </select>
          <select className="input" value={rel.target_id} onChange={(e) => setRel({ ...rel, target_id: e.target.value })} aria-label="Target endpoint">
            <option value="">Target…</option>
            {(rel.target_type === 'asset' ? assets : services).map((x: any) => (
              <option key={x.id} value={x.id}>#{x.id} {x.name || x.hostname}</option>
            ))}
          </select>
          <select className="input" value={rel.rel} onChange={(e) => setRel({ ...rel, rel: e.target.value })} aria-label="Relation">
            {['depends_on', 'authenticates_via', 'monitors', 'backs_up', 'backed_by', 'connects_to', 'manages', 'serves', 'failover'].map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </select>
          <button className="btn" onClick={addRel} disabled={!rel.source_id || !rel.target_id || !rel.rel}>Add link</button>
        </div>
        <div className="max-h-44 overflow-auto text-[12px] text-slate-400">
          {rels.map((r: any) => (
            <div key={r.id} className="flex items-center gap-2 py-0.5">
              <span>{nameOf(r.source_type, r.source_id)} <span style={{ color: REL_COLOR[r.rel] ?? '#34D399' }}>—{r.rel}→</span> {nameOf(r.target_type, r.target_id)}</span>
              {r.provenance && r.provenance !== 'manual' && (
                <span className="badge" title={`Imported via ${r.provenance}`}>import:{r.provenance}</span>
              )}
              <button className="ml-auto text-slate-500 hover:text-red-300" onClick={() => delRel(Number(r.id))}>Remove</button>
            </div>
          ))}
          {rels.length === 0 && <span className="text-slate-500">No relationships recorded.</span>}
        </div>
      </div>
    </Page>
  );
}
