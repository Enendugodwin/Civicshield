import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity, ArrowUpRight, Database, Flame, Globe, Monitor, Network, Server, ShieldCheck, Users,
} from 'lucide-react';
import { api } from '../api';
import { Err, Loading, Page } from '../components/ui';

const DONE = new Set(['resolved', 'false_positive']);

function countSeverity(items: any[], level: string) {
  return items.filter((x) => String(x.priority ?? x.severity ?? '').toLowerCase() === level).length;
}

function SeverityStrip({ items }: { items: any[] }) {
  const rows = [
    { key: 'critical', letter: 'C', color: '#f43f5e' },
    { key: 'high', letter: 'H', color: '#fb923c' },
    { key: 'moderate', letter: 'M', color: '#facc15' },
    { key: 'low', letter: 'L', color: '#38bdf8' },
  ];
  return (
    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-slate-400">
      {rows.map((r) => (
        <span key={r.key} className="inline-flex items-center gap-1.5">
          <span className="sev-chip" style={{ background: r.color }}>{r.letter}</span>
          {countSeverity(items, r.key)}
        </span>
      ))}
    </div>
  );
}

export default function Overview() {
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState('');

  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const [a, f, h, readiness, inc] = await Promise.all([
          api.get('/api/assets').catch(() => []),
          api.get('/api/findings').catch(() => []),
          api.health().catch(() => ({})),
          api.get('/api/recovery/readiness').catch(() => null),
          api.get('/api/incidents').catch(() => []),
        ]);
        if (live) setData({
          assets: a.items ?? a ?? [],
          findings: f.items ?? f ?? [],
          health: h,
          readiness,
          incidents: inc.items ?? inc ?? [],
        });
      } catch (e: any) { if (live) setErr(String(e?.message ?? e)); }
    })();
    return () => { live = false; };
  }, []);

  if (err) return <Page title="Exposure Management Command Center"><Err msg={err} /></Page>;
  if (!data) return <Page title="Exposure Management Command Center"><Loading msg="Loading" /></Page>;

  const { assets, findings, health, readiness, incidents } = data;
  const openFindings = findings.filter((f: any) => !DONE.has(String(f.workflow ?? '')));
  const uniqueRules = new Set(openFindings.map((f: any) => String(f.rule_id))).size;
  const activeIncidents = incidents.filter((i: any) => !['closed', 'resolved'].includes(String(i.status).toLowerCase()));
  const resolvedIncidents = incidents.filter((i: any) => ['closed', 'resolved'].includes(String(i.status).toLowerCase()));
  const requireAttention = activeIncidents.filter((i: any) => ['critical', 'high'].includes(String(i.severity ?? '').toLowerCase())).length;
  const inProgress = Math.max(0, activeIncidents.length - requireAttention);
  const acceptedRisk = findings.filter((f: any) => String(f.workflow ?? '') === 'false_positive').length;
  const services = readiness?.services ?? [];
  const ready = services.filter((s: any) => s.ready).length;
  const vulnerableAssets = new Set(openFindings.map((f: any) => String(f.asset_id))).size;
  const high = countSeverity(openFindings, 'high') + countSeverity(openFindings, 'critical');
  const cves = openFindings.filter((f: any) => String(f.rule_id).startsWith('CVE-')).length;

  const sourceDefs = [
    { label: 'Network Devices', icon: Network, color: '#fb923c', match: (a: any) => ['router', 'switch', 'firewall'].includes(a.kind) },
    { label: 'Servers & Data', icon: Server, color: '#60a5fa', match: (a: any) => ['server', 'database', 'backup'].includes(a.kind) },
    { label: 'Workstations', icon: Monitor, color: '#a78bfa', match: (a: any) => a.kind === 'workstation' },
    { label: 'Identity & Monitoring', icon: ShieldCheck, color: '#2dd4bf', match: (a: any) => ['directory', 'monitoring'].includes(a.kind) },
    { label: 'External Exposure', icon: Globe, color: '#f472b6', match: (a: any) => a.kind === 'external' },
  ];
  const sourceGroups = sourceDefs.map((s) => ({ ...s, count: assets.filter(s.match).length }));
  const classified = sourceGroups.reduce((sum, s) => sum + s.count, 0);
  if (assets.length > classified) {
    sourceGroups.push({ label: 'Other Assets', icon: Database, color: '#94a3b8', count: assets.length - classified, match: () => false });
  }

  const leftRows = [166, 228, 288, 348, 410];
  const branchClass = 'xdr-branch-card min-w-0 px-3 py-2.5';

  return (
    <Page title="Exposure Management Command Center" crumb="CivicShield / Overview / Command Center"
      actions={<span className="console-pill">
        <span className={`h-1.5 w-1.5 rounded-full ${health?.ai?.available ? 'bg-accent-soft' : 'bg-amber-400'}`} />
        {health?.ai?.available ? 'DeepSeek live' : 'Offline fallback'}
      </span>}>

      <section className="xdr-stage card">
        {/* Flow lines + center rings (desktop) */}
        <svg
          className="pointer-events-none absolute inset-0 hidden h-full w-full lg:block"
          viewBox="0 0 1200 680"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id="xdr-blue" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#60a5fa" stopOpacity="0.25" />
              <stop offset="55%" stopColor="#60a5fa" stopOpacity="0.8" />
              <stop offset="100%" stopColor="#2dd4bf" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="xdr-rose" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#60a5fa" stopOpacity="0.55" />
              <stop offset="100%" stopColor="#f43f5e" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="xdr-teal" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.9" />
              <stop offset="100%" stopColor="#2dd4bf" stopOpacity="0.55" />
            </linearGradient>
          </defs>

          {/* left sources -> center */}
          {leftRows.map((y, i) => (
            <g key={i}>
              <path
                d={`M 290 ${y} C 360 ${y}, 390 252, 452 252`}
                fill="none"
                stroke="url(#xdr-blue)"
                strokeWidth="2"
                opacity="0.9"
              />
            </g>
          ))}

          {/* center -> active / resolved branches */}
          <path d="M 676 252 C 754 252, 760 168, 838 168" fill="none" stroke="url(#xdr-rose)" strokeWidth="2.2" />
          <path d="M 676 252 C 754 252, 760 356, 838 356" fill="none" stroke="url(#xdr-teal)" strokeWidth="2.2" />
          <path d="M 676 252 C 754 252, 760 168, 838 168" fill="none" stroke="#f43f5e" strokeWidth="1.4" opacity="0.5" className="xdr-flow" />
          <path d="M 676 252 C 754 252, 760 356, 838 356" fill="none" stroke="#2dd4bf" strokeWidth="1.4" opacity="0.5" className="xdr-flow" />
          <path d="M 858 168 L 940 168" fill="none" stroke="url(#xdr-rose)" strokeWidth="1.8" opacity="0.85" />
          <path d="M 858 356 L 940 356" fill="none" stroke="url(#xdr-teal)" strokeWidth="1.8" opacity="0.85" />
        </svg>

        {/* Flow diagram: sources · center telemetry · case branches */}
        <div className="relative z-10 grid min-h-[380px] items-center gap-7 px-5 py-6 sm:px-7 lg:min-h-[410px] lg:grid-cols-[minmax(205px,0.95fr)_minmax(0,1.3fr)_minmax(235px,1.02fr)] lg:gap-4 lg:px-9 lg:py-6">
          {/* Left source nodes */}
          <div className="grid min-w-0 grid-cols-1 gap-3 sm:grid-cols-2 lg:flex lg:flex-col lg:gap-5 lg:pr-1">
            {sourceGroups.map((s) => (
              <Link key={s.label} to="/assets"
                className="group flex items-center gap-2.5 rounded-md px-1.5 py-1 text-[12px] transition-colors hover:bg-white/[0.035]">
                <s.icon size={15} style={{ color: s.color }} aria-hidden="true" className="shrink-0" />
                <span className="min-w-0 flex-1 text-[11.5px] leading-tight text-slate-300 group-hover:text-slate-100">{s.label}</span>
                <span className="shrink-0 font-mono text-[12.5px] font-semibold text-slate-100">{s.count}</span>
                <span className="hidden h-2.5 w-2.5 shrink-0 rounded-full border-2 bg-[#081120] lg:block" style={{ borderColor: s.color }} aria-hidden="true" />
              </Link>
            ))}
          </div>

          {/* Center telemetry */}
          <div className="relative flex min-h-[240px] min-w-0 items-center justify-center">
            <div className="pointer-events-none absolute hidden h-[300px] w-[300px] rounded-full shadow-[0_0_90px_rgba(45,212,191,0.07)] lg:block" aria-hidden="true" />
            <div className="relative z-10 grid w-full max-w-[520px] grid-cols-3 items-start gap-1 text-center">
              <Link to="/findings" className="group rounded-lg px-1 py-2 transition-colors hover:bg-white/[0.03]">
                <div className="flex items-baseline justify-center gap-1">
                  <span className="xdr-metric-value text-[clamp(1.45rem,2.3vw,2.05rem)] font-semibold leading-none text-white">{openFindings.length}</span>
                </div>
                <div className="mt-1 inline-flex items-center gap-0.5 text-[10px] font-medium text-sky-400">
                  <ArrowUpRight size={10} aria-hidden="true" /> {high} high
                </div>
                <div className="mt-2 whitespace-nowrap text-[9px] font-semibold uppercase leading-tight tracking-[0.12em] text-slate-500">Vulnerabilities</div>
              </Link>
              <Link to="/findings" className="group rounded-lg px-1 py-2 transition-colors hover:bg-white/[0.03]">
                <div className="flex items-baseline justify-center gap-1">
                  <span className="xdr-metric-value text-[clamp(1.45rem,2.3vw,2.05rem)] font-semibold leading-none text-white">{uniqueRules}</span>
                </div>
                <div className="mt-1 inline-flex items-center gap-0.5 text-[10px] font-medium text-teal-300">
                  <ArrowUpRight size={10} aria-hidden="true" /> {cves} CVEs
                </div>
                <div className="mt-2 text-[9px] font-semibold uppercase leading-tight tracking-[0.12em] text-slate-500">Unique<br />rules</div>
              </Link>
              <Link to="/incidents" className="group rounded-lg px-1 py-2 transition-colors hover:bg-white/[0.03]">
                <div className="flex items-baseline justify-center gap-1">
                  <span className="xdr-metric-value text-[clamp(1.45rem,2.3vw,2.05rem)] font-semibold leading-none text-white">{incidents.length}</span>
                </div>
                <div className="mt-1 inline-flex items-center gap-0.5 text-[10px] font-medium text-rose-300">
                  <ArrowUpRight size={10} aria-hidden="true" /> {activeIncidents.length} active
                </div>
                <div className="mt-2 whitespace-nowrap text-[9px] font-semibold uppercase leading-tight tracking-[0.12em] text-slate-500">Cases</div>
              </Link>
            </div>
          </div>

          {/* Right case branches */}
          <div className="relative z-10 grid min-w-0 grid-cols-[auto_minmax(0,1fr)] items-center gap-x-3 gap-y-5">
            <div className="row-start-1 flex flex-col items-center gap-2">
              <span className="text-center text-[9px] font-semibold uppercase leading-tight tracking-[0.14em] text-slate-500">Active<br />cases</span>
              <span className="xdr-node-dot border border-rose-400/60 bg-rose-500/15 text-rose-300 shadow-[0_0_26px_rgba(244,63,94,0.28)]">
                <Flame size={17} aria-hidden="true" />
              </span>
              <span className="font-mono text-[13px] font-semibold text-slate-100">{activeIncidents.length}</span>
            </div>
            <div className="row-start-1 grid min-w-0 gap-2.5">
              <Link to="/incidents" className={`${branchClass} border-rose-400/35 hover:border-rose-400/65`}
                style={{ background: 'linear-gradient(135deg, rgba(244,63,94,0.16), rgba(10,16,30,0.92))' }}>
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span className="text-[18px] font-semibold leading-none text-white">{requireAttention}</span>
                  <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-sky-400">
                    <ArrowUpRight size={10} aria-hidden="true" /> high / critical
                  </span>
                </div>
                <div className="mt-1.5 text-[9.5px] font-semibold uppercase tracking-[0.13em] text-slate-400">Require attention</div>
              </Link>
              <Link to="/incidents" className={`${branchClass} border-sky-400/25 hover:border-sky-400/50`}
                style={{ background: 'linear-gradient(135deg, rgba(96,165,250,0.12), rgba(10,16,30,0.92))' }}>
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span className="text-[18px] font-semibold leading-none text-white">{inProgress}</span>
                  <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-sky-400">
                    <ArrowUpRight size={10} aria-hidden="true" /> active
                  </span>
                </div>
                <div className="mt-1.5 text-[9.5px] font-semibold uppercase tracking-[0.13em] text-slate-400">In progress</div>
              </Link>
            </div>

            <div className="row-start-2 flex flex-col items-center gap-1.5">
              <span className="xdr-node-dot border border-teal-400/55 bg-teal-500/15 text-teal-300 shadow-[0_0_26px_rgba(45,212,191,0.22)]">
                <Users size={16} aria-hidden="true" />
              </span>
              <span className="font-mono text-[13px] font-semibold text-slate-100">{resolvedIncidents.length}</span>
              <span className="text-center text-[9px] font-semibold uppercase leading-tight tracking-[0.14em] text-slate-500">Resolved<br />cases</span>
            </div>
            <div className="row-start-2 grid min-w-0 gap-2.5">
              <Link to="/incidents" className={`${branchClass} border-teal-400/35 hover:border-teal-400/60`}
                style={{ background: 'linear-gradient(135deg, rgba(45,212,191,0.14), rgba(10,16,30,0.92))' }}>
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span className="text-[18px] font-semibold leading-none text-white">{resolvedIncidents.length}</span>
                  <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-teal-300">
                    <ArrowUpRight size={10} aria-hidden="true" /> closed
                  </span>
                </div>
                <div className="mt-1.5 text-[9.5px] font-semibold uppercase tracking-[0.13em] text-slate-400">Resolved</div>
              </Link>
              <Link to="/findings" className={`${branchClass} border-teal-400/25 hover:border-teal-400/50`}
                style={{ background: 'linear-gradient(135deg, rgba(45,212,191,0.10), rgba(10,16,30,0.92))' }}>
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <span className="text-[18px] font-semibold leading-none text-white">{acceptedRisk}</span>
                  <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-teal-300">
                    <ArrowUpRight size={10} aria-hidden="true" /> dismissed
                  </span>
                </div>
                <div className="mt-1.5 text-[9.5px] font-semibold uppercase tracking-[0.13em] text-slate-400">Accepted risk</div>
              </Link>
            </div>
          </div>
        </div>

        {/* Bottom posture columns */}
        <div className="relative z-10 grid gap-4 border-t border-white/[0.06] px-5 py-5 sm:grid-cols-3 sm:gap-0 lg:px-10 lg:py-5">
          <Link to="/assets" className="group sm:pr-6">
            <div className="text-[12px] font-medium text-slate-200">Vulnerable Assets</div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="xdr-metric-value text-[26px] font-semibold leading-none text-white">{vulnerableAssets}</span>
              <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-sky-400">
                <ArrowUpRight size={10} aria-hidden="true" /> of {assets.length}
              </span>
            </div>
            <div className="mt-2 text-[11px] text-slate-500">assets with open findings</div>
          </Link>

          <Link to="/incidents" className="group sm:border-l sm:border-white/[0.06] sm:px-6">
            <div className="text-[12px] font-medium text-slate-200">Active Cases</div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="xdr-metric-value text-[26px] font-semibold leading-none text-white">{activeIncidents.length}</span>
              <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-sky-400">
                <ArrowUpRight size={10} aria-hidden="true" /> open
              </span>
            </div>
            <SeverityStrip items={activeIncidents} />
          </Link>

          <Link to="/recovery" className="group sm:border-l sm:border-white/[0.06] sm:pl-6">
            <div className="text-[12px] font-medium text-slate-200">Service Readiness</div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="xdr-metric-value text-[26px] font-semibold leading-none text-white">{ready}/{services.length || 0}</span>
              <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-teal-300">
                <Activity size={10} aria-hidden="true" /> essential services
              </span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-slate-400">
              {services.length === 0 && <span>No services recorded</span>}
              {services.map((s: any) => (
                <span key={s.service} className="inline-flex items-center gap-1.5">
                  <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.ready ? '#2dd4bf' : '#f43f5e' }} />
                  {s.service}
                </span>
              ))}
            </div>
          </Link>
        </div>
      </section>
    </Page>
  );
}
