import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity, ArrowUpRight, Database, Flame, Globe, Monitor, Network, Server, ShieldCheck,
} from 'lucide-react';
import { api } from '../api';
import { Err, Loading, Page } from '../components/ui';

const DONE = new Set(['resolved', 'false_positive']);

function countSeverity(items: any[], level: string) {
  return items.filter((x) => {
    const value = String(x.priority ?? x.severity ?? '').toLowerCase();
    if (level === 'moderate') return value === 'moderate' || value === 'medium';
    return value === level;
  }).length;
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
  const highPct = openFindings.length ? Math.round((high / openFindings.length) * 100) : 0;

  const sourceDefs = [
    { label: 'Network Devices', icon: Network, color: '#fb923c', match: (a: any) => ['router', 'switch', 'firewall'].includes(a.kind) },
    { label: 'Servers & Data', icon: Server, color: '#60a5fa', match: (a: any) => ['server', 'database', 'backup'].includes(a.kind) },
    { label: 'Workstations', icon: Monitor, color: '#a78bfa', match: (a: any) => a.kind === 'workstation' },
    { label: 'Identity & Monitoring', icon: ShieldCheck, color: '#2dd4bf', match: (a: any) => ['directory', 'monitoring'].includes(a.kind) },
    { label: 'External Exposure', icon: Globe, color: '#f472b6', match: (a: any) => a.kind === 'external' },
  ];
  const allGroups = sourceDefs.map((s) => ({ ...s, count: assets.filter(s.match).length }));
  const classified = allGroups.reduce((sum, s) => sum + s.count, 0);
  const sourceGroups = allGroups.filter((s) => s.count > 0);
  if (assets.length > classified) {
    sourceGroups.push({
      label: 'Other Assets', icon: Database, color: '#94a3b8',
      count: assets.length - classified, match: () => false,
    });
  }

  const exposureMetrics = [
    {
      label: 'Open findings', value: openFindings.length, sub: `${cves.toLocaleString()} CVEs`,
      tone: '#60a5fa', to: '/findings',
    },
    {
      label: 'High / critical', value: high, sub: `${highPct}% of open`,
      tone: '#f43f5e', to: '/findings',
    },
    {
      label: 'Affected assets', value: vulnerableAssets, sub: `of ${assets.length} total`,
      tone: '#a78bfa', to: '/assets',
    },
  ];

  const queueCards = [
    {
      label: 'Require attention', value: requireAttention, sub: 'high / critical cases',
      icon: Flame, tone: '#f43f5e', to: '/incidents',
      bg: 'linear-gradient(135deg, rgba(244,63,94,0.16), rgba(10,16,30,0.92))',
      border: 'border-rose-400/35 hover:border-rose-400/65', subClass: 'text-rose-300',
    },
    {
      label: 'In progress', value: inProgress, sub: 'active cases',
      icon: Activity, tone: '#60a5fa', to: '/incidents',
      bg: 'linear-gradient(135deg, rgba(96,165,250,0.12), rgba(10,16,30,0.92))',
      border: 'border-sky-400/25 hover:border-sky-400/50', subClass: 'text-sky-300',
    },
    {
      label: 'Resolved', value: resolvedIncidents.length, sub: 'closed cases',
      icon: ShieldCheck, tone: '#2dd4bf', to: '/incidents',
      bg: 'linear-gradient(135deg, rgba(45,212,191,0.12), rgba(10,16,30,0.92))',
      border: 'border-teal-400/30 hover:border-teal-400/55', subClass: 'text-teal-300',
    },
    {
      label: 'Accepted risk', value: acceptedRisk, sub: 'dismissed findings',
      icon: Database, tone: '#94a3b8', to: '/findings',
      bg: 'linear-gradient(135deg, rgba(148,163,184,0.10), rgba(10,16,30,0.92))',
      border: 'border-slate-500/30 hover:border-slate-400/50', subClass: 'text-slate-400',
    },
  ];

  return (
    <Page title="Exposure Management Command Center" crumb="CivicShield / Overview / Command Center"
      actions={<span className="console-pill">
        <span className={`h-1.5 w-1.5 rounded-full ${health?.ai?.available ? 'bg-accent-soft' : 'bg-amber-400'}`} />
        {health?.ai?.available ? 'DeepSeek live' : 'Offline fallback'}
      </span>}>

      <section className="xdr-stage card">
        {/* Decorative rings behind the exposure hub */}
        <svg
          className="pointer-events-none absolute inset-0 hidden h-full w-full lg:block"
          viewBox="0 0 1200 560"
          preserveAspectRatio="xMidYMid slice"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id="xdr-ring" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#60a5fa" stopOpacity="0.35" />
              <stop offset="100%" stopColor="#2dd4bf" stopOpacity="0.35" />
            </linearGradient>
          </defs>
          <circle cx="600" cy="235" r="120" fill="none" stroke="url(#xdr-ring)" strokeWidth="1" opacity="0.5" />
          <circle cx="600" cy="235" r="178" fill="none" stroke="#60a5fa" strokeOpacity="0.16" strokeWidth="1" strokeDasharray="4 10" className="xdr-rings" />
          <circle cx="600" cy="235" r="238" fill="none" stroke="url(#xdr-ring)" strokeWidth="1" opacity="0.25" />
        </svg>

        {/* Three-column command-center flow */}
        <div className="relative z-10 grid min-w-0 items-stretch gap-5 px-4 py-5 sm:px-6 lg:grid-cols-[minmax(200px,0.9fr)_minmax(0,1.4fr)_minmax(225px,1fr)] lg:gap-6 lg:px-8 lg:py-6">
          {/* Signal sources */}
          <div className="flex min-w-0 flex-col justify-center gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-slate-500">Signal sources</span>
              <Link to="/assets" className="text-[10.5px] text-accent-soft hover:underline">Assets</Link>
            </div>
            {sourceGroups.length === 0 ? (
              <div className="rounded-lg border border-line/60 bg-white/[0.02] px-3 py-3 text-[12px] text-slate-500">
                No assets in scope yet.
              </div>
            ) : (
              <div className="grid gap-1.5">
                {sourceGroups.map((s) => (
                  <Link key={s.label} to="/assets"
                    className="group flex min-w-0 items-center gap-2.5 rounded-lg border border-white/[0.05] bg-white/[0.02] px-2.5 py-2 transition-colors hover:border-white/[0.12] hover:bg-white/[0.04]">
                    <span className="grid h-7 w-7 shrink-0 place-items-center rounded-md border" style={{ color: s.color, borderColor: s.color + '40', background: s.color + '14' }}>
                      <s.icon size={14} aria-hidden="true" />
                    </span>
                    <span className="min-w-0 flex-1 truncate text-[11.5px] text-slate-300 group-hover:text-slate-100">{s.label}</span>
                    <span className="shrink-0 font-mono text-[13px] font-semibold text-slate-100">{s.count}</span>
                  </Link>
                ))}
              </div>
            )}
            <div className="text-[10.5px] text-slate-500">
              {assets.length} asset{assets.length === 1 ? '' : 's'} in scope · {sourceGroups.length} source group{sourceGroups.length === 1 ? '' : 's'}
            </div>
          </div>

          {/* Exposure hub */}
          <div className="relative flex min-w-0 flex-col justify-center rounded-xl border border-white/[0.07] bg-[#050912]/75 px-3 py-4 sm:px-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-slate-500">Exposure overview</span>
              <Link to="/findings" className="inline-flex items-center gap-0.5 text-[10.5px] text-accent-soft hover:underline">
                Findings <ArrowUpRight size={10} aria-hidden="true" />
              </Link>
            </div>
            <div className="mt-3 grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-3">
              {exposureMetrics.map((m) => (
                <Link key={m.label} to={m.to}
                  className="group min-w-0 rounded-lg border border-white/[0.06] bg-white/[0.02] px-2.5 py-3 transition-colors hover:border-white/[0.14] hover:bg-white/[0.04]">
                  <div className="text-[9.5px] font-semibold uppercase leading-tight tracking-[0.08em] text-slate-500">{m.label}</div>
                  <div className="xdr-metric-value mt-1.5 whitespace-nowrap text-[clamp(1.2rem,1.75vw,1.7rem)] font-semibold leading-none" style={{ color: m.tone }}>
                    {m.value.toLocaleString()}
                  </div>
                  <div className="mt-1.5 text-[10px] text-slate-400">{m.sub}</div>
                </Link>
              ))}
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-2 text-[10.5px] text-slate-400">
              <Link to="/incidents" className="inline-flex items-center gap-1.5 rounded-full border border-rose-400/25 bg-rose-400/10 px-2 py-0.5 text-rose-200 hover:border-rose-400/45">
                <Flame size={11} aria-hidden="true" />
                {activeIncidents.length} active case{activeIncidents.length === 1 ? '' : 's'}
              </Link>
              <span>{services.length ? `${ready}/${services.length} services ready` : 'No services declared'}</span>
            </div>
          </div>

          {/* Response queue */}
          <div className="flex min-w-0 flex-col justify-center gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[9.5px] font-semibold uppercase tracking-[0.14em] text-slate-500">Response queue</span>
              <Link to="/incidents" className="text-[10.5px] text-accent-soft hover:underline">Open desk</Link>
            </div>
            <div className="grid gap-2">
              {queueCards.map((c) => (
                <Link key={c.label} to={c.to}
                  className={`xdr-branch-card flex min-w-0 items-center gap-2.5 border px-2.5 py-2 ${c.border}`}
                  style={{ background: c.bg }}>
                  <span className="grid h-8 w-8 shrink-0 place-items-center rounded-full border border-white/10 bg-black/20" style={{ color: c.tone }}>
                    <c.icon size={15} aria-hidden="true" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-baseline justify-between gap-2">
                      <span className="truncate text-[11.5px] font-medium text-slate-100">{c.label}</span>
                      <span className="font-mono text-[15px] font-semibold leading-none text-white">{c.value}</span>
                    </span>
                    <span className={`mt-0.5 block truncate text-[9.5px] ${c.subClass}`}>{c.sub}</span>
                  </span>
                </Link>
              ))}
            </div>
          </div>
        </div>

        {/* Bottom posture columns */}
        <div className="relative z-10 grid gap-4 border-t border-white/[0.06] px-4 py-5 sm:grid-cols-3 sm:gap-0 sm:px-6 lg:px-8 lg:py-5">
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
              <span className="xdr-metric-value text-[26px] font-semibold leading-none text-white">{services.length ? `${ready}/${services.length}` : '—'}</span>
              <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-teal-300">
                <Activity size={10} aria-hidden="true" /> {services.length ? 'essential services' : 'no services declared'}
              </span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10.5px] text-slate-400">
              {services.length === 0 && <span className="text-slate-500">Add services to track recovery readiness.</span>}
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
