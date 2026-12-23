import React from 'react';
import { AlertTriangle, Inbox } from 'lucide-react';

export const SEV_COLOR: Record<string, string> = {
  Critical: '#f43f5e', High: '#fb923c', Moderate: '#facc15', Medium: '#facc15',
  Low: '#38bdf8', Informational: '#94a3b8',
};
export const STATUS_COLOR: Record<string, string> = {
  Down: '#f43f5e', Degraded: '#fb923c', 'At Risk': '#facc15',
  Recovering: '#60a5fa', Operational: '#2dd4bf', open: '#fb923c', complete: '#2dd4bf',
  enabled: '#2dd4bf', active: '#2dd4bf', yes: '#2dd4bf', ready: '#2dd4bf',
  disabled: '#f43f5e', no: '#f43f5e', 'not ready': '#f43f5e', expired: '#64748b', unknown: '#facc15',
  PASS: '#2dd4bf', FAIL: '#f43f5e', NA: '#64748b',
};
const KIND_COLOR: Record<string, string> = {
  observed: '#60a5fa', evidence: '#a78bfa', interpretation: '#facc15',
  suggestion: '#2dd4bf', decision: '#fb923c',
};

export const CHART = {
  accent: '#2DD4BF', info: '#60A5FA', warn: '#F59E0B', danger: '#F43F5E',
  grid: '#1e2c43', axis: '#8195b1', surface: '#0e1627',
};

export function colorFor(v: string) {
  const kd = Object.keys(KIND_COLOR).find((x) => x.toLowerCase() === v?.toLowerCase());
  if (kd) return KIND_COLOR[kd];
  const k = Object.keys(SEV_COLOR).find((x) => x.toLowerCase() === v?.toLowerCase());
  if (k) return SEV_COLOR[k];
  const s = Object.keys(STATUS_COLOR).find((x) => x.toLowerCase() === v?.toLowerCase());
  return s ? STATUS_COLOR[s] : '#8195b1';
}

export function Badge({ text }: { text: string }) {
  const c = colorFor(text);
  return <span className="badge" style={{ background: c + '18', color: c, border: `1px solid ${c}55` }}>{text}</span>;
}

export function Page({ title, crumb, actions, children }: {
  title: string; crumb?: string; actions?: React.ReactNode; children: React.ReactNode;
}) {
  const trail = crumb ? crumb.split(' / ').join(' › ') : null;
  return (
    <div className="grid min-w-0 content-start gap-4">
      <div className="console-page-head">
        <div className="min-w-0">
          {trail && <div className="console-breadcrumb">{trail}</div>}
          <h1 className="min-w-0 break-words">{title}</h1>
        </div>
        {actions != null && <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function Err({ msg, retry }: { msg: string; retry?: () => void }) {
  return (
    <div role="alert" className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/[0.07] p-3 text-[13px] text-red-200">
      <AlertTriangle size={15} aria-hidden="true" className="mt-0.5 shrink-0 text-red-400" />
      <span className="min-w-0 break-words">Error: {msg}</span>
      {retry && <button className="btn-sec ml-auto shrink-0" onClick={retry}>Retry</button>}
    </div>
  );
}

export function Empty({ msg }: { msg: string }) {
  return (
    <div className="card flex items-center gap-2.5 text-[13px] text-slate-400">
      <Inbox size={16} aria-hidden="true" className="shrink-0 text-slate-500" />
      <span>{msg}</span>
    </div>
  );
}

export function Loading({ msg }: { msg: string }) {
  return (
    <div className="card grid gap-2.5" role="status" aria-label={msg}>
      <span className="sr-only">{msg}</span>
      <div className="skeleton h-3.5 w-1/3" />
      <div className="skeleton h-3.5 w-full" />
      <div className="skeleton h-3.5 w-2/3" />
    </div>
  );
}

export async function download(path: string, filename: string) {
  const token = localStorage.getItem('cs_token') ?? '';
  const role = localStorage.getItem('cs_role') ?? 'admin';
  const tenant = localStorage.getItem('cs_tenant') ?? 'live';
  const headers: Record<string, string> = { 'X-Tenant': tenant };
  if (token) headers['Authorization'] = `Bearer ${token}`; else headers['X-Role'] = role;
  const res = await fetch(path, { headers });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  const blob = await res.blob();
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
