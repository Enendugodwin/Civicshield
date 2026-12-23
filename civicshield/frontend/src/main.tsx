import React, { Suspense, lazy, useEffect, useState } from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Navigate, Routes, Route } from 'react-router-dom';
import './index.css';
import Layout from './components/Layout';
import { api } from './api';
import { applyTheme, getTheme } from './theme';

applyTheme(getTheme());

const Overview = lazy(() => import('./pages/Overview'));
const InfraMap = lazy(() => import('./pages/InfraMap'));
const Assets = lazy(() => import('./pages/Assets'));
const Assessments = lazy(() => import('./pages/Assessments'));
const Findings = lazy(() => import('./pages/Findings'));
const AttackPaths = lazy(() => import('./pages/AttackPaths'));
const Agents = lazy(() => import('./pages/Agents'));
const AVDSAgents = lazy(() => import('./pages/AVDSAgents'));
const Proposals = lazy(() => import('./pages/Proposals'));
const Remediation = lazy(() => import('./pages/Remediation'));
const AIAssistant = lazy(() => import('./pages/AIAssistant'));
const Recovery = lazy(() => import('./pages/Recovery'));
const Incidents = lazy(() => import('./pages/Incidents'));
const Threats = lazy(() => import('./pages/Threats'));
const Reports = lazy(() => import('./pages/Reports'));
const Settings = lazy(() => import('./pages/Settings'));

function Login({ onDone }: { onDone: () => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(''); setBusy(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Tenant': localStorage.getItem('cs_tenant') ?? 'live' },
        body: JSON.stringify({ username, password }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body?.detail ?? `${res.status} ${res.statusText}`);
      localStorage.setItem('cs_token', body.token);
      localStorage.setItem('cs_user', JSON.stringify({ username: body.username, role: body.role }));
      onDone();
    } catch (ex: any) {
      setErr(String(ex?.message ?? ex));
    } finally { setBusy(false); }
  };
  return (
    <div className="grid min-h-screen place-items-center bg-ink px-4 text-slate-200">
      <form onSubmit={submit} className="card grid w-full max-w-sm gap-3">
        <div>
          <h1 className="text-[17px] font-semibold text-slate-100">Sign in to CivicShield</h1>
          <p className="mt-1 text-[11.5px] text-slate-500">Authenticated accounts are required on this deployment.</p>
        </div>
        {err && <div role="alert" className="rounded-md border border-red-500/30 bg-red-500/[0.07] px-2.5 py-2 text-[12px] text-red-200">{err}</div>}
        <label className="grid gap-1 text-[11px] text-slate-400">Username
          <input className="input" autoFocus autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="grid gap-1 text-[11px] text-slate-400">Password
          <input className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <button className="btn" type="submit" disabled={busy || !username || !password}>{busy ? 'Signing in...' : 'Sign in'}</button>
      </form>
    </div>
  );
}

function App() {
  const [ai, setAi] = useState('checking...');
  const [auth, setAuth] = useState<any>(null);
  useEffect(() => {
    api.health().then((h: any) => setAi(h?.ai?.available ? 'online' : 'fallback')).catch(() => setAi('unreachable'));
    const check = () => api.get('/api/auth/status').then(setAuth).catch(() => setAuth({ auth_mode: 'demo', authenticated: true }));
    check();
    const onUnauthorized = () => { localStorage.removeItem('cs_token'); localStorage.removeItem('cs_user'); check(); };
    window.addEventListener('cs-unauthorized', onUnauthorized);
    return () => window.removeEventListener('cs-unauthorized', onUnauthorized);
  }, []);

  if (!auth) {
    return <div className="grid min-h-screen place-items-center bg-ink font-mono text-[12px] tracking-[0.08em] text-slate-500">LOADING CIVICSHIELD...</div>;
  }
  if (auth.auth_mode === 'local' && !auth.authenticated) {
    return <Login onDone={() => window.location.reload()} />;
  }
  return (
    <BrowserRouter><Suspense fallback={<div className="grid min-h-screen place-items-center bg-ink font-mono text-[12px] tracking-[0.08em] text-slate-500">LOADING CIVICSHIELD...</div>}>
    <Routes><Route element={<Layout aiStatus={ai} auth={auth} />}>
      <Route index element={<Overview />} /><Route path="overview" element={<Overview />} />
      <Route path="map" element={<InfraMap />} />
      <Route path="assets" element={<Assets />} /><Route path="assessments" element={<Assessments />} />
      <Route path="findings" element={<Findings />} /><Route path="attack-paths" element={<AttackPaths />} /><Route path="agents" element={<Agents />} /><Route path="avds-agents" element={<AVDSAgents />} /><Route path="proposals" element={<Proposals />} /><Route path="remediation" element={<Remediation />} /><Route path="assistant" element={<AIAssistant />} />
      <Route path="recovery" element={<Recovery />} /><Route path="incidents" element={<Incidents />} />
      <Route path="threats" element={<Threats />} /><Route path="reports" element={<Reports />} />
      <Route path="settings" element={<Settings />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Route></Routes></Suspense></BrowserRouter>
  );
}
ReactDOM.createRoot(document.getElementById('root')!).render(<App />);
