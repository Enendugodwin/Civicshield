import React, { Suspense, lazy, useEffect, useState } from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Navigate, Routes, Route } from 'react-router-dom';
import './index.css';
import Layout from './components/Layout';
import { api } from './api';
import { applyTheme, getTheme } from './theme';
import Login from './pages/Login';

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
const AiDR = lazy(() => import('./pages/AiDR'));
const Threats = lazy(() => import('./pages/Threats'));
const Reports = lazy(() => import('./pages/Reports'));
const Settings = lazy(() => import('./pages/Settings'));

function App() {
  const [ai, setAi] = useState('checking...');
  const [auth, setAuth] = useState<any>(null);
  useEffect(() => {
    api.health().then((h: any) => setAi(h?.ai?.available ? 'online' : 'fallback')).catch(() => setAi('unreachable'));
    const check = () => api.get('/api/auth/status').then(setAuth).catch(() => setAuth({ auth_mode: 'local', authenticated: false }));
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
      <Route path="recovery" element={<Recovery />} /><Route path="incidents" element={<Incidents />} /><Route path="aidr" element={<AiDR />} />
      <Route path="threats" element={<Threats />} /><Route path="reports" element={<Reports />} />
      <Route path="settings" element={<Settings />} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Route></Routes></Suspense></BrowserRouter>
  );
}
ReactDOM.createRoot(document.getElementById('root')!).render(<App />);
