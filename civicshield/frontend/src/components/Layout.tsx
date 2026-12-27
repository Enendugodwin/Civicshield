import { useEffect, useState } from 'react';
import { Link, NavLink, Outlet } from 'react-router-dom';
import { Bot, ChevronLeft, ChevronRight, LayoutDashboard, Menu, Settings as SettingsIcon, Siren, X } from 'lucide-react';
import SiteNav, { BrandMark } from './SiteNav';
import { api } from '../api';
import { THEMES, applyTheme, getTheme, type ThemeId } from '../theme';

function aiTone(status: string) {
  if (status === 'online' || status === 'Connected') return 'bg-accent-soft';
  if (status === 'unreachable') return 'bg-red-400';
  return 'bg-amber-400';
}

export default function Layout({ aiStatus, auth }: { aiStatus: string; auth?: any }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try { return localStorage.getItem('cs_sidebar_collapsed') === '1'; } catch { return false; }
  });
  const collapsed = sidebarCollapsed && !mobileOpen;
  const toggleSidebar = () => {
    setSidebarCollapsed((v) => {
      const next = !v;
      try { localStorage.setItem('cs_sidebar_collapsed', next ? '1' : '0'); } catch { /* ignore */ }
      return next;
    });
  };
  const [role, setRole] = useState(localStorage.getItem('cs_role') ?? 'admin');
  const [theme, setTheme] = useState<ThemeId>(getTheme());
  const [aidrMode, setAidrMode] = useState<string>(() => {
    try { return localStorage.getItem('cs_aidr_mode') || 'moderate'; } catch { return 'moderate'; }
  });
  const [tenant, setTenant] = useState(localStorage.getItem('cs_tenant') ?? 'live');

  useEffect(() => {
    const applyMode = (value: string) => {
      const mode = value || 'moderate';
      setAidrMode(mode);
      document.documentElement.setAttribute('data-aidr-mode', mode);
      try { localStorage.setItem('cs_aidr_mode', mode); } catch { /* ignore */ }
    };
    applyMode(aidrMode);
    api.get('/api/aidr/settings')
      .then((s: any) => applyMode(String(s?.mode || 'moderate')))
      .catch(() => { /* keep last known mode */ });
    const onMode = (e: Event) => applyMode(String((e as CustomEvent)?.detail || 'moderate'));
    window.addEventListener('cs-aidr-mode', onMode);
    return () => window.removeEventListener('cs-aidr-mode', onMode);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const [tenants, setTenants] = useState<{ id: string; name: string }[]>([
    { id: 'live', name: 'Live Environment' }, { id: 'demo', name: 'Demo Environment' },
  ]);
  useEffect(() => {
    api.get('/api/tenants').then((d: any) => {
      if (Array.isArray(d?.tenants) && d.tenants.length) setTenants(d.tenants);
    }).catch(() => {});
  }, []);
  const tenantName = tenants.find((t) => t.id === tenant)?.name ?? 'Live Environment';
  const changeTenant = (next: string) => {
    localStorage.setItem('cs_tenant', next);
    setTenant(next);
    window.location.reload();
  };
  let sessionUser: any = null;
  try { sessionUser = JSON.parse(localStorage.getItem('cs_user') ?? 'null'); } catch { sessionUser = null; }
  const localAuth = !!sessionUser || auth?.auth_mode === 'local';
  const changeRole = (next: string) => {
    setRole(next);
    localStorage.setItem('cs_role', next);
    window.location.reload();
  };
  const changeTheme = (next: ThemeId) => {
    setTheme(next);
    applyTheme(next);
  };
  return (
    <div className="flex min-h-screen bg-ink text-slate-300">
      <a href="#main" className="skip-link">Skip to content</a>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 bg-black/70 md:hidden" onClick={() => setMobileOpen(false)} aria-hidden="true" />
      )}

      <aside
        className={`${mobileOpen ? 'flex' : 'hidden'} fixed inset-y-0 left-0 z-50 w-[min(260px,86vw)] shrink-0 flex-col border-r border-line/80 bg-rail md:sticky md:top-0 md:flex md:h-screen md:max-h-screen ${sidebarCollapsed ? 'md:w-[64px]' : 'md:w-[232px]'}`}
        aria-label="Sidebar"
      >
        <div className={`flex min-h-[3.75rem] items-center gap-2 border-b border-line/50 py-3 ${collapsed ? 'justify-center px-2' : 'px-4'}`}>
          <Link to="/" onClick={() => setMobileOpen(false)} aria-label="CivicShield home" className="min-w-0 rounded-md">
            <BrandMark compact={collapsed} />
          </Link>
          <button
            className="ml-auto inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-400 hover:bg-white/5 hover:text-white md:hidden"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          ><X size={16} /></button>
        </div>

        <SiteNav onNav={() => setMobileOpen(false)} collapsed={collapsed} />

        {!collapsed && (
        <div className="mt-auto grid gap-2 border-t border-line/60 bg-black/20 px-4 py-3 text-[11px] text-slate-400">
          <div className="grid gap-1">
            <span className="text-[9.5px] font-semibold uppercase tracking-[0.1em] text-slate-500">Environment</span>
            <select
              value={tenant}
              onChange={(e) => changeTenant(e.target.value)}
              aria-label="Environment tenant"
              className="w-full rounded-md border border-line/70 bg-field px-2 py-1.5 font-mono text-[11px] text-slate-200"
            >
              {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          </div>
          <div className="flex items-center gap-2">
            <span className={`h-1.5 w-1.5 rounded-full ${aiTone(aiStatus)}`} aria-hidden="true" />
            <span className="uppercase tracking-[0.08em] text-[10px] text-slate-500">AI engine</span>
            <span className="ml-auto font-mono text-slate-300">{aiStatus}</span>
          </div>
          {localAuth ? (
            <div className="flex items-center justify-between gap-2 rounded-md border border-line/60 bg-surface/60 px-2.5 py-1.5">
              <span className="min-w-0 truncate text-[12px] text-slate-200">
                {sessionUser?.username ?? auth?.username}
              </span>
              <button className="text-[11px] text-slate-400 hover:text-accent-soft" onClick={async () => {
                try { await api.post('/api/auth/logout', {}); } catch { /* ignore */ }
                localStorage.removeItem('cs_token'); localStorage.removeItem('cs_user');
                window.location.reload();
              }}>Sign out</button>
            </div>
          ) : (
            <select
              value={role}
              onChange={(e) => changeRole(e.target.value)}
              aria-label="Demo account role"
              className="w-full rounded-md border border-line/70 bg-field px-2 py-1.5 font-mono text-[11px] text-slate-300"
            >
              <option value="admin">admin</option>
              <option value="operator">operator</option>
              <option value="viewer">viewer</option>
            </select>
          )}
          <select
            value={theme}
            onChange={(e) => changeTheme(e.target.value as ThemeId)}
            aria-label="Interface theme"
            className="w-full rounded-md border border-line/70 bg-field px-2 py-1.5 font-mono text-[11px] text-slate-300"
          >
            {THEMES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
          </select>
        </div>
        )}
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Desktop console utility bar */}
        <header className="console-topbar sticky top-0 z-30 hidden h-11 items-center gap-3 border-b border-line/60 px-6 md:flex lg:px-8">
          <button
            type="button"
            onClick={toggleSidebar}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!sidebarCollapsed}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-slate-400 transition-colors hover:bg-white/5 hover:text-white"
          >
            {sidebarCollapsed ? <ChevronRight size={16} aria-hidden="true" /> : <ChevronLeft size={16} aria-hidden="true" />}
          </button>
          <div className="flex min-w-0 items-center gap-1.5 text-[12px] text-slate-500">
            <span className="font-medium text-slate-200">CivicShield</span>
            <ChevronRight size={12} aria-hidden="true" className="text-slate-600" />
            <span>{tenantName}</span>
            <ChevronRight size={12} aria-hidden="true" className="text-slate-600" />
            <span className="text-slate-400">Console</span>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <span className="console-pill font-mono">
              {localAuth ? (sessionUser?.role ?? auth?.role ?? 'user') : role}
            </span>
          </div>
        </header>

        {/* Mobile header */}
        <div className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-line/70 bg-rail/95 px-4 backdrop-blur md:hidden">
          <button
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-slate-300 hover:bg-white/5"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation"
            aria-expanded={mobileOpen}
          ><Menu size={18} /></button>
          <BrandMark compact />
          <span className="font-display text-[13.5px] font-semibold text-white">CivicShield</span>
        </div>

        <main id="main" tabIndex={-1} className="flex-1 px-4 py-5 pb-24 sm:px-6 md:px-6 md:py-5 md:pb-12 lg:px-8">
          <div className="app-shell grid content-start gap-4">
            {aidrMode === 'high' && (
              <div role="status" aria-live="polite"
                className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-lg border border-red-400/60 bg-red-500/[0.12] px-3 py-2 text-[12px] text-red-100 shadow-[0_0_28px_rgba(220,38,38,0.12)]">
                <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-red-400 opacity-75" />
                  <span className="relative inline-flex h-2 w-2 rounded-full bg-red-500" />
                </span>
                <strong className="font-semibold tracking-wide text-red-50">HIGH-ALERT MODE</strong>
                <span className="min-w-0 flex-1 basis-[260px] text-red-200/90">AiDR autonomous enforcement is armed — validated AI response actions execute without approval (signed, audited, reversible).</span>
                <Link to="/aidr?tab=response" className="shrink-0 font-medium text-red-100 underline underline-offset-2 hover:text-white">Manage mode</Link>
              </div>
            )}
            <Outlet />
          </div>
        </main>

        {/* Mobile bottom tab bar */}
        <nav
          aria-label="Mobile primary"
          className="fixed inset-x-0 bottom-0 z-30 grid grid-cols-5 border-t border-line/70 bg-rail/95 pb-[env(safe-area-inset-bottom)] backdrop-blur md:hidden"
        >
          {[
            { label: 'Overview', icon: LayoutDashboard, to: '/', end: true },
            { label: 'AiDR', icon: Siren, to: '/aidr' },
            { label: 'Incidents', icon: Siren, to: '/incidents' },
            { label: 'Assistant', icon: Bot, to: '/assistant' },
            { label: 'Settings', icon: SettingsIcon, to: '/settings' },
          ].map((item) => (
            <NavLink
              key={item.label}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `flex min-h-[56px] flex-col items-center justify-center gap-1 px-1 py-1.5 text-[10px] leading-none transition-colors ${
                  isActive ? 'text-accent-soft' : 'text-slate-400 hover:text-slate-100'
                }`
              }
            >
              {({ isActive }) => (
                <>
                  <item.icon size={18} strokeWidth={isActive ? 2.1 : 1.75} aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </>
              )}
            </NavLink>
          ))}
        </nav>
      </div>
    </div>
  );
}
