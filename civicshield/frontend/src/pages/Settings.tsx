import { useEffect, useState } from 'react';
import { Bot, Bell, Copy, Download, KeyRound, Mail, MessageSquare, Network, Palette, RefreshCcw, Send, Server, ShieldCheck, Terminal, Unplug, UserCog } from 'lucide-react';
import { api } from '../api';
import { Badge, Empty, Err, Loading, Page, download } from '../components/ui';
import { THEMES, applyTheme, getTheme, type ThemeId } from '../theme';

export default function Settings() {
  const [audit, setAudit] = useState<any[]>([]);
  const [health, setHealth] = useState<any>(null);
  const [err, setErr] = useState('');
  const [note, setNote] = useState('');
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('ALL');
  const [resetting, setResetting] = useState(false);
  const [prot, setProt] = useState<any>(null);
  const [protForm, setProtForm] = useState({ enabled: true, interval_seconds: 3600, keep_runs: 50, notify_retention_days: 30 });
  const [policies, setPolicies] = useState<any>(null);
  const [dual, setDual] = useState(false);
  const [verify, setVerify] = useState<any>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [theme, setTheme] = useState<ThemeId>(getTheme());
  const [authInfo, setAuthInfo] = useState<any>(null);
  const [users, setUsers] = useState<any[]>([]);
  const [newUser, setNewUser] = useState({ username: '', password: '', role: 'viewer' });
  const [pwReset, setPwReset] = useState<Record<string, string>>({});
  const [notif, setNotif] = useState<any>(null);
  const [notifDenied, setNotifDenied] = useState(false);
  const [notifEmailPw, setNotifEmailPw] = useState('');
  const [notifSmsToken, setNotifSmsToken] = useState('');
  const [notifWebhookSecret, setNotifWebhookSecret] = useState('');
  const [notifResult, setNotifResult] = useState<any>(null);
  const [syslog, setSyslog] = useState<any>(null);
  const [syslogDenied, setSyslogDenied] = useState(false);
  const [syslogResult, setSyslogResult] = useState<any>(null);
  const [agentAccess, setAgentAccess] = useState<any>(null);
  const [agentDenied, setAgentDenied] = useState(false);
  const [agentForm, setAgentForm] = useState({ label: '', role: 'operator' });
  const [agentCommand, setAgentCommand] = useState('');
  const [agentShell, setAgentShell] = useState('');
  const isDemoTenant = (localStorage.getItem('cs_tenant') ?? 'live') === 'demo';
  const pickTheme = (next: ThemeId) => {
    setTheme(next);
    applyTheme(next);
    setNote(`Theme set to ${THEMES.find((t) => t.id === next)?.label}. Preference saved on this device.`);
  };

  const load = () => {
    setLoading(true);
    Promise.all([
      api.get('/api/audit'),
      api.health().catch(() => null),
      api.get('/api/protection/status').catch(() => null),
      api.get('/api/governance/policies').catch(() => null),
      api.get('/api/auth/status').catch(() => null),
      api.get('/api/notifications/settings').catch((e) => {
        if (String(e?.message ?? e).includes('403')) setNotifDenied(true);
        return null;
      }),
      api.get('/api/syslog/settings').catch((e) => {
        if (String(e?.message ?? e).includes('403')) setSyslogDenied(true);
        return null;
      }),
      api.get('/api/console-agent/status').catch((e) => {
        if (String(e?.message ?? e).includes('403')) setAgentDenied(true);
        return null;
      }),
    ]).then(async ([a, h, p, g, au, n, sl, ag]) => {
      setNotif(n);
      setSyslog(sl);
      setAgentAccess(ag);
      setAudit(a.items ?? a ?? []);
      setHealth(h);
      setProt(p);
      if (p) setProtForm({
        enabled: !!p.enabled,
        interval_seconds: Number(p.interval_seconds ?? 3600),
        keep_runs: Number(p.keep_runs ?? 50),
        notify_retention_days: 30,
      });
      setPolicies(g);
      if (g) setDual(!!g.require_distinct_approver);
      setAuthInfo(au);
      if (au && au.auth_mode === 'local' && au.role === 'admin') {
        const ul = await api.get('/api/auth/users').catch(() => []);
        setUsers(Array.isArray(ul) ? ul : []);
      } else {
        setUsers([]);
      }
    }).catch((e) => setErr(String(e?.message ?? e))).finally(() => setLoading(false));
  };

  const refreshUsers = async () => {
    const ul = await api.get('/api/auth/users').catch(() => []);
    setUsers(Array.isArray(ul) ? ul : []);
  };
  const createUser = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('user-create');
    try {
      await api.post('/api/auth/users', newUser);
      setNewUser({ username: '', password: '', role: 'viewer' });
      await refreshUsers();
      setNote('User created.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const updateUserRole = async (username: string, role: string) => {
    setErr(''); setNote('');
    try {
      await api.patch(`/api/auth/users/${encodeURIComponent(username)}`, { role });
      await refreshUsers();
      setNote(`Role updated for ${username}.`);
    } catch (e: any) { setErr(String(e?.message ?? e)); await refreshUsers(); }
  };
  const resetUserPassword = async (username: string) => {
    const pw = pwReset[username] ?? '';
    if (pw.length < 8) { setErr('Password must be at least 8 characters.'); return; }
    setErr(''); setNote('');
    try {
      await api.patch(`/api/auth/users/${encodeURIComponent(username)}`, { password: pw });
      setPwReset((m) => ({ ...m, [username]: '' }));
      setNote(`Password updated for ${username}. Existing sessions remain active until expiry.`);
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };
  const refreshAgent = async () => {
    const s = await api.get('/api/console-agent/status').catch(() => null);
    if (s) setAgentAccess(s);
    return s;
  };
  useEffect(load, []);
  useEffect(() => {
    const state = agentAccess?.state;
    if (state !== 'awaiting' && state !== 'connected') return;
    const timer = window.setInterval(() => { refreshAgent(); }, 8000);
    return () => window.clearInterval(timer);
  }, [agentAccess?.state]);

  const generateAgentCommand = async () => {
    if (busy) return;
    const active = agentAccess?.state === 'connected' || agentAccess?.state === 'awaiting';
    if (active && !window.confirm('Generate a new authentication command? The current agent token will be revoked immediately.')) return;
    setErr(''); setNote(''); setBusy('agent-connect');
    try {
      const d = await api.post('/api/console-agent/connect', {
        label: agentForm.label,
        role: agentForm.role,
        public_url: window.location.origin,
      });
      setAgentAccess(d);
      setAgentCommand(d.command ?? '');
      setAgentShell(d.shell ?? '');
      setNote('Authentication command generated. Copy it into your agent — the full token is shown only once.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const disconnectAgent = async () => {
    if (busy) return;
    if (!window.confirm('Disconnect the agent? Its token will stop working immediately.')) return;
    setErr(''); setNote(''); setBusy('agent-disconnect');
    try {
      const d = await api.post('/api/console-agent/disconnect', {});
      setAgentAccess(d);
      setAgentCommand('');
      setAgentShell('');
      setNote('Agent disconnected. Its authentication token has been revoked.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const copyAgentText = async (text: string, label: string) => {
    if (!text) return;
    try { await navigator.clipboard.writeText(text); setNote(`${label} copied to clipboard.`); }
    catch { setNote('Clipboard unavailable — select and copy the command manually.'); }
  };

  const saveProt = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('prot');
    try {
      const d = await api.patch('/api/protection/config', protForm);
      setProt(d);
      setNote('Protection schedule updated.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const runNow = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('run');
    try {
      const d = await api.post('/api/protection/run', {});
      setNote(`Reassessment run #${d.run_id} complete: +${d.opened} opened, ~${d.reopened} changed, -${d.resolved} cleared.`);
      const p = await api.get('/api/protection/status').catch(() => null);
      if (p) setProt(p);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const savePolicies = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('gov');
    try {
      const d = await api.patch('/api/governance/policies', { require_distinct_approver: dual });
      setPolicies(d);
      setNote('Governance policy updated (admin).');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const verifyChain = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('verify'); setVerify(null);
    try {
      const d = await api.get('/api/governance/audit-verify');
      setVerify(d);
      setNote(d.ok ? `Audit chain verified: ${d.checked} events, head ${String(d.head ?? '').slice(0, 12)}…` : `Audit chain BROKEN at event ${d.broken_at}: ${d.reason}`);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };

  const setNotifEmail = (patch: any) => setNotif((cur: any) => (cur ? { ...cur, email: { ...cur.email, ...patch } } : cur));
  const setNotifSms = (patch: any) => setNotif((cur: any) => (cur ? { ...cur, sms: { ...cur.sms, ...patch } } : cur));
  const setNotifWebhook = (patch: any) => setNotif((cur: any) => (cur ? { ...cur, webhook: { ...cur.webhook, ...patch } } : cur));
  const toggleNotifEvent = (key: string, value: boolean) =>
    setNotif((cur: any) => (cur ? { ...cur, events: { ...(cur.events ?? {}), [key]: value } } : cur));
  const saveNotif = async () => {
    if (busy || !notif) return;
    setErr(''); setNote(''); setBusy('notif'); setNotifResult(null);
    try {
      const email = { ...notif.email };
      const sms = { ...notif.sms };
      const webhook = { ...(notif.webhook ?? {}) };
      delete email.password_set; delete sms.auth_token_set; delete webhook.secret_set;
      if (notifEmailPw) email.password = notifEmailPw;
      if (notifSmsToken) sms.auth_token = notifSmsToken;
      if (notifWebhookSecret) webhook.secret = notifWebhookSecret;
      const d = await api.patch('/api/notifications/settings', { email, sms, webhook, events: notif.events ?? {} });
      setNotif(d);
      setNotifEmailPw(''); setNotifSmsToken(''); setNotifWebhookSecret('');
      setNote('Notification settings saved.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const testNotif = async (channel: 'email' | 'sms' | 'webhook') => {
    if (busy) return;
    setErr(''); setNote(''); setBusy(`ntest-${channel}`); setNotifResult(null);
    try {
      const d: any = await api.post('/api/notifications/test', { channel });
      setNotifResult({ channel, ...d });
      if (d.ok) setNote(`Test ${channel} sent: ${d.detail}`);
      else setErr(`Test ${channel} failed: ${d.detail}`);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };

  const setSyslogForward = (patch: any) => setSyslog((cur: any) => (cur ? { ...cur, forward: { ...cur.forward, ...patch } } : cur));
  const setSyslogIngest = (patch: any) => setSyslog((cur: any) => (cur ? { ...cur, ingest: { ...cur.ingest, ...patch } } : cur));
  const saveSyslog = async () => {
    if (busy || !syslog) return;
    setErr(''); setNote(''); setBusy('syslog'); setSyslogResult(null);
    try {
      const d = await api.patch('/api/syslog/settings', {
        forward: syslog.forward,
        ingest: { enabled: !!syslog.ingest?.enabled },
      });
      setSyslog(d);
      setNote('Syslog settings saved.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const rotateSyslogToken = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('syslog-rotate'); setSyslogResult(null);
    try {
      const d = await api.patch('/api/syslog/settings', { ingest: { rotate_token: true } });
      setSyslog(d);
      setNote('Syslog ingestion token rotated. Update your forwarders with the new token.');
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const testSyslogForward = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('syslog-testf'); setSyslogResult(null);
    try {
      const d: any = await api.post('/api/syslog/test', { message: 'CivicShield syslog forwarding test' });
      setSyslogResult({ kind: 'forward', ...d });
      if (d.ok) setNote(`Syslog test sent: ${d.detail}`);
      else setErr(`Syslog forwarding test failed: ${d.detail}`);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const testSyslogIngest = async () => {
    if (busy) return;
    setErr(''); setNote(''); setBusy('syslog-testi'); setSyslogResult(null);
    try {
      const stamp = new Date().toISOString();
      const line = `<134>1 ${stamp} civicshield syslog-test - - TEST - CivicShield syslog ingestion test event`;
      const d: any = await api.post('/api/syslog/ingest', { messages: [line] });
      setSyslogResult({ kind: 'ingest', ok: true, ...d });
      setNote(`Test syslog event ingested: ${d.stored ?? 0} stored. View it in AiDR → Events (source: syslog).`);
      const sl = await api.get('/api/syslog/settings').catch(() => null);
      if (sl) setSyslog(sl);
    } catch (e: any) { setErr(String(e?.message ?? e)); } finally { setBusy(null); }
  };
  const copySyslogToken = async () => {
    const token = syslog?.ingest?.token ?? '';
    if (!token) return;
    try { await navigator.clipboard.writeText(token); setNote('Syslog ingestion token copied to clipboard.'); }
    catch { setNote('Clipboard unavailable — select and copy the token manually.'); }
  };

  const [demoEnv, setDemoEnv] = useState('a');
  const reset = async () => {
    if (!window.confirm('Reset the demo database? This replaces assets, findings, incidents and runs with the seeded demo data.')) return;
    setErr(''); setNote(''); setResetting(true);
    try {
      const d = await api.post('/api/demo/reset', { env: demoEnv });
      setNote(`Demo data reset to environment ${d.env ?? demoEnv}. Reloading records…`);
      load();
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    } finally {
      setResetting(false);
    }
  };

  const actions = [...new Set(audit.map((a) => String(a.action)))].sort();
  const visible = filter === 'ALL' ? audit : audit.filter((a) => a.action === filter);
  const aiOn = !!health?.ai?.available;
  const cardHead = 'flex items-center gap-2';
  const agentState = agentAccess?.state ?? 'disconnected';
  const agentConnected = agentState === 'connected';
  const agentWaiting = agentState === 'awaiting';
  const agentExpired = agentState === 'expired';
  const agentActive = agentConnected || agentWaiting;
  const agentBadge = agentConnected ? 'connected' : agentWaiting ? 'awaiting agent' : agentExpired ? 'expired' : 'off';
  const agentConn = agentAccess?.connection;
  const fmtTime = (ts: any) => (ts ? new Date(Number(ts) * 1000).toLocaleString() : '—');

  return (
    <Page
      title="Settings & Audit"
      crumb="CivicShield / Program / Settings"
      actions={<span className="text-[12px] text-slate-400">{audit.length} recorded events</span>}
    >
      {err && <Err msg={err} retry={load} />}
      {note && <p role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-[12.5px] text-emerald-200">{note}</p>}

      <section className="grid gap-3">
        <h2 className="text-[12px] font-semibold uppercase tracking-[0.07em] text-slate-400">Workspace</h2>
        <div className="grid items-start gap-3 md:grid-cols-2 xl:grid-cols-3">
          <div className="card">
            <div className={`${cardHead} mb-2.5`}>
              <Palette size={15} className="text-slate-400" aria-hidden="true" />
              <h2 className="text-[14px]">Appearance</h2>
            </div>
            <div className="grid gap-1.5" role="group" aria-label="Interface theme">
              {THEMES.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => pickTheme(t.id)}
                  aria-pressed={theme === t.id}
                  className={`flex items-center gap-2.5 rounded-lg border px-2.5 py-2 text-left transition-colors ${theme === t.id ? 'border-accent bg-accent/[0.08]' : 'border-line bg-white/[0.02] hover:border-slate-500'}`}
                >
                  <span
                    aria-hidden="true"
                    className="h-5 w-5 shrink-0 rounded border border-line"
                    style={{
                      background: t.id === 'light'
                        ? 'linear-gradient(135deg, #ffffff 55%, #cbd5e1 55%)'
                        : t.id === 'contrast' ? '#000000' : 'linear-gradient(135deg, #0e1627 55%, #2dd4bf 55%)',
                    }}
                  />
                  <span className="min-w-0">
                    <span className="block text-[13px] font-medium text-slate-100">{t.label}</span>
                    <span className="block text-[11.5px] text-slate-400">{t.blurb}</span>
                  </span>
                </button>
              ))}
            </div>
          </div>

          <div className="card">
            <div className={`${cardHead} mb-2.5`}>
              <ShieldCheck size={15} className={aiOn ? 'text-emerald-300' : 'text-amber-300'} aria-hidden="true" />
              <h2 className="text-[14px]">AI assistance</h2>
              <span className="ml-auto"><Badge text={aiOn ? 'ready' : 'fallback'} /></span>
            </div>
            <dl className="grid gap-2 text-[12.5px]">
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400">Mode</dt>
                <dd className="font-mono text-slate-100">{health?.ai?.mode ?? 'unknown'}</dd>
              </div>
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400">Provider</dt>
                <dd className="font-mono text-slate-100">{health?.ai?.provider ?? '—'}</dd>
              </div>
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400">Guidance</dt>
                <dd className="text-slate-200">{aiOn ? 'Live model' : 'Offline template'}</dd>
              </div>
            </dl>
          </div>

          <div className="card">
            <div className={`${cardHead} mb-2.5`}>
              <UserCog size={15} className="text-slate-400" aria-hidden="true" />
              <h2 className="text-[14px]">Access model</h2>
            </div>
            <dl className="grid gap-1.5 text-[12.5px]">
              <div className="flex justify-between gap-2"><dt className="text-slate-400">Viewer</dt><dd className="text-slate-200">read-only</dd></div>
              <div className="flex justify-between gap-2"><dt className="text-slate-400">Operator</dt><dd className="text-slate-200">assess, workflow, recovery</dd></div>
              <div className="flex justify-between gap-2"><dt className="text-slate-400">Admin</dt><dd className="text-slate-200">deletes, users, demo reset</dd></div>
            </dl>
          </div>

          {authInfo?.auth_mode === 'local' && authInfo?.role === 'admin' && (
            <div className="card md:col-span-2 xl:col-span-1">
              <div className={`${cardHead} mb-2.5`}>
                <UserCog size={15} className="text-slate-400" aria-hidden="true" />
                <h2 className="text-[14px]">Users &amp; access</h2>
                <span className="ml-auto text-[11px] text-slate-500">{users.length} user{users.length === 1 ? '' : 's'}</span>
              </div>
              <div className="grid gap-2">
                {users.map((u: any) => (
                  <div key={u.username} className="grid gap-1.5 rounded-lg border border-line/70 bg-white/[0.02] p-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium text-slate-100">{u.username}{u.username === authInfo?.username ? ' (you)' : ''}</span>
                      <select className="input !min-h-[30px] !w-auto !py-1 text-[11.5px]" value={u.role} aria-label={`Role for ${u.username}`}
                        onChange={(e) => updateUserRole(u.username, e.target.value)}>
                        <option value="viewer">viewer</option>
                        <option value="operator">operator</option>
                        <option value="admin">admin</option>
                      </select>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <input type="password" className="input !min-h-[30px] min-w-0 flex-1 !py-1 text-[11.5px]" placeholder="New password (min 8 chars)"
                        value={pwReset[u.username] ?? ''} onChange={(e) => setPwReset((m) => ({ ...m, [u.username]: e.target.value }))}
                        aria-label={`New password for ${u.username}`} />
                      <button className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" onClick={() => resetUserPassword(u.username)} disabled={(pwReset[u.username] ?? '').length < 8}>Reset</button>
                    </div>
                  </div>
                ))}
                <div className="grid gap-1.5 border-t border-line/60 pt-2 sm:grid-cols-[1fr_1fr_auto]">
                  <input className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" placeholder="Username" value={newUser.username}
                    onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} aria-label="New username" />
                  <input type="password" className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" placeholder="Password (min 8)" value={newUser.password}
                    onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} aria-label="New user password" />
                  <div className="flex gap-1.5">
                    <select className="input !min-h-[32px] min-w-0 !py-1 text-[12px]" value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} aria-label="New user role">
                      <option value="viewer">viewer</option>
                      <option value="operator">operator</option>
                      <option value="admin">admin</option>
                    </select>
                    <button className="btn !min-h-[32px] !px-2.5 !py-1 text-[12px]" onClick={createUser}
                      disabled={busy === 'user-create' || newUser.username.length < 3 || newUser.password.length < 8}>Add</button>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="grid gap-3">
        <h2 className="text-[12px] font-semibold uppercase tracking-[0.07em] text-slate-400">Agent access</h2>
        {agentDenied && !agentAccess ? (
          <div className="card text-[12.5px] text-slate-400">Connecting external agents is restricted to administrators.</div>
        ) : agentAccess && (
          <div className="card grid min-w-0 gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Bot size={15} className={agentConnected ? 'text-emerald-300' : 'text-slate-400'} aria-hidden="true" />
              <h2 className="text-[14px]">Bring your own agent</h2>
              <span className="ml-auto"><Badge text={agentBadge} /></span>
            </div>
            <p className="max-w-4xl text-[12.5px] leading-relaxed text-slate-400">
              Connect Claude Code, Codex, Cursor, Kiro, Muse or any LLM agent to CivicShield. Generate an authentication command and paste it into your agent — it authenticates, downloads the console operating manual, and can take over the console through the API. Every request is attributed and audit-logged.
            </p>

            {agentConn && (
              <dl className="grid gap-2 text-[12px] sm:grid-cols-2 xl:grid-cols-4">
                <div className="min-w-0 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2">
                  <dt className="text-[11px] text-slate-500">Agent</dt>
                  <dd className="truncate font-medium text-slate-100">{agentConn.label}</dd>
                </div>
                <div className="min-w-0 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2">
                  <dt className="text-[11px] text-slate-500">Role</dt>
                  <dd className="font-mono text-slate-100">{agentConn.role}</dd>
                </div>
                <div className="min-w-0 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2">
                  <dt className="text-[11px] text-slate-500">{agentConnected ? 'Last seen' : 'Command issued'}</dt>
                  <dd className="text-slate-200">{agentConnected ? fmtTime(agentConn.last_seen_at) : fmtTime(agentConn.created_at)}</dd>
                </div>
                <div className="min-w-0 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2">
                  <dt className="text-[11px] text-slate-500">Last request</dt>
                  <dd className="truncate font-mono text-[11.5px] text-slate-300" title={agentConn.last_path || ''}>{agentConn.last_path || '—'}</dd>
                </div>
              </dl>
            )}
            {agentConnected && (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-slate-400">
                <span>Connected: <span className="text-slate-200">{fmtTime(agentConn?.connected_at)}</span></span>
                <span>Requests: <span className="text-slate-200">{agentConn?.request_count ?? 0}</span></span>
                <span>Heartbeats: <span className="text-slate-200">{agentConn?.heartbeats ?? 0}</span></span>
                <span>Expires: <span className="text-slate-200">{fmtTime(agentConn?.expires_at)}</span></span>
                {agentConn?.last_activity && <span className="w-full">Activity: <span className="text-slate-200">{agentConn.last_activity}</span></span>}
              </div>
            )}
            {agentWaiting && !agentCommand && (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[12px] text-amber-200">
                Waiting for your agent to authenticate. For security the full command is shown only once — paste the command you copied, or generate a new one (the previous token is revoked).
              </div>
            )}
            {agentExpired && (
              <div className="rounded-md border border-amber-500/30 bg-amber-500/[0.06] px-2.5 py-2 text-[12px] text-amber-200">
                The authentication command expired. Generate a new command to reconnect your agent.
              </div>
            )}
            {agentState === 'disconnected' && agentConn?.revoked && (
              <div className="rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-[12px] text-slate-400">
                Agent disconnected{agentConn?.disconnected_at ? ` on ${fmtTime(agentConn.disconnected_at)}` : ''}{agentConn?.disconnected_by ? ` by ${agentConn.disconnected_by}` : ''}. The previous token can no longer authenticate.
              </div>
            )}
            {agentCommand && (
              <div className="grid min-w-0 gap-2">
                <div className="grid min-w-0 gap-1">
                  <div className="flex flex-wrap items-center gap-2 text-[11.5px] font-medium text-slate-300">
                    <Terminal size={12} aria-hidden="true" /> Paste this authentication command into your agent of choice
                    <button type="button" className="btn-sec !min-h-[28px] !px-2 !py-0.5 text-[11px]" onClick={() => copyAgentText(agentCommand, 'Authentication command')} aria-label="Copy agent authentication command">
                      <Copy size={12} aria-hidden="true" /> Copy
                    </button>
                  </div>
                  <code className="block min-w-0 whitespace-pre-wrap break-words rounded-md border border-emerald-500/30 bg-black/25 px-2.5 py-2 font-mono text-[11.5px] leading-relaxed text-emerald-200">{agentCommand}</code>
                </div>
                {agentShell && (
                  <div className="grid min-w-0 gap-1">
                    <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-slate-400">
                      Direct shell command
                      <button type="button" className="btn-sec !min-h-[26px] !px-2 !py-0.5 text-[11px]" onClick={() => copyAgentText(agentShell, 'Shell command')} aria-label="Copy direct shell command">
                        <Copy size={12} aria-hidden="true" /> Copy
                      </button>
                    </div>
                    <code className="block min-w-0 whitespace-pre-wrap break-all rounded-md border border-line/60 bg-black/25 px-2.5 py-1.5 font-mono text-[11px] text-slate-300">{agentShell}</code>
                  </div>
                )}
                <p className="text-[11px] text-slate-500">The command contains a one-time secret token and will not be shown again after you leave this page. Generating a new command or disconnecting revokes it immediately. On Windows PowerShell, use <span className="font-mono">curl.exe</span> if <span className="font-mono">curl</span> resolves to Invoke-WebRequest.</p>
              </div>
            )}
            <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_220px]">
              <label className="grid gap-1 text-[11.5px] text-slate-400">Agent label (optional)
                <input className="input min-w-0 py-1.5" placeholder="e.g. Claude Code on laptop" maxLength={60} value={agentForm.label}
                  onChange={(e) => setAgentForm({ ...agentForm, label: e.target.value })} aria-label="Agent label" />
              </label>
              <label className="grid gap-1 text-[11.5px] text-slate-400">Role
                <select className="input min-w-0 py-1.5" value={agentForm.role} onChange={(e) => setAgentForm({ ...agentForm, role: e.target.value })} aria-label="Agent role">
                  <option value="operator">Operator — triage &amp; respond</option>
                  <option value="admin">Admin — full control</option>
                  <option value="viewer">Viewer — read-only</option>
                </select>
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button type="button" className="btn" onClick={generateAgentCommand} disabled={!!busy}>
                <KeyRound size={13} aria-hidden="true" /> {busy === 'agent-connect' ? 'Generating…' : agentActive ? 'New connect command' : 'Generate connect command'}
              </button>
              {agentActive && (
                <button type="button" className="btn-sec border-rose-500/30 text-rose-200 hover:bg-rose-500/10" onClick={disconnectAgent} disabled={!!busy}>
                  <Unplug size={13} aria-hidden="true" /> {busy === 'agent-disconnect' ? 'Disconnecting…' : 'Disconnect'}
                </button>
              )}
              {agentActive && (
                <button type="button" className="btn-sec" onClick={refreshAgent}>Refresh status</button>
              )}
              {agentActive && agentConn?.expires_at ? <span className="text-[11px] text-slate-500">Token expires {fmtTime(agentConn.expires_at)}.</span> : null}
            </div>
          </div>
        )}
      </section>

      <section className="grid gap-3">
        <h2 className="text-[12px] font-semibold uppercase tracking-[0.07em] text-slate-400">Operations</h2>
        <div className="grid items-start gap-3 md:grid-cols-2 xl:grid-cols-3">
          <div className="card">
            <div className={`${cardHead} mb-2.5`}>
              <ShieldCheck size={15} className="text-slate-400" aria-hidden="true" />
              <h2 className="text-[14px]">Continuous protection</h2>
              {prot && <span className="ml-auto"><Badge text={prot.enabled ? 'scheduled' : 'paused'} /></span>}
            </div>
            <label className="flex items-center gap-2 text-[12.5px] text-slate-200">
              <input type="checkbox" checked={protForm.enabled} onChange={(e) => setProtForm({ ...protForm, enabled: e.target.checked })} />
              Scheduled reassessment enabled
            </label>
            <div className="mt-2.5 grid grid-cols-3 gap-2">
              <label className="grid gap-1 text-[11.5px] text-slate-400">Interval (s)
                <input type="number" min={60} max={86400} className="input py-1.5" value={protForm.interval_seconds}
                  onChange={(e) => setProtForm({ ...protForm, interval_seconds: Number(e.target.value) })} aria-label="Reassessment interval seconds" />
              </label>
              <label className="grid gap-1 text-[11.5px] text-slate-400">Keep runs
                <input type="number" min={5} max={500} className="input py-1.5" value={protForm.keep_runs}
                  onChange={(e) => setProtForm({ ...protForm, keep_runs: Number(e.target.value) })} aria-label="Protection runs retained" />
              </label>
              <label className="grid gap-1 text-[11.5px] text-slate-400">Notice days
                <input type="number" min={1} max={365} className="input py-1.5" value={protForm.notify_retention_days}
                  onChange={(e) => setProtForm({ ...protForm, notify_retention_days: Number(e.target.value) })} aria-label="Notification retention days" />
              </label>
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              <button className="btn-sec" onClick={saveProt} disabled={busy === 'prot'}>{busy === 'prot' ? 'Saving…' : 'Save schedule'}</button>
              <button className="btn-sec" onClick={runNow} disabled={busy === 'run'}>{busy === 'run' ? 'Running…' : 'Run now'}</button>
            </div>
          </div>

          <div className="card">
            <div className={`${cardHead} mb-2.5`}>
              <UserCog size={15} className="text-slate-400" aria-hidden="true" />
              <h2 className="text-[14px]">Governance</h2>
            </div>
            <label className="flex items-center gap-2 text-[12.5px] text-slate-200">
              <input type="checkbox" checked={dual} onChange={(e) => setDual(e.target.checked)} />
              Dual control for detection drafts
            </label>
            <div className="mt-3 flex flex-wrap gap-1.5">
              <button className="btn-sec" onClick={savePolicies} disabled={busy === 'gov'}>{busy === 'gov' ? 'Saving…' : 'Save policy'}</button>
              <button className="btn-sec" onClick={verifyChain} disabled={busy === 'verify'}>{busy === 'verify' ? 'Verifying…' : 'Verify audit chain'}</button>
            </div>
            {verify && (
              <p className={`mt-2 text-[12px] ${verify.ok ? 'text-emerald-300' : 'text-rose-300'}`} role="status">
                {verify.ok
                  ? `Chain intact: ${verify.checked} events verified.`
                  : `Chain broken at event ${verify.broken_at}: ${verify.reason}`}
              </p>
            )}
          </div>

          {isDemoTenant && (
            <div className="card">
              <div className={`${cardHead} mb-2.5`}>
                <RefreshCcw size={15} className="text-amber-300" aria-hidden="true" />
                <h2 className="text-[14px]">Demo data</h2>
              </div>
              <div className="grid gap-2 sm:grid-cols-[1fr_auto] sm:items-end">
                <label className="grid gap-1 text-[11.5px] text-slate-400">Environment
                  <select className="input py-1.5" value={demoEnv} onChange={(e) => setDemoEnv(e.target.value)} aria-label="Demo environment">
                    <option value="a">A · Community network</option>
                    <option value="b">B · Cloud SaaS</option>
                    <option value="c">C · Hybrid enterprise</option>
                  </select>
                </label>
                <button className="btn-sec border-rose-500/30 text-rose-200 hover:bg-rose-500/10" onClick={reset} disabled={resetting}>
                  <RefreshCcw size={13} aria-hidden="true" /> {resetting ? 'Resetting…' : 'Reset'}
                </button>
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="grid gap-3">
        <h2 className="text-[12px] font-semibold uppercase tracking-[0.07em] text-slate-400">Notifications</h2>
        {notifDenied && !notif ? (
          <div className="card text-[12.5px] text-slate-400">Email and SMS notification settings are restricted to administrators.</div>
        ) : notif && (
          <div className="grid items-start gap-3 lg:grid-cols-2">
            <div className="card grid min-w-0 gap-2">
              <div className={`${cardHead}`}>
                <Mail size={15} className="text-slate-400" aria-hidden="true" />
                <h2 className="text-[14px]">Email notifications</h2>
                <span className="ml-auto"><Badge text={notif.configured?.email ? 'configured' : notif.email?.enabled ? 'incomplete' : 'off'} /></span>
              </div>
              <label className="flex items-center gap-2 text-[12.5px] text-slate-200">
                <input type="checkbox" checked={!!notif.email?.enabled} onChange={(e) => setNotifEmail({ enabled: e.target.checked })} aria-label="Enable email notifications" />
                Send notifications by email
              </label>
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">SMTP host
                  <input className="input min-w-0 py-1.5" placeholder="smtp.example.com" value={notif.email?.host ?? ''}
                    onChange={(e) => setNotifEmail({ host: e.target.value })} aria-label="SMTP host" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">SMTP port
                  <input className="input min-w-0 py-1.5" type="number" min={1} max={65535} value={notif.email?.port ?? 587}
                    onChange={(e) => setNotifEmail({ port: Number(e.target.value) })} aria-label="SMTP port" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Security
                  <select className="input min-w-0 py-1.5" value={notif.email?.security ?? 'starttls'}
                    onChange={(e) => setNotifEmail({ security: e.target.value })} aria-label="SMTP security">
                    <option value="starttls">STARTTLS</option>
                    <option value="ssl">SSL/TLS</option>
                    <option value="none">None</option>
                  </select>
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Username (optional)
                  <input className="input min-w-0 py-1.5" autoComplete="username" value={notif.email?.username ?? ''}
                    onChange={(e) => setNotifEmail({ username: e.target.value })} aria-label="SMTP username" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Password / app token
                  <input className="input min-w-0 py-1.5" type="password" autoComplete="new-password"
                    placeholder={notif.email?.password_set ? 'Saved — leave blank to keep' : 'SMTP password'}
                    value={notifEmailPw} onChange={(e) => setNotifEmailPw(e.target.value)} aria-label="SMTP password" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">From address
                  <input className="input min-w-0 py-1.5" type="email" placeholder="civicshield@example.org" value={notif.email?.from_address ?? ''}
                    onChange={(e) => setNotifEmail({ from_address: e.target.value })} aria-label="Email from address" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">Recipients (comma separated)
                  <input className="input min-w-0 py-1.5" placeholder="soc@example.org, oncall@example.org"
                    value={Array.isArray(notif.email?.to) ? notif.email.to.join(', ') : (notif.email?.to ?? '')}
                    onChange={(e) => setNotifEmail({ to: e.target.value })} aria-label="Email recipients" />
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button type="button" className="btn-sec" onClick={() => testNotif('email')} disabled={!!busy}>
                  {busy === 'ntest-email' ? 'Sending…' : 'Test email'}
                </button>
                <span className="text-[11px] text-slate-500">Test uses the last saved configuration. Passwords are never returned by the API.</span>
              </div>
            </div>

            <div className="card grid min-w-0 gap-2">
              <div className={`${cardHead}`}>
                <MessageSquare size={15} className="text-slate-400" aria-hidden="true" />
                <h2 className="text-[14px]">SMS notifications</h2>
                <span className="ml-auto"><Badge text={notif.configured?.sms ? 'configured' : notif.sms?.enabled ? 'incomplete' : 'off'} /></span>
              </div>
              <label className="flex items-center gap-2 text-[12.5px] text-slate-200">
                <input type="checkbox" checked={!!notif.sms?.enabled} onChange={(e) => setNotifSms({ enabled: e.target.checked })} aria-label="Enable SMS notifications" />
                Send notifications by SMS
              </label>
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">Provider
                  <select className="input min-w-0 py-1.5" value={notif.sms?.provider ?? 'twilio'}
                    onChange={(e) => setNotifSms({ provider: e.target.value })} aria-label="SMS provider">
                    <option value="twilio">Twilio</option>
                    <option value="webhook">Generic webhook</option>
                  </select>
                </label>
                {(notif.sms?.provider ?? 'twilio') === 'twilio' ? (
                  <>
                    <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">Twilio Account SID
                      <input className="input min-w-0 py-1.5" placeholder="ACxxxxxxxxxxxxxxxx" value={notif.sms?.account_sid ?? ''}
                        onChange={(e) => setNotifSms({ account_sid: e.target.value })} aria-label="Twilio account SID" />
                    </label>
                    <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">Auth token
                      <input className="input min-w-0 py-1.5" type="password" autoComplete="new-password"
                        placeholder={notif.sms?.auth_token_set ? 'Saved — leave blank to keep' : 'Twilio auth token'}
                        value={notifSmsToken} onChange={(e) => setNotifSmsToken(e.target.value)} aria-label="Twilio auth token" />
                    </label>
                    <label className="grid gap-1 text-[11.5px] text-slate-400">From number
                      <input className="input min-w-0 py-1.5" placeholder="+15551234567" value={notif.sms?.from_number ?? ''}
                        onChange={(e) => setNotifSms({ from_number: e.target.value })} aria-label="SMS from number" />
                    </label>
                    <label className="grid gap-1 text-[11.5px] text-slate-400">To numbers (comma separated)
                      <input className="input min-w-0 py-1.5" placeholder="+15557654321"
                        value={Array.isArray(notif.sms?.to) ? notif.sms.to.join(', ') : (notif.sms?.to ?? '')}
                        onChange={(e) => setNotifSms({ to: e.target.value })} aria-label="SMS recipients" />
                    </label>
                  </>
                ) : (
                  <>
                    <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">Webhook URL
                      <input className="input min-w-0 py-1.5" placeholder="https://gateway.example.org/sms" value={notif.sms?.webhook_url ?? ''}
                        onChange={(e) => setNotifSms({ webhook_url: e.target.value })} aria-label="SMS webhook URL" />
                    </label>
                    <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">To numbers (optional payload recipients)
                      <input className="input min-w-0 py-1.5" placeholder="+15557654321"
                        value={Array.isArray(notif.sms?.to) ? notif.sms.to.join(', ') : (notif.sms?.to ?? '')}
                        onChange={(e) => setNotifSms({ to: e.target.value })} aria-label="SMS recipients" />
                    </label>
                    <p className="text-[11px] text-slate-500 sm:col-span-2">The webhook receives a JSON POST: <span className="font-mono">{'{"to": [...], "message": "..."}'}</span></p>
                  </>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button type="button" className="btn-sec" onClick={() => testNotif('sms')} disabled={!!busy}>
                  {busy === 'ntest-sms' ? 'Sending…' : 'Test SMS'}
                </button>
                <span className="text-[11px] text-slate-500">Test uses the last saved configuration.</span>
              </div>
            </div>

            <div className="card grid min-w-0 gap-2 lg:col-span-2">
              <div className={`${cardHead}`}>
                <Network size={15} className="text-slate-400" aria-hidden="true" />
                <h2 className="text-[14px]">Webhook alerts</h2>
                <span className="ml-auto"><Badge text={notif.configured?.webhook ? 'configured' : notif.webhook?.enabled ? 'incomplete' : 'off'} /></span>
              </div>
              <label className="flex items-center gap-2 text-[12.5px] text-slate-200">
                <input type="checkbox" checked={!!notif.webhook?.enabled} onChange={(e) => setNotifWebhook({ enabled: e.target.checked })} aria-label="Enable webhook alerts" />
                POST alert payloads to an HTTP webhook (SOAR, Slack relay, automation)
              </label>
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="grid gap-1 text-[11.5px] text-slate-400">Webhook URL
                  <input className="input min-w-0 py-1.5" placeholder="https://hooks.example.org/civicshield" value={notif.webhook?.url ?? ''}
                    onChange={(e) => setNotifWebhook({ url: e.target.value })} aria-label="Alert webhook URL" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Signing secret (HMAC-SHA256, optional)
                  <input className="input min-w-0 py-1.5" type="password" autoComplete="new-password"
                    placeholder={notif.webhook?.secret_set ? 'Saved — leave blank to keep' : 'Shared secret'}
                    value={notifWebhookSecret} onChange={(e) => setNotifWebhookSecret(e.target.value)} aria-label="Webhook signing secret" />
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button type="button" className="btn-sec" onClick={() => testNotif('webhook')} disabled={!!busy}>
                  {busy === 'ntest-webhook' ? 'Sending…' : 'Test webhook'}
                </button>
                <span className="text-[11px] text-slate-500">Payload: JSON {'{source, event, subject, body, severity, timestamp}'} · headers <span className="font-mono">X-CivicShield-Event</span> and <span className="font-mono">X-CivicShield-Signature</span>.</span>
              </div>
            </div>

            <div className="card grid min-w-0 gap-2 lg:col-span-2">
              <div className={`${cardHead}`}>
                <Bell size={15} className="text-slate-400" aria-hidden="true" />
                <h2 className="text-[14px]">Notify me when</h2>
              </div>
              <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                {[
                  ['incident_created', 'New incident created'],
                  ['high_critical', 'High / critical incidents'],
                  ['incident_update', 'War room updates (new high/critical events)'],
                  ['pending_actions', 'Response actions awaiting approval'],
                  ['auto_actions', 'AI auto-executed actions'],
                ].map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 rounded-md border border-line/60 bg-white/[0.02] px-2.5 py-2 text-[12px] text-slate-200">
                    <input type="checkbox" checked={notif.events?.[key] !== false}
                      onChange={(e) => toggleNotifEvent(key, e.target.checked)} aria-label={label} />
                    {label}
                  </label>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className="btn" onClick={saveNotif} disabled={busy === 'notif'}>
                  <Bell size={13} aria-hidden="true" /> {busy === 'notif' ? 'Saving…' : 'Save notification settings'}
                </button>
                <span className="text-[11px] text-slate-500">Credentials are stored server-side and never returned by the API. Changes are audit-logged.</span>
              </div>
              {notifResult && (
                <div role="status" className={`rounded-md border px-2.5 py-2 text-[12px] ${notifResult.ok ? 'border-emerald-500/30 bg-emerald-500/[0.06] text-emerald-200' : 'border-rose-500/30 bg-rose-500/[0.06] text-rose-200'}`}>
                  {notifResult.channel === 'email' ? 'Email' : notifResult.channel === 'sms' ? 'SMS' : 'Webhook'} test: {notifResult.ok ? 'sent' : 'failed'} — {notifResult.detail}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      <section className="grid gap-3">
        <h2 className="text-[12px] font-semibold uppercase tracking-[0.07em] text-slate-400">Syslog</h2>
        {syslogDenied && !syslog ? (
          <div className="card text-[12.5px] text-slate-400">Syslog forwarding and ingestion settings are restricted to administrators.</div>
        ) : syslog && (
          <div className="grid items-start gap-3 lg:grid-cols-2">
            <div className="card grid min-w-0 gap-2">
              <div className={cardHead}>
                <Send size={15} className="text-slate-400" aria-hidden="true" />
                <h2 className="text-[14px]">Syslog forwarding</h2>
                <span className="ml-auto"><Badge text={syslog.configured?.forward ? 'configured' : syslog.forward?.enabled ? 'incomplete' : 'off'} /></span>
              </div>
              <label className="flex items-center gap-2 text-[12.5px] text-slate-200">
                <input type="checkbox" checked={!!syslog.forward?.enabled} onChange={(e) => setSyslogForward({ enabled: e.target.checked })} aria-label="Enable syslog forwarding" />
                Forward AiDR activity to a syslog receiver
              </label>
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="grid gap-1 text-[11.5px] text-slate-400">Destination host
                  <input className="input min-w-0 py-1.5" placeholder="siem.internal or 10.0.0.20" value={syslog.forward?.host ?? ''}
                    onChange={(e) => setSyslogForward({ host: e.target.value })} aria-label="Syslog destination host" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Port
                  <input className="input min-w-0 py-1.5" type="number" min={1} max={65535} value={syslog.forward?.port ?? 514}
                    onChange={(e) => setSyslogForward({ port: Number(e.target.value) })} aria-label="Syslog destination port" />
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Protocol
                  <select className="input min-w-0 py-1.5" value={syslog.forward?.protocol ?? 'udp'}
                    onChange={(e) => setSyslogForward({ protocol: e.target.value })} aria-label="Syslog protocol">
                    <option value="udp">UDP</option>
                    <option value="tcp">TCP</option>
                    <option value="tls">TLS</option>
                  </select>
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Format
                  <select className="input min-w-0 py-1.5" value={syslog.forward?.format ?? 'rfc5424'}
                    onChange={(e) => setSyslogForward({ format: e.target.value })} aria-label="Syslog format">
                    <option value="rfc5424">RFC 5424</option>
                    <option value="rfc3164">RFC 3164</option>
                  </select>
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Facility
                  <select className="input min-w-0 py-1.5" value={syslog.forward?.facility ?? 'local0'}
                    onChange={(e) => setSyslogForward({ facility: e.target.value })} aria-label="Syslog facility">
                    {['local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7', 'daemon', 'auth', 'authpriv', 'user', 'cron', 'syslog'].map((f) => <option key={f} value={f}>{f}</option>)}
                  </select>
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400">Min severity for events
                  <select className="input min-w-0 py-1.5" value={syslog.forward?.min_severity ?? 'medium'}
                    onChange={(e) => setSyslogForward({ min_severity: e.target.value })} aria-label="Syslog minimum event severity">
                    <option value="low">Low and above</option>
                    <option value="medium">Medium and above</option>
                    <option value="high">High and above</option>
                    <option value="critical">Critical only</option>
                  </select>
                </label>
                <label className="grid gap-1 text-[11.5px] text-slate-400 sm:col-span-2">App name
                  <input className="input min-w-0 py-1.5" placeholder="civicshield" value={syslog.forward?.app_name ?? 'civicshield'}
                    onChange={(e) => setSyslogForward({ app_name: e.target.value })} aria-label="Syslog app name" />
                </label>
              </div>
              <div className="grid gap-1.5 sm:grid-cols-3">
                {[
                  ['forward_events', 'Security events'],
                  ['forward_incidents', 'Incidents'],
                  ['forward_actions', 'Response actions'],
                ].map(([key, label]) => (
                  <label key={key} className="flex items-center gap-2 rounded-md border border-line/60 bg-white/[0.02] px-2 py-1.5 text-[11.5px] text-slate-200">
                    <input type="checkbox" checked={syslog.forward?.[key] !== false}
                      onChange={(e) => setSyslogForward({ [key]: e.target.checked })} aria-label={`Forward ${label}`} />
                    {label}
                  </label>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button type="button" className="btn-sec" onClick={testSyslogForward} disabled={!!busy}>
                  <Send size={12} aria-hidden="true" /> {busy === 'syslog-testf' ? 'Sending…' : 'Test forwarding'}
                </button>
                <span className="text-[11px] text-slate-500">Test uses the last saved destination configuration.</span>
              </div>
            </div>

            <div className="card grid min-w-0 gap-2">
              <div className={cardHead}>
                <Server size={15} className="text-slate-400" aria-hidden="true" />
                <h2 className="text-[14px]">Syslog ingestion</h2>
                <span className="ml-auto"><Badge text={syslog.configured?.ingest ? 'configured' : syslog.ingest?.enabled ? 'incomplete' : 'off'} /></span>
              </div>
              <label className="flex items-center gap-2 text-[12.5px] text-slate-200">
                <input type="checkbox" checked={!!syslog.ingest?.enabled} onChange={(e) => setSyslogIngest({ enabled: e.target.checked })} aria-label="Enable syslog ingestion" />
                Accept syslog over HTTPS POST
              </label>
              <div className="grid gap-1 text-[11.5px] text-slate-400">Endpoint
                <code className="block break-all rounded-md border border-line/60 bg-black/25 px-2 py-1.5 font-mono text-[11px] text-slate-200">{`${window.location.origin}/api/syslog/ingest`}</code>
              </div>
              <div className="grid gap-1 text-[11.5px] text-slate-400">Ingestion token
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  <code className="min-w-0 flex-1 break-all rounded-md border border-line/60 bg-black/25 px-2 py-1.5 font-mono text-[11px] text-slate-200">
                    {syslog.ingest?.token || 'Enable ingestion and save to generate a token'}
                  </code>
                  <button type="button" className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" onClick={copySyslogToken} disabled={!syslog.ingest?.token} aria-label="Copy syslog ingestion token">
                    <Copy size={12} aria-hidden="true" /> Copy
                  </button>
                  <button type="button" className="btn-sec !min-h-[30px] !px-2 !py-1 text-[11px]" onClick={rotateSyslogToken} disabled={!!busy} aria-label="Rotate syslog ingestion token">
                    <KeyRound size={12} aria-hidden="true" /> {busy === 'syslog-rotate' ? 'Rotating…' : 'Rotate'}
                  </button>
                </div>
              </div>
              <div className="rounded-md border border-line/60 bg-white/[0.02] p-2.5 text-[11px] leading-snug text-slate-500">
                <div className="font-medium text-slate-300">How to send logs</div>
                <div className="mt-1">POST raw RFC 3164 / RFC 5424 lines (<span className="font-mono">text/plain</span>) or JSON <span className="font-mono">{'{"messages": [...]}'}</span> with header <span className="font-mono">X-Syslog-Token</span> and <span className="font-mono">X-Tenant</span>. Parsed events enter AiDR, trigger correlation rules and auto-create incidents on rule matches.</div>
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500">
                <span>Last received: <span className="text-slate-300">{syslog.ingest?.last_received_at ? new Date(syslog.ingest.last_received_at * 1000).toLocaleString() : 'never'}</span></span>
                <span>Total received: <span className="text-slate-300">{syslog.ingest?.total_received ?? 0}</span></span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button type="button" className="btn-sec" onClick={testSyslogIngest} disabled={!!busy}>
                  <Network size={12} aria-hidden="true" /> {busy === 'syslog-testi' ? 'Sending…' : 'Send test event'}
                </button>
                <span className="text-[11px] text-slate-500">Ingests one low-severity test event into AiDR → Events.</span>
              </div>
            </div>

            <div className="card grid min-w-0 gap-2 lg:col-span-2">
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className="btn" onClick={saveSyslog} disabled={busy === 'syslog'}>
                  <Server size={13} aria-hidden="true" /> {busy === 'syslog' ? 'Saving…' : 'Save syslog settings'}
                </button>
                <span className="text-[11px] text-slate-500">Changes are audit-logged. Forwarding runs in the background; ingestion is token-protected and feeds the same parser and correlation engine as AiDR events.</span>
              </div>
              {syslogResult && (
                <div role="status" className={`rounded-md border px-2.5 py-2 text-[12px] ${syslogResult.ok ? 'border-emerald-500/30 bg-emerald-500/[0.06] text-emerald-200' : 'border-rose-500/30 bg-rose-500/[0.06] text-rose-200'}`}>
                  {syslogResult.kind === 'forward'
                    ? `Forward test: ${syslogResult.ok ? 'sent' : 'failed'} — ${syslogResult.detail}`
                    : `Ingestion test: ${syslogResult.stored ?? 0} stored, ${syslogResult.incidents_created ?? 0} incident(s) created.`}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      <section className="card">
        <div className="mb-2.5 flex flex-wrap items-center gap-2">
          <h2 className="text-[14px]">Audit log</h2>
          <span className="font-mono text-[11.5px] text-slate-400">{visible.length} of {audit.length}</span>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <select aria-label="Filter audit events by action" className="input w-auto py-1.5 text-[12px]" value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="ALL">All actions</option>
              {actions.map((a) => <option key={a} value={a}>{a.replace(/_/g, ' ')}</option>)}
            </select>
            <button className="btn-sec" onClick={() => download('/api/audit', 'audit-log.json')}>
              <Download size={13} aria-hidden="true" /> JSON
            </button>
          </div>
        </div>
        {loading ? <Loading msg="Loading audit log" /> : audit.length === 0 ? <Empty msg="No audit events." /> : (
          <div className="tblwrap max-h-[55vh] overflow-y-auto">
            <table className="tbl min-w-[560px]">
              <thead><tr><th>ID</th><th>Actor</th><th>Action</th><th>Detail</th></tr></thead>
              <tbody>
                {visible.map((a: any, i: number) => (
                  <tr key={a.id ?? i}>
                    <td className="font-mono text-[11.5px] text-slate-400">{a.id ?? i}</td>
                    <td className="text-slate-100">{a.actor}</td>
                    <td><Badge text={String(a.action).replace(/_/g, ' ')} /></td>
                    <td className="max-w-[34rem] truncate text-slate-300" title={a.detail}>{a.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {visible.length === 0 && <p className="py-4 text-center text-[12.5px] text-slate-400">No events for this action.</p>}
          </div>
        )}
      </section>
    </Page>
  );
}
