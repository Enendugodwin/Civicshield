import { useEffect, useState } from 'react';
import { Download, Palette, RefreshCcw, ShieldCheck, UserCog } from 'lucide-react';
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
    ]).then(async ([a, h, p, g, au]) => {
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
  useEffect(load, []);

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
