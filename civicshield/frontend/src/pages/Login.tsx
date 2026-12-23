import { useEffect, useState } from 'react';
import { Eye, EyeOff, Lock, ShieldCheck, User } from 'lucide-react';

type TenantOption = { id: string; name: string };

export default function Login({ onDone }: { onDone: () => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [tenant, setTenant] = useState(localStorage.getItem('cs_tenant') ?? 'live');
  const [tenants, setTenants] = useState<TenantOption[]>([
    { id: 'live', name: 'Live Environment' },
    { id: 'demo', name: 'Demo Environment' },
  ]);

  useEffect(() => {
    fetch('/api/tenants')
      .then((r) => (r.ok ? r.json() : null))
      .then((d: any) => {
        if (Array.isArray(d?.tenants) && d.tenants.length) setTenants(d.tenants);
      })
      .catch(() => { /* keep defaults */ });
  }, []);

  const changeTenant = (next: string) => {
    localStorage.setItem('cs_tenant', next);
    setTenant(next);
    localStorage.removeItem('cs_token');
    localStorage.removeItem('cs_user');
    window.location.reload();
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (busy || !username.trim() || !password) return;
    setErr('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Tenant': tenant,
        },
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body?.detail ?? `${res.status} ${res.statusText}`);
      localStorage.setItem('cs_token', body.token);
      localStorage.setItem('cs_user', JSON.stringify({ username: body.username, role: body.role }));
      onDone();
    } catch (ex: any) {
      setErr(String(ex?.message ?? ex));
    } finally {
      setBusy(false);
    }
  };

  const tenantName = tenants.find((t) => t.id === tenant)?.name ?? 'Live Environment';

  return (
    <div className="relative grid min-h-screen place-items-center overflow-hidden bg-[#050912] px-4 py-10 text-slate-200">
      <div
        className="pointer-events-none absolute inset-0"
        style={{
          backgroundImage:
            'radial-gradient(620px 380px at 50% 12%, rgba(45,212,191,0.10), transparent 65%), radial-gradient(520px 320px at 88% 92%, rgba(59,130,246,0.08), transparent 65%)',
        }}
        aria-hidden="true"
      />
      <div
        className="pointer-events-none absolute inset-0 opacity-[0.18]"
        style={{
          backgroundImage:
            'linear-gradient(rgba(148,163,184,0.12) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,184,0.12) 1px, transparent 1px)',
          backgroundSize: '44px 44px',
          maskImage: 'radial-gradient(ellipse at center, black 20%, transparent 78%)',
        }}
        aria-hidden="true"
      />

      <div className="relative z-10 w-full max-w-[420px]">
        <div className="mb-6 flex flex-col items-center text-center">
          <span className="grid h-14 w-14 place-items-center rounded-2xl border border-teal-300/35 bg-gradient-to-br from-teal-400/20 to-blue-500/15 text-teal-300 shadow-[0_0_40px_rgba(45,212,191,0.16)]">
            <ShieldCheck size={27} strokeWidth={1.9} aria-hidden="true" />
          </span>
          <div className="mt-3 font-display text-[24px] font-semibold tracking-tight text-white">CivicShield</div>
          <div className="mt-1 text-[10px] font-semibold uppercase tracking-[0.2em] text-teal-300/80">
            Security Operations Console
          </div>
        </div>

        <form
          onSubmit={submit}
          className="grid gap-4 rounded-2xl border border-line/80 bg-[#0a1322]/95 p-6 shadow-[0_24px_70px_rgba(0,0,0,0.55)] backdrop-blur"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <h1 className="text-[19px] font-semibold tracking-tight text-white">Sign in</h1>
              <p className="mt-1 text-[12.5px] text-slate-400">Authenticate to access the console.</p>
            </div>
            <span className="console-pill shrink-0">
              <span className="h-1.5 w-1.5 rounded-full bg-teal-300" aria-hidden="true" />
              {tenantName}
            </span>
          </div>

          {err && (
            <div role="alert" className="rounded-lg border border-rose-500/35 bg-rose-500/[0.08] px-3 py-2.5 text-[12.5px] text-rose-200">
              {err}
            </div>
          )}

          <div className="grid gap-3">
            <label className="grid gap-1.5 text-[11.5px] font-medium text-slate-400">
              Environment
              <select
                className="input"
                value={tenant}
                onChange={(e) => changeTenant(e.target.value)}
                aria-label="Environment tenant"
              >
                {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
            </label>

            <label className="grid gap-1.5 text-[11.5px] font-medium text-slate-400">
              Username
              <div className="relative">
                <User size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" aria-hidden="true" />
                <input
                  className="input pl-9"
                  autoFocus
                  autoComplete="username"
                  spellCheck={false}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Enter your username"
                  aria-label="Username"
                />
              </div>
            </label>

            <label className="grid gap-1.5 text-[11.5px] font-medium text-slate-400">
              Password
              <div className="relative">
                <Lock size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" aria-hidden="true" />
                <input
                  className="input pl-9 pr-10"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  aria-label="Password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-2 top-1/2 inline-flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded-md text-slate-500 hover:bg-white/5 hover:text-slate-200"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  title={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff size={15} aria-hidden="true" /> : <Eye size={15} aria-hidden="true" />}
                </button>
              </div>
            </label>

            <button className="btn mt-1 w-full py-2.5" type="submit" disabled={busy || !username.trim() || !password}>
              {busy ? 'Signing in…' : 'Sign in'}
            </button>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line/60 pt-3 text-[10.5px] text-slate-500">
            <span>Authorized personnel only</span>
            <span>Sessions expire after 12 hours</span>
          </div>
        </form>

        <div className="mt-4 text-center text-[10.5px] text-slate-600">
          CivicShield · Defensive Security Platform
        </div>
      </div>
    </div>
  );
}
