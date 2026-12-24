import { useMemo, useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity, Bot, ChevronDown, Cpu, FileEdit, FileText, LayoutDashboard, Network, Radar, RefreshCw,
  Search, Server, Settings, ShieldAlert, ShieldCheck, Siren, Users, Waypoints, Wrench,
} from 'lucide-react';

type NavItem = { label: string; icon: typeof LayoutDashboard; to: string; end?: boolean };

export const NAV_GROUPS: { label: string; items: NavItem[] }[] = [
  {
    label: 'Dashboards',
    items: [
      { label: 'Overview', icon: LayoutDashboard, to: '/', end: true },
      { label: 'Map', icon: Network, to: '/map' },
      { label: 'Assets', icon: Server, to: '/assets' },
    ],
  },
  {
    label: 'Detect & Respond',
    items: [
      { label: 'AiDR', icon: Siren, to: '/aidr' },
      { label: 'Assessments', icon: Activity, to: '/assessments' },
      { label: 'Findings', icon: ShieldAlert, to: '/findings' },
      { label: 'Attack Paths', icon: Waypoints, to: '/attack-paths' },
    ],
  },
  {
    label: 'Operations',
    items: [
      { label: 'Incidents', icon: Siren, to: '/incidents' },
      { label: 'Threats', icon: Radar, to: '/threats' },
    ],
  },
  {
    label: 'Intelligence',
    items: [
      { label: 'Assistant', icon: Bot, to: '/assistant' },
      { label: 'Agent Team', icon: Users, to: '/agents' },
      { label: 'AVDS Agents', icon: Cpu, to: '/avds-agents' },
      { label: 'Reports', icon: FileText, to: '/reports' },
    ],
  },
  {
    label: 'System',
    items: [
      { label: 'Settings', icon: Settings, to: '/settings' },
    ],
  },
];

const STORAGE_KEY = 'cs_nav_collapsed';

function loadCollapsed(): string[] {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '[]');
    return Array.isArray(raw) ? raw.filter((x) => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

export default function SiteNav({ onNav, collapsed = false }: { onNav?: () => void; collapsed?: boolean }) {
  const [query, setQuery] = useState('');
  const [collapsedGroups, setCollapsedGroups] = useState<string[]>(loadCollapsed);
  const needle = query.trim().toLowerCase();
  const searching = needle.length > 0;

  const groups = useMemo(() => NAV_GROUPS.map((group) => ({
    ...group,
    items: searching
      ? group.items.filter((item) => item.label.toLowerCase().includes(needle))
      : group.items,
  })).filter((group) => group.items.length > 0), [needle, searching]);

  const toggle = (label: string) => {
    setCollapsedGroups((prev) => {
      const next = prev.includes(label) ? prev.filter((x) => x !== label) : [...prev, label];
      try { localStorage.setItem(STORAGE_KEY, JSON.stringify(next)); } catch { /* ignore */ }
      return next;
    });
  };

  if (collapsed) {
    return (
      <div className="flex min-h-0 flex-1 flex-col">
        <nav className="min-h-0 flex-1 overflow-y-auto px-2 py-2" aria-label="Primary">
          {NAV_GROUPS.map((group, gi) => (
            <div key={group.label} className={gi === 0 ? '' : 'mt-2 border-t border-line/40 pt-2'}>
              {group.items.map((item) => (
                <NavLink
                  key={item.to + item.label}
                  to={item.to}
                  end={item.end}
                  onClick={onNav}
                  title={item.label}
                  aria-label={item.label}
                  className={({ isActive }) =>
                    `console-nav-item group flex items-center justify-center px-0 py-2.5 transition-colors ${
                      isActive ? 'font-medium text-white' : 'text-slate-400 hover:bg-white/[0.035] hover:text-slate-100'
                    }`
                  }
                >
                  {({ isActive }) => (
                    <item.icon
                      size={16}
                      strokeWidth={1.75}
                      aria-hidden="true"
                      className={isActive ? 'shrink-0 text-accent-soft' : 'shrink-0 text-slate-500 group-hover:text-slate-300'}
                    />
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="px-3 pb-2 pt-3">
        <div className="relative">
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" aria-hidden="true" />
          <input
            className="input py-1.5 pl-8 text-[12.5px]"
            placeholder="Search pages"
            aria-label="Search pages"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>
      <nav className="min-h-0 flex-1 overflow-y-auto px-2 pb-3" aria-label="Primary">
        {groups.length === 0 && (
          <div className="px-2 py-3 text-[13px] text-slate-500">No pages match.</div>
        )}
        {groups.map((group, gi) => {
          const isCollapsed = !searching && collapsedGroups.includes(group.label);
          return (
            <div key={group.label} className={gi === 0 ? 'pt-0.5' : 'mt-3.5'}>
              <button
                type="button"
                onClick={() => toggle(group.label)}
                aria-expanded={!isCollapsed}
                className="flex w-full items-center gap-1.5 rounded-md px-2 py-1.5 text-left text-[10px] font-semibold uppercase tracking-[0.12em] text-slate-500 hover:text-slate-300"
              >
                <span className="flex-1">{group.label}</span>
                <ChevronDown
                  size={12}
                  aria-hidden="true"
                  className={`shrink-0 transition-transform ${isCollapsed ? '-rotate-90' : ''}`}
                />
              </button>
              {!isCollapsed && (
                <ul className="grid gap-0.5 pb-0.5">
                  {group.items.map((item) => (
                    <li key={item.to + item.label}>
                      <NavLink
                        to={item.to}
                        end={item.end}
                        onClick={onNav}
                        className={({ isActive }) =>
                          `console-nav-item group flex items-center gap-2.5 px-2.5 py-2 text-[13px] leading-none transition-colors ${
                            isActive
                              ? 'font-medium text-white'
                              : 'text-slate-400 hover:bg-white/[0.035] hover:text-slate-100'
                          }`
                        }
                      >
                        {({ isActive }) => (
                          <>
                            <item.icon
                              size={15}
                              strokeWidth={1.75}
                              aria-hidden="true"
                              className={isActive ? 'shrink-0 text-accent-soft' : 'shrink-0 text-slate-500 group-hover:text-slate-300'}
                            />
                            <span className="truncate">{item.label}</span>
                          </>
                        )}
                      </NavLink>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
      </nav>
    </div>
  );
}

export function BrandMark({ compact = false }: { compact?: boolean }) {
  return (
    <span className="flex min-w-0 items-center gap-2.5">
      <span
        className="relative grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-accent-soft/40 bg-gradient-to-br from-teal-400/25 to-blue-500/20 text-accent-soft"
        aria-hidden="true"
      >
        <ShieldCheck size={16} strokeWidth={2.1} />
      </span>
      {!compact && (
        <span className="min-w-0">
          <span className="block truncate font-display text-[13.5px] font-semibold leading-tight tracking-[0.03em] text-white">CivicShield</span>
        </span>
      )}
    </span>
  );
}
