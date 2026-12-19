import { Link, NavLink } from 'react-router-dom';
import {
  ShieldAlert,
  LayoutDashboard,
  ScanSearch,
  FolderSearch,
  History,
  Share2,
  FileText,
  X,
} from 'lucide-react';
import { cn } from '@/utils/cn';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'SOC Overview', icon: LayoutDashboard },
  { to: '/analyze', label: 'Evidence Analyzer', icon: ScanSearch },
  { to: '/investigations', label: 'Investigations', icon: FolderSearch },
  { to: '/incidents', label: 'Historical Incidents', icon: History },
  { to: '/threat-graph', label: 'Threat Graph', icon: Share2 },
  { to: '/reports', label: 'Intel Reports', icon: FileText },
];

export function Sidebar({ isOpen, onClose }) {
  return (
    <>
      {isOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={onClose}
        />
      )}

      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-border-subtle bg-navy-900/95 backdrop-blur-xl transition-transform duration-200 lg:static lg:translate-x-0',
          isOpen ? 'translate-x-0' : '-translate-x-full'
        )}
      >
        {/* Brand */}
        <div className="flex h-16 items-center justify-between border-b border-border-subtle px-5">
          <Link to="/" onClick={onClose} className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-accent-blue to-accent-violet shadow-glow-blue">
              <ShieldAlert className="h-5 w-5 text-white" />
            </div>
            <div>
              <span className="block text-sm font-semibold tracking-tight text-white">
                ScamLens AI
              </span>
              <span className="block font-mono text-[10px] uppercase tracking-widest text-accent-blue-glow">
                Threat Intel SOC
              </span>
            </div>
          </Link>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-navy-800 hover:text-white lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-1 px-3 py-4">
          <p className="px-3 pb-2 font-mono text-[10px] uppercase tracking-widest text-slate-500">
            Workspace
          </p>
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/dashboard'}
                onClick={onClose}
                className={({ isActive }) =>
                  cn(
                    'group flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all duration-150',
                    isActive
                      ? 'bg-gradient-to-r from-accent-blue/15 to-accent-violet/10 text-white border border-accent-blue/30'
                      : 'text-slate-400 hover:bg-navy-800/70 hover:text-slate-100 border border-transparent'
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        {/* Architecture Badge */}
        <div className="border-t border-border-subtle p-4">
          <div className="rounded-lg border border-border-subtle bg-navy-950/70 p-3">
            <p className="font-mono text-[11px] font-medium text-slate-300">
              PS-02 Platform Shell
            </p>
            <p className="mt-0.5 text-xs text-slate-500">
              AI + Rules Hybrid Pipeline Ready
            </p>
          </div>
        </div>
      </aside>
    </>
  );
}
