import {
  BookOpen,
  ClipboardList,
  LayoutDashboard,
  LogIn,
  Moon,
  Phone,
  PhoneCall,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UserCircle2,
  X,
} from 'lucide-react';
import { ViewId } from '../types/scam';
import { BrandLogo } from './BrandLogo';

interface SidebarProps {
  activeView: ViewId;
  onSelectView: (view: ViewId) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  logCount: number;
  highRiskCount: number;
  accountLabel: string | null;
  isAdmin?: boolean;
  onOpenAccount: () => void;
}

const NAV_ITEMS: Array<{
  id: ViewId;
  label: string;
  Icon: typeof LayoutDashboard;
  group: 'primary' | 'reference';
  iconColor: string;
}> = [
  {
    id: 'overview',
    label: 'Threat Overview',
    Icon: LayoutDashboard,
    group: 'primary',
    iconColor: 'text-[#398BFF]',
  },
  {
    id: 'analyzer',
    label: 'Call Analyzer',
    Icon: ScanSearch,
    group: 'primary',
    iconColor: 'text-[#25D9C2]',
  },
  {
    id: 'caller-check',
    label: 'Caller Checker',
    Icon: Phone,
    group: 'primary',
    iconColor: 'text-[#38BDF8]',
  },
  {
    id: 'triage',
    label: 'Live Triage',
    Icon: PhoneCall,
    group: 'primary',
    iconColor: 'text-[#9B6BFF]',
  },
  {
    id: 'emergency',
    label: 'Emergency Lockdown',
    Icon: ShieldAlert,
    group: 'primary',
    iconColor: 'text-[#FF6B7B]',
  },
  {
    id: 'log',
    label: 'Incident Log',
    Icon: ClipboardList,
    group: 'reference',
    iconColor: 'text-[#F36BCB]',
  },
  {
    id: 'library',
    label: 'Tactic Library',
    Icon: BookOpen,
    group: 'reference',
    iconColor: 'text-[#F5B749]',
  },
];

export function Sidebar({
  activeView,
  onSelectView,
  mobileOpen,
  onCloseMobile,
  theme,
  onToggleTheme,
  logCount,
  highRiskCount,
  accountLabel,
  isAdmin = false,
  onOpenAccount,
}: SidebarProps) {
  const handleSelect = (id: ViewId) => {
    onSelectView(id);
    onCloseMobile();
  };

  const renderNavGroup = (group: 'primary' | 'reference', heading: string) => {
    const items = NAV_ITEMS.filter((item) => item.group === group);
    return (
      <div className="space-y-1">
        <p className="px-3 pb-1.5 text-[11px] font-medium tracking-wide text-slate-500 dark:text-[#7F94B8]">
          {heading}
        </p>
        {items.map(({ id, label, Icon, iconColor }) => {
          const isActive = activeView === id;
          const isEmergency = id === 'emergency';
          return (
            <button
              key={id}
              type="button"
              onClick={() => handleSelect(id)}
              className={`group w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] whitespace-nowrap ${
                isActive
                  ? isEmergency
                    ? 'bg-gradient-to-r from-[#FF4D5E] to-[#FF8A4C] text-white shadow-[0_6px_18px_-6px_rgba(255,77,94,0.55)]'
                    : 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-[0_6px_20px_-6px_rgba(57,139,255,0.5)]'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100/90 dark:text-[#B4C4DF] dark:hover:text-white dark:hover:bg-white/[0.06] hover:translate-x-0.5'
              }`}
              aria-current={isActive ? 'page' : undefined}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <span
                  className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 transition-transform duration-200 group-hover:scale-105 ${
                    isActive
                      ? 'bg-white/18 text-white'
                      : 'bg-slate-100 dark:bg-white/[0.05]'
                  }`}
                >
                  <Icon
                    className={`w-4 h-4 ${isActive ? 'text-white' : iconColor}`}
                    aria-hidden="true"
                  />
                </span>
                <span className="truncate">{label}</span>
              </span>
              {id === 'log' && (
                <span
                  className={`font-mono tabular-nums text-xs ${
                    isActive ? 'text-white/90' : 'text-slate-500 dark:text-[#8DA2C6]'
                  }`}
                >
                  {logCount}
                </span>
              )}
              {id === 'emergency' && highRiskCount > 0 && (
                <span
                  className={`font-mono tabular-nums text-xs font-semibold px-1.5 py-0.5 rounded-md ${
                    isActive
                      ? 'bg-white/20 text-white'
                      : 'bg-rose-500/15 text-rose-600 dark:text-[#FF8DA0]'
                  }`}
                >
                  {highRiskCount}
                </span>
              )}
            </button>
          );
        })}
      </div>
    );
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-[#101A30] border-r border-slate-200 dark:border-[#398BFF]/15">
      <div className="flex items-center justify-between h-16 px-5 border-b border-slate-200 dark:border-white/[0.07] shrink-0">
        <button
          type="button"
          onClick={() => handleSelect('overview')}
          className="text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] rounded-xl shrink-0"
          aria-label="CallShield home"
        >
          <BrandLogo />
        </button>

        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-2 -mr-2 rounded-xl text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-[#98A8C8] dark:hover:text-white dark:hover:bg-white/[0.08] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF]"
          aria-label="Close navigation menu"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-5 space-y-6" aria-label="Primary navigation">
        {renderNavGroup('primary', 'Safety Workspace')}
        {renderNavGroup('reference', 'Records & Guides')}
        {isAdmin && (
          <div className="space-y-1 pt-2 border-t border-slate-200 dark:border-white/[0.07]">
            <p className="px-3 pb-1.5 text-[11px] font-medium tracking-wide text-[#9B6BFF]">
              Administration
            </p>
            <button
              type="button"
              onClick={() => handleSelect('admin')}
              className="group w-full flex items-center gap-2.5 px-3 py-2.5 rounded-xl text-sm font-semibold text-violet-800 dark:text-[#C4B5FD] bg-[#9B6BFF]/10 hover:bg-[#9B6BFF]/20 border border-[#9B6BFF]/25 transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#9B6BFF] whitespace-nowrap"
            >
              <span className="w-7 h-7 rounded-lg bg-gradient-to-br from-[#9B6BFF] to-[#398BFF] text-white flex items-center justify-center shrink-0">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              </span>
              <span className="truncate">Admin Dashboard</span>
            </button>
          </div>
        )}
      </nav>

      <div className="px-4 py-4 border-t border-slate-200 dark:border-white/[0.07] space-y-2.5 shrink-0">
        <div className="rounded-xl px-3.5 py-2.5 bg-gradient-to-r from-[#25D9C2]/10 to-[#398BFF]/10 border border-[#25D9C2]/25 flex items-center justify-between gap-2 text-xs">
          <span className="text-slate-700 dark:text-[#B4C4DF] font-medium">Cyber Helpline</span>
          <a
            href="tel:1930"
            className="font-mono tabular-nums font-bold text-teal-700 dark:text-[#25D9C2] hover:underline"
          >
            1930
          </a>
        </div>

        <button
          type="button"
          onClick={() => {
            onOpenAccount();
            onCloseMobile();
          }}
          className="w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl text-xs font-medium text-slate-700 dark:text-slate-100 border border-slate-200 dark:border-[#398BFF]/25 bg-white/60 dark:bg-white/[0.04] hover:border-[#398BFF]/60 hover:bg-slate-50 dark:hover:bg-[#398BFF]/10 transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] whitespace-nowrap"
        >
          <span className="flex items-center gap-2 min-w-0">
            {accountLabel ? (
              <UserCircle2 className="w-4 h-4 text-[#25D9C2] shrink-0" aria-hidden="true" />
            ) : (
              <LogIn className="w-4 h-4 text-[#398BFF] shrink-0" aria-hidden="true" />
            )}
            <span className="truncate">{accountLabel ?? 'Sign In'}</span>
          </span>
          {!accountLabel && (
            <span className="text-slate-500 dark:text-[#8DA2C6] shrink-0">Account</span>
          )}
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium text-slate-700 dark:text-[#B4C4DF] bg-slate-100 hover:bg-slate-200/80 dark:bg-white/[0.05] dark:hover:bg-white/[0.09] transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] whitespace-nowrap"
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
        >
          <span className="flex items-center gap-2">
            {theme === 'dark' ? (
              <Sun className="w-3.5 h-3.5 text-[#F5B749]" aria-hidden="true" />
            ) : (
              <Moon className="w-3.5 h-3.5 text-[#9B6BFF]" aria-hidden="true" />
            )}
            <span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>
          </span>
          <span className="text-slate-500 dark:text-[#8DA2C6]">
            {theme === 'dark' ? 'Dark' : 'Light'}
          </span>
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block fixed inset-y-0 left-0 w-[264px] z-30">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-[#04070F]/75 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative w-[280px] max-w-[85vw] h-full shadow-2xl">
            {sidebarContent}
          </aside>
        </div>
      )}
    </>
  );
}
