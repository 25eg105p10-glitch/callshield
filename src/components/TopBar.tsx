import { Menu, ScanSearch, ShieldAlert } from 'lucide-react';
import { ViewId } from '../types/scam';

interface TopBarProps {
  activeView: ViewId;
  onOpenMobileMenu: () => void;
  onNavigate: (view: ViewId) => void;
}

const VIEW_LABELS: Record<ViewId, string> = {
  overview: 'Threat Overview',
  analyzer: 'Call Analyzer',
  'caller-check': 'Suspicious Caller Checker',
  triage: 'Live Triage',
  emergency: 'Emergency Lockdown',
  log: 'Incident Log',
  library: 'Tactic Library',
  admin: 'Admin Dashboard',
};

export function TopBar({ activeView, onOpenMobileMenu, onNavigate }: TopBarProps) {
  return (
    <header className="sticky top-0 z-20 h-16 bg-white/85 dark:bg-[#080D1B]/80 backdrop-blur-md border-b border-slate-200 dark:border-[#398BFF]/15 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          className="lg:hidden p-2 -ml-2 rounded-xl text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-[#B4C4DF] dark:hover:text-white dark:hover:bg-white/[0.08] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] shrink-0"
          aria-label="Open navigation menu"
        >
          <Menu className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-2 text-sm min-w-0 whitespace-nowrap">
          <span className="hidden sm:inline text-slate-500 dark:text-[#8DA2C6]">CallShield</span>
          <span className="hidden sm:inline text-slate-300 dark:text-[#398BFF]/40" aria-hidden="true">/</span>
          <h1 className="font-display font-semibold text-slate-900 dark:text-white truncate">
            {VIEW_LABELS[activeView]}
          </h1>
        </div>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        {activeView !== 'analyzer' && (
          <button
            type="button"
            onClick={() => onNavigate('analyzer')}
            className="hidden sm:inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AA7EFF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] transition-all duration-200 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF]"
          >
            <ScanSearch className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Quick Scan</span>
          </button>
        )}

        <button
          type="button"
          onClick={() => onNavigate('emergency')}
          className={`inline-flex items-center gap-1.5 px-3.5 sm:px-4 py-2 rounded-xl text-xs sm:text-sm font-semibold transition-all duration-200 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-[#FF5D6C] dark:focus-visible:ring-offset-[#080D1B] ${
            activeView === 'emergency'
              ? 'bg-gradient-to-r from-[#E5384B] to-[#F97316] text-white shadow-[0_6px_18px_-6px_rgba(255,77,94,0.65)]'
              : 'bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] hover:from-[#FF5F6E] hover:to-[#FF8B54] text-white shadow-[0_6px_18px_-6px_rgba(255,77,94,0.5)]'
          }`}
        >
          <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>Emergency</span>
        </button>
      </div>
    </header>
  );
}
