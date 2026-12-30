import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import { ThreatLevel } from '../types/scam';

interface RiskBadgeProps {
  level: ThreatLevel;
  score?: number;
  size?: 'sm' | 'md';
  variant?: 'inline' | 'badge';
}

const LEVEL_CONFIG: Record<
  ThreatLevel,
  {
    label: string;
    colorClass: string;
    badgeClass: string;
    strokeColor: string;
    Icon: typeof ShieldAlert;
  }
> = {
  critical: {
    label: 'Critical Risk',
    colorClass: 'text-rose-600 dark:text-[#FF7A90]',
    badgeClass:
      'bg-rose-500/12 text-rose-700 border-rose-500/30 dark:bg-[#FF5D6C]/15 dark:text-[#FF8DA0] dark:border-[#FF5D6C]/35',
    strokeColor: '#FF5D6C',
    Icon: ShieldAlert,
  },
  high: {
    label: 'High Risk',
    colorClass: 'text-orange-600 dark:text-[#FF9E64]',
    badgeClass:
      'bg-orange-500/12 text-orange-700 border-orange-500/30 dark:bg-orange-500/15 dark:text-[#FFB07D] dark:border-orange-400/35',
    strokeColor: '#FF8A4C',
    Icon: AlertTriangle,
  },
  moderate: {
    label: 'Moderate Risk',
    colorClass: 'text-amber-600 dark:text-[#F5C55C]',
    badgeClass:
      'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:bg-amber-400/15 dark:text-[#F8CE73] dark:border-amber-400/35',
    strokeColor: '#F5B749',
    Icon: Info,
  },
  low: {
    label: 'Safe / Low Risk',
    colorClass: 'text-teal-600 dark:text-[#25D9C2]',
    badgeClass:
      'bg-teal-500/12 text-teal-700 border-teal-500/30 dark:bg-[#25D9C2]/14 dark:text-[#4AE8D3] dark:border-[#25D9C2]/35',
    strokeColor: '#25D9C2',
    Icon: CheckCircle2,
  },
};

export function RiskBadge({
  level,
  score,
  size = 'sm',
  variant = 'badge',
}: RiskBadgeProps) {
  const { label, colorClass, badgeClass, Icon } = LEVEL_CONFIG[level];
  const textSize = size === 'md' ? 'text-xs sm:text-sm font-semibold' : 'text-[11px] font-semibold';
  const iconSize = size === 'md' ? 'w-4 h-4' : 'w-3.5 h-3.5';

  if (variant === 'inline') {
    return (
      <span className={`inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 ${textSize} ${colorClass}`}>
        <Icon className={iconSize} aria-hidden="true" />
        <span>{label}</span>
        {typeof score === 'number' && (
          <>
            <span className="text-slate-400 dark:text-slate-500 font-normal" aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200 font-normal">{score}/100</span>
          </>
        )}
      </span>
    );
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-lg border whitespace-nowrap shrink-0 ${
        size === 'md' ? 'px-3 py-1.5' : 'px-2.5 py-1'
      } ${textSize} ${badgeClass}`}
    >
      <Icon className={iconSize} aria-hidden="true" />
      <span>{label}</span>
      {typeof score === 'number' && (
        <>
          <span className="opacity-45 font-normal" aria-hidden="true">·</span>
          <span className="font-mono tabular-nums font-semibold">{score}/100</span>
        </>
      )}
    </span>
  );
}

export function getThreatStrokeColor(level: ThreatLevel): string {
  return LEVEL_CONFIG[level].strokeColor;
}

export function getThreatBarColor(level: ThreatLevel): string {
  switch (level) {
    case 'critical':
      return 'bg-gradient-to-r from-[#FF5D6C] to-[#F36BCB]';
    case 'high':
      return 'bg-gradient-to-r from-[#FF7A3D] to-[#F5B749]';
    case 'moderate':
      return 'bg-gradient-to-r from-[#F5B749] to-[#9B6BFF]';
    case 'low':
      return 'bg-gradient-to-r from-[#25D9C2] to-[#398BFF]';
  }
}

export function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days}d ago`;
  return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}
