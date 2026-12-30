import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  PhoneCall,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { CATEGORY_META, REALITY_CHECK_ITEMS } from '../data/knowledgeBase';
import { CallAssessment, SignalCategory, ViewId } from '../types/scam';
import { formatRelativeTime, RiskBadge } from './RiskBadge';

const HERO_IMAGE_PATH = '/src/assets/images/callshield_hero_texture_1798606947209.jpg';

const CATEGORY_GRADIENTS: Record<SignalCategory, { bar: string; text: string }> = {
  authority: {
    bar: 'from-[#398BFF] to-[#25D9C2]',
    text: 'text-[#398BFF]',
  },
  coercion: {
    bar: 'from-[#FF5D6C] to-[#F36BCB]',
    text: 'text-[#FF7A90]',
  },
  financial: {
    bar: 'from-[#F5B749] to-[#FF7A3D]',
    text: 'text-[#F5B749]',
  },
  isolation: {
    bar: 'from-[#9B6BFF] to-[#F36BCB]',
    text: 'text-[#9B6BFF]',
  },
  pii: {
    bar: 'from-[#F36BCB] to-[#398BFF]',
    text: 'text-[#F36BCB]',
  },
  number: {
    bar: 'from-[#25D9C2] to-[#398BFF]',
    text: 'text-[#25D9C2]',
  },
};

interface OverviewViewProps {
  assessments: CallAssessment[];
  completedSteps: string[];
  onQuickAnalyze: (text: string) => void;
  onNavigate: (view: ViewId) => void;
  onInspectAssessment: (assessment: CallAssessment) => void;
}

export function OverviewView({
  assessments,
  onQuickAnalyze,
  onNavigate,
  onInspectAssessment,
}: OverviewViewProps) {
  const [quickInput, setQuickInput] = useState('');
  const [imageError, setImageError] = useState(false);

  const stats = useMemo(() => {
    const total = assessments.length;
    const critical = assessments.filter((a) => a.level === 'critical').length;
    const high = assessments.filter((a) => a.level === 'high').length;
    const moderate = assessments.filter((a) => a.level === 'moderate').length;
    const safe = assessments.filter((a) => a.level === 'low').length;
    const avgScore =
      total > 0
        ? Math.round(assessments.reduce((sum, a) => sum + a.score, 0) / total)
        : 0;
    const totalFlags = assessments.reduce(
      (sum, a) => sum + a.matchedSignals.length + a.numberFlags.length,
      0
    );
    return { total, critical, high, moderate, safe, avgScore, totalFlags };
  }, [assessments]);

  const riskChartSegments = useMemo(() => {
    const radius = 52;
    const circumference = 2 * Math.PI * radius;
    const items = [
      {
        key: 'critical',
        label: 'Critical',
        count: stats.critical,
        gradientId: 'url(#donut-critical)',
        dotColor: 'bg-gradient-to-r from-[#FF5D6C] to-[#F36BCB]',
        textClass: 'text-rose-600 dark:text-[#FF8DA0]',
      },
      {
        key: 'high',
        label: 'High',
        count: stats.high,
        gradientId: 'url(#donut-high)',
        dotColor: 'bg-gradient-to-r from-[#FF7A3D] to-[#F5B749]',
        textClass: 'text-orange-600 dark:text-[#FFB07D]',
      },
      {
        key: 'moderate',
        label: 'Moderate',
        count: stats.moderate,
        gradientId: 'url(#donut-moderate)',
        dotColor: 'bg-gradient-to-r from-[#9B6BFF] to-[#F5B749]',
        textClass: 'text-purple-600 dark:text-[#C2A3FF]',
      },
      {
        key: 'safe',
        label: 'Safe / Low',
        count: stats.safe,
        gradientId: 'url(#donut-safe)',
        dotColor: 'bg-gradient-to-r from-[#25D9C2] to-[#398BFF]',
        textClass: 'text-teal-600 dark:text-[#25D9C2]',
      },
    ];
    let offset = 0;
    const arcs = items.map((item) => {
      const fraction = stats.total > 0 ? item.count / stats.total : 0;
      const length = fraction * circumference;
      const currentOffset = offset;
      offset += length;
      return { ...item, fraction, length, offset: currentOffset, circumference, radius };
    });
    return { items, arcs, radius, circumference };
  }, [stats]);

  const categoryBreakdown = useMemo(() => {
    const counts: Record<SignalCategory, number> = {
      authority: 0,
      coercion: 0,
      financial: 0,
      isolation: 0,
      pii: 0,
      number: 0,
    };
    for (const a of assessments) {
      for (const s of a.matchedSignals) {
        counts[s.category] += 1;
      }
      if (a.numberFlags.length > 0) {
        counts.number += a.numberFlags.length;
      }
    }
    const entries = (Object.keys(counts) as SignalCategory[]).map((key) => ({
      id: key,
      label: CATEGORY_META[key].shortLabel,
      count: counts[key],
    }));
    const max = Math.max(1, ...entries.map((e) => e.count));
    return { entries: entries.sort((a, b) => b.count - a.count), max };
  }, [assessments]);

  const handleQuickSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickInput.trim()) {
      onNavigate('analyzer');
      return;
    }
    onQuickAnalyze(quickInput.trim());
  };

  return (
    <div className="space-y-6">
      {/* Command-Centre Hero Banner & Quick Scan */}
      <section className="relative overflow-hidden rounded-2xl border border-[#398BFF]/25 bg-[#0A1328] shadow-[0_18px_45px_-20px_rgba(8,13,27,0.85)]">
        {!imageError && (
          <img
            src={HERO_IMAGE_PATH}
            alt=""
            aria-hidden="true"
            referrerPolicy="no-referrer"
            onError={() => setImageError(true)}
            className="absolute inset-0 w-full h-full object-cover opacity-30 mix-blend-luminosity"
          />
        )}
        <div
          className="absolute inset-0 bg-[radial-gradient(65%_85%_at_10%_15%,rgba(57,139,255,0.28),transparent_65%),radial-gradient(55%_75%_at_88%_10%,rgba(155,107,255,0.26),transparent_65%),radial-gradient(45%_70%_at_75%_95%,rgba(37,217,194,0.18),transparent_65%),linear-gradient(135deg,rgba(8,13,27,0.92)_0%,rgba(14,24,49,0.88)_60%,rgba(24,20,52,0.86)_100%)]"
          aria-hidden="true"
        />

        <div className="relative px-6 py-7 sm:px-8 sm:py-9 max-w-3xl space-y-5">
          <div className="space-y-2.5">
            <p className="text-xs font-semibold tracking-wide bg-gradient-to-r from-[#25D9C2] via-[#398BFF] to-[#9B6BFF] bg-clip-text text-transparent">
              Digital arrest scam defense command centre
            </p>
            <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white leading-tight">
              Verify suspicious calls before you share money, OTPs, or screen access.
            </h2>
            <p className="text-sm sm:text-[15px] text-[#B4C4DF] leading-relaxed max-w-2xl">
              Paste any threatening message, WhatsApp notice, or SMS to immediately detect impersonation, KYC phishing, remote access demands, and coercion tactics.
            </p>
          </div>

          <form onSubmit={handleQuickSubmit} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={quickInput}
              onChange={(e) => setQuickInput(e.target.value)}
              placeholder="Paste suspicious message (e.g. 'CBI digital arrest warrant...')"
              aria-label="Suspicious call message or phone number"
              className="flex-1 min-w-0 px-4 py-2.5 rounded-xl bg-white/[0.08] border border-[#398BFF]/30 text-sm text-white placeholder:text-[#8DA2C6] backdrop-blur-md focus:outline-none focus:ring-2 focus:ring-[#25D9C2] focus:border-[#25D9C2] transition-all"
            />
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="submit"
                className="flex-1 sm:flex-none inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-[#398BFF] via-[#6B7AFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] text-white text-sm font-semibold shadow-[0_8px_22px_-6px_rgba(57,139,255,0.6)] transition-all duration-200 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#25D9C2]"
              >
                <ScanSearch className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Quick Scan</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('triage')}
                className="flex-1 sm:flex-none inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-white/10 hover:bg-white/18 border border-white/20 text-white text-sm font-medium backdrop-blur-md transition-all duration-200 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white/60"
              >
                <PhoneCall className="w-4 h-4 shrink-0 text-[#25D9C2]" aria-hidden="true" />
                <span>On a Call?</span>
              </button>
            </div>
          </form>
        </div>
      </section>

      {/* 4 Colorful Gradient KPI Cards (Real Data Only) */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4" aria-label="Threat summary statistics">
        <div className="group rounded-2xl p-5 space-y-3 bg-gradient-to-br from-[#398BFF]/12 via-white to-white dark:from-[#162C58] dark:via-[#101C38] dark:to-[#0C1428] border border-[#398BFF]/25 hover:border-[#398BFF]/55 shadow-[0_10px_28px_-14px_rgba(57,139,255,0.45)] transition-all duration-200 hover:-translate-y-0.5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-medium text-slate-600 dark:text-[#9CB3D9]">Total Scans</p>
            <span className="w-8 h-8 rounded-xl bg-gradient-to-br from-[#398BFF] to-[#25D9C2] text-white flex items-center justify-center shadow-[0_4px_12px_-2px_rgba(57,139,255,0.5)]">
              <Activity className="w-4 h-4" aria-hidden="true" />
            </span>
          </div>
          <p className="font-mono tabular-nums text-3xl font-bold text-slate-900 dark:text-white">
            {stats.total}
          </p>
          <p className="text-xs text-slate-500 dark:text-[#8DA2C6] tabular-nums">
            {stats.total > 0 ? `Avg risk score ${stats.avgScore}/100` : 'No scans recorded yet'}
          </p>
        </div>

        <div className="group rounded-2xl p-5 space-y-3 bg-gradient-to-br from-[#FF5D6C]/12 via-white to-white dark:from-[#3B1830] dark:via-[#1D152E] dark:to-[#0E1326] border border-[#FF5D6C]/28 hover:border-[#F36BCB]/55 shadow-[0_10px_28px_-14px_rgba(243,107,203,0.4)] transition-all duration-200 hover:-translate-y-0.5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-medium text-slate-600 dark:text-[#F4B6C7]">Critical Threats</p>
            <span className="w-8 h-8 rounded-xl bg-gradient-to-br from-[#FF5D6C] to-[#F36BCB] text-white flex items-center justify-center shadow-[0_4px_12px_-2px_rgba(255,93,108,0.5)]">
              <ShieldAlert className="w-4 h-4" aria-hidden="true" />
            </span>
          </div>
          <p className="font-mono tabular-nums text-3xl font-bold text-rose-600 dark:text-[#FF8DA0]">
            {stats.critical}
          </p>
          <p className="text-xs text-slate-500 dark:text-[#B89BB0] tabular-nums">
            {stats.high} high risk · {stats.totalFlags} total flags
          </p>
        </div>

        <div className="group rounded-2xl p-5 space-y-3 bg-gradient-to-br from-[#9B6BFF]/12 via-white to-white dark:from-[#261B4A] dark:via-[#161938] dark:to-[#0C1428] border border-[#9B6BFF]/28 hover:border-[#9B6BFF]/60 shadow-[0_10px_28px_-14px_rgba(155,107,255,0.45)] transition-all duration-200 hover:-translate-y-0.5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-medium text-slate-600 dark:text-[#C8B8F0]">Moderate Threats</p>
            <span className="w-8 h-8 rounded-xl bg-gradient-to-br from-[#9B6BFF] to-[#F5B749] text-white flex items-center justify-center shadow-[0_4px_12px_-2px_rgba(155,107,255,0.5)]">
              <AlertTriangle className="w-4 h-4" aria-hidden="true" />
            </span>
          </div>
          <p className="font-mono tabular-nums text-3xl font-bold text-purple-600 dark:text-[#C6A8FF]">
            {stats.moderate}
          </p>
          <p className="text-xs text-slate-500 dark:text-[#A09AB8]">
            Verify independently before acting
          </p>
        </div>

        <div className="group rounded-2xl p-5 space-y-3 bg-gradient-to-br from-[#25D9C2]/12 via-white to-white dark:from-[#0E2F3A] dark:via-[#0D1E34] dark:to-[#0B1426] border border-[#25D9C2]/28 hover:border-[#25D9C2]/60 shadow-[0_10px_28px_-14px_rgba(37,217,194,0.4)] transition-all duration-200 hover:-translate-y-0.5">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-medium text-slate-600 dark:text-[#9CEBE0]">Safe Scans</p>
            <span className="w-8 h-8 rounded-xl bg-gradient-to-br from-[#25D9C2] to-[#398BFF] text-white flex items-center justify-center shadow-[0_4px_12px_-2px_rgba(37,217,194,0.45)]">
              <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
            </span>
          </div>
          <p className="font-mono tabular-nums text-3xl font-bold text-teal-600 dark:text-[#25D9C2]">
            {stats.safe}
          </p>
          <p className="text-xs text-slate-500 dark:text-[#86B8BC]">
            Low risk score (0–25)
          </p>
        </div>
      </section>

      {/* Risk Analytics Row: Gradient Donut Chart + Category Bars */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <section className="lg:col-span-5 rounded-2xl cyber-card p-5 sm:p-6 flex flex-col justify-between gap-5">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Risk Distribution
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6] mt-0.5">
              Breakdown of all {stats.total} recorded scan{stats.total === 1 ? '' : 's'} by severity.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row items-center gap-6 my-auto">
            <div className="relative w-40 h-40 shrink-0">
              <svg viewBox="0 0 128 128" className="w-full h-full -rotate-90 drop-shadow-[0_0_16px_rgba(57,139,255,0.2)]" aria-label="Risk severity distribution chart">
                <defs>
                  <linearGradient id="donut-critical" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#FF5D6C" />
                    <stop offset="100%" stopColor="#F36BCB" />
                  </linearGradient>
                  <linearGradient id="donut-high" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#FF7A3D" />
                    <stop offset="100%" stopColor="#F5B749" />
                  </linearGradient>
                  <linearGradient id="donut-moderate" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#9B6BFF" />
                    <stop offset="100%" stopColor="#F5B749" />
                  </linearGradient>
                  <linearGradient id="donut-safe" x1="0%" y1="0%" x2="100%" y2="100%">
                    <stop offset="0%" stopColor="#25D9C2" />
                    <stop offset="100%" stopColor="#398BFF" />
                  </linearGradient>
                </defs>
                <circle
                  cx="64"
                  cy="64"
                  r={riskChartSegments.radius}
                  fill="none"
                  className="stroke-slate-200 dark:stroke-white/[0.08]"
                  strokeWidth="12"
                />
                {stats.total > 0 &&
                  riskChartSegments.arcs.map((arc) =>
                    arc.length > 0 ? (
                      <circle
                        key={arc.key}
                        cx="64"
                        cy="64"
                        r={arc.radius}
                        fill="none"
                        stroke={arc.gradientId}
                        strokeWidth="12"
                        strokeDasharray={`${arc.length} ${arc.circumference}`}
                        strokeDashoffset={-arc.offset}
                        className="transition-all duration-500"
                      />
                    ) : null
                  )}
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="font-mono tabular-nums text-2xl font-bold text-slate-900 dark:text-white">
                  {stats.total}
                </span>
                <span className="text-[11px] text-slate-500 dark:text-[#8DA2C6]">
                  Total scans
                </span>
              </div>
            </div>

            <div className="flex-1 w-full space-y-3">
              {riskChartSegments.items.map((item) => {
                const pct = stats.total > 0 ? Math.round((item.count / stats.total) * 100) : 0;
                return (
                  <div key={item.key} className="space-y-1">
                    <div className="flex items-center justify-between gap-3 text-xs">
                      <span className="inline-flex items-center gap-2 text-slate-700 dark:text-[#D5E2F7] font-medium">
                        <span className={`w-2.5 h-2.5 rounded-full ${item.dotColor}`} aria-hidden="true" />
                        <span>{item.label}</span>
                      </span>
                      <span className="font-mono tabular-nums flex items-center gap-2">
                        <span className={`font-semibold ${item.textClass}`}>{item.count}</span>
                        <span className="text-slate-400 dark:text-[#7F94B8] w-9 text-right">
                          {pct}%
                        </span>
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        <section className="lg:col-span-7 rounded-2xl cyber-card p-5 sm:p-6 flex flex-col justify-between gap-5">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Detected Tactic Categories
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6] mt-0.5">
              Frequency of red flags triggered across your logged call and message analyses.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-4 flex-1 content-center">
            {categoryBreakdown.entries.map((entry) => {
              const widthPct =
                entry.count > 0 ? Math.max(8, (entry.count / categoryBreakdown.max) * 100) : 0;
              const palette = CATEGORY_GRADIENTS[entry.id];
              return (
                <div key={entry.id} className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="text-slate-700 dark:text-[#D5E2F7] font-medium truncate">
                      {entry.label}
                    </span>
                    <span className={`font-mono tabular-nums font-semibold shrink-0 ${entry.count > 0 ? palette.text : 'text-slate-400 dark:text-[#6E82A6]'}`}>
                      {entry.count}
                    </span>
                  </div>
                  <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-white/[0.07] overflow-hidden">
                    <div
                      className={`h-full rounded-full bg-gradient-to-r ${palette.bar} transition-all duration-500`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      {/* Recent Scan Activity */}
      <section className="rounded-2xl cyber-card overflow-hidden">
        <div className="flex items-center justify-between gap-4 px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-white/[0.07]">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Recent Scan Activity
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6] mt-0.5">
              Select any scan to inspect matched warning phrases and recommended actions.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('log')}
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#398BFF] dark:text-[#25D9C2] hover:underline whitespace-nowrap shrink-0"
          >
            <span>View all</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>

        {assessments.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <p className="text-sm text-slate-600 dark:text-[#B4C4DF]">
              No scan activity recorded yet.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('analyzer')}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] text-white text-sm font-semibold shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] transition-all"
            >
              <ScanSearch className="w-4 h-4" aria-hidden="true" />
              <span>Run Your First Scan</span>
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-white/[0.07] text-xs font-medium text-slate-500 dark:text-[#8DA2C6] bg-slate-50/70 dark:bg-white/[0.02]">
                  <th className="px-5 sm:px-6 py-3">Caller / Message</th>
                  <th className="px-4 py-3">Risk Level</th>
                  <th className="px-4 py-3 hidden sm:table-cell">Number</th>
                  <th className="px-4 py-3 text-right hidden md:table-cell">Flags</th>
                  <th className="px-5 sm:px-6 py-3 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] text-sm">
                {assessments.slice(0, 6).map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => onInspectAssessment(item)}
                    className="cursor-pointer hover:bg-slate-50 dark:hover:bg-[#398BFF]/[0.07] transition-colors"
                  >
                    <td className="px-5 sm:px-6 py-3.5 max-w-[300px]">
                      <p className="font-medium text-slate-900 dark:text-white truncate">
                        {item.callerClaim}
                      </p>
                      <p className="text-xs text-slate-500 dark:text-[#8DA2C6] truncate mt-0.5">
                        {item.transcript || item.phoneNumber}
                      </p>
                    </td>
                    <td className="px-4 py-3.5">
                      <RiskBadge level={item.level} score={item.score} />
                    </td>
                    <td className="px-4 py-3.5 font-mono tabular-nums text-xs text-slate-600 dark:text-[#B4C4DF] hidden sm:table-cell whitespace-nowrap">
                      {item.phoneNumber}
                    </td>
                    <td className="px-4 py-3.5 font-mono tabular-nums text-xs text-slate-600 dark:text-[#B4C4DF] text-right hidden md:table-cell">
                      {item.matchedSignals.length + item.numberFlags.length}
                    </td>
                    <td className="px-5 sm:px-6 py-3.5 text-xs text-slate-500 dark:text-[#8DA2C6] text-right whitespace-nowrap">
                      {formatRelativeTime(item.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Legal Reality Check */}
      <section className="rounded-2xl cyber-card p-5 sm:p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-white/[0.07]">
          <div className="flex items-center gap-3">
            <span className="w-9 h-9 rounded-xl bg-gradient-to-br from-[#25D9C2] to-[#398BFF] text-white flex items-center justify-center shrink-0 shadow-[0_4px_14px_-4px_rgba(37,217,194,0.5)]">
              <ShieldCheck className="w-5 h-5" aria-hidden="true" />
            </span>
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Legal Reality Check
              </h3>
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                Four claims used in digital arrest scams — and the real rule.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('library')}
            className="text-xs font-semibold text-[#398BFF] dark:text-[#25D9C2] hover:underline self-start sm:self-center whitespace-nowrap"
          >
            Browse Tactic Library
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 pt-5">
          {REALITY_CHECK_ITEMS.map((item, idx) => {
            const accents = [
              'text-[#398BFF] border-[#398BFF]/20 dark:bg-[#398BFF]/[0.05]',
              'text-[#9B6BFF] border-[#9B6BFF]/20 dark:bg-[#9B6BFF]/[0.05]',
              'text-[#25D9C2] border-[#25D9C2]/20 dark:bg-[#25D9C2]/[0.05]',
              'text-[#F36BCB] border-[#F36BCB]/20 dark:bg-[#F36BCB]/[0.05]',
            ];
            const accent = accents[idx % accents.length];
            return (
              <div
                key={idx}
                className={`rounded-xl border p-4 space-y-1.5 bg-slate-50/70 ${accent}`}
              >
                <p className="text-xs font-semibold font-mono tabular-nums">
                  0{idx + 1}. Scammer claim
                </p>
                <p className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                  {item.claim}
                </p>
                <p className="text-xs text-slate-600 dark:text-[#B4C4DF] leading-relaxed">
                  {item.reality}
                </p>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
