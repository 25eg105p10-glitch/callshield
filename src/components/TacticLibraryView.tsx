import { useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  BadgeAlert,
  Check,
  CheckSquare,
  Copy,
  FileText,
  KeyRound,
  Landmark,
  MonitorSmartphone,
  PackageX,
  ScanSearch,
  Search,
  ShieldAlert,
  Square,
  TrendingUp,
  X,
} from 'lucide-react';
import { TACTIC_LIBRARY } from '../data/knowledgeBase';
import { ScamCategoryGroup, TacticEntry, ViewId } from '../types/scam';
import { RiskBadge } from './RiskBadge';

type CategoryFilter = 'All' | ScamCategoryGroup;
type DetailSection =
  | 'all'
  | 'how-it-works'
  | 'warning-signs'
  | 'examples'
  | 'protection'
  | 'actions';

const CATEGORY_TABS: CategoryFilter[] = [
  'All',
  'Digital Arrest',
  'Impersonation',
  'Banking & KYC',
  'Courier & Delivery',
  'Investment',
  'Remote Access',
];

const DETAIL_TABS: Array<{ id: DetailSection; label: string }> = [
  { id: 'all', label: 'All details' },
  { id: 'how-it-works', label: 'How it works' },
  { id: 'warning-signs', label: 'Warning signs' },
  { id: 'examples', label: 'Examples' },
  { id: 'protection', label: 'Protect yourself' },
  { id: 'actions', label: 'If targeted' },
];

interface TacticVisualStyle {
  Icon: typeof ShieldAlert;
  iconBg: string;
  cardBg: string;
  border: string;
  accentText: string;
  hoverTitle: string;
  shadow: string;
}

const TACTIC_STYLES: Record<string, TacticVisualStyle> = {
  'digital-arrest-scams': {
    Icon: ShieldAlert,
    iconBg: 'from-[#FF5D6C] to-[#F36BCB]',
    cardBg: 'from-[#FF5D6C]/[0.09] via-white to-white dark:from-[#3A172F]/90 dark:via-[#171734]/95 dark:to-[#0C1428]',
    border: 'border-[#FF5D6C]/25 hover:border-[#F36BCB]/55',
    accentText: 'text-rose-600 dark:text-[#FF8DA0]',
    hoverTitle: 'group-hover:text-rose-600 dark:group-hover:text-[#FF9EB2]',
    shadow: 'hover:shadow-[0_14px_34px_-16px_rgba(255,93,108,0.45)]',
  },
  'fake-police-government-impersonation': {
    Icon: BadgeAlert,
    iconBg: 'from-[#398BFF] to-[#9B6BFF]',
    cardBg: 'from-[#398BFF]/[0.09] via-white to-white dark:from-[#162952]/90 dark:via-[#131A38]/95 dark:to-[#0C1428]',
    border: 'border-[#398BFF]/25 hover:border-[#398BFF]/60',
    accentText: 'text-blue-600 dark:text-[#7BB5FF]',
    hoverTitle: 'group-hover:text-blue-600 dark:group-hover:text-[#7BB5FF]',
    shadow: 'hover:shadow-[0_14px_34px_-16px_rgba(57,139,255,0.45)]',
  },
  'bank-kyc-phishing': {
    Icon: Landmark,
    iconBg: 'from-[#9B6BFF] to-[#398BFF]',
    cardBg: 'from-[#9B6BFF]/[0.09] via-white to-white dark:from-[#261A4A]/90 dark:via-[#141936]/95 dark:to-[#0C1428]',
    border: 'border-[#9B6BFF]/25 hover:border-[#9B6BFF]/60',
    accentText: 'text-purple-600 dark:text-[#C6A8FF]',
    hoverTitle: 'group-hover:text-purple-600 dark:group-hover:text-[#C6A8FF]',
    shadow: 'hover:shadow-[0_14px_34px_-16px_rgba(155,107,255,0.45)]',
  },
  'otp-banking-fraud': {
    Icon: KeyRound,
    iconBg: 'from-[#F5B749] to-[#FF7A3D]',
    cardBg: 'from-[#F5B749]/[0.10] via-white to-white dark:from-[#362516]/85 dark:via-[#181B34]/95 dark:to-[#0C1428]',
    border: 'border-[#F5B749]/30 hover:border-[#FF7A3D]/60',
    accentText: 'text-amber-700 dark:text-[#F8CE73]',
    hoverTitle: 'group-hover:text-amber-700 dark:group-hover:text-[#F8CE73]',
    shadow: 'hover:shadow-[0_14px_34px_-16px_rgba(245,183,73,0.4)]',
  },
  'fake-courier-delivery-scams': {
    Icon: PackageX,
    iconBg: 'from-[#25D9C2] to-[#398BFF]',
    cardBg: 'from-[#25D9C2]/[0.09] via-white to-white dark:from-[#102E3B]/90 dark:via-[#101C36]/95 dark:to-[#0C1428]',
    border: 'border-[#25D9C2]/25 hover:border-[#25D9C2]/60',
    accentText: 'text-teal-700 dark:text-[#4AE8D3]',
    hoverTitle: 'group-hover:text-teal-700 dark:group-hover:text-[#4AE8D3]',
    shadow: 'hover:shadow-[0_14px_34px_-16px_rgba(37,217,194,0.4)]',
  },
  'investment-scams': {
    Icon: TrendingUp,
    iconBg: 'from-[#F36BCB] to-[#9B6BFF]',
    cardBg: 'from-[#F36BCB]/[0.09] via-white to-white dark:from-[#33183E]/90 dark:via-[#181736]/95 dark:to-[#0C1428]',
    border: 'border-[#F36BCB]/25 hover:border-[#F36BCB]/60',
    accentText: 'text-pink-700 dark:text-[#F99ADE]',
    hoverTitle: 'group-hover:text-pink-700 dark:group-hover:text-[#F99ADE]',
    shadow: 'hover:shadow-[0_14px_34px_-16px_rgba(243,107,203,0.42)]',
  },
  'screen-sharing-remote-access-scams': {
    Icon: MonitorSmartphone,
    iconBg: 'from-[#FF7A3D] to-[#FF5D6C]',
    cardBg: 'from-[#FF7A3D]/[0.09] via-white to-white dark:from-[#381C24]/90 dark:via-[#191632]/95 dark:to-[#0C1428]',
    border: 'border-[#FF7A3D]/28 hover:border-[#FF7A3D]/60',
    accentText: 'text-orange-700 dark:text-[#FFB07D]',
    hoverTitle: 'group-hover:text-orange-700 dark:group-hover:text-[#FFB07D]',
    shadow: 'hover:shadow-[0_14px_34px_-16px_rgba(255,122,61,0.4)]',
  },
};

const DEFAULT_STYLE: TacticVisualStyle = TACTIC_STYLES['fake-police-government-impersonation'];

function getTacticStyle(id: string): TacticVisualStyle {
  return TACTIC_STYLES[id] ?? DEFAULT_STYLE;
}

interface TacticLibraryViewProps {
  onTestInAnalyzer?: (text: string) => void;
  onNavigate?: (view: ViewId) => void;
  onNotify?: (message: string) => void;
}

function matchesSearch(tactic: TacticEntry, query: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  const haystack = [
    tactic.title,
    tactic.shortTitle,
    tactic.category,
    tactic.stage,
    tactic.impersonatedBody,
    tactic.summary,
    tactic.psychologicalHook,
    tactic.legalReality,
    tactic.counterMove,
    ...tactic.howItWorks,
    ...tactic.warningSigns,
    ...tactic.protectionTips,
    ...tactic.ifTargetedActions,
    ...tactic.exampleMessages.flatMap((m) => [m.channel, m.label, m.senderExample, m.message]),
  ]
    .join(' ')
    .toLowerCase();

  return haystack.includes(q);
}

export function TacticLibraryView({
  onTestInAnalyzer,
  onNavigate,
  onNotify,
}: TacticLibraryViewProps) {
  const [category, setCategory] = useState<CategoryFilter>('All');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detailSection, setDetailSection] = useState<DetailSection>('all');
  const [checkedSigns, setCheckedSigns] = useState<Record<string, number[]>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const visibleTactics = useMemo(() => {
    const trimmed = search.trim();
    return TACTIC_LIBRARY.filter((tactic) => {
      if (category !== 'All' && tactic.category !== category) return false;
      return matchesSearch(tactic, trimmed);
    });
  }, [category, search]);

  const totalExampleCount = useMemo(
    () => TACTIC_LIBRARY.reduce((sum, item) => sum + item.exampleMessages.length, 0),
    []
  );

  const selectedIndex = useMemo(
    () => (selectedId ? TACTIC_LIBRARY.findIndex((t) => t.id === selectedId) : -1),
    [selectedId]
  );

  const selectedTactic = selectedIndex >= 0 ? TACTIC_LIBRARY[selectedIndex] : null;
  const previousTactic = selectedIndex > 0 ? TACTIC_LIBRARY[selectedIndex - 1] : null;
  const nextTactic =
    selectedIndex >= 0 && selectedIndex < TACTIC_LIBRARY.length - 1
      ? TACTIC_LIBRARY[selectedIndex + 1]
      : null;

  const hasActiveFilters = category !== 'All' || search.trim().length > 0;

  const openCategory = (id: string) => {
    setSelectedId(id);
    setDetailSection('all');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const resetFilters = () => {
    setCategory('All');
    setSearch('');
  };

  const toggleWarningSign = (tacticId: string, index: number) => {
    setCheckedSigns((prev) => {
      const current = prev[tacticId] ?? [];
      const next = current.includes(index)
        ? current.filter((i) => i !== index)
        : [...current, index];
      return { ...prev, [tacticId]: next };
    });
  };

  const clearCheckedSigns = (tacticId: string) => {
    setCheckedSigns((prev) => ({ ...prev, [tacticId]: [] }));
  };

  const handleCopyMessage = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      onNotify?.('Example message copied.');
      setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
      }, 1600);
    } catch {
      onNotify?.('Unable to copy automatically. Select the text and copy manually.');
    }
  };

  // ===========================================================================
  // Detail View for Selected Scam Category
  // ===========================================================================
  if (selectedTactic) {
    const style = getTacticStyle(selectedTactic.id);
    const DetailIcon = style.Icon;
    const selectedChecks = checkedSigns[selectedTactic.id] ?? [];
    const showSection = (section: Exclude<DetailSection, 'all'>) =>
      detailSection === 'all' || detailSection === section;

    return (
      <div className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setSelectedId(null)}
            className="inline-flex items-center gap-2 text-sm font-medium text-slate-600 dark:text-[#B4C4DF] hover:text-slate-900 dark:hover:text-white transition-colors w-fit focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] rounded-lg py-1"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Back to all categories</span>
          </button>

          <p className="text-xs text-slate-500 dark:text-[#8DA2C6] tabular-nums">
            Guide {selectedTactic.number} of 0{TACTIC_LIBRARY.length}
          </p>
        </div>

        {/* Colorful Category Header */}
        <section
          className={`rounded-2xl bg-gradient-to-br border p-6 sm:p-8 space-y-5 shadow-[0_14px_34px_-18px_rgba(0,0,0,0.65)] ${style.cardBg} ${style.border.split(' ')[0]}`}
        >
          <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
            <div className="flex items-start gap-4 max-w-3xl">
              <span
                className={`w-12 h-12 rounded-2xl bg-gradient-to-br ${style.iconBg} text-white flex items-center justify-center shrink-0 shadow-md`}
              >
                <DetailIcon className="w-6 h-6" aria-hidden="true" />
              </span>
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-[#98A8C8]">
                  <span className={`font-mono font-semibold tabular-nums ${style.accentText}`}>
                    {selectedTactic.number}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedTactic.category}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedTactic.stage}</span>
                </div>
                <h2 className="font-display text-2xl sm:text-3xl font-bold text-slate-900 dark:text-white text-balance">
                  {selectedTactic.title}
                </h2>
                <p className="text-sm sm:text-base text-slate-600 dark:text-[#C4D3ED] leading-relaxed">
                  {selectedTactic.summary}
                </p>
              </div>
            </div>

            <div className="shrink-0 pt-0.5">
              <RiskBadge level={selectedTactic.riskLevel} size="md" />
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-white/[0.08] flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-600 dark:text-[#98A8C8]">
            <p>
              <span className="font-semibold text-slate-900 dark:text-white">
                Commonly impersonated:{' '}
              </span>
              {selectedTactic.impersonatedBody}
            </p>
            <p className="shrink-0 tabular-nums">
              {selectedTactic.warningSigns.length} warning signs ·{' '}
              {selectedTactic.exampleMessages.length} sample scripts
            </p>
          </div>
        </section>

        {/* Section Tabs */}
        <div
          className="flex items-center gap-1 p-1 rounded-xl bg-slate-200/70 dark:bg-[#101A30] border border-transparent dark:border-[#398BFF]/15 overflow-x-auto w-fit max-w-full"
          role="tablist"
          aria-label="Guide sections"
        >
          {DETAIL_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={detailSection === tab.id}
              onClick={() => setDetailSection(tab.id)}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] ${
                detailSection === tab.id
                  ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
                  : 'text-slate-600 dark:text-[#98A8C8] hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {/* 1. How the Scam Works */}
        {showSection('how-it-works') && (
          <section className="rounded-2xl cyber-card p-6 space-y-5">
            <div className="space-y-1">
              <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                How this scam works
              </h3>
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                The step-by-step sequence attackers typically use to pressure victims.
              </p>
            </div>

            <ol className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {selectedTactic.howItWorks.map((step, idx) => (
                <li key={idx} className="py-3.5 first:pt-0 last:pb-0 flex items-start gap-4">
                  <span className="font-mono text-xs font-bold tabular-nums text-[#398BFF] dark:text-[#25D9C2] pt-0.5 shrink-0">
                    0{idx + 1}
                  </span>
                  <p className="text-sm text-slate-700 dark:text-[#D5E2F7] leading-relaxed">
                    {step}
                  </p>
                </li>
              ))}
            </ol>

            <div className="pt-4 border-t border-slate-200 dark:border-white/[0.08] grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="rounded-xl p-4 bg-[#9B6BFF]/[0.08] border border-[#9B6BFF]/20 space-y-1.5">
                <p className="text-xs font-semibold text-purple-700 dark:text-[#C6A8FF]">
                  Psychological pressure used
                </p>
                <p className="text-sm text-slate-700 dark:text-[#C4D3ED] leading-relaxed">
                  {selectedTactic.psychologicalHook}
                </p>
              </div>
              <div className="rounded-xl p-4 bg-[#25D9C2]/[0.08] border border-[#25D9C2]/25 space-y-1.5">
                <p className="text-xs font-semibold text-teal-700 dark:text-[#4AE8D3]">
                  Reality check
                </p>
                <p className="text-sm text-slate-700 dark:text-[#C4D3ED] leading-relaxed">
                  {selectedTactic.legalReality}
                </p>
              </div>
            </div>
          </section>
        )}

        {/* 2. Common Warning Signs (Interactive Self-Check) */}
        {showSection('warning-signs') && (
          <section className="rounded-2xl cyber-card p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="space-y-1">
                <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                  Common warning signs
                </h3>
                <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                  Select any signs that match a call or message you received.
                </p>
              </div>

              <div className="flex items-center gap-3 text-xs">
                <span className="font-mono tabular-nums text-slate-600 dark:text-[#D5E2F7]">
                  {selectedChecks.length} of {selectedTactic.warningSigns.length} checked
                </span>
                {selectedChecks.length > 0 && (
                  <button
                    type="button"
                    onClick={() => clearCheckedSigns(selectedTactic.id)}
                    className="text-[#398BFF] dark:text-[#25D9C2] hover:underline font-medium"
                  >
                    Reset
                  </button>
                )}
              </div>
            </div>

            <ul className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {selectedTactic.warningSigns.map((sign, idx) => {
                const isChecked = selectedChecks.includes(idx);
                return (
                  <li key={idx}>
                    <button
                      type="button"
                      onClick={() => toggleWarningSign(selectedTactic.id, idx)}
                      aria-pressed={isChecked}
                      className="w-full py-3 flex items-start gap-3 text-left transition-colors hover:bg-slate-50 dark:hover:bg-white/[0.04] rounded-lg px-2 -mx-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF]"
                    >
                      <span
                        className={`pt-0.5 shrink-0 ${
                          isChecked
                            ? 'text-[#FF5D6C]'
                            : 'text-slate-400 dark:text-[#6E82A6]'
                        }`}
                      >
                        {isChecked ? (
                          <CheckSquare className="w-4 h-4" />
                        ) : (
                          <Square className="w-4 h-4" />
                        )}
                      </span>
                      <span
                        className={`text-sm leading-relaxed ${
                          isChecked
                            ? 'text-slate-900 dark:text-white font-medium'
                            : 'text-slate-700 dark:text-[#D5E2F7]'
                        }`}
                      >
                        {sign}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>

            {selectedChecks.length > 0 && (
              <div className="pt-4 border-t border-slate-200 dark:border-white/[0.08] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <p className="text-sm text-slate-700 dark:text-white">
                  {selectedChecks.length >= 2
                    ? `You matched ${selectedChecks.length} warning signs. Treat this interaction as high risk and stop responding immediately.`
                    : `You matched 1 warning sign. Verify independently before sharing any information or money.`}
                </p>
                {onNavigate && (
                  <button
                    type="button"
                    onClick={() => onNavigate(selectedChecks.length >= 2 ? 'emergency' : 'analyzer')}
                    className={`inline-flex items-center justify-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition-all whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] ${
                      selectedChecks.length >= 2
                        ? 'bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] text-white'
                        : 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white'
                    }`}
                  >
                    {selectedChecks.length >= 2 ? (
                      <>
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>Open Emergency Response</span>
                      </>
                    ) : (
                      <>
                        <ScanSearch className="w-3.5 h-3.5" />
                        <span>Check in Analyzer</span>
                      </>
                    )}
                  </button>
                )}
              </div>
            )}
          </section>
        )}

        {/* 3. Example Suspicious Messages */}
        {showSection('examples') && (
          <section className="rounded-2xl cyber-card p-6 space-y-5">
            <div className="space-y-1">
              <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Example suspicious messages
              </h3>
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                Illustrative scripts modeled on real scam reports. Copy any sample or test it directly in CallShield Analyzer.
              </p>
            </div>

            <div className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {selectedTactic.exampleMessages.map((example, idx) => {
                const key = `${selectedTactic.id}-${idx}`;
                const isCopied = copiedKey === key;
                return (
                  <div key={key} className="py-5 first:pt-0 last:pb-0 space-y-3">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="space-y-0.5">
                        <p className="text-sm font-semibold text-slate-900 dark:text-white">
                          {example.label}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                          <span>{example.channel}</span>
                          <span aria-hidden="true"> · </span>
                          <span className="font-mono">{example.senderExample}</span>
                        </p>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleCopyMessage(key, example.message)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium text-slate-700 dark:text-[#D5E2F7] border border-slate-200 dark:border-[#398BFF]/25 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF]"
                        >
                          {isCopied ? (
                            <Check className="w-3.5 h-3.5 text-[#25D9C2]" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                          <span>{isCopied ? 'Copied' : 'Copy'}</span>
                        </button>

                        {onTestInAnalyzer && (
                          <button
                            type="button"
                            onClick={() => onTestInAnalyzer(example.message)}
                            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] text-white shadow-xs transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF]"
                          >
                            <ScanSearch className="w-3.5 h-3.5" />
                            <span>Test in Analyzer</span>
                          </button>
                        )}
                      </div>
                    </div>

                    <blockquote className="p-4 rounded-xl bg-slate-50 dark:bg-[#080D1B]/85 border border-slate-200 dark:border-[#398BFF]/20 text-sm text-slate-800 dark:text-[#D5E2F7] leading-relaxed italic">
                      &ldquo;{example.message}&rdquo;
                    </blockquote>
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* 4. How to Protect Yourself */}
        {showSection('protection') && (
          <section className="rounded-2xl cyber-card p-6 space-y-4">
            <div className="space-y-1">
              <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                How to protect yourself
              </h3>
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                Practical habits that neutralize this tactic before money or data is exposed.
              </p>
            </div>

            <ul className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {selectedTactic.protectionTips.map((tip, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-3 text-sm text-slate-700 dark:text-[#D5E2F7] leading-relaxed rounded-xl p-3.5 bg-[#25D9C2]/[0.06] border border-[#25D9C2]/18"
                >
                  <Check className="w-4 h-4 text-[#25D9C2] shrink-0 mt-0.5" />
                  <span>{tip}</span>
                </li>
              ))}
            </ul>
          </section>
        )}

        {/* 5. What Actions to Take If Targeted */}
        {showSection('actions') && (
          <section className="rounded-2xl cyber-card p-6 space-y-5">
            <div className="space-y-1">
              <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                What to do if targeted
              </h3>
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                Follow these steps in order to contain risk and preserve evidence.
              </p>
            </div>

            <ol className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {selectedTactic.ifTargetedActions.map((action, idx) => (
                <li key={idx} className="py-3.5 first:pt-0 last:pb-0 flex items-start gap-4">
                  <span className="font-mono text-xs font-bold tabular-nums text-[#F5B749] pt-0.5 shrink-0">
                    0{idx + 1}
                  </span>
                  <p className="text-sm text-slate-700 dark:text-[#D5E2F7] leading-relaxed">
                    {action}
                  </p>
                </li>
              ))}
            </ol>

            {onNavigate && (
              <div className="pt-4 border-t border-slate-200 dark:border-white/[0.08] flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => onNavigate('emergency')}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] hover:from-[#FF5F6E] hover:to-[#FF8B54] text-white transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FF5D6C]"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Open Emergency Response</span>
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('log')}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-semibold border border-slate-200 dark:border-[#398BFF]/25 text-slate-800 dark:text-[#D5E2F7] hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF]"
                >
                  <FileText className="w-3.5 h-3.5 text-[#F36BCB]" />
                  <span>Log in Incident Log</span>
                </button>
              </div>
            )}
          </section>
        )}

        {/* Previous / Next Category Navigation */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
          {previousTactic ? (
            <button
              type="button"
              onClick={() => openCategory(previousTactic.id)}
              className="inline-flex items-center gap-2 text-left text-sm text-slate-600 dark:text-[#B4C4DF] hover:text-slate-900 dark:hover:text-white transition-colors py-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] rounded-lg"
            >
              <ArrowLeft className="w-4 h-4 shrink-0" />
              <span className="truncate">
                Previous: <strong className="font-medium">{previousTactic.shortTitle}</strong>
              </span>
            </button>
          ) : (
            <span />
          )}

          {nextTactic && (
            <button
              type="button"
              onClick={() => openCategory(nextTactic.id)}
              className="inline-flex items-center gap-2 text-right sm:ml-auto text-sm text-slate-600 dark:text-[#B4C4DF] hover:text-slate-900 dark:hover:text-white transition-colors py-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] rounded-lg"
            >
              <span className="truncate">
                Next: <strong className="font-medium">{nextTactic.shortTitle}</strong>
              </span>
              <ArrowRight className="w-4 h-4 shrink-0" />
            </button>
          )}
        </div>
      </div>
    );
  }

  // ===========================================================================
  // Master Library Browse, Search & Colorful Category Grid
  // ===========================================================================
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div className="space-y-1">
          <h2 className="font-display text-xl sm:text-2xl font-bold text-slate-900 dark:text-white">
            Threat Tactic Library
          </h2>
          <p className="text-sm text-slate-600 dark:text-[#98A8C8] max-w-2xl">
            Explore interactive guides covering digital arrest, impersonation, banking, courier, investment, and remote access scams. Open any card for scripts, warning signs, and defense steps.
          </p>
        </div>

        <p className="text-xs text-slate-500 dark:text-[#8DA2C6] shrink-0 tabular-nums">
          {TACTIC_LIBRARY.length} categories · {totalExampleCount} sample messages
        </p>
      </div>

      {/* Search & Category Filters */}
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="relative w-full sm:max-w-md">
            <Search
              className="w-4 h-4 text-slate-400 dark:text-[#7F94B8] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search scams, agencies, warning signs, or scripts..."
              aria-label="Search threat tactic library"
              className="w-full h-11 pl-10 pr-9 rounded-xl bg-white dark:bg-[#101A30] border border-slate-200 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#6E82A6] focus:outline-none focus:ring-2 focus:ring-[#398BFF] focus:border-[#398BFF] transition-all"
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label="Clear search"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-white"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-[#8DA2C6] tabular-nums">
            <span>
              Showing {visibleTactics.length} of {TACTIC_LIBRARY.length}
            </span>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="text-[#398BFF] dark:text-[#25D9C2] hover:underline font-medium"
              >
                Reset filters
              </button>
            )}
          </div>
        </div>

        <div
          className="flex items-center gap-1 p-1 rounded-xl bg-slate-200/70 dark:bg-[#101A30] border border-transparent dark:border-[#398BFF]/15 overflow-x-auto w-fit max-w-full"
          role="tablist"
          aria-label="Filter by scam category"
        >
          {CATEGORY_TABS.map((tab) => (
            <button
              key={tab}
              type="button"
              role="tab"
              aria-selected={category === tab}
              onClick={() => setCategory(tab)}
              className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] ${
                category === tab
                  ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
                  : 'text-slate-600 dark:text-[#98A8C8] hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {tab}
            </button>
          ))}
        </div>
      </div>

      {/* Colorful Category Cards Grid */}
      {visibleTactics.length === 0 ? (
        <div className="rounded-2xl cyber-card p-10 text-center space-y-3">
          <p className="text-base font-semibold text-slate-900 dark:text-white">
            No matching scam categories found
          </p>
          <p className="text-sm text-slate-600 dark:text-[#8DA2C6] max-w-md mx-auto">
            Try searching a broader term like &ldquo;OTP&rdquo;, &ldquo;police&rdquo;, &ldquo;parcel&rdquo;, &ldquo;KYC&rdquo;, or &ldquo;AnyDesk&rdquo;.
          </p>
          <button
            type="button"
            onClick={resetFilters}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-xs font-semibold bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] text-white shadow-sm transition-all"
          >
            Clear search &amp; filters
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {visibleTactics.map((tactic) => {
            const style = getTacticStyle(tactic.id);
            const Icon = style.Icon;
            const checkedCount = (checkedSigns[tactic.id] ?? []).length;
            return (
              <button
                key={tactic.id}
                type="button"
                onClick={() => openCategory(tactic.id)}
                className={`group text-left rounded-2xl bg-gradient-to-br border p-5 sm:p-6 flex flex-col justify-between gap-5 transition-all duration-200 hover:-translate-y-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF] ${style.cardBg} ${style.border} ${style.shadow}`}
              >
                <div className="space-y-4">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-center gap-3 min-w-0">
                      <span
                        className={`w-10 h-10 rounded-xl bg-gradient-to-br ${style.iconBg} text-white flex items-center justify-center shrink-0 shadow-sm transition-transform duration-200 group-hover:scale-105`}
                      >
                        <Icon className="w-5 h-5" aria-hidden="true" />
                      </span>
                      <p className="text-xs text-slate-500 dark:text-[#98A8C8] truncate">
                        <span className={`font-mono font-semibold tabular-nums ${style.accentText}`}>
                          {tactic.number}
                        </span>
                        <span aria-hidden="true"> · </span>
                        <span>{tactic.category}</span>
                      </p>
                    </div>
                    <RiskBadge level={tactic.riskLevel} />
                  </div>

                  <div className="space-y-1.5">
                    <h3
                      className={`font-display text-lg font-semibold text-slate-900 dark:text-white transition-colors ${style.hoverTitle}`}
                    >
                      {tactic.title}
                    </h3>
                    <p className="text-sm text-slate-600 dark:text-[#B4C4DF] leading-relaxed line-clamp-2">
                      {tactic.summary}
                    </p>
                  </div>

                  <p className="text-xs text-slate-500 dark:text-[#8DA2C6] leading-relaxed">
                    {tactic.impersonatedBody}
                  </p>
                </div>

                <div className="pt-4 border-t border-slate-200/80 dark:border-white/[0.08] flex items-center justify-between gap-3 text-xs">
                  <span className="text-slate-500 dark:text-[#8DA2C6] tabular-nums">
                    {tactic.warningSigns.length} signs · {tactic.exampleMessages.length} scripts
                    {checkedCount > 0 ? ` · ${checkedCount} checked` : ''}
                  </span>
                  <span className={`inline-flex items-center gap-1.5 font-semibold shrink-0 ${style.accentText}`}>
                    <span>Open guide</span>
                    <ArrowRight className="w-3.5 h-3.5 transition-transform group-hover:translate-x-1" />
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
