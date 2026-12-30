import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  BookmarkCheck,
  BookmarkPlus,
  Check,
  CheckCircle2,
  Copy,
  History,
  Loader2,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { CATEGORY_META, SAMPLE_SCENARIOS } from '../data/knowledgeBase';
import { CallAssessment, SignalCategory, ThreatLevel, ViewId } from '../types/scam';
import { analyzeCall, formatAssessmentReport } from '../utils/analyzer';
import { getThreatBarColor, RiskBadge } from './RiskBadge';

interface SaveAssessmentResult {
  ok: boolean;
  saved?: CallAssessment;
  error?: string;
  isLocalFallback?: boolean;
}

const SCAM_ANALYSES_SETUP_SQL = `create table if not exists public.scam_analyses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  source text not null default 'analyzer' check (source in ('analyzer', 'manual', 'triage')),
  phone_number text not null default 'Unknown number',
  caller_claim text not null default 'Unspecified caller',
  transcript text not null default '',
  score integer not null check (score between 0 and 100),
  level text not null check (level in ('critical', 'high', 'moderate', 'low')),
  matched_signals jsonb not null default '[]'::jsonb,
  number_flags jsonb not null default '[]'::jsonb,
  recommendations jsonb not null default '[]'::jsonb,
  reported boolean not null default false,
  created_at timestamptz not null default timezone('utc', now())
);

alter table public.scam_analyses enable row level security;

drop policy if exists "Users can view own scam analyses" on public.scam_analyses;
create policy "Users can view own scam analyses"
  on public.scam_analyses for select to authenticated using (auth.uid() = user_id);

drop policy if exists "Users can insert own scam analyses" on public.scam_analyses;
create policy "Users can insert own scam analyses"
  on public.scam_analyses for insert to authenticated with check (auth.uid() = user_id);

drop policy if exists "Users can update own scam analyses" on public.scam_analyses;
create policy "Users can update own scam analyses"
  on public.scam_analyses for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

drop policy if exists "Users can delete own scam analyses" on public.scam_analyses;
create policy "Users can delete own scam analyses"
  on public.scam_analyses for delete to authenticated using (auth.uid() = user_id);

grant select, insert, update, delete on table public.scam_analyses to authenticated;
notify pgrst, 'reload schema';`;

const HISTORY_FILTERS: Array<{ id: 'all' | ThreatLevel; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'moderate', label: 'Moderate' },
  { id: 'low', label: 'Safe' },
];

const INDICATOR_CARD_STYLES: Record<SignalCategory, { card: string; score: string; label: string }> = {
  authority: {
    card: 'border-[#398BFF]/30 bg-gradient-to-br from-[#398BFF]/[0.09] to-transparent dark:from-[#398BFF]/[0.14] dark:to-[#0C1428]/70',
    score: 'text-[#2563EB] dark:text-[#66A8FF]',
    label: 'text-[#2563EB] dark:text-[#7BB5FF]',
  },
  coercion: {
    card: 'border-[#FF5D6C]/30 bg-gradient-to-br from-[#FF5D6C]/[0.09] to-transparent dark:from-[#FF5D6C]/[0.14] dark:to-[#0C1428]/70',
    score: 'text-rose-600 dark:text-[#FF8DA0]',
    label: 'text-rose-600 dark:text-[#FF9DAE]',
  },
  financial: {
    card: 'border-[#F5B749]/35 bg-gradient-to-br from-[#F5B749]/[0.10] to-transparent dark:from-[#F5B749]/[0.14] dark:to-[#0C1428]/70',
    score: 'text-amber-700 dark:text-[#F8CE73]',
    label: 'text-amber-700 dark:text-[#F8CE73]',
  },
  isolation: {
    card: 'border-[#9B6BFF]/30 bg-gradient-to-br from-[#9B6BFF]/[0.09] to-transparent dark:from-[#9B6BFF]/[0.14] dark:to-[#0C1428]/70',
    score: 'text-purple-700 dark:text-[#C6A8FF]',
    label: 'text-purple-700 dark:text-[#C6A8FF]',
  },
  pii: {
    card: 'border-[#F36BCB]/30 bg-gradient-to-br from-[#F36BCB]/[0.09] to-transparent dark:from-[#F36BCB]/[0.14] dark:to-[#0C1428]/70',
    score: 'text-pink-700 dark:text-[#F99ADE]',
    label: 'text-pink-700 dark:text-[#F99ADE]',
  },
  number: {
    card: 'border-[#25D9C2]/30 bg-gradient-to-br from-[#25D9C2]/[0.09] to-transparent dark:from-[#25D9C2]/[0.14] dark:to-[#0C1428]/70',
    score: 'text-teal-700 dark:text-[#4AE8D3]',
    label: 'text-teal-700 dark:text-[#4AE8D3]',
  },
};

const GAUGE_GRADIENTS: Record<ThreatLevel, { start: string; end: string; glow: string }> = {
  critical: { start: '#FF5D6C', end: '#F36BCB', glow: 'drop-shadow-[0_0_14px_rgba(255,93,108,0.45)]' },
  high: { start: '#FF7A3D', end: '#F5B749', glow: 'drop-shadow-[0_0_14px_rgba(255,122,61,0.4)]' },
  moderate: { start: '#9B6BFF', end: '#F5B749', glow: 'drop-shadow-[0_0_14px_rgba(155,107,255,0.4)]' },
  low: { start: '#25D9C2', end: '#398BFF', glow: 'drop-shadow-[0_0_14px_rgba(37,217,194,0.4)]' },
};

interface AnalyzerViewProps {
  initialText?: string;
  onClearInitialText?: () => void;
  assessments?: CallAssessment[];
  analysesLoading?: boolean;
  analysesError?: string | null;
  analysesLocalFallback?: boolean;
  isCloudSynced?: boolean;
  onRefreshAnalyses?: () => Promise<void>;
  onSaveAssessment: (assessment: CallAssessment) => Promise<SaveAssessmentResult> | void;
  onNavigate: (view: ViewId) => void;
  onNotify: (message: string) => void;
}

function formatScanDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

function RiskGauge({ score, level }: { score: number; level: ThreatLevel }) {
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.min(100, Math.max(0, score));
  const strokeDashoffset = circumference - (clamped / 100) * circumference;
  const gradient = GAUGE_GRADIENTS[level];
  const gradientId = `risk-gauge-${level}`;

  return (
    <div className="relative w-28 h-28 shrink-0">
      <svg
        viewBox="0 0 108 108"
        className={`w-full h-full -rotate-90 ${gradient.glow}`}
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={gradientId} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor={gradient.start} />
            <stop offset="100%" stopColor={gradient.end} />
          </linearGradient>
        </defs>
        <circle
          cx="54"
          cy="54"
          r={radius}
          fill="none"
          className="stroke-slate-200 dark:stroke-white/[0.08]"
          strokeWidth="9"
        />
        <circle
          cx="54"
          cy="54"
          r={radius}
          fill="none"
          stroke={`url(#${gradientId})`}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          className="transition-all duration-500"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono tabular-nums text-2xl font-bold text-slate-900 dark:text-white leading-none">
          {clamped}
        </span>
        <span className="font-mono tabular-nums text-[10px] text-slate-500 dark:text-[#8DA2C6] mt-1">
          / 100
        </span>
      </div>
    </div>
  );
}

function HighlightedTranscript({
  text,
  phrases,
}: {
  text: string;
  phrases: string[];
}) {
  if (!text) return null;
  const unique = Array.from(new Set(phrases.filter(Boolean))).sort((a, b) => b.length - a.length);
  if (unique.length === 0) {
    return (
      <p className="text-sm text-slate-700 dark:text-[#D5E2F7] leading-relaxed whitespace-pre-wrap">
        {text}
      </p>
    );
  }

  const escaped = unique.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);
  const lowerSet = new Set(unique.map((p) => p.toLowerCase()));

  return (
    <p className="text-sm text-slate-700 dark:text-[#D5E2F7] leading-relaxed whitespace-pre-wrap">
      {parts.map((part, idx) =>
        lowerSet.has(part.toLowerCase()) ? (
          <mark
            key={idx}
            className="bg-gradient-to-r from-[#FF5D6C]/25 to-[#F36BCB]/25 text-rose-800 dark:text-[#FFD1DF] px-1 py-0.5 rounded-md font-medium border border-[#FF5D6C]/25"
          >
            {part}
          </mark>
        ) : (
          <span key={idx}>{part}</span>
        )
      )}
    </p>
  );
}

export function AnalyzerView({
  initialText,
  onClearInitialText,
  assessments = [],
  analysesLoading = false,
  analysesError = null,
  analysesLocalFallback = false,
  isCloudSynced = false,
  onRefreshAnalyses,
  onSaveAssessment,
  onNavigate,
  onNotify,
}: AnalyzerViewProps) {
  const [phoneNumber, setPhoneNumber] = useState('');
  const [callerClaim, setCallerClaim] = useState('');
  const [transcript, setTranscript] = useState('');
  const [result, setResult] = useState<CallAssessment | null>(null);
  const [savedId, setSavedId] = useState<string | null>(null);
  const [saveState, setSaveState] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copiedSql, setCopiedSql] = useState(false);
  const [historySearch, setHistorySearch] = useState('');
  const [historyFilter, setHistoryFilter] = useState<'all' | ThreatLevel>('all');
  const activeSaveTokenRef = useRef(0);

  // Automatically load previous scan history from Supabase when Call Analysis opens
  useEffect(() => {
    if (isCloudSynced && onRefreshAnalyses) {
      void onRefreshAnalyses();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isCloudSynced]);

  const persistAssessment = async (evaluation: CallAssessment, silentToast = false) => {
    const token = ++activeSaveTokenRef.current;
    setSaveState('saving');
    setSaveError(null);
    setSaveNotice(null);

    try {
      const outcome = await onSaveAssessment(evaluation);
      if (activeSaveTokenRef.current !== token) return;

      if (outcome && !outcome.ok) {
        const message = outcome.error || 'Could not save scan analysis to Supabase.';
        setSaveState('error');
        setSaveError(message);
        if (!silentToast) onNotify(message);
        return;
      }

      const persisted = outcome?.saved ?? evaluation;
      const savedLocallyOnly = Boolean(
        outcome?.isLocalFallback || analysesLocalFallback || !isCloudSynced
      );
      setResult(persisted);
      setSavedId(persisted.id);
      setSaveState('saved');
      const successMsg = savedLocallyOnly
        ? 'Scan saved locally in this browser (persists across refreshes).'
        : 'Scan saved to your Supabase scan history.';
      setSaveNotice(successMsg);
      if (!silentToast) {
        onNotify(successMsg);
      }
    } catch (err) {
      if (activeSaveTokenRef.current !== token) return;
      const message =
        err instanceof Error ? err.message : 'Could not save scan analysis. Please try again.';
      setSaveState('error');
      setSaveError(message);
      if (!silentToast) onNotify(message);
    }
  };

  useEffect(() => {
    if (!initialText) return;
    setTranscript(initialText);
    const evaluation = analyzeCall({ phoneNumber: '', callerClaim: '', transcript: initialText });
    setResult(evaluation);
    setSavedId(null);
    onClearInitialText?.();
    void persistAssessment(evaluation, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialText]);

  const handleAnalyze = (e: React.FormEvent) => {
    e.preventDefault();
    if (!transcript.trim() && !phoneNumber.trim() && !callerClaim.trim()) {
      onNotify('Enter a call transcript, claim, or phone number to analyze.');
      return;
    }
    const evaluation = analyzeCall({ phoneNumber, callerClaim, transcript });
    setResult(evaluation);
    setSavedId(null);
    void persistAssessment(evaluation);
  };

  const loadScenario = (scenarioId: string) => {
    const scenario = SAMPLE_SCENARIOS.find((s) => s.id === scenarioId);
    if (!scenario) return;
    activeSaveTokenRef.current += 1;
    setPhoneNumber(scenario.phoneNumber);
    setCallerClaim(scenario.callerClaim);
    setTranscript(scenario.transcript);
    const evaluation = analyzeCall({
      phoneNumber: scenario.phoneNumber,
      callerClaim: scenario.callerClaim,
      transcript: scenario.transcript,
    });
    setResult(evaluation);
    setSavedId(null);
    setSaveState('idle');
    setSaveError(null);
    setSaveNotice('Sample scenario loaded. Click Save to History to store it.');
  };

  const handleReset = () => {
    activeSaveTokenRef.current += 1;
    setPhoneNumber('');
    setCallerClaim('');
    setTranscript('');
    setResult(null);
    setSavedId(null);
    setSaveState('idle');
    setSaveError(null);
    setSaveNotice(null);
  };

  const handleSave = () => {
    if (!result || saveState === 'saving' || (savedId === result.id && saveState === 'saved')) {
      return;
    }
    void persistAssessment(result);
  };

  const handleOpenPreviousScan = (scan: CallAssessment) => {
    activeSaveTokenRef.current += 1;
    setPhoneNumber(scan.phoneNumber === 'Unknown number' ? '' : scan.phoneNumber);
    setCallerClaim(scan.callerClaim === 'Unspecified caller' ? '' : scan.callerClaim);
    setTranscript(scan.transcript);
    setResult(scan);
    setSavedId(scan.id);
    setSaveState('saved');
    setSaveError(null);
    setSaveNotice(
      isCloudSynced
        ? 'Viewing saved scan from your Supabase history.'
        : 'Viewing locally saved scan.'
    );
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleCopyReport = async () => {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(formatAssessmentReport(result));
      setCopied(true);
      onNotify('Summary report copied to clipboard.');
      setTimeout(() => setCopied(false), 1800);
    } catch {
      onNotify('Unable to copy automatically. Please select and copy the summary.');
    }
  };

  const handleCopySetupSql = async () => {
    try {
      await navigator.clipboard.writeText(SCAM_ANALYSES_SETUP_SQL);
      setCopiedSql(true);
      onNotify('SQL script copied. Run it in Supabase Dashboard → SQL Editor.');
      setTimeout(() => setCopiedSql(false), 2000);
    } catch {
      onNotify('Unable to copy automatically. Copy the SQL from supabase/schema.sql.');
    }
  };

  const matchedPhrases = useMemo(
    () => (result ? result.matchedSignals.map((s) => s.phrase) : []),
    [result]
  );

  const filteredHistory = useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    return assessments.filter((scan) => {
      if (historyFilter !== 'all' && scan.level !== historyFilter) return false;
      if (!q) return true;
      return (
        scan.callerClaim.toLowerCase().includes(q) ||
        scan.phoneNumber.toLowerCase().includes(q) ||
        scan.transcript.toLowerCase().includes(q)
      );
    });
  }, [assessments, historyFilter, historySearch]);

  const isSavedCurrent = Boolean(result && savedId === result.id && saveState === 'saved');

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-xl sm:text-2xl font-bold text-slate-900 dark:text-white">
            Call &amp; Message Threat Analyzer
          </h2>
          <p className="text-sm text-slate-600 dark:text-[#98A8C8]">
            Inspect suspicious calls, WhatsApp notices, or SMS messages. Every completed scan is saved automatically to your history.
          </p>
        </div>
        {(transcript || phoneNumber || callerClaim || result) && (
          <button
            type="button"
            onClick={handleReset}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium text-slate-700 dark:text-[#D5E2F7] border border-slate-200 dark:border-[#398BFF]/25 bg-white/70 dark:bg-white/[0.04] hover:border-[#398BFF]/55 self-start sm:self-auto whitespace-nowrap transition-colors"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Clear</span>
          </button>
        )}
      </div>

      {/* One-click sample scenarios */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-slate-500 dark:text-[#8DA2C6] mr-1">
          Try sample:
        </span>
        {SAMPLE_SCENARIOS.map((s) => (
          <button
            key={s.id}
            type="button"
            onClick={() => loadScenario(s.id)}
            className="px-3.5 py-1.5 rounded-xl text-xs font-medium bg-white dark:bg-[#101A30] border border-slate-200 dark:border-[#398BFF]/20 text-slate-700 dark:text-[#D5E2F7] hover:border-[#9B6BFF]/60 hover:text-purple-700 dark:hover:text-[#C6A8FF] transition-all whitespace-nowrap"
          >
            {s.title}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Glassmorphic Input Form */}
        <form
          onSubmit={handleAnalyze}
          className="lg:col-span-5 rounded-2xl cyber-card p-5 sm:p-6 space-y-4"
        >
          <div className="space-y-1.5">
            <label htmlFor="caller-phone" className="block text-xs font-medium text-slate-700 dark:text-[#C4D3ED]">
              Caller Phone Number (optional)
            </label>
            <input
              id="caller-phone"
              type="text"
              value={phoneNumber}
              onChange={(e) => setPhoneNumber(e.target.value)}
              placeholder="+91 98201 44120"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm font-mono tabular-nums text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#6E82A6] focus:outline-none focus:ring-2 focus:ring-[#398BFF] focus:border-[#398BFF] transition-all"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="caller-claim" className="block text-xs font-medium text-slate-700 dark:text-[#C4D3ED]">
              Who Did They Claim to Be?
            </label>
            <input
              id="caller-claim"
              type="text"
              value={callerClaim}
              onChange={(e) => setCallerClaim(e.target.value)}
              placeholder="e.g. CBI Officer, FedEx Customs, Bank KYC"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#6E82A6] focus:outline-none focus:ring-2 focus:ring-[#398BFF] focus:border-[#398BFF] transition-all"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="call-transcript" className="block text-xs font-medium text-slate-700 dark:text-[#C4D3ED]">
                Call Transcript, SMS, or Summary
              </label>
              <span className="font-mono tabular-nums text-[11px] text-slate-400 dark:text-[#7F94B8]">
                {transcript.length} chars
              </span>
            </div>
            <textarea
              id="call-transcript"
              rows={8}
              value={transcript}
              onChange={(e) => setTranscript(e.target.value)}
              placeholder="Paste the suspicious message or call notes — arrest threats, KYC links, OTP requests, AnyDesk/Skype demands, Aadhaar/PAN claims..."
              className="w-full px-4 py-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#6E82A6] leading-relaxed focus:outline-none focus:ring-2 focus:ring-[#9B6BFF] focus:border-[#9B6BFF] transition-all resize-y"
            />
          </div>

          <button
            type="submit"
            disabled={saveState === 'saving'}
            className="w-full inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl bg-gradient-to-r from-[#398BFF] via-[#6B7AFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] disabled:opacity-70 text-white text-sm font-semibold shadow-[0_8px_24px_-6px_rgba(57,139,255,0.55)] transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#25D9C2]"
          >
            {saveState === 'saving' ? (
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
            ) : (
              <ScanSearch className="w-4 h-4" aria-hidden="true" />
            )}
            <span>{saveState === 'saving' ? 'Analyzing & Saving...' : 'Analyze Risk Indicators'}</span>
          </button>

          <p className="text-xs text-slate-500 dark:text-[#8DA2C6] leading-relaxed">
            {isCloudSynced
              ? 'Signed in — every analysis you run is saved privately to your Supabase scan history.'
              : 'Analysis runs locally. Your scan history persists in this browser across refreshes.'}
          </p>
        </form>

        {/* Results Panel */}
        <section className="lg:col-span-7 rounded-2xl cyber-card p-5 sm:p-6 space-y-6">
          {!result ? (
            <div className="py-16 text-center space-y-3.5">
              <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-[#398BFF]/20 to-[#9B6BFF]/20 border border-[#398BFF]/30 flex items-center justify-center mx-auto shadow-[0_0_24px_rgba(57,139,255,0.2)]">
                <ScanSearch className="w-7 h-7 text-[#398BFF] dark:text-[#25D9C2]" aria-hidden="true" />
              </div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Ready to inspect a call or message
              </h3>
              <p className="text-sm text-slate-500 dark:text-[#8DA2C6] max-w-md mx-auto">
                Paste caller details on the left, load a sample scenario, or click any previous scan below to view its circular risk score gauge, colorful indicator cards, and safety actions.
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-5 pb-5 border-b border-slate-200 dark:border-white/[0.08]">
                <div className="flex items-center gap-4 min-w-0">
                  <RiskGauge score={result.score} level={result.level} />
                  <div className="space-y-1.5 min-w-0">
                    <p className="text-xs font-medium text-slate-500 dark:text-[#8DA2C6]">
                      Assessment verdict
                    </p>
                    <RiskBadge level={result.level} size="md" />
                    <p className="text-xs text-slate-500 dark:text-[#8DA2C6] font-mono tabular-nums truncate">
                      {result.phoneNumber} · {result.callerClaim}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={handleSave}
                    disabled={saveState === 'saving' || isSavedCurrent}
                    className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold transition-all whitespace-nowrap ${
                      isSavedCurrent
                        ? 'bg-[#25D9C2]/14 text-teal-700 dark:text-[#4AE8D3] border border-[#25D9C2]/30 cursor-default'
                        : saveState === 'error'
                        ? 'bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] text-white'
                        : 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white disabled:opacity-70'
                    }`}
                  >
                    {saveState === 'saving' ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                        <span>Saving...</span>
                      </>
                    ) : isSavedCurrent ? (
                      <>
                        <BookmarkCheck className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Saved</span>
                      </>
                    ) : saveState === 'error' ? (
                      <>
                        <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Retry Save</span>
                      </>
                    ) : (
                      <>
                        <BookmarkPlus className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Save to History</span>
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={handleCopyReport}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium border border-slate-200 dark:border-[#398BFF]/25 text-slate-700 dark:text-[#D5E2F7] hover:bg-slate-100 dark:hover:bg-white/[0.06] whitespace-nowrap transition-colors"
                  >
                    {copied ? (
                      <Check className="w-3.5 h-3.5 text-[#25D9C2]" aria-hidden="true" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    )}
                    <span>{copied ? 'Copied' : 'Copy Report'}</span>
                  </button>
                </div>
              </div>

              {/* Save status feedback */}
              {saveState === 'error' && saveError && (
                <div
                  role="alert"
                  className="flex items-start justify-between gap-3 px-4 py-3 rounded-xl bg-rose-500/12 border border-[#FF5D6C]/35 text-xs text-rose-800 dark:text-[#FFB3C0]"
                >
                  <span className="flex items-start gap-2 leading-relaxed">
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                    <span>{saveError}</span>
                  </span>
                  <button type="button" onClick={handleSave} className="font-semibold underline shrink-0">
                    Retry
                  </button>
                </div>
              )}

              {saveState !== 'error' && saveNotice && (
                <div
                  role="status"
                  className={`flex items-center gap-2 px-4 py-2.5 rounded-xl border text-xs ${
                    saveState === 'saved'
                      ? 'bg-[#25D9C2]/10 border-[#25D9C2]/30 text-teal-800 dark:text-[#7CEEE0]'
                      : 'bg-slate-100 dark:bg-white/[0.04] border-slate-200 dark:border-white/[0.08] text-slate-600 dark:text-[#B4C4DF]'
                  }`}
                >
                  {saveState === 'saved' && (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  )}
                  <span>{saveNotice}</span>
                </div>
              )}

              {/* Risk Meter Bar */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-500 dark:text-[#8DA2C6]">
                  <span>Composite risk scale</span>
                  <span className="font-mono tabular-nums text-slate-900 dark:text-white font-semibold">
                    {result.score} / 100
                  </span>
                </div>
                <div className="h-3 w-full rounded-full bg-slate-100 dark:bg-white/[0.07] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${getThreatBarColor(result.level)}`}
                    style={{ width: `${Math.max(4, result.score)}%` }}
                  />
                </div>
                <div className="flex justify-between text-[11px] font-mono tabular-nums">
                  <span className="text-teal-600 dark:text-[#25D9C2]">0–25 Safe</span>
                  <span className="text-purple-600 dark:text-[#C6A8FF]">26–50 Moderate</span>
                  <span className="text-orange-600 dark:text-[#FF9E64]">51–75 High</span>
                  <span className="text-rose-600 dark:text-[#FF7A90]">76–100 Critical</span>
                </div>
              </div>

              {/* Highlighted Transcript */}
              {result.transcript && (
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-700 dark:text-[#D5E2F7]">
                    Highlighted Suspicious Text
                  </h3>
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#080D1B]/85 border border-slate-200 dark:border-[#398BFF]/20">
                    <HighlightedTranscript text={result.transcript} phrases={matchedPhrases} />
                  </div>
                </div>
              )}

              {/* Individual Colorful Indicator Cards */}
              <div className="space-y-3">
                <h3 className="text-xs font-semibold text-slate-700 dark:text-[#D5E2F7]">
                  Detected Indicators ({result.matchedSignals.length + result.numberFlags.length})
                </h3>
                {result.matchedSignals.length === 0 && result.numberFlags.length === 0 ? (
                  <div className="rounded-xl border border-[#25D9C2]/25 bg-[#25D9C2]/[0.07] p-4 text-sm text-teal-900 dark:text-[#9CEBE0]">
                    No scam keywords or caller number anomalies were triggered. Always verify unexpected requests independently.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {result.matchedSignals.map((sig) => {
                      const style = INDICATOR_CARD_STYLES[sig.category];
                      return (
                        <div
                          key={sig.id}
                          className={`rounded-xl border p-4 space-y-1.5 transition-transform duration-200 hover:-translate-y-0.5 ${style.card}`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <p className={`text-[11px] font-semibold ${style.label}`}>
                              {CATEGORY_META[sig.category].shortLabel}
                            </p>
                            <span className={`text-xs font-mono tabular-nums font-semibold shrink-0 ${style.score}`}>
                              +{sig.weight} pts
                            </span>
                          </div>
                          <p className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                            {sig.label}
                          </p>
                          {sig.phrase && (
                            <p className="text-[11px] font-mono text-slate-600 dark:text-[#B4C4DF] truncate">
                              Matched &ldquo;{sig.phrase}&rdquo;
                            </p>
                          )}
                          <p className="text-xs text-slate-600 dark:text-[#9EB1D2] leading-relaxed">
                            {sig.explanation}
                          </p>
                        </div>
                      );
                    })}
                    {result.numberFlags.map((nf, idx) => {
                      const style = INDICATOR_CARD_STYLES.number;
                      return (
                        <div
                          key={`nf-${idx}`}
                          className={`rounded-xl border p-4 space-y-1.5 transition-transform duration-200 hover:-translate-y-0.5 ${style.card}`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <p className={`text-[11px] font-semibold ${style.label}`}>
                              Caller Number Check
                            </p>
                            <span className={`text-xs font-mono tabular-nums font-semibold shrink-0 ${style.score}`}>
                              +{nf.weight} pts
                            </span>
                          </div>
                          <p className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                            {nf.label}
                          </p>
                          <p className="text-xs text-slate-600 dark:text-[#9EB1D2] leading-relaxed">
                            {nf.detail}
                          </p>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Action Plan */}
              <div className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-white/[0.08]">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-slate-700 dark:text-[#D5E2F7]">
                    Recommended Safety Actions
                  </h3>
                  {(result.level === 'critical' || result.level === 'high') && (
                    <button
                      type="button"
                      onClick={() => onNavigate('emergency')}
                      className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-600 dark:text-[#FF8DA0] hover:underline whitespace-nowrap"
                    >
                      <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Open Emergency Lockdown</span>
                    </button>
                  )}
                </div>
                <ul className="space-y-2 text-sm text-slate-700 dark:text-[#D5E2F7]">
                  {result.recommendations.map((rec, i) => (
                    <li key={i} className="flex items-start gap-2.5">
                      <span className="font-mono tabular-nums text-xs font-semibold text-[#398BFF] dark:text-[#25D9C2] mt-0.5 shrink-0">
                        0{i + 1}
                      </span>
                      <span className="leading-relaxed">{rec}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </>
          )}
        </section>
      </div>

      {/* Searchable Scan History */}
      <section className="rounded-2xl cyber-card overflow-hidden">
        <div className="px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-white/[0.07] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <History className="w-4 h-4 text-[#9B6BFF]" aria-hidden="true" />
              <span>Scan History ({assessments.length})</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
              {isCloudSynced
                ? 'Synced privately with Supabase. Select any row to reopen the full analysis.'
                : 'Saved locally in this browser. Select any row to reopen the full analysis.'}
            </p>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {(isCloudSynced || analysesLocalFallback) && onRefreshAnalyses && (
              <button
                type="button"
                disabled={analysesLoading}
                onClick={() => void onRefreshAnalyses()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-[#398BFF]/25 text-xs font-medium text-slate-700 dark:text-[#D5E2F7] hover:bg-slate-100 dark:hover:bg-white/[0.06] disabled:opacity-60 whitespace-nowrap transition-colors"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${analysesLoading ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>{analysesLocalFallback ? 'Check Supabase' : 'Refresh'}</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigate('log')}
              className="text-xs font-semibold text-[#398BFF] dark:text-[#25D9C2] hover:underline whitespace-nowrap"
            >
              Open Incident Log
            </button>
          </div>
        </div>

        {/* Search & Filter Toolbar */}
        {assessments.length > 0 && (
          <div className="px-5 sm:px-6 py-3.5 border-b border-slate-200 dark:border-white/[0.07] flex flex-col md:flex-row md:items-center justify-between gap-3 bg-slate-50/70 dark:bg-white/[0.02]">
            <div className="relative flex-1 max-w-sm">
              <Search
                className="w-4 h-4 text-slate-400 dark:text-[#7F94B8] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={historySearch}
                onChange={(e) => setHistorySearch(e.target.value)}
                placeholder="Search scans by claim, number, or text..."
                aria-label="Search scan history"
                className="w-full pl-10 pr-3.5 py-2 rounded-xl bg-white dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#6E82A6] focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
              />
            </div>

            <div className="flex items-center gap-1 p-1 rounded-xl bg-slate-200/70 dark:bg-[#080D1B]/80 border border-transparent dark:border-white/[0.06] overflow-x-auto w-fit">
              {HISTORY_FILTERS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setHistoryFilter(opt.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all whitespace-nowrap shrink-0 ${
                    historyFilter === opt.id
                      ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
                      : 'text-slate-600 dark:text-[#98A8C8] hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {analysesLocalFallback && (
          <div className="m-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-xl bg-amber-500/12 border border-[#F5B749]/35 text-xs text-amber-900 dark:text-[#F8CE73]">
            <span className="leading-relaxed">
              Scans are safely saved in this browser so they persist across refreshes. To sync them to Supabase cloud, run the <code className="font-mono">public.scam_analyses</code> SQL once in your Supabase SQL Editor.
            </span>
            <button
              type="button"
              onClick={() => void handleCopySetupSql()}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-[#F5B749] to-[#FF7A3D] text-slate-950 font-semibold shrink-0 whitespace-nowrap"
            >
              {copiedSql ? <Check className="w-3 h-3" aria-hidden="true" /> : <Copy className="w-3 h-3" aria-hidden="true" />}
              <span>{copiedSql ? 'SQL Copied' : 'Copy SQL'}</span>
            </button>
          </div>
        )}

        {analysesError && !analysesLoading && (
          <div
            role="alert"
            className="m-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-xl bg-rose-500/12 border border-[#FF5D6C]/35 text-xs text-rose-800 dark:text-[#FFB3C0]"
          >
            <span className="flex items-start gap-2 leading-relaxed">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{analysesError}</span>
            </span>
            {onRefreshAnalyses && (
              <button
                type="button"
                onClick={() => void onRefreshAnalyses()}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#FF4D5E] hover:bg-[#FF6473] text-white font-semibold shrink-0"
              >
                <RefreshCw className="w-3 h-3" aria-hidden="true" />
                <span>Retry</span>
              </button>
            )}
          </div>
        )}

        {analysesLoading && assessments.length === 0 ? (
          <div className="py-12 px-6 text-center space-y-2.5" role="status" aria-live="polite">
            <Loader2
              className="w-6 h-6 text-[#398BFF] dark:text-[#25D9C2] animate-spin mx-auto"
              aria-hidden="true"
            />
            <p className="text-sm font-medium text-slate-900 dark:text-white">
              Loading previous scans...
            </p>
          </div>
        ) : filteredHistory.length === 0 ? (
          <div className="py-12 px-6 text-center space-y-1">
            <p className="text-sm font-medium text-slate-900 dark:text-white">
              {assessments.length === 0
                ? analysesError
                  ? 'Could not load previous scans'
                  : 'No previous scans saved yet'
                : 'No scans match your search or filter'}
            </p>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
              {assessments.length === 0
                ? analysesError
                  ? 'Review the error message above and click Retry once resolved.'
                  : 'Analyze a message or call transcript above — it will be saved automatically.'
                : 'Try clearing the search query or selecting All risk levels.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-white/[0.07] text-xs font-medium text-slate-500 dark:text-[#8DA2C6] bg-slate-50/50 dark:bg-white/[0.02]">
                  <th className="px-5 sm:px-6 py-3">Date</th>
                  <th className="px-4 py-3">Message Summary</th>
                  <th className="px-4 py-3 text-right hidden sm:table-cell">Score</th>
                  <th className="px-5 sm:px-6 py-3">Risk Level</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] text-sm">
                {filteredHistory.slice(0, 15).map((scan) => {
                  const isSelected = result?.id === scan.id;
                  return (
                    <tr
                      key={scan.id}
                      onClick={() => handleOpenPreviousScan(scan)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-[#398BFF]/10 dark:bg-[#398BFF]/15'
                          : 'hover:bg-slate-50 dark:hover:bg-[#398BFF]/[0.07]'
                      }`}
                    >
                      <td className="px-5 sm:px-6 py-3.5 text-xs font-mono tabular-nums text-slate-500 dark:text-[#8DA2C6] whitespace-nowrap">
                        {formatScanDate(scan.timestamp)}
                      </td>
                      <td className="px-4 py-3.5 max-w-[360px]">
                        <p className="font-medium text-slate-900 dark:text-white truncate">
                          {scan.callerClaim}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-[#8DA2C6] truncate mt-0.5">
                          {scan.transcript || scan.phoneNumber}
                        </p>
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono tabular-nums text-xs font-semibold text-slate-700 dark:text-[#D5E2F7] hidden sm:table-cell whitespace-nowrap">
                        {scan.score}/100
                      </td>
                      <td className="px-5 sm:px-6 py-3.5 whitespace-nowrap">
                        <RiskBadge level={scan.level} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
