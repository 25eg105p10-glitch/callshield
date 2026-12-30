import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  BadgeCheck,
  Calendar,
  CheckCircle2,
  ClipboardPlus,
  Copy,
  Database,
  HelpCircle,
  Info,
  Loader2,
  Lock,
  LogIn,
  MonitorSmartphone,
  Phone,
  PhoneOff,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Users,
  Video,
  Wallet,
  X,
} from 'lucide-react';
import callerCheckerSql from '../../supabase/caller_checker.sql?raw';
import {
  createCallerReport,
  fetchCommunityCallerReports,
  fetchOwnCallerReports,
  isMissingCallerSchemaError,
  lookupCallerReputation,
  removeCallerReport,
} from '../services/database';
import {
  CallerDemoRecord,
  CallerReport,
  CallerReputationSummary,
  CallerRiskLevel,
  CommunityCallerReportEntry,
  ThreatLevel,
  ViewId,
} from '../types/scam';
import {
  CALLER_SCAM_CATEGORIES,
  COUNTRY_CODES,
  DEMO_CALLER_RECORDS,
  SUSPICIOUS_CALL_WARNING_SIGNS,
  classifyReputation,
  validateAndNormalizePhone,
} from '../utils/phone';
import { loadCallerReports, saveCallerReports } from '../utils/storage';

interface CallerCheckerViewProps {
  isCloudConfigured: boolean;
  userId: string | null;
  onOpenAuth: () => void;
  onNavigate: (view: ViewId) => void;
  onCreateIncidentReport: (input: {
    title: string;
    scamType: string;
    riskLevel: ThreatLevel;
    phoneNumber?: string;
    callerClaim?: string;
    summary: string;
    incidentDate?: string;
  }) => Promise<{ ok: boolean; error?: string }>;
  onNotify: (message: string) => void;
}

interface ActiveAssessment {
  phoneE164: string;
  displayNumber: string;
  countryCode: string;
  nationalDigits: string;
  riskLevel: CallerRiskLevel;
  reputation: CallerReputationSummary;
  communityEntries: CommunityCallerReportEntry[];
  communityEntriesNote: string | null;
  formatNotes: string[];
  dataSource: 'demo' | 'supabase' | 'local' | 'none';
  demoRecord?: CallerDemoRecord;
  checkedAt: string;
}

const RISK_THEME: Record<
  CallerRiskLevel,
  {
    label: string;
    banner: string;
    badge: string;
    barColor: string;
    iconBg: string;
    Icon: typeof ShieldAlert;
    headline: string;
  }
> = {
  high: {
    label: 'High Risk',
    banner:
      'from-[#FF4D5E]/15 via-[#FF7A3D]/10 to-transparent border-[#FF4D5E]/35',
    badge:
      'bg-rose-500/15 text-rose-700 border-rose-500/35 dark:bg-[#FF5D6C]/15 dark:text-[#FF8DA0] dark:border-[#FF5D6C]/40',
    barColor: 'from-[#FF4D5E] to-[#FF7A3D]',
    iconBg: 'bg-gradient-to-br from-[#FF4D5E] to-[#FF7A3D] text-white',
    Icon: ShieldAlert,
    headline: 'Multiple scam reports linked to this number',
  },
  moderate: {
    label: 'Moderate Risk',
    banner:
      'from-[#F5B749]/15 via-[#9B6BFF]/10 to-transparent border-[#F5B749]/35',
    badge:
      'bg-amber-500/15 text-amber-800 border-amber-500/35 dark:bg-[#F5B749]/15 dark:text-[#FCD34D] dark:border-[#F5B749]/40',
    barColor: 'from-[#F5B749] to-[#9B6BFF]',
    iconBg: 'bg-gradient-to-br from-[#F5B749] to-[#FF8A4C] text-white',
    Icon: AlertTriangle,
    headline: 'Community or advisory reports found — treat with caution',
  },
  low: {
    label: 'Low Risk',
    banner:
      'from-[#25D9C2]/15 via-[#398BFF]/10 to-transparent border-[#25D9C2]/35',
    badge:
      'bg-teal-500/15 text-teal-800 border-teal-500/35 dark:bg-[#25D9C2]/15 dark:text-[#5EEAD4] dark:border-[#25D9C2]/40',
    barColor: 'from-[#25D9C2] to-[#398BFF]',
    iconBg: 'bg-gradient-to-br from-[#25D9C2] to-[#398BFF] text-white',
    Icon: ShieldCheck,
    headline: 'No scam reports in available reference record',
  },
  unknown: {
    label: 'Unknown',
    banner:
      'from-[#398BFF]/15 via-[#9B6BFF]/10 to-transparent border-[#398BFF]/30',
    badge:
      'bg-slate-500/15 text-slate-700 border-slate-400/35 dark:bg-[#398BFF]/15 dark:text-[#93C5FD] dark:border-[#398BFF]/35',
    barColor: 'from-[#398BFF] to-[#9B6BFF]',
    iconBg: 'bg-gradient-to-br from-[#398BFF] to-[#9B6BFF] text-white',
    Icon: HelpCircle,
    headline: 'Insufficient information to determine caller safety.',
  },
};

const WARNING_ACCENTS = {
  red: {
    card: 'border-rose-500/25 bg-rose-500/[0.06] dark:from-[#FF4D5E]/15 dark:to-[#101A30]/70 dark:border-[#FF5D6C]/30',
    icon: 'text-rose-600 dark:text-[#FF8DA0] bg-rose-500/15',
    Icon: ShieldAlert,
  },
  orange: {
    card: 'border-orange-500/25 bg-orange-500/[0.06] dark:from-[#FF7A3D]/15 dark:to-[#101A30]/70 dark:border-[#FF7A3D]/30',
    icon: 'text-orange-600 dark:text-[#FDBA74] bg-orange-500/15',
    Icon: AlertTriangle,
  },
  pink: {
    card: 'border-pink-500/25 bg-pink-500/[0.06] dark:from-[#F36BCB]/15 dark:to-[#101A30]/70 dark:border-[#F36BCB]/30',
    icon: 'text-pink-600 dark:text-[#F9A8D4] bg-pink-500/15',
    Icon: Wallet,
  },
  purple: {
    card: 'border-violet-500/25 bg-violet-500/[0.06] dark:from-[#9B6BFF]/15 dark:to-[#101A30]/70 dark:border-[#9B6BFF]/30',
    icon: 'text-violet-600 dark:text-[#C4B5FD] bg-violet-500/15',
    Icon: Lock,
  },
  blue: {
    card: 'border-blue-500/25 bg-blue-500/[0.06] dark:from-[#398BFF]/15 dark:to-[#101A30]/70 dark:border-[#398BFF]/30',
    icon: 'text-blue-600 dark:text-[#93C5FD] bg-blue-500/15',
    Icon: Video,
  },
  teal: {
    card: 'border-teal-500/25 bg-teal-500/[0.06] dark:from-[#25D9C2]/15 dark:to-[#101A30]/70 dark:border-[#25D9C2]/30',
    icon: 'text-teal-600 dark:text-[#5EEAD4] bg-teal-500/15',
    Icon: MonitorSmartphone,
  },
};

function todayInputValue(): string {
  return new Date().toISOString().slice(0, 10);
}

function formatDateLabel(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value.length === 10 ? `${value}T00:00:00` : value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function summarizeLocalReports(
  phoneE164: string,
  reports: CallerReport[]
): { summary: CallerReputationSummary; entries: CommunityCallerReportEntry[] } {
  const matches = reports.filter((r) => r.phoneE164 === phoneE164);
  const categoryMap = new Map<string, number>();
  let verified = 0;
  let unverified = 0;
  let latest: string | null = null;

  for (const r of matches) {
    if (r.verificationStatus === 'verified') verified += 1;
    else if (r.verificationStatus !== 'dismissed') unverified += 1;
    categoryMap.set(r.scamCategory, (categoryMap.get(r.scamCategory) ?? 0) + 1);
    if (!latest || r.incidentDate > latest) latest = r.incidentDate;
  }

  return {
    summary: {
      phoneE164,
      totalReports: verified + unverified,
      verifiedReports: verified,
      unverifiedReports: unverified,
      distinctReporters: matches.length > 0 ? 1 : 0,
      latestReportDate: latest,
      categories: Array.from(categoryMap.entries())
        .map(([category, count]) => ({ category, count }))
        .sort((a, b) => b.count - a.count),
    },
    entries: matches.map((r) => ({
      id: r.id,
      phoneNumber: r.phoneE164,
      scamCategory: r.scamCategory,
      reportDate: r.incidentDate,
      verificationStatus: r.verificationStatus,
      createdAt: r.createdAt,
    })),
  };
}

export function CallerCheckerView({
  isCloudConfigured,
  userId,
  onOpenAuth,
  onNavigate,
  onCreateIncidentReport,
  onNotify,
}: CallerCheckerViewProps) {
  const canUseCloud = Boolean(isCloudConfigured && userId);
  const reportFormRef = useRef<HTMLDivElement | null>(null);

  // Lookup input state
  const [countryCode, setCountryCode] = useState<string>('+91');
  const [phoneInput, setPhoneInput] = useState<string>('');
  const [validationError, setValidationError] = useState<string | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [checking, setChecking] = useState<boolean>(false);
  const [assessment, setAssessment] = useState<ActiveAssessment | null>(null);

  // User's own reports state (RLS-scoped to auth.uid() = reporting_user_id)
  const [ownReports, setOwnReports] = useState<CallerReport[]>(() => loadCallerReports());
  const [reportsLoading, setReportsLoading] = useState<boolean>(false);
  const [schemaMissing, setSchemaMissing] = useState<boolean>(false);
  const [reportsError, setReportsError] = useState<string | null>(null);

  // Report submission form state
  const [reportCountryCode, setReportCountryCode] = useState<string>('+91');
  const [reportPhone, setReportPhone] = useState<string>('');
  const [reportCategory, setReportCategory] = useState<string>(CALLER_SCAM_CATEGORIES[0]);
  const [reportDate, setReportDate] = useState<string>(todayInputValue());
  const [reportDescription, setReportDescription] = useState<string>('');
  const [reportFormError, setReportFormError] = useState<string | null>(null);
  const [reportFormSuccess, setReportFormSuccess] = useState<string | null>(null);
  const [submittingReport, setSubmittingReport] = useState<boolean>(false);

  // Incident Log quick-add modal state
  const [incidentModalOpen, setIncidentModalOpen] = useState<boolean>(false);
  const [incidentTitle, setIncidentTitle] = useState<string>('');
  const [incidentSummary, setIncidentSummary] = useState<string>('');
  const [incidentSaving, setIncidentSaving] = useState<boolean>(false);

  const loadOwnReports = useCallback(async () => {
    if (!canUseCloud || !userId) {
      setOwnReports(loadCallerReports());
      setSchemaMissing(false);
      setReportsError(null);
      setReportsLoading(false);
      return;
    }

    setReportsLoading(true);
    setReportsError(null);
    try {
      const rows = await fetchOwnCallerReports(userId);
      setOwnReports(rows);
      setSchemaMissing(false);
      setReportsError(null);
    } catch (err) {
      if (isMissingCallerSchemaError(err)) {
        setSchemaMissing(true);
        setOwnReports(loadCallerReports());
        setReportsError(null);
      } else {
        setReportsError(
          err instanceof Error ? err.message : 'Unable to load your submitted reports from Supabase.'
        );
      }
    } finally {
      setReportsLoading(false);
    }
  }, [canUseCloud, userId]);

  useEffect(() => {
    void loadOwnReports();
  }, [loadOwnReports]);

  const selectedCountryMeta = useMemo(
    () => COUNTRY_CODES.find((c) => c.code === countryCode) ?? COUNTRY_CODES[0],
    [countryCode]
  );

  const runCheck = async (
    cc: string,
    rawNumber: string,
    overrideReports?: CallerReport[],
    forceDemo?: boolean
  ) => {
    const parsed = validateAndNormalizePhone(cc, rawNumber);
    if (!parsed.valid) {
      setValidationError(parsed.error ?? 'Enter a valid phone number.');
      return;
    }
    setValidationError(null);
    setLookupError(null);
    setChecking(true);

    const activeOwnReports = overrideReports ?? ownReports;

    try {
      // Fictional demo preview records ONLY when user clicks a Demo Preview button
      // (never mixed with real community reports for normal lookups)
      const demo = forceDemo
        ? DEMO_CALLER_RECORDS.find((d) => d.phoneE164 === parsed.phoneE164)
        : undefined;

      if (demo) {
        const rep: CallerReputationSummary = {
          phoneE164: demo.phoneE164,
          totalReports: demo.verifiedReports + demo.unverifiedReports,
          verifiedReports: demo.verifiedReports,
          unverifiedReports: demo.unverifiedReports,
          distinctReporters: demo.distinctReporters,
          latestReportDate: demo.latestReportDate,
          categories: demo.categories,
        };
        setAssessment({
          phoneE164: parsed.phoneE164,
          displayNumber: parsed.displayNumber,
          countryCode: parsed.countryCode || cc,
          nationalDigits: parsed.nationalDigits,
          riskLevel: demo.riskLevel,
          reputation: rep,
          communityEntries: [],
          communityEntriesNote:
            'This is a fictional UI preview record. No real community reports are stored or shown for demo numbers.',
          formatNotes: [
            'FICTIONAL DEMO ONLY: Reserved 555-01xx sample number for previewing CallShield assessments.',
            ...parsed.formatNotes,
          ],
          dataSource: 'demo',
          demoRecord: demo,
          checkedAt: new Date().toISOString(),
        });
        return;
      }

      // Real Supabase lookup against public.community_caller_reports via privacy-safe RPCs
      if (isCloudConfigured) {
        try {
          const rep = await lookupCallerReputation(parsed.phoneE164);
          setSchemaMissing(false);

          let communityEntries: CommunityCallerReportEntry[] = [];
          let communityEntriesNote: string | null = null;

          if (canUseCloud) {
            try {
              communityEntries = await fetchCommunityCallerReports(parsed.phoneE164);
            } catch (entryErr) {
              if (isMissingCallerSchemaError(entryErr)) {
                communityEntriesNote =
                  'Individual report entries require the get_community_caller_reports() function from supabase/caller_checker.sql.';
              } else {
                communityEntriesNote =
                  entryErr instanceof Error
                    ? entryErr.message
                    : 'Unable to load individual community report entries right now.';
              }
            }
          } else if (rep.totalReports > 0) {
            communityEntriesNote =
              'Sign in to view sanitized community report dates and scam categories (private user details are never exposed).';
          }

          const riskLevel = classifyReputation(rep);
          setAssessment({
            phoneE164: parsed.phoneE164,
            displayNumber: parsed.displayNumber,
            countryCode: parsed.countryCode || cc,
            nationalDigits: parsed.nationalDigits,
            riskLevel,
            reputation: rep,
            communityEntries,
            communityEntriesNote,
            formatNotes: parsed.formatNotes,
            dataSource: rep.totalReports > 0 ? 'supabase' : 'none',
            checkedAt: new Date().toISOString(),
          });
          return;
        } catch (err) {
          if (isMissingCallerSchemaError(err)) {
            setSchemaMissing(true);
            setLookupError(
              'The Supabase table "public.community_caller_reports" or lookup function was not found yet. Showing only your local browser reports.'
            );
          } else {
            const msg =
              err instanceof Error
                ? err.message
                : 'Unable to reach Supabase community_caller_reports right now.';
            setLookupError(msg);
          }
        }
      }

      // Honest local fallback: only user's own locally saved reports (never fabricated data)
      const localResult = summarizeLocalReports(parsed.phoneE164, activeOwnReports);
      const localRisk = classifyReputation(localResult.summary);
      setAssessment({
        phoneE164: parsed.phoneE164,
        displayNumber: parsed.displayNumber,
        countryCode: parsed.countryCode || cc,
        nationalDigits: parsed.nationalDigits,
        riskLevel: localRisk,
        reputation: localResult.summary,
        communityEntries: localResult.entries,
        communityEntriesNote:
          localResult.entries.length > 0
            ? 'Showing only reports saved locally in this browser.'
            : null,
        formatNotes: parsed.formatNotes,
        dataSource: localResult.summary.totalReports > 0 ? 'local' : 'none',
        checkedAt: new Date().toISOString(),
      });
    } finally {
      setChecking(false);
    }
  };

  const handleCheckSubmit = (e: FormEvent) => {
    e.preventDefault();
    void runCheck(countryCode, phoneInput, undefined, false);
  };

  const handleTryDemo = (demo: CallerDemoRecord) => {
    setCountryCode(demo.countryCode);
    setPhoneInput(demo.nationalNumber);
    setValidationError(null);
    setLookupError(null);
    void runCheck(demo.countryCode, demo.nationalNumber, undefined, true);
  };

  const handleJumpToReport = () => {
    setReportFormError(null);
    setReportFormSuccess(null);
    if (assessment && assessment.dataSource !== 'demo') {
      setReportCountryCode(assessment.countryCode || '+91');
      setReportPhone(assessment.nationalDigits || assessment.phoneE164);
      const topCat = assessment.reputation.categories[0]?.category;
      if (topCat && (CALLER_SCAM_CATEGORIES as readonly string[]).includes(topCat)) {
        setReportCategory(topCat);
      }
    } else if (phoneInput.trim() && assessment?.dataSource !== 'demo') {
      setReportCountryCode(countryCode);
      setReportPhone(phoneInput.trim());
    }
    reportFormRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleOpenIncidentModal = () => {
    if (!assessment) return;
    const topCategory = assessment.reputation.categories[0]?.category || 'Digital Arrest Scam';
    setIncidentTitle(`Suspicious caller ${assessment.displayNumber}`);
    setIncidentSummary(
      assessment.dataSource === 'demo'
        ? `Logged from Suspicious Caller Checker (fictional demo preview for ${assessment.displayNumber}).`
        : assessment.reputation.totalReports > 0
          ? `Checked ${assessment.displayNumber} in CallShield. Found ${assessment.reputation.verifiedReports} verified report(s) and ${assessment.reputation.unverifiedReports} community-submitted report(s) (${topCategory}).`
          : `Checked suspicious caller ${assessment.displayNumber}. No prior community reports were found in community_caller_reports at the time of check.`
    );
    setIncidentModalOpen(true);
  };

  const handleConfirmAddToIncidentLog = async (e: FormEvent) => {
    e.preventDefault();
    if (!assessment) return;
    setIncidentSaving(true);
    const mappedRisk: ThreatLevel =
      assessment.riskLevel === 'high'
        ? 'high'
        : assessment.riskLevel === 'moderate'
          ? 'moderate'
          : 'low';
    const topCategory = assessment.reputation.categories[0]?.category || 'Digital Arrest';

    const res = await onCreateIncidentReport({
      title: incidentTitle.trim() || `Suspicious caller ${assessment.displayNumber}`,
      scamType: topCategory,
      riskLevel: mappedRisk,
      phoneNumber: assessment.displayNumber,
      callerClaim: topCategory,
      summary: incidentSummary.trim(),
      incidentDate: new Date().toISOString(),
    });
    setIncidentSaving(false);
    if (res.ok) {
      setIncidentModalOpen(false);
      onNavigate('log');
    }
  };

  const handleCopySql = async () => {
    try {
      await navigator.clipboard.writeText(callerCheckerSql);
      onNotify('Copied community_caller_reports SQL to clipboard. Run it in Supabase SQL Editor.');
    } catch {
      onNotify('Unable to copy automatically. Open supabase/caller_checker.sql in the project.');
    }
  };

  const handleRetryConnection = async () => {
    setLookupError(null);
    await loadOwnReports();
    if (assessment && assessment.dataSource !== 'demo') {
      await runCheck(assessment.countryCode || countryCode, assessment.nationalDigits, undefined, false);
    }
  };

  const handleSubmitReport = async (e: FormEvent) => {
    e.preventDefault();
    setReportFormError(null);
    setReportFormSuccess(null);

    if (!userId && isCloudConfigured) {
      setReportFormError('Please sign in to submit a suspicious caller report to Supabase.');
      return;
    }

    const parsed = validateAndNormalizePhone(reportCountryCode, reportPhone);
    if (!parsed.valid) {
      setReportFormError(parsed.error ?? 'Enter a valid phone number.');
      return;
    }

    if (DEMO_CALLER_RECORDS.some((d) => d.phoneE164 === parsed.phoneE164)) {
      setReportFormError('Demo sample numbers cannot be reported. Enter a real suspicious number instead.');
      return;
    }

    const trimmedDesc = reportDescription.trim();
    if (trimmedDesc.length < 10) {
      setReportFormError('Please add a brief description (at least 10 characters) of what happened.');
      return;
    }
    if (trimmedDesc.length > 1000) {
      setReportFormError('Description must be 1000 characters or fewer.');
      return;
    }
    if (!reportDate || reportDate > todayInputValue()) {
      setReportFormError('Select a valid report date (not in the future).');
      return;
    }

    setSubmittingReport(true);
    try {
      let saved: CallerReport;
      let savedToCloud = false;

      if (canUseCloud && userId) {
        try {
          saved = await createCallerReport(userId, {
            phoneE164: parsed.phoneE164,
            displayNumber: parsed.displayNumber,
            countryCode: parsed.countryCode || reportCountryCode,
            scamCategory: reportCategory,
            description: trimmedDesc,
            incidentDate: reportDate,
          });
          savedToCloud = true;
          setSchemaMissing(false);
          setReportFormSuccess(
            `Report saved to community_caller_reports for ${parsed.displayNumber}. It starts as Unverified (community-submitted) and never exposes your account ID or description to other users.`
          );
          onNotify('Suspicious caller report saved to Supabase.');
        } catch (err) {
          if (isMissingCallerSchemaError(err)) {
            setSchemaMissing(true);
            setReportFormError(
              'Table "public.community_caller_reports" was not found in Supabase. Run supabase/caller_checker.sql in Supabase SQL Editor, then click Retry Connection.'
            );
            return;
          }
          throw err;
        }
      } else {
        saved = {
          id: `cr-local-${Date.now()}`,
          phoneE164: parsed.phoneE164,
          displayNumber: parsed.displayNumber,
          countryCode: parsed.countryCode || reportCountryCode,
          scamCategory: reportCategory,
          description: trimmedDesc,
          incidentDate: reportDate,
          verificationStatus: 'unverified',
          createdAt: new Date().toISOString(),
        };
        const next = [saved, ...ownReports];
        saveCallerReports(next);
        setReportFormSuccess(
          `Report saved locally in this browser for ${parsed.displayNumber}. Sign in with Supabase configured to share anonymized counts with the community.`
        );
        onNotify('Caller report saved locally.');
      }

      const nextOwnReports = [saved, ...ownReports.filter((r) => r.id !== saved.id)];
      setOwnReports(nextOwnReports);
      setReportDescription('');
      setReportPhone('');
      setReportDate(todayInputValue());

      // Automatically refresh or show updated community report count for the reported number
      if (savedToCloud || (assessment && assessment.phoneE164 === parsed.phoneE164)) {
        setCountryCode(parsed.countryCode || reportCountryCode);
        setPhoneInput(parsed.nationalDigits);
        void runCheck(
          parsed.countryCode || reportCountryCode,
          parsed.nationalDigits,
          nextOwnReports,
          false
        );
      }
    } catch (err) {
      setReportFormError(err instanceof Error ? err.message : 'Could not submit caller report.');
    } finally {
      setSubmittingReport(false);
    }
  };

  const handleDeleteReport = async (report: CallerReport) => {
    try {
      if (canUseCloud && userId && !schemaMissing && !report.id.startsWith('cr-local-')) {
        await removeCallerReport(userId, report.id);
      }
      const next = ownReports.filter((r) => r.id !== report.id);
      setOwnReports(next);
      if (!canUseCloud || schemaMissing || report.id.startsWith('cr-local-')) {
        saveCallerReports(next);
      }
      onNotify('Caller report deleted.');
      if (assessment && assessment.phoneE164 === report.phoneE164 && assessment.dataSource !== 'demo') {
        void runCheck(assessment.countryCode || countryCode, assessment.nationalDigits, next, false);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Could not delete report.');
    }
  };

  const riskMeta = assessment ? RISK_THEME[assessment.riskLevel] : null;
  const RiskIcon = riskMeta?.Icon ?? HelpCircle;

  return (
    <div className="space-y-6">
      {/* Hero Header */}
      <section className="relative overflow-hidden rounded-2xl border border-slate-200 dark:border-[#398BFF]/25 cyber-card p-6 sm:p-7">
        <div
          className="pointer-events-none absolute -top-24 -right-24 w-72 h-72 rounded-full bg-gradient-to-br from-[#25D9C2]/20 via-[#398BFF]/15 to-[#9B6BFF]/20 blur-3xl"
          aria-hidden="true"
        />
        <div className="relative flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">
          <div className="space-y-2 max-w-2xl">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-[11px] font-semibold bg-[#25D9C2]/15 text-teal-800 dark:text-[#5EEAD4] border border-[#25D9C2]/30">
              <Phone className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Connected to community_caller_reports</span>
            </div>
            <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white">
              Suspicious Caller Checker
            </h2>
            <p className="text-sm text-slate-600 dark:text-[#B4C4DF] leading-relaxed">
              Check whether an unknown phone number has verified advisories or anonymized community scam reports stored in Supabase. Unknown numbers are never assumed fraudulent.
            </p>
          </div>

          <div className="grid grid-cols-2 sm:flex sm:flex-wrap gap-2.5 shrink-0">
            <div className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-white/80 dark:bg-white/[0.04] border border-slate-200 dark:border-white/[0.08] text-xs font-medium text-slate-700 dark:text-[#CBD5E1]">
              <Lock className="w-3.5 h-3.5 text-[#25D9C2] shrink-0" aria-hidden="true" />
              <span>No contacts access</span>
            </div>
            <div className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-white/80 dark:bg-white/[0.04] border border-slate-200 dark:border-white/[0.08] text-xs font-medium text-slate-700 dark:text-[#CBD5E1]">
              <PhoneOff className="w-3.5 h-3.5 text-[#9B6BFF] shrink-0" aria-hidden="true" />
              <span>No call recording</span>
            </div>
          </div>
        </div>
      </section>

      {/* Missing Schema Banner (only shown if public.community_caller_reports or RPC isn't found) */}
      {isCloudConfigured && schemaMissing && (
        <div className="rounded-2xl border border-amber-500/35 bg-amber-500/10 dark:bg-[#F5B749]/10 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <Database className="w-5 h-5 text-amber-600 dark:text-[#FCD34D] shrink-0 mt-0.5" aria-hidden="true" />
            <div className="text-xs sm:text-sm text-amber-950 dark:text-[#FDE68A] space-y-0.5">
              <p className="font-semibold">Supabase community_caller_reports schema not detected</p>
              <p className="text-amber-800 dark:text-[#FDE68A]/85">
                Ensure <span className="font-mono">public.community_caller_reports</span> and both lookup RPC functions from <span className="font-mono">supabase/caller_checker.sql</span> have been run in your Supabase SQL Editor, then click Retry.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleRetryConnection()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold border border-amber-600/40 bg-white/70 dark:bg-white/[0.06] text-amber-900 dark:text-[#FDE68A] hover:bg-white dark:hover:bg-white/[0.12] transition-colors whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Retry</span>
            </button>
            <button
              type="button"
              onClick={handleCopySql}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-amber-600 hover:bg-amber-700 text-white transition-colors whitespace-nowrap"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Copy SQL</span>
            </button>
          </div>
        </div>
      )}

      {/* Phone Number Input Card */}
      <section className="rounded-2xl border border-slate-200 dark:border-[#398BFF]/20 cyber-card p-5 sm:p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Enter Incoming Phone Number
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
              Queries real community reports in <span className="font-mono">public.community_caller_reports</span>. No telecom lookup API is connected and no reputation scores are fabricated.
            </p>
          </div>
        </div>

        <form onSubmit={handleCheckSubmit} noValidate className="space-y-3">
          <div className="flex flex-col md:flex-row gap-3">
            <div className="md:w-56 shrink-0">
              <label htmlFor="caller-country-code" className="sr-only">
                Country code
              </label>
              <select
                id="caller-country-code"
                value={countryCode}
                onChange={(e) => {
                  setCountryCode(e.target.value);
                  setValidationError(null);
                }}
                className="w-full h-12 px-3.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm font-medium text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
              >
                {COUNTRY_CODES.map((c) => (
                  <option key={c.code} value={c.code}>
                    {c.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="relative flex-1">
              <label htmlFor="caller-phone-input" className="sr-only">
                Phone number
              </label>
              <Phone
                className="pointer-events-none absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-[#25D9C2]"
                aria-hidden="true"
              />
              <input
                id="caller-phone-input"
                type="tel"
                inputMode="tel"
                autoComplete="off"
                value={phoneInput}
                onChange={(e) => {
                  setPhoneInput(e.target.value);
                  if (validationError) setValidationError(null);
                }}
                placeholder={selectedCountryMeta.placeholder}
                className={`w-full h-12 pl-10 pr-10 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border text-sm font-mono tracking-wide text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#64748B] focus:outline-none focus:ring-2 focus:ring-[#398BFF] ${
                  validationError
                    ? 'border-rose-500 dark:border-[#FF5D6C]'
                    : 'border-slate-300 dark:border-[#398BFF]/25'
                }`}
              />
              {phoneInput && (
                <button
                  type="button"
                  onClick={() => {
                    setPhoneInput('');
                    setValidationError(null);
                  }}
                  aria-label="Clear phone number"
                  className="absolute right-3 top-1/2 -translate-y-1/2 p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-white"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>

            <button
              type="submit"
              disabled={checking}
              className="h-12 px-6 rounded-xl inline-flex items-center justify-center gap-2 text-sm font-semibold text-white bg-gradient-to-r from-[#398BFF] via-[#6B7BFF] to-[#9B6BFF] hover:from-[#4A96FF] hover:to-[#A87BFF] shadow-[0_8px_24px_-8px_rgba(57,139,255,0.6)] disabled:opacity-60 transition-all duration-200 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#398BFF]"
            >
              {checking ? (
                <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              ) : (
                <Search className="w-4 h-4" aria-hidden="true" />
              )}
              <span>{checking ? 'Checking...' : 'Check Caller'}</span>
            </button>
          </div>

          {validationError && (
            <p className="text-xs font-medium text-rose-600 dark:text-[#FF8DA0]" role="alert">
              {validationError}
            </p>
          )}

          {lookupError && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 flex items-start gap-2.5 text-xs text-rose-700 dark:text-[#FF8DA0]"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{lookupError}</span>
            </div>
          )}
        </form>

        {/* Optional Fictional UI Preview Buttons (Strictly separated from real community reports) */}
        <div className="pt-2 border-t border-slate-200 dark:border-white/[0.07] flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-[#8DA2C6] mr-1">
            <Info className="w-3.5 h-3.5 text-[#9B6BFF]" aria-hidden="true" />
            UI Preview (Fictional Demo Only — Not Real Reports):
          </span>
          {DEMO_CALLER_RECORDS.map((demo) => (
            <button
              key={demo.phoneE164}
              type="button"
              onClick={() => handleTryDemo(demo)}
              className="px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-[#9B6BFF]/25 bg-slate-50 hover:bg-slate-100 dark:bg-white/[0.04] dark:hover:bg-[#9B6BFF]/15 text-slate-700 dark:text-[#CBD5E1] transition-colors inline-flex items-center gap-1.5"
            >
              <span
                className={`w-2 h-2 rounded-full ${
                  demo.riskLevel === 'high'
                    ? 'bg-[#FF5D6C]'
                    : demo.riskLevel === 'moderate'
                      ? 'bg-[#F5B749]'
                      : 'bg-[#25D9C2]'
                }`}
                aria-hidden="true"
              />
              <span>{demo.label}</span>
              <span className="font-mono text-[11px] text-slate-500 dark:text-[#8DA2C6]">
                {demo.displayNumber}
              </span>
            </button>
          ))}
        </div>
      </section>

      {/* Assessment Result Card */}
      {assessment && riskMeta && (
        <section
          aria-live="polite"
          className={`rounded-2xl border bg-gradient-to-br p-5 sm:p-6 space-y-5 cyber-card ${riskMeta.banner}`}
        >
          <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
            <div className="flex items-start gap-4 min-w-0">
              <div
                className={`w-12 h-12 rounded-2xl flex items-center justify-center shrink-0 shadow-lg ${riskMeta.iconBg}`}
              >
                <RiskIcon className="w-6 h-6" aria-hidden="true" />
              </div>
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-lg sm:text-xl font-bold text-slate-900 dark:text-white tracking-tight">
                    {assessment.displayNumber}
                  </span>
                  <span
                    className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${riskMeta.badge}`}
                  >
                    {riskMeta.label}
                  </span>
                  {assessment.dataSource === 'demo' && (
                    <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-violet-500/15 text-violet-700 dark:text-[#C4B5FD] border border-violet-500/35">
                      FICTIONAL DEMO ONLY
                    </span>
                  )}
                  {assessment.dataSource === 'supabase' && (
                    <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-[#25D9C2]/15 text-teal-800 dark:text-[#5EEAD4] border border-[#25D9C2]/30">
                      LIVE SUPABASE DATA
                    </span>
                  )}
                </div>
                <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
                  {riskMeta.headline}
                </p>
                <p className="text-xs text-slate-500 dark:text-[#98A8C8]">
                  Normalized ID: <span className="font-mono">{assessment.phoneE164}</span> · Total associated reports:{' '}
                  <span className="font-mono font-semibold text-slate-900 dark:text-white">
                    {assessment.reputation.totalReports}
                  </span>
                </p>
              </div>
            </div>

            {assessment.reputation.latestReportDate && (
              <div className="text-left md:text-right shrink-0">
                <p className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-[#8DA2C6]">
                  Latest Report
                </p>
                <p className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                  {formatDateLabel(assessment.reputation.latestReportDate)}
                </p>
              </div>
            )}
          </div>

          {/* Honest Unknown State */}
          {assessment.riskLevel === 'unknown' && (
            <div className="rounded-xl border border-[#398BFF]/25 bg-white/75 dark:bg-[#080D1B]/60 p-4 flex items-start gap-3">
              <Info className="w-5 h-5 text-[#398BFF] shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-1 text-xs sm:text-sm text-slate-700 dark:text-[#CBD5E1]">
                <p className="font-semibold text-slate-900 dark:text-white">
                  Insufficient information to determine caller safety.
                </p>
                <p>
                  No verified advisories or community reports exist for this number in <span className="font-mono">community_caller_reports</span>. That does <strong>not</strong> prove the caller is safe — and an unknown number is <strong>not</strong> automatically fraudulent. Verify independently before sharing information or money.
                </p>
              </div>
            </div>
          )}

          {/* Demo Record Disclaimer */}
          {assessment.dataSource === 'demo' && assessment.demoRecord && (
            <div className="rounded-xl border border-[#9B6BFF]/35 bg-violet-500/10 p-3.5 text-xs text-violet-900 dark:text-[#DDD6FE] flex items-start gap-2.5">
              <Info className="w-4 h-4 text-[#9B6BFF] shrink-0 mt-0.5" aria-hidden="true" />
              <p>
                <strong>Fictional Demo Preview (Not a real community report):</strong>{' '}
                {assessment.demoRecord.reputationNote}
              </p>
            </div>
          )}

          {/* Report Breakdown Stats (strictly counts — verified vs community-submitted) */}
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <div className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/75 dark:bg-[#080D1B]/55 p-4">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-[#98A8C8]">
                <Search className="w-4 h-4 text-[#398BFF]" aria-hidden="true" />
                <span>Total Reports</span>
              </div>
              <p className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
                {assessment.reputation.totalReports}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6] mt-0.5">
                All associated records
              </p>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/75 dark:bg-[#080D1B]/55 p-4">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-[#98A8C8]">
                <BadgeCheck className="w-4 h-4 text-[#25D9C2]" aria-hidden="true" />
                <span>Verified Information</span>
              </div>
              <p className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
                {assessment.reputation.verifiedReports}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6] mt-0.5">
                Reviewed & confirmed
              </p>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/75 dark:bg-[#080D1B]/55 p-4">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-[#98A8C8]">
                <Users className="w-4 h-4 text-[#F5B749]" aria-hidden="true" />
                <span>Community Reports</span>
              </div>
              <p className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
                {assessment.reputation.unverifiedReports}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6] mt-0.5">
                User-submitted (unverified)
              </p>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/75 dark:bg-[#080D1B]/55 p-4">
              <div className="flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-[#98A8C8]">
                <ShieldAlert className="w-4 h-4 text-[#9B6BFF]" aria-hidden="true" />
                <span>Distinct Reporters</span>
              </div>
              <p className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
                {assessment.reputation.distinctReporters}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6] mt-0.5">
                Anonymized unique count
              </p>
            </div>
          </div>

          {/* Reported Scam Categories & Format Observations */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/70 dark:bg-[#080D1B]/50 p-4 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-[#98A8C8]">
                Reported Scam Categories
              </h4>
              {assessment.reputation.categories.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                  No scam categories have been reported for this number yet.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {assessment.reputation.categories.map((cat) => {
                    const max = Math.max(
                      ...assessment.reputation.categories.map((c) => c.count),
                      1
                    );
                    const pct = Math.max(12, Math.round((cat.count / max) * 100));
                    return (
                      <div key={cat.category} className="space-y-1">
                        <div className="flex items-center justify-between text-xs gap-2">
                          <span className="font-medium text-slate-800 dark:text-slate-100 truncate">
                            {cat.category}
                          </span>
                          <span className="font-mono text-slate-600 dark:text-[#B4C4DF] shrink-0">
                            {cat.count} {cat.count === 1 ? 'report' : 'reports'}
                          </span>
                        </div>
                        <div className="h-2 rounded-full bg-slate-200 dark:bg-white/[0.07] overflow-hidden">
                          <div
                            className={`h-full rounded-full bg-gradient-to-r ${riskMeta.barColor}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/70 dark:bg-[#080D1B]/50 p-4 space-y-3">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-[#98A8C8]">
                Risk Indicators & Format Notes
              </h4>
              <ul className="space-y-2 text-xs text-slate-700 dark:text-[#CBD5E1]">
                {assessment.reputation.verifiedReports > 0 && (
                  <li className="flex items-start gap-2">
                    <BadgeCheck className="w-4 h-4 text-[#25D9C2] shrink-0 mt-0.5" aria-hidden="true" />
                    <span>
                      <strong>Verified information:</strong> {assessment.reputation.verifiedReports}{' '}
                      reviewed {assessment.reputation.verifiedReports === 1 ? 'report' : 'reports'}.
                    </span>
                  </li>
                )}
                {assessment.reputation.unverifiedReports > 0 && (
                  <li className="flex items-start gap-2">
                    <Users className="w-4 h-4 text-[#F5B749] shrink-0 mt-0.5" aria-hidden="true" />
                    <span>
                      <strong>Community-submitted (unverified):</strong>{' '}
                      {assessment.reputation.unverifiedReports}{' '}
                      {assessment.reputation.unverifiedReports === 1 ? 'report' : 'reports'}.
                    </span>
                  </li>
                )}
                {assessment.formatNotes.map((note, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <Info className="w-4 h-4 text-[#398BFF] shrink-0 mt-0.5" aria-hidden="true" />
                    <span>{note}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Available Community Report Entries (Sanitized, Zero PII) */}
          <div className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/70 dark:bg-[#080D1B]/50 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-[#98A8C8]">
                Available Community Reports (Anonymized)
              </h4>
              <span className="text-[11px] text-slate-500 dark:text-[#8DA2C6]">
                Reporter IDs & free-text notes are kept private
              </span>
            </div>

            {assessment.communityEntries.length > 0 ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {assessment.communityEntries.map((entry) => {
                  const isVerified = entry.verificationStatus === 'verified';
                  return (
                    <div
                      key={entry.id}
                      className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-slate-50/80 dark:bg-[#101A30]/75 p-3 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider ${
                            isVerified
                              ? 'bg-teal-500/15 text-teal-800 dark:text-[#5EEAD4]'
                              : 'bg-amber-500/15 text-amber-800 dark:text-[#FCD34D]'
                          }`}
                        >
                          {isVerified ? (
                            <BadgeCheck className="w-3 h-3" aria-hidden="true" />
                          ) : (
                            <Users className="w-3 h-3" aria-hidden="true" />
                          )}
                          <span>{isVerified ? 'Verified' : 'Community (Unverified)'}</span>
                        </span>
                      </div>
                      <p className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                        {entry.scamCategory}
                      </p>
                      <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6] flex items-center gap-1">
                        <Calendar className="w-3 h-3 shrink-0" aria-hidden="true" />
                        <span>Reported for {formatDateLabel(entry.reportDate)}</span>
                      </p>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                {assessment.communityEntriesNote ??
                  'No community report entries are available for this number yet.'}
              </p>
            )}
          </div>

          {/* Caller ID Spoofing Explanation */}
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.08] dark:bg-[#F5B749]/[0.08] p-3.5 flex items-start gap-3">
            <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-[#FCD34D] shrink-0 mt-0.5" aria-hidden="true" />
            <p className="text-xs text-amber-950 dark:text-[#FDE68A] leading-relaxed">
              <strong>Caller ID can be spoofed:</strong> Scammers can make a call look like a local number, bank helpline, or government office. A clean lookup or legitimate-looking caller ID is never proof of authenticity. Always hang up and call back using an official published number.
            </p>
          </div>

          {/* Safety Actions Bar */}
          <div className="flex flex-wrap gap-2.5 pt-1">
            <button
              type="button"
              onClick={handleJumpToReport}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#A87BFF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] transition-all"
            >
              <ShieldAlert className="w-4 h-4" aria-hidden="true" />
              <span>Report Suspicious Caller</span>
            </button>

            <button
              type="button"
              onClick={handleOpenIncidentModal}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold border border-[#25D9C2]/40 bg-[#25D9C2]/10 hover:bg-[#25D9C2]/20 text-teal-800 dark:text-[#5EEAD4] transition-colors"
            >
              <ClipboardPlus className="w-4 h-4" aria-hidden="true" />
              <span>Add to Incident Log</span>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('emergency')}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold text-white bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] hover:from-[#FF5E6E] hover:to-[#FF8B54] shadow-[0_6px_18px_-6px_rgba(255,77,94,0.45)] transition-all"
            >
              <PhoneOff className="w-4 h-4" aria-hidden="true" />
              <span>Emergency Lockdown Protocol</span>
            </button>

            <button
              type="button"
              onClick={() => onNavigate('overview')}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-medium border border-slate-300 dark:border-white/[0.14] bg-white/70 dark:bg-white/[0.04] hover:bg-slate-100 dark:hover:bg-white/[0.08] text-slate-700 dark:text-[#CBD5E1] transition-colors"
            >
              <ArrowLeft className="w-4 h-4" aria-hidden="true" />
              <span>Return to Dashboard</span>
            </button>
          </div>
        </section>
      )}

      {/* Always-visible Spoofing Reminder when no assessment yet */}
      {!assessment && (
        <div className="rounded-2xl border border-[#398BFF]/20 bg-gradient-to-r from-[#398BFF]/[0.07] via-[#9B6BFF]/[0.06] to-[#25D9C2]/[0.07] p-4 flex items-start gap-3">
          <Info className="w-5 h-5 text-[#398BFF] shrink-0 mt-0.5" aria-hidden="true" />
          <div className="text-xs sm:text-sm text-slate-700 dark:text-[#CBD5E1] leading-relaxed">
            <strong className="text-slate-900 dark:text-white">Important: Caller ID can be spoofed.</strong>{' '}
            Scammers frequently disguise calls as banks, police, or courier offices. Never trust a caller solely because a number appears familiar, local, or has no reports yet.
          </div>
        </div>
      )}

      {/* 6 Suspicious Call Warning Signs */}
      <section className="space-y-3.5">
        <div>
          <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            Suspicious Call Warning Signs
          </h3>
          <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
            Hang up immediately if a caller shows any of these red flags — regardless of what number appears on screen.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
          {SUSPICIOUS_CALL_WARNING_SIGNS.map((sign) => {
            const theme = WARNING_ACCENTS[sign.accent];
            const Icon = theme.Icon;
            return (
              <article
                key={sign.id}
                className={`rounded-2xl border bg-gradient-to-br p-4 space-y-2 transition-transform duration-200 hover:-translate-y-0.5 ${theme.card}`}
              >
                <div className="flex items-center gap-2.5">
                  <span className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 ${theme.icon}`}>
                    <Icon className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-white leading-snug">
                    {sign.title}
                  </h4>
                </div>
                <p className="text-xs text-slate-600 dark:text-[#B4C4DF] leading-relaxed">
                  {sign.detail}
                </p>
              </article>
            );
          })}
        </div>
      </section>

      {/* Report Suspicious Caller + Your Private Submitted Reports */}
      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6">
        <section
          ref={reportFormRef}
          className="xl:col-span-3 rounded-2xl border border-slate-200 dark:border-[#9B6BFF]/25 cyber-card p-5 sm:p-6 space-y-4"
        >
          <div className="space-y-1">
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Report Suspicious Caller
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
              Saves securely to <span className="font-mono">public.community_caller_reports</span>. Your account ID and description stay strictly private and are never shown to other users.
            </p>
          </div>

          {!userId && isCloudConfigured ? (
            <div className="rounded-xl border border-[#398BFF]/30 bg-[#398BFF]/[0.08] p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <p className="text-sm font-semibold text-slate-900 dark:text-white">
                  Sign in required to submit reports
                </p>
                <p className="text-xs text-slate-600 dark:text-[#B4C4DF]">
                  Reports require an authenticated account under Row Level Security to prevent spam and protect reporter privacy.
                </p>
              </div>
              <button
                type="button"
                onClick={onOpenAuth}
                className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl text-xs font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] shrink-0 whitespace-nowrap"
              >
                <LogIn className="w-4 h-4" aria-hidden="true" />
                <span>Sign In</span>
              </button>
            </div>
          ) : (
            <form onSubmit={handleSubmitReport} noValidate className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label
                    htmlFor="report-country-code"
                    className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1.5"
                  >
                    Country Code
                  </label>
                  <select
                    id="report-country-code"
                    value={reportCountryCode}
                    onChange={(e) => setReportCountryCode(e.target.value)}
                    className="w-full h-11 px-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                  >
                    {COUNTRY_CODES.map((c) => (
                      <option key={c.code} value={c.code}>
                        {c.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="sm:col-span-2">
                  <label
                    htmlFor="report-phone"
                    className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1.5"
                  >
                    Suspicious Phone Number
                  </label>
                  <input
                    id="report-phone"
                    type="tel"
                    inputMode="tel"
                    autoComplete="off"
                    value={reportPhone}
                    onChange={(e) => setReportPhone(e.target.value)}
                    placeholder="98765 43210"
                    className="w-full h-11 px-3.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm font-mono text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#64748B] focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="report-category"
                    className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1.5"
                  >
                    Scam Category
                  </label>
                  <select
                    id="report-category"
                    value={reportCategory}
                    onChange={(e) => setReportCategory(e.target.value)}
                    className="w-full h-11 px-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                  >
                    {CALLER_SCAM_CATEGORIES.map((cat) => (
                      <option key={cat} value={cat}>
                        {cat}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="report-date"
                    className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1.5"
                  >
                    Date of Incident
                  </label>
                  <input
                    id="report-date"
                    type="date"
                    max={todayInputValue()}
                    value={reportDate}
                    onChange={(e) => setReportDate(e.target.value)}
                    className="w-full h-11 px-3.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                  />
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label
                    htmlFor="report-description"
                    className="text-xs font-medium text-slate-700 dark:text-[#B4C4DF]"
                  >
                    Short Description
                  </label>
                  <span className="text-[11px] font-mono text-slate-500 dark:text-[#8DA2C6]">
                    {reportDescription.length}/1000
                  </span>
                </div>
                <textarea
                  id="report-description"
                  rows={3}
                  maxLength={1000}
                  value={reportDescription}
                  onChange={(e) => setReportDescription(e.target.value)}
                  placeholder="Describe what the caller claimed or demanded. Do not enter OTPs, bank account numbers, Aadhaar/PAN, passwords, or personal addresses."
                  className="w-full p-3.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-[#64748B] focus:outline-none focus:ring-2 focus:ring-[#398BFF] resize-y"
                />
              </div>

              {reportFormError && (
                <div
                  role="alert"
                  className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 flex items-start gap-2.5 text-xs text-rose-700 dark:text-[#FF8DA0]"
                >
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{reportFormError}</span>
                </div>
              )}

              {reportFormSuccess && (
                <div
                  role="status"
                  className="rounded-xl border border-teal-500/35 bg-teal-500/10 p-3 flex items-start gap-2.5 text-xs text-teal-900 dark:text-[#5EEAD4]"
                >
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                  <span>{reportFormSuccess}</span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6]">
                  Submitted reports begin as <strong>Unverified (Community-Submitted)</strong>.
                </p>
                <button
                  type="submit"
                  disabled={submittingReport}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4A96FF] hover:to-[#A87BFF] shadow-[0_6px_20px_-6px_rgba(155,107,255,0.55)] disabled:opacity-60 transition-all"
                >
                  {submittingReport ? (
                    <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                  ) : (
                    <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  )}
                  <span>{submittingReport ? 'Submitting...' : 'Submit Report'}</span>
                </button>
              </div>
            </form>
          )}
        </section>

        {/* Your Private Submitted Reports */}
        <section className="xl:col-span-2 rounded-2xl border border-slate-200 dark:border-[#25D9C2]/20 cyber-card p-5 sm:p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Your Submitted Reports
              </h3>
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                Private to your account under RLS.
              </p>
            </div>
            <div className="flex items-center gap-2">
              {canUseCloud && (
                <button
                  type="button"
                  onClick={() => void loadOwnReports()}
                  disabled={reportsLoading}
                  aria-label="Refresh your submitted reports"
                  className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:text-[#8DA2C6] dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${reportsLoading ? 'animate-spin' : ''}`} />
                </button>
              )}
              <span className="font-mono text-xs font-semibold px-2 py-0.5 rounded-md bg-[#25D9C2]/15 text-teal-800 dark:text-[#5EEAD4]">
                {ownReports.length}
              </span>
            </div>
          </div>

          {reportsLoading ? (
            <div className="py-10 flex items-center justify-center gap-2 text-xs text-slate-500 dark:text-[#8DA2C6]">
              <Loader2 className="w-4 h-4 animate-spin text-[#398BFF]" aria-hidden="true" />
              <span>Loading your reports...</span>
            </div>
          ) : reportsError ? (
            <p className="text-xs text-rose-600 dark:text-[#FF8DA0] bg-rose-500/10 border border-rose-500/25 rounded-xl p-3">
              {reportsError}
            </p>
          ) : ownReports.length === 0 ? (
            <div className="py-8 text-center rounded-xl border border-dashed border-slate-300 dark:border-white/[0.12] px-4">
              <Phone className="w-6 h-6 mx-auto text-slate-400 dark:text-[#64748B] mb-2" aria-hidden="true" />
              <p className="text-xs font-medium text-slate-700 dark:text-[#CBD5E1]">
                No caller reports submitted yet
              </p>
              <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6] mt-1">
                Reports you submit appear here privately and can be removed anytime.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
              {ownReports.map((report) => (
                <div
                  key={report.id}
                  className="rounded-xl border border-slate-200 dark:border-white/[0.08] bg-white/70 dark:bg-[#080D1B]/60 p-3.5 space-y-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => {
                          const cc = report.countryCode || '+91';
                          const national = report.phoneE164.startsWith(cc)
                            ? report.phoneE164.slice(cc.length)
                            : report.phoneE164;
                          setCountryCode(cc);
                          setPhoneInput(national);
                          void runCheck(cc, national, undefined, false);
                          window.scrollTo({ top: 0, behavior: 'smooth' });
                        }}
                        className="font-mono text-sm font-semibold text-slate-900 dark:text-white hover:text-[#398BFF] dark:hover:text-[#25D9C2] transition-colors truncate block"
                      >
                        {report.displayNumber}
                      </button>
                      <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6]">
                        {report.scamCategory} · {formatDateLabel(report.incidentDate)}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleDeleteReport(report)}
                      aria-label={`Delete report for ${report.displayNumber}`}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-600 hover:bg-rose-500/10 dark:hover:text-[#FF8DA0] transition-colors shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-[#B4C4DF] line-clamp-2">
                    {report.description}
                  </p>
                  <div className="flex items-center gap-2">
                    <span
                      className={`inline-flex items-center px-2 py-0.5 rounded-md text-[10px] font-semibold uppercase tracking-wider ${
                        report.verificationStatus === 'verified'
                          ? 'bg-teal-500/15 text-teal-800 dark:text-[#5EEAD4]'
                          : 'bg-amber-500/15 text-amber-800 dark:text-[#FCD34D]'
                      }`}
                    >
                      {report.verificationStatus === 'verified'
                        ? 'Verified'
                        : 'Community (Unverified)'}
                    </span>
                    {report.id.startsWith('cr-local-') && (
                      <span className="text-[10px] text-slate-500 dark:text-[#8DA2C6]">
                        Local only
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Privacy & Limitations Notice */}
      <section className="rounded-2xl border border-slate-200 dark:border-white/[0.08] bg-slate-100/70 dark:bg-white/[0.02] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-600 dark:text-[#8DA2C6]">
        <div className="flex items-start gap-2.5">
          <Lock className="w-4 h-4 text-[#25D9C2] shrink-0 mt-0.5" aria-hidden="true" />
          <p className="leading-relaxed">
            CallShield does not access your contacts, record calls, reveal real caller identities, or generate fabricated reputation scores. Community lookups expose anonymized counts and non-personal report metadata only.
          </p>
        </div>
      </section>

      {/* Quick Add to Incident Log Modal */}
      {incidentModalOpen && assessment && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="add-incident-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#04070F]/75 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-[#398BFF]/30 bg-white dark:bg-[#101A30] shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3
                  id="add-incident-title"
                  className="font-display text-lg font-semibold text-slate-900 dark:text-white"
                >
                  Add Caller to Incident Log
                </h3>
                <p className="text-xs text-slate-500 dark:text-[#8DA2C6] mt-0.5 font-mono">
                  {assessment.displayNumber}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIncidentModalOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-white"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmAddToIncidentLog} className="space-y-3.5">
              <div>
                <label
                  htmlFor="incident-quick-title"
                  className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1"
                >
                  Incident Title
                </label>
                <input
                  id="incident-quick-title"
                  type="text"
                  required
                  value={incidentTitle}
                  onChange={(e) => setIncidentTitle(e.target.value)}
                  className="w-full h-10 px-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>

              <div>
                <label
                  htmlFor="incident-quick-summary"
                  className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1"
                >
                  Summary
                </label>
                <textarea
                  id="incident-quick-summary"
                  rows={3}
                  value={incidentSummary}
                  onChange={(e) => setIncidentSummary(e.target.value)}
                  className="w-full p-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setIncidentModalOpen(false)}
                  className="px-4 py-2 rounded-xl text-xs font-medium text-slate-600 dark:text-[#B4C4DF] hover:bg-slate-100 dark:hover:bg-white/[0.06]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={incidentSaving}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold text-white bg-gradient-to-r from-[#25D9C2] to-[#398BFF] disabled:opacity-60"
                >
                  {incidentSaving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Save to Incident Log</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
