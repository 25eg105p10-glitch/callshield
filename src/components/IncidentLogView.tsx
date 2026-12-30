import { useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  FileText,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import {
  CallAssessment,
  IncidentReport,
  IncidentReportStatus,
  ThreatLevel,
} from '../types/scam';
import {
  analyzeCall,
  exportAssessmentsCsv,
  exportIncidentReportsCsv,
  formatAssessmentReport,
  formatIncidentReport,
} from '../utils/analyzer';
import { RiskBadge } from './RiskBadge';

interface ActionResult {
  ok: boolean;
  error?: string;
}

interface IncidentLogViewProps {
  assessments: CallAssessment[];
  analysesLoading?: boolean;
  analysesError?: string | null;
  onRefreshAnalyses?: () => Promise<void>;
  reports: IncidentReport[];
  reportsLoading?: boolean;
  reportsError?: string | null;
  isCloudSynced?: boolean;
  onRefreshReports?: () => Promise<void>;
  selectedAssessment: CallAssessment | null;
  onSelectAssessment: (assessment: CallAssessment | null) => void;
  onAddAssessment: (assessment: CallAssessment) => void;
  onToggleReported: (id: string) => void;
  onDeleteAssessment: (id: string) => void;
  onCreateReport: (input: {
    analysisId?: string | null;
    title: string;
    scamType: string;
    riskLevel: ThreatLevel;
    referenceNumber?: string;
    phoneNumber?: string;
    callerClaim?: string;
    summary: string;
    reportedAgency?: string;
    financialLossAmount?: number;
    currency?: string;
    status?: IncidentReportStatus;
    incidentDate?: string;
  }) => Promise<ActionResult>;
  onUpdateReportStatus: (id: string, status: IncidentReportStatus) => Promise<ActionResult>;
  onDeleteReport: (id: string) => Promise<ActionResult>;
  onNotify: (message: string) => void;
}

const FILTER_OPTIONS: Array<{ id: 'all' | ThreatLevel; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'moderate', label: 'Moderate' },
  { id: 'low', label: 'Low' },
];

const SCAM_TYPE_OPTIONS = [
  'Digital Arrest',
  'Police / CBI / ED Impersonation',
  'Customs / Courier Parcel',
  'Bank Account Freeze Threat',
  'UPI / Safe Account Extortion',
  'TRAI / SIM Disconnection',
  'Remote Access / Screen Share',
  'Other',
];

const RISK_LEVEL_OPTIONS: Array<{ value: ThreatLevel; label: string }> = [
  { value: 'low', label: 'Low Risk' },
  { value: 'moderate', label: 'Moderate Risk' },
  { value: 'high', label: 'High Risk' },
  { value: 'critical', label: 'Critical Risk' },
];

const REPORT_STATUS_OPTIONS: Array<{ value: IncidentReportStatus; label: string }> = [
  { value: 'draft', label: 'Draft' },
  { value: 'submitted', label: 'Submitted' },
  { value: 'under_review', label: 'Under Review' },
  { value: 'resolved', label: 'Resolved' },
];

function todayDateInput(): string {
  return new Date().toISOString().slice(0, 10);
}

function formatDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  });
}

function inferScamType(item?: CallAssessment): string {
  if (!item) return 'Digital Arrest';
  const ids = new Set(item.matchedSignals.map((s) => s.id));
  if (ids.has('digital-arrest')) return 'Digital Arrest';
  if (ids.has('courier-customs')) return 'Customs / Courier Parcel';
  if (ids.has('account-freeze')) return 'Bank Account Freeze Threat';
  if (ids.has('remote-access')) return 'Remote Access / Screen Share';
  if (ids.has('telecom-threat')) return 'TRAI / SIM Disconnection';
  if (ids.has('safe-account') || ids.has('payment-transfer')) return 'UPI / Safe Account Extortion';
  if (ids.has('authority-agency')) return 'Police / CBI / ED Impersonation';
  return 'Other';
}

export function IncidentLogView({
  assessments,
  analysesLoading = false,
  analysesError = null,
  onRefreshAnalyses,
  reports,
  reportsLoading = false,
  reportsError = null,
  isCloudSynced = false,
  onRefreshReports,
  selectedAssessment,
  onSelectAssessment,
  onAddAssessment,
  onToggleReported,
  onDeleteAssessment,
  onCreateReport,
  onUpdateReportStatus,
  onDeleteReport,
  onNotify,
}: IncidentLogViewProps) {
  const [activeTab, setActiveTab] = useState<'analyses' | 'reports'>(
    selectedAssessment ? 'analyses' : 'reports'
  );

  // Load incident reports and scan history independently when the Incident Log opens
  useEffect(() => {
    if (!isCloudSynced) return;
    if (onRefreshReports) {
      void onRefreshReports();
    }
    if (onRefreshAnalyses) {
      void onRefreshAnalyses();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isCloudSynced]);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<'all' | ThreatLevel>('all');
  const [showManualModal, setShowManualModal] = useState(false);
  const [showReportModal, setShowReportModal] = useState(false);
  const [selectedReport, setSelectedReport] = useState<IncidentReport | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [banner, setBanner] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Manual Call Log modal state
  const [mPhone, setMPhone] = useState('');
  const [mClaim, setMClaim] = useState('');
  const [mNotes, setMNotes] = useState('');

  // Formal Incident Report modal state
  const [rAnalysisId, setRAnalysisId] = useState<string | null>(null);
  const [rTitle, setRTitle] = useState('');
  const [rScamType, setRScamType] = useState('Digital Arrest');
  const [rRiskLevel, setRRiskLevel] = useState<ThreatLevel>('high');
  const [rDate, setRDate] = useState(todayDateInput());
  const [rDescription, setRDescription] = useState('');
  const [rPhone, setRPhone] = useState('');
  const [rClaim, setRClaim] = useState('');
  const [rRef, setRRef] = useState('');
  const [rAgency, setRAgency] = useState('National Cyber Crime Portal (1930)');
  const [rAmount, setRAmount] = useState('0');
  const [reportFormError, setReportFormError] = useState<string | null>(null);
  const [savingReport, setSavingReport] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const showBanner = (type: 'success' | 'error', message: string) => {
    setBanner({ type, message });
  };

  const filteredAnalyses = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assessments.filter((item) => {
      if (filter !== 'all' && item.level !== filter) return false;
      if (!q) return true;
      return (
        item.phoneNumber.toLowerCase().includes(q) ||
        item.callerClaim.toLowerCase().includes(q) ||
        item.transcript.toLowerCase().includes(q)
      );
    });
  }, [assessments, filter, search]);

  const filteredReports = useMemo(() => {
    const q = search.trim().toLowerCase();
    return reports.filter((r) => {
      if (filter !== 'all' && r.riskLevel !== filter) return false;
      if (!q) return true;
      return (
        r.title.toLowerCase().includes(q) ||
        r.scamType.toLowerCase().includes(q) ||
        r.phoneNumber.toLowerCase().includes(q) ||
        r.callerClaim.toLowerCase().includes(q) ||
        r.referenceNumber.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q)
      );
    });
  }, [reports, filter, search]);

  const handleManualSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!mPhone.trim() && !mClaim.trim() && !mNotes.trim()) {
      showBanner('error', 'Provide a phone number, claim, or note to save.');
      return;
    }
    const evaluated = analyzeCall({
      phoneNumber: mPhone,
      callerClaim: mClaim,
      transcript: mNotes,
    });
    const entry: CallAssessment = { ...evaluated, source: 'manual' };
    onAddAssessment(entry);
    setMPhone('');
    setMClaim('');
    setMNotes('');
    setShowManualModal(false);
    showBanner('success', 'Suspicious call logged and scored.');
    onNotify('Incident logged and assessed.');
  };

  const handleExportCsv = () => {
    if (activeTab === 'reports') {
      if (reports.length === 0) {
        showBanner('error', 'No incident reports available to export.');
        return;
      }
      exportIncidentReportsCsv(filteredReports.length > 0 ? filteredReports : reports);
      showBanner('success', 'Incident reports exported as CSV.');
      onNotify('Incident reports downloaded as CSV.');
      return;
    }

    if (assessments.length === 0) {
      showBanner('error', 'No call analyses available to export.');
      return;
    }
    exportAssessmentsCsv(filteredAnalyses.length > 0 ? filteredAnalyses : assessments);
    showBanner('success', 'Call analyses exported as CSV.');
    onNotify('Call analyses downloaded as CSV.');
  };

  const handleCopyText = async (id: string, text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      onNotify(`${label} copied.`);
      setTimeout(() => setCopiedId(null), 1600);
    } catch {
      showBanner('error', 'Unable to copy to clipboard automatically.');
    }
  };

  const openReportModal = (item?: CallAssessment) => {
    setReportFormError(null);
    setRAnalysisId(item?.id ?? null);
    setRTitle(item ? `${item.callerClaim} — Suspicious Call` : '');
    setRScamType(inferScamType(item));
    setRRiskLevel(item?.level ?? 'high');
    setRDate(item ? new Date(item.timestamp).toISOString().slice(0, 10) : todayDateInput());
    setRDescription(item?.transcript ?? '');
    setRPhone(item?.phoneNumber ?? '');
    setRClaim(item?.callerClaim ?? '');
    setRRef('');
    setRAgency('National Cyber Crime Portal (1930)');
    setRAmount('0');
    setShowReportModal(true);
  };

  const handleReportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setReportFormError(null);

    const cleanTitle = rTitle.trim();
    const cleanDesc = rDescription.trim();
    if (!cleanTitle) {
      setReportFormError('Please enter an incident title.');
      return;
    }
    if (!cleanDesc) {
      setReportFormError('Please enter a short description of what happened.');
      return;
    }
    if (!rDate) {
      setReportFormError('Please select the incident date.');
      return;
    }

    const parsedLoss = Number(rAmount);
    if (!Number.isFinite(parsedLoss) || parsedLoss < 0) {
      setReportFormError('Financial loss amount must be 0 or greater.');
      return;
    }

    setSavingReport(true);
    try {
      const incidentIso = new Date(`${rDate}T12:00:00.000Z`).toISOString();
      const res = await onCreateReport({
        analysisId: rAnalysisId,
        title: cleanTitle,
        scamType: rScamType,
        riskLevel: rRiskLevel,
        referenceNumber: rRef.trim(),
        phoneNumber: rPhone.trim() || 'Unknown number',
        callerClaim: rClaim.trim() || rScamType,
        summary: cleanDesc,
        reportedAgency: rAgency.trim(),
        financialLossAmount: parsedLoss,
        currency: 'INR',
        status: rRef.trim() ? 'submitted' : 'draft',
        incidentDate: incidentIso,
      });

      if (!res.ok) {
        const msg = res.error || 'Could not save incident report. Please try again.';
        setReportFormError(msg);
        showBanner('error', msg);
        return;
      }

      setShowReportModal(false);
      setActiveTab('reports');
      showBanner('success', `Incident report "${cleanTitle}" saved.`);
    } finally {
      setSavingReport(false);
    }
  };

  const handleStatusChange = async (id: string, status: IncidentReportStatus) => {
    const res = await onUpdateReportStatus(id, status);
    if (!res.ok) {
      showBanner('error', res.error || 'Could not update report status.');
      return;
    }
    if (selectedReport?.id === id) {
      setSelectedReport({ ...selectedReport, status, updatedAt: new Date().toISOString() });
    }
    showBanner('success', 'Incident status updated.');
  };

  const handleConfirmDeleteReport = async (id: string) => {
    setDeletingId(id);
    try {
      const res = await onDeleteReport(id);
      if (!res.ok) {
        showBanner('error', res.error || 'Could not delete incident report.');
        return;
      }
      setConfirmDeleteId(null);
      if (selectedReport?.id === id) {
        setSelectedReport(null);
      }
      showBanner('success', 'Incident report deleted.');
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-xl sm:text-2xl font-bold text-slate-900 dark:text-slate-100">
            Incident Log &amp; Reports
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Create, inspect, and manage private incident reports and call analyses. Export any view as CSV.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {isCloudSynced && (
            activeTab === 'reports' ? onRefreshReports : onRefreshAnalyses
          ) && (
            <button
              type="button"
              disabled={activeTab === 'reports' ? reportsLoading : analysesLoading}
              onClick={() =>
                void (activeTab === 'reports' ? onRefreshReports?.() : onRefreshAnalyses?.())
              }
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap"
              aria-label={
                activeTab === 'reports' ? 'Refresh incident reports' : 'Refresh scan history'
              }
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${
                  (activeTab === 'reports' ? reportsLoading : analysesLoading)
                    ? 'animate-spin'
                    : ''
                }`}
                aria-hidden="true"
              />
              <span>Refresh</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Export CSV</span>
          </button>
          {activeTab === 'analyses' ? (
            <button
              type="button"
              onClick={() => setShowManualModal(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] text-white text-xs font-semibold whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Log Call</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => openReportModal()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] text-white text-xs font-semibold whitespace-nowrap"
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              <span>New Report</span>
            </button>
          )}
        </div>
      </div>

      {/* Inline Success / Error Feedback Banner */}
      {banner && (
        <div
          role={banner.type === 'error' ? 'alert' : 'status'}
          className={`flex items-start justify-between gap-3 px-4 py-3 rounded-lg border text-xs font-medium ${
            banner.type === 'success'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-800 dark:text-emerald-200'
              : 'bg-red-500/10 border-red-500/30 text-red-800 dark:text-red-200'
          }`}
        >
          <span className="flex items-center gap-2 leading-relaxed">
            {banner.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
            ) : (
              <AlertCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
            )}
            <span>{banner.message}</span>
          </span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="p-0.5 rounded hover:bg-black/10 dark:hover:bg-white/10 shrink-0"
            aria-label="Dismiss message"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      {/* Section View Switcher */}
      <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 w-fit">
        <button
          type="button"
          onClick={() => setActiveTab('reports')}
          className={`px-3.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
            activeTab === 'reports'
              ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          Incident Reports ({reports.length})
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('analyses')}
          className={`px-3.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
            activeTab === 'analyses'
              ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          Call Analyses ({assessments.length})
        </button>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={
              activeTab === 'reports'
                ? 'Search title, scam type, description, or reference...'
                : 'Search by number, agency, or keyword...'
            }
            aria-label="Search incidents"
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-white dark:bg-[#101A30] border border-slate-200 dark:border-[#398BFF]/15 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
          />
        </div>

        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 overflow-x-auto">
          {FILTER_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setFilter(opt.id)}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                filter === opt.id
                  ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {/* Main Table */}
      {activeTab === 'reports' ? (
        <section className="rounded-2xl cyber-card overflow-hidden">
          {reportsError && !reportsLoading && (
            <div
              role="alert"
              className="m-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-800 dark:text-red-200"
            >
              <span className="flex items-start gap-2 leading-relaxed">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{reportsError}</span>
              </span>
              {onRefreshReports && (
                <button
                  type="button"
                  onClick={() => void onRefreshReports()}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md bg-red-600 hover:bg-red-700 text-white font-semibold shrink-0"
                >
                  <RefreshCw className="w-3 h-3" aria-hidden="true" />
                  <span>Retry</span>
                </button>
              )}
            </div>
          )}

          {reportsLoading && reports.length === 0 ? (
            <div className="py-14 px-6 text-center space-y-2.5" role="status" aria-live="polite">
              <Loader2
                className="w-5 h-5 text-cyan-600 dark:text-cyan-400 animate-spin mx-auto"
                aria-hidden="true"
              />
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Loading incident reports...
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Fetching your saved reports from Supabase.
              </p>
            </div>
          ) : reportsError && reports.length === 0 ? (
            <div className="pb-12 pt-4 px-6 text-center space-y-2">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Could not load your saved reports
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Review the error details above or click Retry to fetch again from Supabase.
              </p>
            </div>
          ) : filteredReports.length === 0 ? (
            <div className="py-14 px-6 text-center space-y-3">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                {reports.length === 0 ? 'No incident reports saved yet' : 'No incident reports match your filter'}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                {reports.length === 0
                  ? isCloudSynced
                    ? 'Log a suspicious call or digital arrest attempt. If you already saved reports in Supabase Table Editor, verify your account matches user_id and the RLS SELECT policy is enabled.'
                    : 'Log a suspicious call or digital arrest attempt with title, scam type, date, risk level, and full description.'
                  : 'Try clearing the search query or selecting All risk levels.'}
              </p>
              {reports.length === 0 && (
                <div className="flex items-center justify-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => openReportModal()}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] text-white text-xs font-semibold"
                  >
                    <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Create First Report</span>
                  </button>
                  {isCloudSynced && onRefreshReports && (
                    <button
                      type="button"
                      onClick={() => void onRefreshReports()}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Refresh</span>
                    </button>
                  )}
                </div>
              )}
            </div>
          ) : (
            <div className="p-4 sm:p-5 grid grid-cols-1 md:grid-cols-2 gap-4">
              {filteredReports.map((rep) => {
                const severityCardClass =
                  rep.riskLevel === 'critical'
                    ? 'border-[#FF5D6C]/30 hover:border-[#F36BCB]/60 from-[#FF5D6C]/[0.08] dark:from-[#36162B]/85 dark:via-[#141834]/95 dark:to-[#0C1428]'
                    : rep.riskLevel === 'high'
                    ? 'border-[#FF7A3D]/30 hover:border-[#FF7A3D]/60 from-[#FF7A3D]/[0.08] dark:from-[#341E20]/85 dark:via-[#141834]/95 dark:to-[#0C1428]'
                    : rep.riskLevel === 'moderate'
                    ? 'border-[#9B6BFF]/30 hover:border-[#9B6BFF]/60 from-[#9B6BFF]/[0.08] dark:from-[#241944]/85 dark:via-[#131936]/95 dark:to-[#0C1428]'
                    : 'border-[#25D9C2]/30 hover:border-[#25D9C2]/60 from-[#25D9C2]/[0.08] dark:from-[#0F2C38]/85 dark:via-[#0F1B34]/95 dark:to-[#0C1428]';
                const topAccentBar =
                  rep.riskLevel === 'critical'
                    ? 'from-[#FF5D6C] to-[#F36BCB]'
                    : rep.riskLevel === 'high'
                    ? 'from-[#FF7A3D] to-[#F5B749]'
                    : rep.riskLevel === 'moderate'
                    ? 'from-[#9B6BFF] to-[#F5B749]'
                    : 'from-[#25D9C2] to-[#398BFF]';

                return (
                  <article
                    key={rep.id}
                    onClick={() => {
                      setConfirmDeleteId(null);
                      setSelectedReport(rep);
                    }}
                    className={`group relative cursor-pointer rounded-2xl border bg-gradient-to-br via-white to-white overflow-hidden transition-all duration-200 hover:-translate-y-0.5 hover:shadow-[0_14px_30px_-16px_rgba(0,0,0,0.65)] ${severityCardClass}`}
                  >
                    <div className={`h-1 w-full bg-gradient-to-r ${topAccentBar}`} aria-hidden="true" />
                    <div className="p-5 flex flex-col justify-between gap-4 h-full">
                      <div className="space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <RiskBadge level={rep.riskLevel} />
                          <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-[#8DA2C6]">
                            {formatDate(rep.incidentDate)}
                          </span>
                        </div>

                        <div className="space-y-1">
                          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white leading-snug line-clamp-1 group-hover:text-[#398BFF] dark:group-hover:text-[#25D9C2] transition-colors">
                            {rep.title}
                          </h3>
                          <p className="text-xs text-slate-500 dark:text-[#98A8C8] truncate">
                            {rep.scamType}
                            {rep.referenceNumber && (
                              <>
                                <span aria-hidden="true"> · </span>
                                <span className="font-mono tabular-nums text-slate-700 dark:text-[#C4D3ED]">
                                  {rep.referenceNumber}
                                </span>
                              </>
                            )}
                          </p>
                        </div>

                        <p className="text-xs text-slate-600 dark:text-[#B4C4DF] leading-relaxed line-clamp-2">
                          {rep.summary || 'No description provided.'}
                        </p>
                      </div>

                      <div
                        className="pt-3 border-t border-slate-200/80 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-2"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <select
                          value={rep.status}
                          onChange={(e) =>
                            void handleStatusChange(rep.id, e.target.value as IncidentReportStatus)
                          }
                          aria-label={`Status for ${rep.title}`}
                          className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/25 text-xs font-medium text-slate-800 dark:text-[#D5E2F7] focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                        >
                          {REPORT_STATUS_OPTIONS.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </select>

                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => {
                              setConfirmDeleteId(null);
                              setSelectedReport(rep);
                            }}
                            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:text-[#98A8C8] dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.08]"
                            aria-label={`View details for ${rep.title}`}
                          >
                            <Eye className="w-4 h-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              void handleCopyText(rep.id, formatIncidentReport(rep), 'Incident report')
                            }
                            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:text-[#98A8C8] dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.08]"
                            aria-label={`Copy report ${rep.title}`}
                          >
                            {copiedId === rep.id ? (
                              <Check className="w-4 h-4 text-[#25D9C2]" />
                            ) : (
                              <Copy className="w-4 h-4" />
                            )}
                          </button>
                          {confirmDeleteId === rep.id ? (
                            <button
                              type="button"
                              disabled={deletingId === rep.id}
                              onClick={() => void handleConfirmDeleteReport(rep.id)}
                              className="px-2.5 py-1 rounded-lg bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] disabled:opacity-60 text-white text-[11px] font-semibold whitespace-nowrap"
                            >
                              {deletingId === rep.id ? 'Deleting...' : 'Confirm'}
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(rep.id)}
                              className="p-1.5 rounded-lg text-slate-500 hover:text-rose-600 dark:text-[#98A8C8] dark:hover:text-[#FF8DA0] hover:bg-rose-500/10"
                              aria-label={`Delete report ${rep.title}`}
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      ) : (
        <section className="rounded-2xl cyber-card overflow-hidden">
          {analysesError && !analysesLoading && (
            <div
              role="alert"
              className="m-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-800 dark:text-red-200"
            >
              <span className="flex items-start gap-2 leading-relaxed">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{analysesError}</span>
              </span>
              {onRefreshAnalyses && (
                <button
                  type="button"
                  onClick={() => void onRefreshAnalyses()}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md bg-red-600 hover:bg-red-700 text-white font-semibold shrink-0"
                >
                  <RefreshCw className="w-3 h-3" aria-hidden="true" />
                  <span>Retry</span>
                </button>
              )}
            </div>
          )}

          {analysesLoading && assessments.length === 0 ? (
            <div className="py-14 px-6 text-center space-y-2.5" role="status" aria-live="polite">
              <Loader2
                className="w-5 h-5 text-cyan-600 dark:text-cyan-400 animate-spin mx-auto"
                aria-hidden="true"
              />
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Loading scan history...
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Fetching your saved call analyses from Supabase.
              </p>
            </div>
          ) : analysesError && assessments.length === 0 ? (
            <div className="pb-12 pt-4 px-6 text-center space-y-2">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Could not load scan history
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Review the exact error above. Your Incident Reports tab still works independently.
              </p>
            </div>
          ) : filteredAnalyses.length === 0 ? (
            <div className="py-14 px-6 text-center space-y-2">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                No matching call analyses found
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Try clearing your filter or log a new suspicious call.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-[#398BFF]/15 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="px-5 py-3">Date</th>
                    <th className="px-4 py-3">Caller / Claim</th>
                    <th className="px-4 py-3">Verdict</th>
                    <th className="px-4 py-3 hidden sm:table-cell">Number</th>
                    <th className="px-4 py-3 hidden md:table-cell">Status</th>
                    <th className="px-5 py-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80 text-sm">
                  {filteredAnalyses.map((item) => (
                    <tr
                      key={item.id}
                      onClick={() => onSelectAssessment(item)}
                      className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors"
                    >
                      <td className="px-5 py-3.5 text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                        {formatDate(item.timestamp)}
                      </td>
                      <td className="px-4 py-3.5 max-w-[230px]">
                        <p className="font-medium text-slate-900 dark:text-slate-100 truncate">
                          {item.callerClaim}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400 sm:hidden font-mono tabular-nums">
                          {item.phoneNumber}
                        </p>
                      </td>
                      <td className="px-4 py-3.5">
                        <RiskBadge level={item.level} score={item.score} />
                      </td>
                      <td className="px-4 py-3.5 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-300 hidden sm:table-cell whitespace-nowrap">
                        {item.phoneNumber}
                      </td>
                      <td className="px-4 py-3.5 text-xs hidden md:table-cell whitespace-nowrap">
                        {item.reported ? (
                          <span className="text-emerald-600 dark:text-emerald-400 font-medium">Reported</span>
                        ) : (
                          <span className="text-slate-500 dark:text-slate-400">Logged</span>
                        )}
                      </td>
                      <td
                        className="px-5 py-3.5 text-right whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => onToggleReported(item.id)}
                            title={item.reported ? 'Mark as not reported' : 'Mark as reported'}
                            className={`p-1.5 rounded-lg transition-colors ${
                              item.reported
                                ? 'text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/10'
                                : 'text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800'
                            }`}
                            aria-label={item.reported ? 'Mark as not reported' : 'Mark as reported'}
                          >
                            <CheckCircle2 className="w-4 h-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              void handleCopyText(item.id, formatAssessmentReport(item), 'Call summary')
                            }
                            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800"
                            aria-label="Copy report summary"
                          >
                            {copiedId === item.id ? (
                              <Check className="w-4 h-4 text-emerald-500" />
                            ) : (
                              <Copy className="w-4 h-4" />
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              onDeleteAssessment(item.id);
                              showBanner('success', 'Call analysis deleted.');
                              onNotify('Call analysis deleted.');
                            }}
                            className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-500/10"
                            aria-label="Delete call analysis"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Manual Call Analysis Modal */}
      {showManualModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-[2px]"
            onClick={() => setShowManualModal(false)}
            aria-hidden="true"
          />
          <form
            onSubmit={handleManualSubmit}
            className="relative w-full max-w-lg rounded-xl bg-white dark:bg-[#101A30] border border-slate-200 dark:border-[#398BFF]/15 shadow-2xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                Log Suspicious Call
              </h3>
              <button
                type="button"
                onClick={() => setShowManualModal(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                aria-label="Close modal"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-3">
              <div className="space-y-1">
                <label htmlFor="m-phone" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Phone Number
                </label>
                <input
                  id="m-phone"
                  type="text"
                  value={mPhone}
                  onChange={(e) => setMPhone(e.target.value)}
                  placeholder="+91 98201 44120"
                  className="w-full px-3.5 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="m-claim" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Claimed Agency or Person
                </label>
                <input
                  id="m-claim"
                  type="text"
                  value={mClaim}
                  onChange={(e) => setMClaim(e.target.value)}
                  placeholder="e.g. Narcotics Bureau / Customs"
                  className="w-full px-3.5 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="m-notes" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  What Happened / Notes
                </label>
                <textarea
                  id="m-notes"
                  rows={4}
                  value={mNotes}
                  onChange={(e) => setMNotes(e.target.value)}
                  placeholder="Key phrases, demands, or reference numbers..."
                  className="w-full px-3.5 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF] resize-y"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowManualModal(false)}
                className="px-4 py-2 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] text-white text-xs font-semibold"
              >
                Save &amp; Score
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Call Analysis Detail Drawer */}
      {selectedAssessment && (
        <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-[2px]"
            onClick={() => onSelectAssessment(null)}
            aria-hidden="true"
          />
          <aside className="relative w-full max-w-md h-full bg-white dark:bg-[#101A30] border-l border-slate-200 dark:border-[#398BFF]/25 shadow-2xl flex flex-col">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-[#398BFF]/15 flex items-center justify-between gap-4">
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Call Analysis Details</p>
                <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  {selectedAssessment.callerClaim}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onSelectAssessment(null)}
                className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                aria-label="Close detail drawer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5">
              <div className="space-y-1.5">
                <RiskBadge level={selectedAssessment.level} score={selectedAssessment.score} size="md" />
                <p className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {selectedAssessment.phoneNumber} · {new Date(selectedAssessment.timestamp).toLocaleString()}
                </p>
              </div>

              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300">Notes / Transcript</h4>
                <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed whitespace-pre-wrap p-3.5 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/15">
                  {selectedAssessment.transcript || 'No transcript recorded.'}
                </p>
              </div>

              {(selectedAssessment.matchedSignals.length > 0 || selectedAssessment.numberFlags.length > 0) && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    Matched Red Flags
                  </h4>
                  <ul className="divide-y divide-slate-200 dark:divide-slate-800/80 border-t border-b border-slate-200 dark:border-[#398BFF]/15">
                    {selectedAssessment.matchedSignals.map((s) => (
                      <li key={s.id} className="py-2.5 text-xs space-y-0.5">
                        <p className="font-semibold text-slate-900 dark:text-slate-100">{s.label}</p>
                        <p className="text-slate-500 dark:text-slate-400">{s.explanation}</p>
                      </li>
                    ))}
                    {selectedAssessment.numberFlags.map((f, i) => (
                      <li key={i} className="py-2.5 text-xs space-y-0.5">
                        <p className="font-semibold text-slate-900 dark:text-slate-100">{f.label}</p>
                        <p className="text-slate-500 dark:text-slate-400">{f.detail}</p>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                  Recommended Action
                </h4>
                <ul className="space-y-1.5 text-xs text-slate-600 dark:text-slate-300 list-disc pl-4">
                  {selectedAssessment.recommendations.map((r, idx) => (
                    <li key={idx} className="leading-relaxed">{r}</li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="px-6 py-4 border-t border-slate-200 dark:border-[#398BFF]/15 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onToggleReported(selectedAssessment.id)}
                  className="px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  {selectedAssessment.reported ? 'Mark Unreported' : 'Mark Reported'}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    const current = selectedAssessment;
                    onSelectAssessment(null);
                    openReportModal(current);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>File Report</span>
                </button>
              </div>
              <button
                type="button"
                onClick={() =>
                  void handleCopyText(
                    selectedAssessment.id,
                    formatAssessmentReport(selectedAssessment),
                    'Call summary'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] text-white text-xs font-semibold whitespace-nowrap"
              >
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy Summary</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Incident Report Detail Drawer */}
      {selectedReport && (
        <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-labelledby="report-detail-title">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-[2px]"
            onClick={() => {
              setConfirmDeleteId(null);
              setSelectedReport(null);
            }}
            aria-hidden="true"
          />
          <aside className="relative w-full max-w-md h-full bg-white dark:bg-[#101A30] border-l border-slate-200 dark:border-[#398BFF]/25 shadow-2xl flex flex-col">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-[#398BFF]/15 flex items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="text-xs text-slate-500 dark:text-slate-400">Incident Report Details</p>
                <h3
                  id="report-detail-title"
                  className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 leading-snug"
                >
                  {selectedReport.title}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => {
                  setConfirmDeleteId(null);
                  setSelectedReport(null);
                }}
                className="p-2 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                aria-label="Close report details"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-6 space-y-5">
              <div className="space-y-1.5">
                <RiskBadge level={selectedReport.riskLevel} size="md" />
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {selectedReport.scamType}
                  <span aria-hidden="true"> · </span>
                  <span className="font-mono tabular-nums">{formatDate(selectedReport.incidentDate)}</span>
                </p>
              </div>

              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300">Description</h4>
                <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed whitespace-pre-wrap p-3.5 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/15">
                  {selectedReport.summary || 'No description provided.'}
                </p>
              </div>

              <dl className="divide-y divide-slate-200 dark:divide-slate-800/80 border-t border-b border-slate-200 dark:border-[#398BFF]/15 text-xs">
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Status</dt>
                  <dd>
                    <select
                      value={selectedReport.status}
                      onChange={(e) =>
                        void handleStatusChange(
                          selectedReport.id,
                          e.target.value as IncidentReportStatus
                        )
                      }
                      aria-label="Report status"
                      className="px-2 py-1 rounded-md bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                    >
                      {REPORT_STATUS_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </dd>
                </div>
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Caller Number</dt>
                  <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {selectedReport.phoneNumber}
                  </dd>
                </div>
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Claimed Identity</dt>
                  <dd className="text-slate-900 dark:text-slate-100 text-right">
                    {selectedReport.callerClaim}
                  </dd>
                </div>
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Reported To</dt>
                  <dd className="text-slate-900 dark:text-slate-100 text-right">
                    {selectedReport.reportedAgency || 'Not assigned'}
                  </dd>
                </div>
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Reference Number</dt>
                  <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {selectedReport.referenceNumber || 'None'}
                  </dd>
                </div>
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">Financial Loss</dt>
                  <dd className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {selectedReport.financialLossAmount > 0
                      ? `${selectedReport.currency} ${selectedReport.financialLossAmount.toLocaleString()}`
                      : 'None reported'}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="px-6 py-4 border-t border-slate-200 dark:border-[#398BFF]/15 flex items-center justify-between gap-2">
              {confirmDeleteId === selectedReport.id ? (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={deletingId === selectedReport.id}
                    onClick={() => void handleConfirmDeleteReport(selectedReport.id)}
                    className="px-3 py-2 rounded-lg bg-red-600 hover:bg-red-700 disabled:opacity-60 text-white text-xs font-semibold whitespace-nowrap"
                  >
                    {deletingId === selectedReport.id ? 'Deleting...' : 'Confirm Delete'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteId(null)}
                    className="px-2.5 py-2 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmDeleteId(selectedReport.id)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-red-500/30 text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-500/10 whitespace-nowrap"
                >
                  <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Delete Report</span>
                </button>
              )}

              <button
                type="button"
                onClick={() =>
                  void handleCopyText(
                    selectedReport.id,
                    formatIncidentReport(selectedReport),
                    'Incident report'
                  )
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] text-white text-xs font-semibold whitespace-nowrap"
              >
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy Report</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Create New Incident Report Modal */}
      {showReportModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="new-report-title">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-[2px]"
            onClick={() => !savingReport && setShowReportModal(false)}
            aria-hidden="true"
          />
          <form
            onSubmit={(e) => void handleReportSubmit(e)}
            className="relative w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-xl bg-white dark:bg-[#101A30] border border-slate-200 dark:border-[#398BFF]/15 shadow-2xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between">
              <h3 id="new-report-title" className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                Create Incident Report
              </h3>
              <button
                type="button"
                onClick={() => setShowReportModal(false)}
                disabled={savingReport}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
                aria-label="Close report modal"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-1">
              <label htmlFor="r-title" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Incident Title *
              </label>
              <input
                id="r-title"
                type="text"
                required
                maxLength={180}
                value={rTitle}
                onChange={(e) => setRTitle(e.target.value)}
                placeholder="e.g. Fake CBI video arrest threat"
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label htmlFor="r-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Scam Type *
                </label>
                <select
                  id="r-type"
                  value={rScamType}
                  onChange={(e) => setRScamType(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                >
                  {SCAM_TYPE_OPTIONS.map((type) => (
                    <option key={type} value={type}>
                      {type}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label htmlFor="r-risk" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Risk Level *
                </label>
                <select
                  id="r-risk"
                  value={rRiskLevel}
                  onChange={(e) => setRRiskLevel(e.target.value as ThreatLevel)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                >
                  {RISK_LEVEL_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label htmlFor="r-date" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Incident Date *
                </label>
                <input
                  id="r-date"
                  type="date"
                  required
                  value={rDate}
                  onChange={(e) => setRDate(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="r-phone" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Caller Number (optional)
                </label>
                <input
                  id="r-phone"
                  type="text"
                  value={rPhone}
                  onChange={(e) => setRPhone(e.target.value)}
                  placeholder="+91 98201 44120"
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="r-summary" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Description *
              </label>
              <textarea
                id="r-summary"
                rows={4}
                required
                maxLength={5000}
                value={rDescription}
                onChange={(e) => setRDescription(e.target.value)}
                placeholder="Describe what the caller claimed, demands made, apps mentioned, or any threats received..."
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-sm text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF] resize-y"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1 border-t border-slate-200 dark:border-[#398BFF]/15">
              <div className="space-y-1">
                <label htmlFor="r-ref" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                  Reference ID
                </label>
                <input
                  id="r-ref"
                  type="text"
                  value={rRef}
                  onChange={(e) => setRRef(e.target.value)}
                  placeholder="ACK-1042"
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="r-agency" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                  Reported To
                </label>
                <input
                  id="r-agency"
                  type="text"
                  value={rAgency}
                  onChange={(e) => setRAgency(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="r-loss" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                  Loss (INR)
                </label>
                <input
                  id="r-loss"
                  type="number"
                  min="0"
                  step="any"
                  value={rAmount}
                  onChange={(e) => setRAmount(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
            </div>

            {reportFormError && (
              <p role="alert" className="text-xs text-red-600 dark:text-red-400 flex items-center gap-1.5">
                <AlertCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>{reportFormError}</span>
              </p>
            )}

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                disabled={savingReport}
                onClick={() => setShowReportModal(false)}
                className="px-4 py-2 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingReport}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] disabled:opacity-60 text-white text-xs font-semibold"
              >
                {savingReport ? 'Saving...' : 'Save Report'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
