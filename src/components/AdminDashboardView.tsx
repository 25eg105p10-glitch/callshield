import { FormEvent, useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowLeft,
  BarChart3,
  CheckCircle2,
  ClipboardList,
  Clock,
  Copy,
  Database,
  FileSearch,
  History,
  LayoutDashboard,
  Loader2,
  Lock,
  Menu,
  Moon,
  Phone,
  RefreshCw,
  ScanSearch,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  UserCheck,
  UserX,
  Users,
  X,
} from 'lucide-react';
import adminSetupSql from '../../supabase/admin_setup.sql?raw';
import {
  derivePatternClusters,
  fetchAdminActivityLogs,
  fetchAdminAnalytics,
  fetchAdminCommunityReports,
  fetchAdminOverview,
  fetchAdminUsers,
  isAdminSchemaMissingError,
  moderateAdminCallerReport,
  updateAdminUserStatus,
} from '../services/admin';
import {
  AccountStatus,
  AdminActivityLogEntry,
  AdminAnalyticsData,
  AdminCommunityReportRecord,
  AdminModerationStatus,
  AdminOverviewData,
  AdminSectionId,
  AdminUserRecord,
} from '../types/scam';
import { BrandLogo } from './BrandLogo';

interface AdminDashboardViewProps {
  isAdmin: boolean;
  roleLoading: boolean;
  currentUserId: string | null;
  currentUserEmail: string | null;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onExitAdmin: () => void;
  onNotify: (message: string) => void;
}

const ADMIN_NAV_ITEMS: Array<{
  id: AdminSectionId;
  label: string;
  Icon: typeof LayoutDashboard;
  iconColor: string;
}> = [
  { id: 'overview', label: 'Overview', Icon: LayoutDashboard, iconColor: 'text-[#398BFF]' },
  { id: 'users', label: 'User Management', Icon: Users, iconColor: 'text-[#25D9C2]' },
  { id: 'reports', label: 'Community Reports', Icon: Phone, iconColor: 'text-[#F5B749]' },
  { id: 'analytics', label: 'Scam Analytics', Icon: BarChart3, iconColor: 'text-[#9B6BFF]' },
  { id: 'intelligence', label: 'Pattern Intelligence', Icon: Sparkles, iconColor: 'text-[#F36BCB]' },
  { id: 'audit', label: 'Activity Log', Icon: History, iconColor: 'text-[#38BDF8]' },
];

const SECTION_TITLES: Record<AdminSectionId, string> = {
  overview: 'Admin Command Overview',
  users: 'User Management',
  reports: 'Community Report Moderation',
  analytics: 'Scam Analytics & Trends',
  intelligence: 'Scam Pattern Intelligence',
  audit: 'Admin Activity Log',
};

function formatDate(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value.length === 10 ? `${value}T00:00:00` : value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function formatDateTime(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function StatusPill({ status }: { status: AdminModerationStatus }) {
  const styles: Record<AdminModerationStatus, string> = {
    Pending:
      'bg-amber-500/15 text-amber-800 border-amber-500/35 dark:bg-[#F5B749]/15 dark:text-[#FCD34D] dark:border-[#F5B749]/35',
    Reviewed:
      'bg-teal-500/15 text-teal-800 border-teal-500/35 dark:bg-[#25D9C2]/15 dark:text-[#5EEAD4] dark:border-[#25D9C2]/35',
    Rejected:
      'bg-rose-500/15 text-rose-700 border-rose-500/35 dark:bg-[#FF5D6C]/15 dark:text-[#FF8DA0] dark:border-[#FF5D6C]/35',
  };
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${styles[status]}`}>
      {status}
    </span>
  );
}

export function AdminDashboardView({
  isAdmin,
  roleLoading,
  currentUserId,
  currentUserEmail,
  theme,
  onToggleTheme,
  onExitAdmin,
  onNotify,
}: AdminDashboardViewProps) {
  const [activeSection, setActiveSection] = useState<AdminSectionId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Real data states (zero fabricated/dummy fallbacks)
  const [overview, setOverview] = useState<AdminOverviewData | null>(null);
  const [users, setUsers] = useState<AdminUserRecord[]>([]);
  const [reports, setReports] = useState<AdminCommunityReportRecord[]>([]);
  const [analytics, setAnalytics] = useState<AdminAnalyticsData | null>(null);
  const [auditLogs, setAuditLogs] = useState<AdminActivityLogEntry[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [schemaMissing, setSchemaMissing] = useState(false);

  // Filters & search
  const [userSearch, setUserSearch] = useState('');
  const [userRoleFilter, setUserRoleFilter] = useState<'all' | 'admin' | 'user' | 'suspended'>('all');
  const [reportSearch, setReportSearch] = useState('');
  const [reportStatusFilter, setReportStatusFilter] = useState<'all' | AdminModerationStatus>('all');
  const [analyticsRange, setAnalyticsRange] = useState<'daily' | 'monthly'>('daily');
  const [auditSearch, setAuditSearch] = useState('');
  const [auditTypeFilter, setAuditTypeFilter] = useState<'all' | 'caller_report' | 'user' | 'system'>('all');

  // Moderation modal state
  const [selectedReport, setSelectedReport] = useState<AdminCommunityReportRecord | null>(null);
  const [modStatus, setModStatus] = useState<AdminModerationStatus>('Reviewed');
  const [modNote, setModNote] = useState('');
  const [modSaving, setModSaving] = useState(false);
  const [modError, setModError] = useState<string | null>(null);

  // User suspend/reactivate modal state
  const [selectedUser, setSelectedUser] = useState<AdminUserRecord | null>(null);
  const [targetStatus, setTargetStatus] = useState<AccountStatus>('suspended');
  const [statusReason, setStatusReason] = useState('');
  const [statusSaving, setStatusSaving] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);

  const loadAllAdminData = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    setError(null);
    setSchemaMissing(false);
    try {
      const [ov, us, rp, an, lg] = await Promise.all([
        fetchAdminOverview(),
        fetchAdminUsers(),
        fetchAdminCommunityReports(),
        fetchAdminAnalytics(),
        fetchAdminActivityLogs(),
      ]);
      setOverview(ov);
      setUsers(us);
      setReports(rp);
      setAnalytics(an);
      setAuditLogs(lg);
      setSchemaMissing(false);
    } catch (err) {
      if (
        isAdminSchemaMissingError(err) ||
        (err instanceof Error && /not installed yet/i.test(err.message))
      ) {
        setSchemaMissing(true);
        setError(null);
      } else {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to load Admin Dashboard data from Supabase.'
        );
      }
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  const handleCopyAdminSql = async () => {
    try {
      await navigator.clipboard.writeText(adminSetupSql);
      onNotify('Copied admin_setup.sql to clipboard. Run it in Supabase SQL Editor.');
    } catch {
      onNotify('Unable to copy automatically. Open supabase/admin_setup.sql in the project.');
    }
  };

  useEffect(() => {
    if (isAdmin && !roleLoading) {
      void loadAllAdminData();
    }
  }, [isAdmin, roleLoading, loadAllAdminData]);

  const patternClusters = useMemo(() => derivePatternClusters(reports), [reports]);

  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase();
    return users.filter((u) => {
      if (userRoleFilter === 'admin' && u.role !== 'admin') return false;
      if (userRoleFilter === 'user' && u.role !== 'user') return false;
      if (userRoleFilter === 'suspended' && u.accountStatus !== 'suspended') return false;
      if (!q) return true;
      return (
        u.email.toLowerCase().includes(q) ||
        u.fullName.toLowerCase().includes(q) ||
        u.userId.toLowerCase().includes(q)
      );
    });
  }, [users, userSearch, userRoleFilter]);

  const filteredReports = useMemo(() => {
    const q = reportSearch.trim().toLowerCase();
    return reports.filter((r) => {
      if (reportStatusFilter !== 'all' && r.statusLabel !== reportStatusFilter) return false;
      if (!q) return true;
      return (
        r.phoneNumber.toLowerCase().includes(q) ||
        r.displayNumber.toLowerCase().includes(q) ||
        r.scamCategory.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q)
      );
    });
  }, [reports, reportSearch, reportStatusFilter]);

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((l) => {
      if (auditTypeFilter !== 'all' && l.targetType !== auditTypeFilter) return false;
      if (!q) return true;
      return (
        l.adminEmail.toLowerCase().includes(q) ||
        l.action.toLowerCase().includes(q) ||
        l.targetId.toLowerCase().includes(q) ||
        JSON.stringify(l.details).toLowerCase().includes(q)
      );
    });
  }, [auditLogs, auditSearch, auditTypeFilter]);

  const handleOpenModerateModal = (report: AdminCommunityReportRecord) => {
    setSelectedReport(report);
    setModStatus(report.statusLabel);
    setModNote(report.moderatorNote);
    setModError(null);
  };

  const handleSaveModeration = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedReport) return;
    setModSaving(true);
    setModError(null);
    try {
      await moderateAdminCallerReport(selectedReport.id, modStatus, modNote);
      onNotify(`Report marked as ${modStatus} and recorded in Admin Activity Log.`);
      setSelectedReport(null);
      await loadAllAdminData();
    } catch (err) {
      setModError(err instanceof Error ? err.message : 'Unable to save moderation action.');
    } finally {
      setModSaving(false);
    }
  };

  const handleOpenUserStatusModal = (user: AdminUserRecord) => {
    setSelectedUser(user);
    setTargetStatus(user.accountStatus === 'suspended' ? 'active' : 'suspended');
    setStatusReason(user.accountStatus === 'suspended' ? '' : user.suspensionReason);
    setStatusError(null);
  };

  const handleSaveUserStatus = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedUser) return;
    setStatusSaving(true);
    setStatusError(null);
    try {
      await updateAdminUserStatus(selectedUser.userId, targetStatus, statusReason);
      onNotify(
        targetStatus === 'suspended'
          ? 'User account marked suspended and logged.'
          : 'User account reactivated and logged.'
      );
      setSelectedUser(null);
      await loadAllAdminData();
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : 'Unable to update user status.');
    } finally {
      setStatusSaving(false);
    }
  };

  // Strict authorization gate while checking server role
  if (roleLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center cyber-canvas p-6">
        <div className="rounded-2xl cyber-card border border-[#398BFF]/25 p-8 text-center space-y-3 max-w-sm w-full">
          <Loader2 className="w-7 h-7 animate-spin text-[#398BFF] mx-auto" />
          <p className="text-sm font-medium text-slate-900 dark:text-white">
            Verifying administrator credentials...
          </p>
        </div>
      </div>
    );
  }

  // Strict 403 Access Denied for any non-admin user
  if (!isAdmin) {
    return (
      <div className="min-h-screen flex items-center justify-center cyber-canvas p-6">
        <div className="rounded-2xl cyber-card border border-rose-500/35 bg-gradient-to-br from-[#FF4D5E]/10 to-transparent p-8 text-center space-y-4 max-w-md w-full">
          <div className="w-14 h-14 mx-auto rounded-2xl bg-gradient-to-br from-[#FF4D5E] to-[#FF7A3D] flex items-center justify-center text-white shadow-lg">
            <Lock className="w-7 h-7" />
          </div>
          <div className="space-y-1.5">
            <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-white">
              Access Denied
            </h1>
            <p className="text-sm text-slate-600 dark:text-[#B4C4DF] leading-relaxed">
              This Admin Console is strictly restricted to authorized CallShield administrators verified by Supabase Role-Based Access Control.
            </p>
          </div>
          <button
            type="button"
            onClick={onExitAdmin}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl text-sm font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] shadow-lg"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>Return to CallShield</span>
          </button>
        </div>
      </div>
    );
  }

  const adminSidebarContent = (
    <div className="flex flex-col h-full bg-white dark:bg-[#0D1528] border-r border-slate-200 dark:border-[#9B6BFF]/20">
      <div className="h-16 px-5 border-b border-slate-200 dark:border-white/[0.07] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <BrandLogo compact />
          <div className="min-w-0">
            <p className="font-display text-sm font-bold text-slate-900 dark:text-white leading-tight truncate">
              Admin Console
            </p>
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[#9B6BFF] truncate">
              CallShield Ops
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => setMobileMenuOpen(false)}
          className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:text-[#98A8C8] dark:hover:bg-white/[0.08]"
          aria-label="Close admin sidebar"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-5 space-y-1" aria-label="Admin navigation">
        <p className="px-3 pb-1.5 text-[11px] font-medium tracking-wide text-slate-500 dark:text-[#7F94B8]">
          Command Modules
        </p>
        {ADMIN_NAV_ITEMS.map(({ id, label, Icon, iconColor }) => {
          const active = activeSection === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => {
                setActiveSection(id);
                setMobileMenuOpen(false);
              }}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl text-sm font-medium transition-all duration-200 whitespace-nowrap ${
                active
                  ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-[0_6px_20px_-6px_rgba(155,107,255,0.55)]'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100 dark:text-[#B4C4DF] dark:hover:text-white dark:hover:bg-white/[0.06]'
              }`}
              aria-current={active ? 'page' : undefined}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <span
                  className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 ${
                    active ? 'bg-white/20 text-white' : 'bg-slate-100 dark:bg-white/[0.05]'
                  }`}
                >
                  <Icon className={`w-4 h-4 ${active ? 'text-white' : iconColor}`} />
                </span>
                <span className="truncate">{label}</span>
              </span>
              {id === 'reports' && (overview?.pendingReports ?? 0) > 0 && (
                <span
                  className={`font-mono text-xs font-semibold px-1.5 py-0.5 rounded-md ${
                    active ? 'bg-white/20 text-white' : 'bg-amber-500/15 text-amber-700 dark:text-[#FCD34D]'
                  }`}
                >
                  {overview?.pendingReports}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-200 dark:border-white/[0.07] space-y-2.5 shrink-0">
        <div className="rounded-xl px-3 py-2.5 bg-gradient-to-r from-[#9B6BFF]/10 to-[#398BFF]/10 border border-[#9B6BFF]/25 text-xs">
          <div className="flex items-center gap-1.5 font-semibold text-violet-800 dark:text-[#C4B5FD]">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Verified Admin</span>
          </div>
          <p className="text-[11px] text-slate-600 dark:text-[#98A8C8] truncate mt-0.5">
            {currentUserEmail ?? 'Administrator'}
          </p>
        </div>

        <button
          type="button"
          onClick={onExitAdmin}
          className="w-full flex items-center justify-center gap-2 px-3 py-2.5 rounded-xl text-xs font-semibold border border-slate-300 dark:border-[#398BFF]/25 text-slate-700 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#398BFF]/10 transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Exit to User App</span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium text-slate-700 dark:text-[#B4C4DF] bg-slate-100 dark:bg-white/[0.05] hover:bg-slate-200/80 dark:hover:bg-white/[0.09]"
        >
          <span className="flex items-center gap-2">
            {theme === 'dark' ? (
              <Sun className="w-3.5 h-3.5 text-[#F5B749]" />
            ) : (
              <Moon className="w-3.5 h-3.5 text-[#9B6BFF]" />
            )}
            <span>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</span>
          </span>
        </button>
      </div>
    </div>
  );

  const trendPoints =
    analyticsRange === 'daily' ? analytics?.dailyTrends ?? [] : analytics?.monthlyTrends ?? [];
  const maxTrend = Math.max(...trendPoints.map((p) => p.count), 1);

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:text-slate-100 cyber-canvas">
      {/* Separate Desktop Admin Sidebar */}
      <aside className="hidden lg:block fixed inset-y-0 left-0 w-[264px] z-30">
        {adminSidebarContent}
      </aside>

      {/* Mobile Admin Drawer */}
      {mobileMenuOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-[#04070F]/75 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative w-[280px] max-w-[85vw] h-full shadow-2xl">
            {adminSidebarContent}
          </aside>
        </div>
      )}

      <div className="lg:pl-[264px] flex flex-col min-h-screen">
        {/* Admin Top Header */}
        <header className="sticky top-0 z-20 h-16 bg-white/85 dark:bg-[#080D1B]/80 backdrop-blur-md border-b border-slate-200 dark:border-[#9B6BFF]/20 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 rounded-xl text-slate-600 dark:text-[#B4C4DF] hover:bg-slate-100 dark:hover:bg-white/[0.08]"
              aria-label="Open admin menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="hidden sm:inline text-[#9B6BFF] font-semibold">Admin</span>
              <span className="hidden sm:inline text-slate-300 dark:text-[#9B6BFF]/40">/</span>
              <h1 className="font-display font-semibold text-slate-900 dark:text-white truncate">
                {SECTION_TITLES[activeSection]}
              </h1>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void loadAllAdminData()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border border-slate-300 dark:border-[#398BFF]/30 bg-white/70 dark:bg-white/[0.05] text-slate-700 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#398BFF]/15 disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Data</span>
          </button>
        </header>

        <main className="flex-1 w-full max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8 space-y-6">
          {schemaMissing && (
            <div className="rounded-2xl border border-[#398BFF]/35 bg-gradient-to-br from-[#398BFF]/10 via-[#9B6BFF]/10 to-transparent cyber-card p-6 sm:p-8 space-y-4">
              <div className="flex items-start gap-4">
                <div className="w-12 h-12 rounded-2xl bg-gradient-to-br from-[#398BFF] to-[#9B6BFF] text-white flex items-center justify-center shrink-0 shadow-lg">
                  <Database className="w-6 h-6" />
                </div>
                <div className="space-y-1.5">
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-teal-500/15 text-teal-800 dark:text-[#5EEAD4] border border-teal-500/30">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Admin role verified in public.user_roles
                  </span>
                  <h2 className="font-display text-xl font-bold text-slate-900 dark:text-white">
                    Finish activating Admin Dashboard database functions
                  </h2>
                  <p className="text-sm text-slate-600 dark:text-[#B4C4DF] leading-relaxed max-w-2xl">
                    Your account is confirmed as an active administrator. To load live platform statistics, community report moderation, analytics, and immutable audit logs securely on the server, run <span className="font-mono text-slate-900 dark:text-white">supabase/admin_setup.sql</span> once in your <strong>Supabase Dashboard → SQL Editor</strong>. No existing tables will be modified or deleted.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => void handleCopyAdminSql()}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] shadow-lg"
                >
                  <Copy className="w-4 h-4" />
                  <span>Copy admin_setup.sql</span>
                </button>
                <button
                  type="button"
                  onClick={() => void loadAllAdminData()}
                  disabled={loading}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs sm:text-sm font-semibold border border-slate-300 dark:border-[#398BFF]/30 bg-white/70 dark:bg-white/[0.05] text-slate-700 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-[#398BFF]/15 disabled:opacity-60"
                >
                  <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
                  <span>Retry Connection</span>
                </button>
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-2xl border border-rose-500/35 bg-rose-500/10 p-4 flex items-start gap-3 text-xs sm:text-sm text-rose-700 dark:text-[#FF8DA0]"
            >
              <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">Unable to load admin data</p>
                <p className="mt-0.5">{error}</p>
              </div>
            </div>
          )}

          {loading && !overview && !schemaMissing ? (
            <div className="py-20 flex flex-col items-center justify-center gap-3 text-slate-500 dark:text-[#98A8C8]">
              <Loader2 className="w-8 h-8 animate-spin text-[#398BFF]" />
              <p className="text-sm font-medium">Loading live Supabase admin telemetry...</p>
            </div>
          ) : (
            <>
              {/* 1. OVERVIEW */}
              {activeSection === 'overview' && overview && (
                <div className="space-y-6 view-enter">
                  <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                    {[
                      {
                        label: 'Registered Users',
                        value: overview.totalUsers,
                        sub: 'Supabase Auth accounts',
                        gradient: 'from-[#398BFF]/20 to-[#25D9C2]/10 border-[#398BFF]/30',
                        iconBg: 'from-[#398BFF] to-[#25D9C2]',
                        Icon: Users,
                      },
                      {
                        label: 'Scam Analyses',
                        value: overview.totalAnalyses,
                        sub: 'Saved call/message scans',
                        gradient: 'from-[#9B6BFF]/20 to-[#398BFF]/10 border-[#9B6BFF]/30',
                        iconBg: 'from-[#9B6BFF] to-[#398BFF]',
                        Icon: ScanSearch,
                      },
                      {
                        label: 'Community Reports',
                        value: overview.totalCommunityReports,
                        sub: `${overview.pendingReports} pending review`,
                        gradient: 'from-[#F5B749]/20 to-[#FF7A3D]/10 border-[#F5B749]/30',
                        iconBg: 'from-[#F5B749] to-[#FF7A3D]',
                        Icon: Phone,
                      },
                      {
                        label: 'Logged Incidents',
                        value: overview.totalIncidents,
                        sub: 'Private incident reports',
                        gradient: 'from-[#F36BCB]/20 to-[#9B6BFF]/10 border-[#F36BCB]/30',
                        iconBg: 'from-[#F36BCB] to-[#9B6BFF]',
                        Icon: ClipboardList,
                      },
                    ].map(({ label, value, sub, gradient, iconBg, Icon }) => (
                      <div
                        key={label}
                        className={`rounded-2xl border bg-gradient-to-br cyber-card p-5 space-y-3 ${gradient}`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-medium text-slate-600 dark:text-[#B4C4DF]">
                            {label}
                          </span>
                          <span
                            className={`w-9 h-9 rounded-xl bg-gradient-to-br ${iconBg} text-white flex items-center justify-center shadow-md`}
                          >
                            <Icon className="w-4 h-4" />
                          </span>
                        </div>
                        <p className="font-mono text-3xl font-bold text-slate-900 dark:text-white tracking-tight">
                          {value.toLocaleString()}
                        </p>
                        <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6]">{sub}</p>
                      </div>
                    ))}
                  </div>

                  <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
                    {/* 14-day Community Report Trend */}
                    <div className="xl:col-span-2 rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 p-5 space-y-4">
                      <div className="flex items-center justify-between gap-2">
                        <div>
                          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                            Community Reports (Last 14 Days)
                          </h2>
                          <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                            Actual submissions from <span className="font-mono">community_caller_reports</span>
                          </p>
                        </div>
                        <span className="font-mono text-xs text-[#25D9C2] font-semibold">
                          Live SQL
                        </span>
                      </div>

                      {overview.dailyActivity.every((d) => d.reports === 0) ? (
                        <div className="h-44 flex items-center justify-center text-xs text-slate-500 dark:text-[#8DA2C6] rounded-xl border border-dashed border-slate-300 dark:border-white/[0.1]">
                          No community reports submitted in the last 14 days.
                        </div>
                      ) : (
                        <div className="h-48 flex items-end gap-1.5 sm:gap-2 pt-4">
                          {overview.dailyActivity.map((point) => {
                            const max = Math.max(
                              ...overview.dailyActivity.map((p) => p.reports),
                              1
                            );
                            const pct =
                              point.reports === 0
                                ? 4
                                : Math.max(12, Math.round((point.reports / max) * 100));
                            return (
                              <div
                                key={point.day}
                                className="flex-1 flex flex-col items-center justify-end gap-1.5 h-full group"
                                title={`${point.day}: ${point.reports} report(s)`}
                              >
                                <span className="text-[10px] font-mono text-slate-500 dark:text-[#98A8C8] opacity-0 group-hover:opacity-100 transition-opacity">
                                  {point.reports}
                                </span>
                                <div
                                  className={`w-full rounded-t-lg transition-all ${
                                    point.reports === 0
                                      ? 'bg-slate-200 dark:bg-white/[0.06]'
                                      : 'bg-gradient-to-t from-[#398BFF] via-[#9B6BFF] to-[#25D9C2]'
                                  }`}
                                  style={{ height: `${pct}%` }}
                                />
                                <span className="text-[9px] font-mono text-slate-500 dark:text-[#7F94B8] hidden sm:block">
                                  {point.day.slice(5)}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    {/* Moderation Breakdown */}
                    <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#9B6BFF]/20 p-5 space-y-4">
                      <div>
                        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                          Report Review Queue
                        </h2>
                        <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                          Pending reports are not treated as confirmed scams.
                        </p>
                      </div>

                      <div className="space-y-3">
                        {[
                          { label: 'Pending', count: overview.pendingReports, bar: 'from-[#F5B749] to-[#FF8A4C]' },
                          { label: 'Reviewed', count: overview.reviewedReports, bar: 'from-[#25D9C2] to-[#398BFF]' },
                          { label: 'Rejected', count: overview.rejectedReports, bar: 'from-[#FF4D5E] to-[#F36BCB]' },
                        ].map((row) => {
                          const total = Math.max(overview.totalCommunityReports, 1);
                          const pct = Math.round((row.count / total) * 100);
                          return (
                            <div key={row.label} className="space-y-1">
                              <div className="flex items-center justify-between text-xs">
                                <span className="font-medium text-slate-700 dark:text-[#CBD5E1]">
                                  {row.label}
                                </span>
                                <span className="font-mono text-slate-900 dark:text-white font-semibold">
                                  {row.count} ({overview.totalCommunityReports > 0 ? pct : 0}%)
                                </span>
                              </div>
                              <div className="h-2.5 rounded-full bg-slate-200 dark:bg-white/[0.08] overflow-hidden">
                                <div
                                  className={`h-full rounded-full bg-gradient-to-r ${row.bar}`}
                                  style={{ width: `${row.count > 0 ? Math.max(8, pct) : 0}%` }}
                                />
                              </div>
                            </div>
                          );
                        })}
                      </div>

                      <button
                        type="button"
                        onClick={() => setActiveSection('reports')}
                        className="w-full mt-2 py-2.5 rounded-xl text-xs font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF]"
                      >
                        Open Report Queue
                      </button>
                    </div>
                  </div>

                  {/* Recent Platform Activity */}
                  <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#25D9C2]/20 p-5 space-y-4">
                    <div className="flex items-center gap-2">
                      <Activity className="w-4 h-4 text-[#25D9C2]" />
                      <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                        Recent Platform Activity
                      </h2>
                    </div>

                    {overview.recentActivity.length === 0 ? (
                      <p className="text-xs text-slate-500 dark:text-[#8DA2C6] py-6 text-center">
                        No recent community reports or admin actions recorded yet.
                      </p>
                    ) : (
                      <div className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                        {overview.recentActivity.map((item) => (
                          <div
                            key={`${item.kind}-${item.id}`}
                            className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                          >
                            <div className="flex items-center gap-3 min-w-0">
                              <span
                                className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 ${
                                  item.kind === 'admin_action'
                                    ? 'bg-[#9B6BFF]/15 text-[#9B6BFF]'
                                    : 'bg-[#25D9C2]/15 text-[#25D9C2]'
                                }`}
                              >
                                {item.kind === 'admin_action' ? (
                                  <ShieldCheck className="w-4 h-4" />
                                ) : (
                                  <Phone className="w-4 h-4" />
                                )}
                              </span>
                              <div className="min-w-0">
                                <p className="text-sm font-medium text-slate-900 dark:text-white truncate">
                                  {item.title}
                                </p>
                                <p className="text-xs text-slate-500 dark:text-[#8DA2C6] truncate">
                                  {item.subtitle}
                                </p>
                              </div>
                            </div>
                            <span className="text-[11px] font-mono text-slate-500 dark:text-[#8DA2C6] shrink-0">
                              {formatDateTime(item.createdAt)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* 2. USER MANAGEMENT */}
              {activeSection === 'users' && (
                <div className="space-y-4 view-enter">
                  <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 p-4 flex flex-col md:flex-row gap-3">
                    <div className="relative flex-1">
                      <Search className="w-4 h-4 text-[#398BFF] absolute left-3.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={userSearch}
                        onChange={(e) => setUserSearch(e.target.value)}
                        placeholder="Search users by name, email, or ID..."
                        className="w-full h-10 pl-10 pr-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                      />
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(['all', 'admin', 'user', 'suspended'] as const).map((filter) => (
                        <button
                          key={filter}
                          type="button"
                          onClick={() => setUserRoleFilter(filter)}
                          className={`px-3 py-2 rounded-xl text-xs font-semibold capitalize transition-all ${
                            userRoleFilter === filter
                              ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white'
                              : 'bg-slate-100 dark:bg-white/[0.05] text-slate-600 dark:text-[#B4C4DF]'
                          }`}
                        >
                          {filter}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 overflow-hidden">
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs sm:text-sm">
                        <thead className="bg-slate-100/90 dark:bg-[#080D1B]/70 border-b border-slate-200 dark:border-white/[0.08] text-[11px] uppercase tracking-wider text-slate-500 dark:text-[#8DA2C6]">
                          <tr>
                            <th className="px-4 py-3 font-semibold">User</th>
                            <th className="px-4 py-3 font-semibold">Role</th>
                            <th className="px-4 py-3 font-semibold">Status</th>
                            <th className="px-4 py-3 font-semibold">Joined</th>
                            <th className="px-4 py-3 font-semibold">Last Sign-In</th>
                            <th className="px-4 py-3 font-semibold text-right">Actions</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                          {filteredUsers.length === 0 ? (
                            <tr>
                              <td colSpan={6} className="px-4 py-10 text-center text-xs text-slate-500 dark:text-[#8DA2C6]">
                                No registered users match the current filter.
                              </td>
                            </tr>
                          ) : (
                            filteredUsers.map((u) => {
                              const isSelf = u.userId === currentUserId;
                              return (
                                <tr key={u.userId} className="hover:bg-slate-50/70 dark:hover:bg-white/[0.03]">
                                  <td className="px-4 py-3.5">
                                    <p className="font-semibold text-slate-900 dark:text-white">
                                      {u.fullName || 'Unnamed user'}
                                    </p>
                                    <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                                      {u.email}
                                    </p>
                                  </td>
                                  <td className="px-4 py-3.5">
                                    <span
                                      className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-semibold uppercase tracking-wide ${
                                        u.role === 'admin'
                                          ? 'bg-[#9B6BFF]/15 text-violet-800 dark:text-[#C4B5FD]'
                                          : 'bg-slate-200/80 text-slate-700 dark:bg-white/[0.08] dark:text-[#CBD5E1]'
                                      }`}
                                    >
                                      {u.role}
                                    </span>
                                  </td>
                                  <td className="px-4 py-3.5">
                                    <span
                                      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
                                        u.accountStatus === 'active'
                                          ? 'bg-teal-500/15 text-teal-800 border-teal-500/35 dark:text-[#5EEAD4]'
                                          : 'bg-rose-500/15 text-rose-700 border-rose-500/35 dark:text-[#FF8DA0]'
                                      }`}
                                    >
                                      {u.accountStatus === 'active' ? 'Active' : 'Suspended'}
                                    </span>
                                  </td>
                                  <td className="px-4 py-3.5 font-mono text-xs text-slate-600 dark:text-[#B4C4DF]">
                                    {formatDate(u.createdAt)}
                                  </td>
                                  <td className="px-4 py-3.5 font-mono text-xs text-slate-600 dark:text-[#B4C4DF]">
                                    {formatDate(u.lastSignInAt)}
                                  </td>
                                  <td className="px-4 py-3.5 text-right">
                                    {isSelf ? (
                                      <span className="text-[11px] text-slate-400 dark:text-[#64748B]">
                                        Current Admin
                                      </span>
                                    ) : (
                                      <button
                                        type="button"
                                        onClick={() => handleOpenUserStatusModal(u)}
                                        className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                                          u.accountStatus === 'active'
                                            ? 'bg-rose-500/10 text-rose-700 hover:bg-rose-500/20 dark:text-[#FF8DA0]'
                                            : 'bg-teal-500/10 text-teal-800 hover:bg-teal-500/20 dark:text-[#5EEAD4]'
                                        }`}
                                      >
                                        {u.accountStatus === 'active' ? (
                                          <>
                                            <UserX className="w-3.5 h-3.5" />
                                            <span>Suspend</span>
                                          </>
                                        ) : (
                                          <>
                                            <UserCheck className="w-3.5 h-3.5" />
                                            <span>Reactivate</span>
                                          </>
                                        )}
                                      </button>
                                    )}
                                  </td>
                                </tr>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}

              {/* 3. COMMUNITY REPORT MANAGEMENT */}
              {activeSection === 'reports' && (
                <div className="space-y-4 view-enter">
                  <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.08] p-3.5 text-xs text-amber-950 dark:text-[#FDE68A] flex items-start gap-2.5">
                    <Clock className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-[#FCD34D]" />
                    <p>
                      <strong>Moderation policy:</strong> Pending community-submitted reports are <strong>unverified</strong> and are never automatically treated as confirmed scams. Every status change is permanently logged in the Admin Activity Log.
                    </p>
                  </div>

                  <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 p-4 flex flex-col md:flex-row gap-3">
                    <div className="relative flex-1">
                      <Search className="w-4 h-4 text-[#F5B749] absolute left-3.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={reportSearch}
                        onChange={(e) => setReportSearch(e.target.value)}
                        placeholder="Search phone number, category, or description..."
                        className="w-full h-10 pl-10 pr-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                      />
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(['all', 'Pending', 'Reviewed', 'Rejected'] as const).map((status) => (
                        <button
                          key={status}
                          type="button"
                          onClick={() => setReportStatusFilter(status)}
                          className={`px-3 py-2 rounded-xl text-xs font-semibold transition-all ${
                            reportStatusFilter === status
                              ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white'
                              : 'bg-slate-100 dark:bg-white/[0.05] text-slate-600 dark:text-[#B4C4DF]'
                          }`}
                        >
                          {status === 'all' ? 'All' : status}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    {filteredReports.length === 0 ? (
                      <div className="lg:col-span-2 rounded-2xl cyber-card border border-dashed border-slate-300 dark:border-white/[0.12] py-12 text-center text-xs text-slate-500 dark:text-[#8DA2C6]">
                        No community caller reports found for this filter.
                      </div>
                    ) : (
                      filteredReports.map((report) => (
                        <article
                          key={report.id}
                          className="rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 p-5 space-y-3"
                        >
                          <div className="flex items-start justify-between gap-3">
                            <div className="min-w-0">
                              <p className="font-mono text-base font-bold text-slate-900 dark:text-white">
                                {report.displayNumber}
                              </p>
                              <p className="text-xs text-[#9B6BFF] font-medium">
                                {report.scamCategory}
                              </p>
                            </div>
                            <StatusPill status={report.statusLabel} />
                          </div>

                          <p className="text-xs text-slate-600 dark:text-[#CBD5E1] leading-relaxed bg-slate-50/80 dark:bg-[#080D1B]/55 rounded-xl p-3 border border-slate-200/80 dark:border-white/[0.06]">
                            {report.description || 'No description provided.'}
                          </p>

                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-[#8DA2C6]">
                            <span>
                              Submitted {formatDate(report.reportDate)} · Reporter ref:{' '}
                              <span className="font-mono">{report.reporterRef || 'anon'}</span>
                            </span>
                            <button
                              type="button"
                              onClick={() => handleOpenModerateModal(report)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF]"
                            >
                              <FileSearch className="w-3.5 h-3.5" />
                              <span>Review</span>
                            </button>
                          </div>

                          {report.moderatorNote && (
                            <p className="text-[11px] text-teal-800 dark:text-[#5EEAD4] border-t border-slate-200 dark:border-white/[0.06] pt-2">
                              <strong>Moderator note:</strong> {report.moderatorNote}{' '}
                              {report.reviewedByEmail && `(${report.reviewedByEmail})`}
                            </p>
                          )}
                        </article>
                      ))
                    )}
                  </div>
                </div>
              )}

              {/* 4. SCAM ANALYTICS */}
              {activeSection === 'analytics' && analytics && (
                <div className="space-y-6 view-enter">
                  <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#9B6BFF]/25 p-5 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                          Reporting Trends
                        </h2>
                        <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                          Built exclusively from actual Supabase <span className="font-mono">community_caller_reports</span> dates.
                        </p>
                      </div>
                      <div className="inline-flex rounded-xl p-1 bg-slate-100 dark:bg-[#080D1B]/80 border border-slate-200 dark:border-white/[0.08]">
                        <button
                          type="button"
                          onClick={() => setAnalyticsRange('daily')}
                          className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${
                            analyticsRange === 'daily'
                              ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white'
                              : 'text-slate-600 dark:text-[#98A8C8]'
                          }`}
                        >
                          Daily (14d)
                        </button>
                        <button
                          type="button"
                          onClick={() => setAnalyticsRange('monthly')}
                          className={`px-3 py-1.5 rounded-lg text-xs font-semibold ${
                            analyticsRange === 'monthly'
                              ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white'
                              : 'text-slate-600 dark:text-[#98A8C8]'
                          }`}
                        >
                          Monthly (6m)
                        </button>
                      </div>
                    </div>

                    {trendPoints.every((p) => p.count === 0) ? (
                      <div className="h-48 flex items-center justify-center rounded-xl border border-dashed border-slate-300 dark:border-white/[0.1] text-xs text-slate-500 dark:text-[#8DA2C6]">
                        No report data recorded for this period yet.
                      </div>
                    ) : (
                      <div className="h-52 flex items-end gap-2 pt-4">
                        {trendPoints.map((pt) => {
                          const pct =
                            pt.count === 0 ? 3 : Math.max(12, Math.round((pt.count / maxTrend) * 100));
                          return (
                            <div
                              key={pt.date}
                              className="flex-1 flex flex-col items-center justify-end gap-1.5 h-full"
                            >
                              <span className="text-[11px] font-mono font-semibold text-slate-700 dark:text-white">
                                {pt.count > 0 ? pt.count : ''}
                              </span>
                              <div
                                className={`w-full rounded-t-lg ${
                                  pt.count === 0
                                    ? 'bg-slate-200 dark:bg-white/[0.06]'
                                    : 'bg-gradient-to-t from-[#398BFF] via-[#9B6BFF] to-[#25D9C2]'
                                }`}
                                style={{ height: `${pct}%` }}
                              />
                              <span className="text-[10px] font-mono text-slate-500 dark:text-[#8DA2C6] truncate max-w-full">
                                {pt.label}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                    <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 p-5 space-y-4">
                      <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                        Frequently Reported Categories
                      </h2>
                      {analytics.categories.length === 0 ? (
                        <p className="text-xs text-slate-500 dark:text-[#8DA2C6] py-6">
                          No category statistics yet.
                        </p>
                      ) : (
                        <div className="space-y-3">
                          {analytics.categories.map((cat) => {
                            const max = Math.max(...analytics.categories.map((c) => c.count), 1);
                            const pct = Math.max(10, Math.round((cat.count / max) * 100));
                            return (
                              <div key={cat.category} className="space-y-1">
                                <div className="flex justify-between text-xs gap-2">
                                  <span className="font-medium text-slate-800 dark:text-slate-100 truncate">
                                    {cat.category}
                                  </span>
                                  <span className="font-mono text-slate-600 dark:text-[#B4C4DF]">
                                    {cat.count}
                                  </span>
                                </div>
                                <div className="h-2.5 rounded-full bg-slate-200 dark:bg-white/[0.08] overflow-hidden">
                                  <div
                                    className="h-full rounded-full bg-gradient-to-r from-[#25D9C2] via-[#398BFF] to-[#9B6BFF]"
                                    style={{ width: `${pct}%` }}
                                  />
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#25D9C2]/20 p-5 space-y-4">
                      <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                        Frequently Reported Phone Numbers
                      </h2>
                      {analytics.topNumbers.length === 0 ? (
                        <p className="text-xs text-slate-500 dark:text-[#8DA2C6] py-6">
                          No phone number statistics yet.
                        </p>
                      ) : (
                        <div className="overflow-x-auto">
                          <table className="w-full text-left text-xs">
                            <thead className="border-b border-slate-200 dark:border-white/[0.08] text-[10px] uppercase tracking-wider text-slate-500 dark:text-[#8DA2C6]">
                              <tr>
                                <th className="pb-2 pr-3">Number</th>
                                <th className="pb-2 pr-3">Category</th>
                                <th className="pb-2 pr-3 text-right">Total</th>
                                <th className="pb-2 text-right">Status Split</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                              {analytics.topNumbers.map((row) => (
                                <tr key={row.phoneNumber}>
                                  <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900 dark:text-white">
                                    {row.phoneNumber}
                                  </td>
                                  <td className="py-2.5 pr-3 text-slate-600 dark:text-[#B4C4DF]">
                                    {row.topCategory}
                                  </td>
                                  <td className="py-2.5 pr-3 text-right font-mono font-bold text-slate-900 dark:text-white">
                                    {row.totalReports}
                                  </td>
                                  <td className="py-2.5 text-right font-mono text-[11px] text-slate-500 dark:text-[#8DA2C6]">
                                    {row.pendingReports}P / {row.reviewedReports}R / {row.rejectedReports}X
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {/* 5. SCAM PATTERN INTELLIGENCE */}
              {activeSection === 'intelligence' && (
                <div className="space-y-5 view-enter">
                  <div className="rounded-2xl border border-[#F36BCB]/35 bg-gradient-to-r from-[#F36BCB]/10 via-[#9B6BFF]/10 to-transparent p-4 flex items-start gap-3 text-xs text-slate-800 dark:text-[#F5D0FE]">
                    <Sparkles className="w-5 h-5 text-[#F36BCB] shrink-0 mt-0.5" />
                    <div className="space-y-1">
                      <p className="font-semibold">
                        Automated Pattern Detection — Requires Administrator Verification
                      </p>
                      <p className="text-slate-600 dark:text-[#E9D5FF]/85">
                        Clusters below are automatically grouped from real descriptions and categories inside <span className="font-mono">community_caller_reports</span>. Recurring keyword matches are analytical signals for review, not verified scam findings.
                      </p>
                    </div>
                  </div>

                  {patternClusters.length === 0 ? (
                    <div className="rounded-2xl cyber-card border border-dashed border-slate-300 dark:border-white/[0.12] py-14 text-center text-xs text-slate-500 dark:text-[#8DA2C6]">
                      Not enough community reports yet to detect recurring tactic clusters.
                    </div>
                  ) : (
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                      {patternClusters.map((cluster) => (
                        <article
                          key={cluster.id}
                          className="rounded-2xl cyber-card border border-slate-200 dark:border-[#9B6BFF]/25 p-5 space-y-3"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div>
                              <h3 className="font-display text-sm sm:text-base font-semibold text-slate-900 dark:text-white">
                                {cluster.label}
                              </h3>
                              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                                {cluster.matchCount} matched reports · {cluster.uniqueNumbers.length} unique numbers
                              </p>
                            </div>
                            {cluster.isEmerging ? (
                              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-semibold uppercase bg-rose-500/15 text-rose-700 dark:text-[#FF8DA0] border border-rose-500/35 shrink-0">
                                <ShieldAlert className="w-3 h-3" />
                                Emerging
                              </span>
                            ) : (
                              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-semibold uppercase bg-[#9B6BFF]/15 text-violet-800 dark:text-[#C4B5FD] shrink-0">
                                Automated Signal
                              </span>
                            )}
                          </div>

                          <div className="flex flex-wrap gap-1.5">
                            {cluster.keywords.map((kw) => (
                              <span
                                key={kw}
                                className="px-2 py-0.5 rounded-md text-[11px] font-mono bg-slate-100 dark:bg-white/[0.06] text-slate-600 dark:text-[#B4C4DF]"
                              >
                                {kw}
                              </span>
                            ))}
                          </div>

                          {cluster.sampleSnippet && (
                            <p className="text-xs text-slate-600 dark:text-[#CBD5E1] italic bg-slate-50/80 dark:bg-[#080D1B]/55 rounded-xl p-3 border border-slate-200 dark:border-white/[0.06]">
                              “{cluster.sampleSnippet}”
                            </p>
                          )}

                          <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 dark:text-[#8DA2C6] pt-1">
                            <span>{cluster.pendingCount} pending review</span>
                            <span>{cluster.reviewedCount} reviewed</span>
                          </div>
                        </article>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* 6. ADMIN ACTIVITY LOG */}
              {activeSection === 'audit' && (
                <div className="space-y-4 view-enter">
                  <div className="rounded-xl border border-[#25D9C2]/30 bg-[#25D9C2]/[0.07] p-3.5 text-xs text-teal-900 dark:text-[#99F6E4] flex items-start gap-2.5">
                    <Lock className="w-4 h-4 shrink-0 mt-0.5 text-[#25D9C2]" />
                    <p>
                      Audit records are written strictly by trusted database functions and cannot be edited, forged, or deleted by regular users or frontend clients.
                    </p>
                  </div>

                  <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 p-4 flex flex-col md:flex-row gap-3">
                    <div className="relative flex-1">
                      <Search className="w-4 h-4 text-[#38BDF8] absolute left-3.5 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={auditSearch}
                        onChange={(e) => setAuditSearch(e.target.value)}
                        placeholder="Search admin email, action, or target ID..."
                        className="w-full h-10 pl-10 pr-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                      />
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(['all', 'caller_report', 'user', 'system'] as const).map((t) => (
                        <button
                          key={t}
                          type="button"
                          onClick={() => setAuditTypeFilter(t)}
                          className={`px-3 py-2 rounded-xl text-xs font-semibold capitalize ${
                            auditTypeFilter === t
                              ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white'
                              : 'bg-slate-100 dark:bg-white/[0.05] text-slate-600 dark:text-[#B4C4DF]'
                          }`}
                        >
                          {t.replace('_', ' ')}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-2xl cyber-card border border-slate-200 dark:border-[#398BFF]/20 overflow-hidden">
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-slate-100/90 dark:bg-[#080D1B]/70 border-b border-slate-200 dark:border-white/[0.08] text-[10px] uppercase tracking-wider text-slate-500 dark:text-[#8DA2C6]">
                          <tr>
                            <th className="px-4 py-3 font-semibold">Timestamp</th>
                            <th className="px-4 py-3 font-semibold">Administrator</th>
                            <th className="px-4 py-3 font-semibold">Action</th>
                            <th className="px-4 py-3 font-semibold">Target</th>
                            <th className="px-4 py-3 font-semibold">Details</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                          {filteredAuditLogs.length === 0 ? (
                            <tr>
                              <td colSpan={5} className="px-4 py-10 text-center text-slate-500 dark:text-[#8DA2C6]">
                                No administrative audit entries recorded yet.
                              </td>
                            </tr>
                          ) : (
                            filteredAuditLogs.map((log) => (
                              <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-white/[0.03]">
                                <td className="px-4 py-3 font-mono whitespace-nowrap text-slate-600 dark:text-[#B4C4DF]">
                                  {formatDateTime(log.createdAt)}
                                </td>
                                <td className="px-4 py-3 font-medium text-slate-900 dark:text-white">
                                  {log.adminEmail || 'System Admin'}
                                </td>
                                <td className="px-4 py-3">
                                  <span className="px-2 py-0.5 rounded-md font-mono text-[10px] font-semibold bg-[#398BFF]/15 text-blue-800 dark:text-[#93C5FD]">
                                    {log.action}
                                  </span>
                                </td>
                                <td className="px-4 py-3 font-mono text-slate-600 dark:text-[#B4C4DF]">
                                  {log.targetType}
                                  {log.targetId ? `:${log.targetId.slice(0, 8)}` : ''}
                                </td>
                                <td className="px-4 py-3 font-mono text-[11px] text-slate-500 dark:text-[#8DA2C6] max-w-xs truncate">
                                  {JSON.stringify(log.details)}
                                </td>
                              </tr>
                            ))
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </main>
      </div>

      {/* Report Moderation Modal */}
      {selectedReport && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#04070F]/75 backdrop-blur-xs"
        >
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 dark:border-[#9B6BFF]/35 bg-white dark:bg-[#101A30] shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                  Moderate Community Report
                </h3>
                <p className="text-xs font-mono text-[#25D9C2] mt-0.5">
                  {selectedReport.displayNumber} · {selectedReport.scamCategory}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedReport(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-slate-600 dark:text-[#CBD5E1] bg-slate-50 dark:bg-[#080D1B]/65 p-3 rounded-xl border border-slate-200 dark:border-white/[0.08]">
              {selectedReport.description}
            </p>

            <form onSubmit={handleSaveModeration} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1.5">
                  Moderation Status
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {(['Pending', 'Reviewed', 'Rejected'] as AdminModerationStatus[]).map((st) => (
                    <button
                      key={st}
                      type="button"
                      onClick={() => setModStatus(st)}
                      className={`py-2 rounded-xl text-xs font-semibold border transition-all ${
                        modStatus === st
                          ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white border-transparent'
                          : 'border-slate-300 dark:border-white/[0.12] text-slate-700 dark:text-[#CBD5E1]'
                      }`}
                    >
                      {st}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label
                  htmlFor="mod-note"
                  className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1.5"
                >
                  Moderator Note (Recorded in Audit Log)
                </label>
                <textarea
                  id="mod-note"
                  rows={3}
                  maxLength={1000}
                  value={modNote}
                  onChange={(e) => setModNote(e.target.value)}
                  placeholder="Document why this report is marked Pending, Reviewed, or Rejected..."
                  className="w-full p-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>

              {modError && (
                <p className="text-xs text-rose-600 dark:text-[#FF8DA0]" role="alert">
                  {modError}
                </p>
              )}

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedReport(null)}
                  className="px-4 py-2 rounded-xl text-xs font-medium text-slate-600 dark:text-[#B4C4DF] hover:bg-slate-100 dark:hover:bg-white/[0.06]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={modSaving}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold text-white bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] disabled:opacity-60"
                >
                  {modSaving ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5" />
                  )}
                  <span>Save Moderation Decision</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* User Account Status Modal */}
      {selectedUser && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#04070F]/75 backdrop-blur-xs"
        >
          <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-[#398BFF]/35 bg-white dark:bg-[#101A30] shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="font-display text-lg font-bold text-slate-900 dark:text-white">
                  {targetStatus === 'suspended' ? 'Suspend User Account' : 'Reactivate User Account'}
                </h3>
                <p className="text-xs text-slate-500 dark:text-[#8DA2C6] mt-0.5">
                  {selectedUser.email}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedUser(null)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveUserStatus} className="space-y-4">
              <div>
                <label
                  htmlFor="status-reason"
                  className="block text-xs font-medium text-slate-700 dark:text-[#B4C4DF] mb-1.5"
                >
                  Reason (Logged to Admin Activity Log)
                </label>
                <textarea
                  id="status-reason"
                  rows={3}
                  maxLength={300}
                  value={statusReason}
                  onChange={(e) => setStatusReason(e.target.value)}
                  placeholder="Optional reason for this account action..."
                  className="w-full p-3 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-300 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>

              {statusError && (
                <p className="text-xs text-rose-600 dark:text-[#FF8DA0]" role="alert">
                  {statusError}
                </p>
              )}

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setSelectedUser(null)}
                  className="px-4 py-2 rounded-xl text-xs font-medium text-slate-600 dark:text-[#B4C4DF] hover:bg-slate-100 dark:hover:bg-white/[0.06]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={statusSaving}
                  className={`inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-semibold text-white disabled:opacity-60 ${
                    targetStatus === 'suspended'
                      ? 'bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D]'
                      : 'bg-gradient-to-r from-[#25D9C2] to-[#398BFF]'
                  }`}
                >
                  {statusSaving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>
                    {targetStatus === 'suspended' ? 'Confirm Suspend' : 'Confirm Reactivate'}
                  </span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
