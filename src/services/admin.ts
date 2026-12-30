import { supabase } from '../lib/supabase';
import {
  AccountStatus,
  AdminActivityLogEntry,
  AdminAnalyticsData,
  AdminCommunityReportRecord,
  AdminModerationStatus,
  AdminOverviewData,
  AdminPatternCluster,
  AdminRoleInfo,
  AdminUserRecord,
  AppRole,
  CallerVerificationStatus,
} from '../types/scam';

export class AdminAccessError extends Error {
  readonly code: string;
  constructor(message: string, code: string) {
    super(message);
    this.name = 'AdminAccessError';
    this.code = code;
  }
}

export function isAdminSchemaMissingError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const errObj = error as { code?: unknown; message?: unknown };
  const code = String(errObj.code ?? '');
  const msg = String(errObj.message ?? '');
  return (
    code === 'PGRST202' ||
    code === 'PGRST205' ||
    code === '42883' ||
    code === '42P01' ||
    /could not find the function.*(?:get_my_role|admin_get_overview|admin_list_users|admin_list_community_reports|admin_get_scam_analytics|admin_get_activity_logs)/i.test(
      msg
    )
  );
}

function requireClient() {
  if (!supabase) {
    throw new Error('Supabase is not configured.');
  }
  return supabase;
}

function mapAdminError(action: string, error: unknown): Error {
  if (isAdminSchemaMissingError(error)) {
    return new AdminAccessError(
      'Admin database functions are not installed yet. Run supabase/admin_setup.sql in your Supabase SQL Editor.',
      'SCHEMA_MISSING'
    );
  }
  if (error && typeof error === 'object') {
    const errObj = error as { code?: unknown; message?: unknown };
    const code = String(errObj.code ?? '');
    const msg = String(errObj.message ?? '');
    if (code === '42501' || /forbidden|administrator privileges|permission denied/i.test(msg)) {
      return new AdminAccessError('Forbidden: Administrator privileges are required.', 'FORBIDDEN');
    }
    return new Error(`Unable to ${action}: ${msg || 'Unexpected database error.'}`);
  }
  return new Error(`Unable to ${action}.`);
}

/**
 * Fetches the signed-in user's server-verified role via Supabase.
 * First attempts the trusted get_my_role() RPC; if that RPC has not yet been
 * installed, reads directly from the RLS-locked public.user_roles table scoped
 * to the authenticated user's Supabase ID. Never trusts localStorage or metadata.
 */
export async function fetchMyRole(expectedUserId?: string): Promise<AdminRoleInfo> {
  if (!supabase) {
    return { role: 'user', accountStatus: 'active', isAdmin: false };
  }

  // 1. Prefer server-side SECURITY DEFINER RPC when available
  const rpcRes = await supabase.rpc('get_my_role');
  if (!rpcRes.error && rpcRes.data && typeof rpcRes.data === 'object') {
    const raw = rpcRes.data as Record<string, unknown>;
    const normalizedRole = String(raw.role ?? 'user').trim().toLowerCase();
    const normalizedStatus = String(raw.accountStatus ?? 'active').trim().toLowerCase();
    const role: AppRole = normalizedRole === 'admin' ? 'admin' : 'user';
    const accountStatus: AccountStatus =
      normalizedStatus === 'suspended' || normalizedStatus === 'inactive' ? 'suspended' : 'active';
    return {
      role,
      accountStatus,
      isAdmin: Boolean(raw.isAdmin === true && role === 'admin' && accountStatus === 'active'),
    };
  }

  // 2. Fallback to RLS-protected direct SELECT on public.user_roles for own user_id
  const { data: userData, error: userErr } = await supabase.auth.getUser();
  const activeUserId = userData.user?.id || expectedUserId;
  if (userErr || !activeUserId) {
    return { role: 'user', accountStatus: 'active', isAdmin: false };
  }

  const { data, error } = await supabase
    .from('user_roles')
    .select('role, account_status')
    .eq('user_id', activeUserId)
    .maybeSingle();

  if (error) {
    // Throw only if it is an unexpected permission/network error so caller can surface it
    if (!isAdminSchemaMissingError(error)) {
      throw new AdminAccessError(
        error.message || 'Unable to verify your role from public.user_roles.',
        String((error as { code?: unknown }).code ?? 'ROLE_FETCH_ERROR')
      );
    }
    return { role: 'user', accountStatus: 'active', isAdmin: false };
  }

  if (!data) {
    return { role: 'user', accountStatus: 'active', isAdmin: false };
  }

  const row = data as { role?: string | null; account_status?: string | null };
  const normalizedRole = String(row.role ?? 'user').trim().toLowerCase();
  const normalizedStatus = String(row.account_status ?? 'active').trim().toLowerCase();
  const role: AppRole = normalizedRole === 'admin' ? 'admin' : 'user';
  const accountStatus: AccountStatus =
    normalizedStatus === 'suspended' || normalizedStatus === 'inactive' ? 'suspended' : 'active';

  return {
    role,
    accountStatus,
    isAdmin: role === 'admin' && accountStatus === 'active',
  };
}

export async function fetchAdminOverview(): Promise<AdminOverviewData> {
  const client = requireClient();
  const { data, error } = await client.rpc('admin_get_overview');
  if (error) throw mapAdminError('load admin overview', error);

  const raw = (data ?? {}) as Record<string, unknown>;
  const rawDaily = Array.isArray(raw.dailyActivity) ? raw.dailyActivity : [];
  const rawRecent = Array.isArray(raw.recentActivity) ? raw.recentActivity : [];

  return {
    totalUsers: Math.max(0, Number(raw.totalUsers ?? 0)),
    totalAnalyses: Math.max(0, Number(raw.totalAnalyses ?? 0)),
    totalCommunityReports: Math.max(0, Number(raw.totalCommunityReports ?? 0)),
    totalIncidents: Math.max(0, Number(raw.totalIncidents ?? 0)),
    pendingReports: Math.max(0, Number(raw.pendingReports ?? 0)),
    reviewedReports: Math.max(0, Number(raw.reviewedReports ?? 0)),
    rejectedReports: Math.max(0, Number(raw.rejectedReports ?? 0)),
    dailyActivity: rawDaily.map((item) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        day: String(obj.day ?? ''),
        reports: Math.max(0, Number(obj.reports ?? 0)),
      };
    }),
    recentActivity: rawRecent.map((item) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        id: String(obj.id ?? ''),
        kind: obj.kind === 'admin_action' ? 'admin_action' : 'caller_report',
        title: String(obj.title ?? ''),
        subtitle: String(obj.subtitle ?? ''),
        createdAt: String(obj.createdAt ?? ''),
      };
    }),
  };
}

export async function fetchAdminUsers(): Promise<AdminUserRecord[]> {
  const client = requireClient();
  const { data, error } = await client.rpc('admin_list_users');
  if (error) throw mapAdminError('load users', error);

  const rows = Array.isArray(data) ? data : [];
  return rows.map((row) => {
    const r = (row ?? {}) as Record<string, unknown>;
    return {
      userId: String(r.user_id ?? ''),
      email: String(r.email ?? ''),
      fullName: String(r.full_name ?? ''),
      role: r.role === 'admin' ? 'admin' : 'user',
      accountStatus: r.account_status === 'suspended' ? 'suspended' : 'active',
      suspensionReason: String(r.suspension_reason ?? ''),
      createdAt: String(r.created_at ?? ''),
      lastSignInAt: r.last_sign_in_at ? String(r.last_sign_in_at) : null,
      emailConfirmedAt: r.email_confirmed_at ? String(r.email_confirmed_at) : null,
    };
  });
}

export async function updateAdminUserStatus(
  targetUserId: string,
  status: AccountStatus,
  reason: string
): Promise<void> {
  const client = requireClient();
  const { error } = await client.rpc('admin_update_user_status', {
    p_target_user_id: targetUserId,
    p_status: status,
    p_reason: reason.trim().slice(0, 300),
  });
  if (error) throw mapAdminError('update user account status', error);
}

export async function fetchAdminCommunityReports(): Promise<AdminCommunityReportRecord[]> {
  const client = requireClient();
  const { data, error } = await client.rpc('admin_list_community_reports');
  if (error) throw mapAdminError('load community caller reports', error);

  const rows = Array.isArray(data) ? data : [];
  return rows.map((row) => {
    const r = (row ?? {}) as Record<string, unknown>;
    const rawStatus = String(r.verification_status ?? 'unverified');
    const verificationStatus: CallerVerificationStatus =
      rawStatus === 'verified' || rawStatus === 'dismissed' ? rawStatus : 'unverified';
    const rawLabel = String(r.status_label ?? '');
    const statusLabel: AdminModerationStatus =
      rawLabel === 'Reviewed' || rawLabel === 'Rejected' || rawLabel === 'Pending'
        ? rawLabel
        : verificationStatus === 'verified'
          ? 'Reviewed'
          : verificationStatus === 'dismissed'
            ? 'Rejected'
            : 'Pending';

    return {
      id: String(r.id ?? ''),
      phoneNumber: String(r.phone_number ?? ''),
      displayNumber: String(r.display_number ?? r.phone_number ?? ''),
      scamCategory: String(r.scam_category ?? 'Other Suspicious Call'),
      description: String(r.description ?? ''),
      reportDate: String(r.report_date ?? ''),
      verificationStatus,
      statusLabel,
      moderatorNote: String(r.moderator_note ?? ''),
      reviewedByEmail: String(r.reviewed_by_email ?? ''),
      reviewedAt: r.reviewed_at ? String(r.reviewed_at) : null,
      reporterRef: String(r.reporter_ref ?? ''),
      createdAt: String(r.created_at ?? ''),
    };
  });
}

export async function moderateAdminCallerReport(
  reportId: string,
  statusLabel: AdminModerationStatus,
  note: string
): Promise<void> {
  const client = requireClient();
  const { error } = await client.rpc('admin_moderate_caller_report', {
    p_report_id: reportId,
    p_status_label: statusLabel,
    p_note: note.trim().slice(0, 1000),
  });
  if (error) throw mapAdminError('moderate caller report', error);
}

export async function fetchAdminAnalytics(): Promise<AdminAnalyticsData> {
  const client = requireClient();
  const { data, error } = await client.rpc('admin_get_scam_analytics');
  if (error) throw mapAdminError('load scam analytics', error);

  const raw = (data ?? {}) as Record<string, unknown>;
  const mapPoints = (arr: unknown) =>
    (Array.isArray(arr) ? arr : []).map((item) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        label: String(obj.label ?? ''),
        date: String(obj.date ?? ''),
        count: Math.max(0, Number(obj.count ?? 0)),
      };
    });

  return {
    categories: (Array.isArray(raw.categories) ? raw.categories : []).map((item) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        category: String(obj.category ?? 'Other'),
        count: Math.max(0, Number(obj.count ?? 0)),
      };
    }),
    topNumbers: (Array.isArray(raw.topNumbers) ? raw.topNumbers : []).map((item) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        phoneNumber: String(obj.phoneNumber ?? ''),
        totalReports: Math.max(0, Number(obj.totalReports ?? 0)),
        reviewedReports: Math.max(0, Number(obj.reviewedReports ?? 0)),
        pendingReports: Math.max(0, Number(obj.pendingReports ?? 0)),
        rejectedReports: Math.max(0, Number(obj.rejectedReports ?? 0)),
        topCategory: String(obj.topCategory ?? 'Other'),
        latestDate: String(obj.latestDate ?? ''),
      };
    }),
    dailyTrends: mapPoints(raw.dailyTrends),
    monthlyTrends: mapPoints(raw.monthlyTrends),
  };
}

export async function fetchAdminActivityLogs(): Promise<AdminActivityLogEntry[]> {
  const client = requireClient();
  const { data, error } = await client.rpc('admin_get_activity_logs');
  if (error) throw mapAdminError('load admin activity logs', error);

  const rows = Array.isArray(data) ? data : [];
  return rows.map((row) => {
    const r = (row ?? {}) as Record<string, unknown>;
    return {
      id: String(r.id ?? ''),
      adminEmail: String(r.admin_email ?? ''),
      action: String(r.action ?? ''),
      targetType: String(r.target_type ?? ''),
      targetId: String(r.target_id ?? ''),
      details:
        r.details && typeof r.details === 'object' ? (r.details as Record<string, unknown>) : {},
      createdAt: String(r.created_at ?? ''),
    };
  });
}

// =============================================================================
// Automated Scam Pattern Detection (Derived STRICTLY from real community reports)
// Clearly labeled as automated clustering — never presented as verified fact.
// =============================================================================

const PATTERN_RULES: Array<{
  id: string;
  label: string;
  keywords: string[];
}> = [
  {
    id: 'digital-arrest',
    label: 'Digital Arrest & Law Enforcement Threats',
    keywords: ['digital arrest', 'cbi', 'enforcement', 'warrant', 'police', 'arrest', 'fir', 'court'],
  },
  {
    id: 'bank-kyc',
    label: 'Bank KYC & Account Freeze Lures',
    keywords: ['kyc', 'account block', 'freeze', 'pan card', 'aadhaar', 'link', 'update kyc'],
  },
  {
    id: 'otp-credential',
    label: 'OTP, PIN & Banking Credential Harvesting',
    keywords: ['otp', 'cvv', 'pin', 'password', 'net banking', 'card number', 'verify code'],
  },
  {
    id: 'video-isolation',
    label: 'Forced Video Calls & Isolation Tactics',
    keywords: ['video call', 'skype', 'whatsapp video', 'do not hang up', 'camera', 'alone', 'disconnect'],
  },
  {
    id: 'remote-access',
    label: 'Remote Access & Screen Sharing Apps',
    keywords: ['anydesk', 'teamviewer', 'quicksupport', 'screen share', 'apk', 'install app', 'rustdesk'],
  },
  {
    id: 'courier-customs',
    label: 'Fake Courier, Customs & Narcotics Parcels',
    keywords: ['parcel', 'fedex', 'dhl', 'customs', 'drugs', 'narcotics', 'courier', 'contraband'],
  },
  {
    id: 'safe-account',
    label: 'Money Transfer & "Safe Account" Demands',
    keywords: ['transfer', 'upi', 'safe account', 'escrow', 'deposit', 'fine', 'penalty', 'refund'],
  },
  {
    id: 'investment',
    label: 'Investment, Trading & Task Fraud',
    keywords: ['investment', 'trading', 'telegram', 'crypto', 'returns', 'profit', 'stock tip'],
  },
];

export function derivePatternClusters(
  reports: AdminCommunityReportRecord[]
): AdminPatternCluster[] {
  if (reports.length === 0) return [];

  const nowMs = Date.now();
  const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;

  const clusters: AdminPatternCluster[] = [];

  for (const rule of PATTERN_RULES) {
    const matched = reports.filter((report) => {
      const hay = `${report.scamCategory} ${report.description}`.toLowerCase();
      return rule.keywords.some((kw) => hay.includes(kw));
    });

    if (matched.length === 0) continue;

    const recentMatches = matched.filter((r) => {
      const t = new Date(r.createdAt || r.reportDate).getTime();
      return Number.isFinite(t) && nowMs - t <= sevenDaysMs;
    });

    const uniqueNumbers = Array.from(new Set(matched.map((m) => m.phoneNumber)));
    const categories = Array.from(new Set(matched.map((m) => m.scamCategory)));
    const sample = matched.find((m) => m.description.trim().length > 0)?.description ?? '';

    clusters.push({
      id: rule.id,
      label: rule.label,
      keywords: rule.keywords.slice(0, 5),
      matchCount: matched.length,
      pendingCount: matched.filter((m) => m.statusLabel === 'Pending').length,
      reviewedCount: matched.filter((m) => m.statusLabel === 'Reviewed').length,
      uniqueNumbers,
      categories,
      sampleSnippet: sample.length > 160 ? `${sample.slice(0, 157)}...` : sample,
      isEmerging: recentMatches.length >= 2 || (recentMatches.length >= 1 && uniqueNumbers.length >= 2),
    });
  }

  return clusters.sort((a, b) => {
    if (a.isEmerging !== b.isEmerging) return a.isEmerging ? -1 : 1;
    return b.matchCount - a.matchCount;
  });
}
