import { supabase } from '../lib/supabase';
import {
  CallAssessment,
  CallerCategoryCount,
  CallerReport,
  CallerReputationSummary,
  CallerVerificationStatus,
  CommunityCallerReportEntry,
  EmergencyAlert,
  IncidentReport,
  IncidentReportStatus,
  MatchedSignal,
  NumberFlag,
  ThreatLevel,
  TrustedContact,
  UserProfile,
} from '../types/scam';

function requireClient() {
  if (!supabase) {
    throw new Error('Supabase is not configured. Add VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY.');
  }
  return supabase;
}

export class MissingTableError extends Error {
  readonly tableName: string;
  readonly code: string;

  constructor(tableName: string, code: string, message: string) {
    super(message);
    this.name = 'MissingTableError';
    this.tableName = tableName;
    this.code = code;
  }
}

export function isMissingTableError(error: unknown): boolean {
  if (error instanceof MissingTableError) return true;
  if (!error || typeof error !== 'object') return false;
  const errObj = error as { code?: unknown; message?: unknown };
  const code = String(errObj.code ?? '');
  const msg = String(errObj.message ?? '');
  return (
    code === '42P01' ||
    code === 'PGRST205' ||
    /could not find the table/i.test(msg)
  );
}

function toSafeError(action: string, error: unknown, tableName?: string): Error {
  const tableLabel = tableName ? `table "public.${tableName}"` : 'the database table';
  if (error && typeof error === 'object') {
    const errObj = error as { message?: unknown; code?: unknown; details?: unknown; hint?: unknown };
    const msg = errObj.message ? String(errObj.message) : '';
    const code = errObj.code ? String(errObj.code) : '';
    const details = errObj.details ? String(errObj.details) : '';

    if (code === '42P01' || code === 'PGRST205' || /could not find the table/i.test(msg)) {
      return new MissingTableError(
        tableName ?? 'unknown',
        code || 'PGRST205',
        `Unable to ${action}: ${tableLabel} does not exist yet (${code || 'PGRST205'}). Run supabase/schema.sql in your Supabase SQL Editor.`
      );
    }
    if (code === 'PGRST204' || code === '42703') {
      return new Error(
        `Unable to ${action}: Missing column in ${tableLabel} (${code}: ${msg}). Re-run supabase/schema.sql in your Supabase SQL Editor to update columns.`
      );
    }
    if (code === '42501' || /row-level security|permission denied/i.test(msg)) {
      return new Error(
        `Unable to ${action}: Permission denied on ${tableLabel} (${code || 'RLS'}: ${msg}). Verify you are signed in and GRANT + RLS policies from supabase/schema.sql are applied.`
      );
    }
    if (/jwt|token|expired|not authenticated/i.test(msg)) {
      return new Error(
        `Unable to ${action}: Your session expired (${msg}). Please sign out and sign in again.`
      );
    }

    const parts = [
      code ? `[${code}]` : '',
      tableName ? `(${tableName})` : '',
      msg || 'Unexpected database error.',
      details ? `(${details})` : '',
    ].filter(Boolean);

    return new Error(`Unable to ${action}: ${parts.join(' ')}`);
  }
  return new Error(`Unable to ${action}. Please try again.`);
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function toValidUuidOrNull(value?: string | null): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  return UUID_REGEX.test(trimmed) ? trimmed : null;
}

function isMissingColumnError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const e = error as { code?: unknown; message?: unknown };
  const code = String(e.code ?? '');
  const msg = String(e.message ?? '');
  return (
    code === 'PGRST204' ||
    code === '42703' ||
    /could not find the '(?:title|scam_type|risk_level)' column/i.test(msg) ||
    /column "?(?:title|scam_type|risk_level)"? does not exist/i.test(msg)
  );
}

async function resolveAuthenticatedUserId(fallbackUserId: string): Promise<string> {
  const client = requireClient();
  const { data, error } = await client.auth.getUser();
  if (error || !data.user) {
    throw new Error('You must be signed in to save or access incident reports.');
  }
  return data.user.id || fallbackUserId;
}

// =============================================================================
// Mappers (snake_case DB rows <-> camelCase TypeScript interfaces)
// =============================================================================

interface ProfileRow {
  id: string;
  email: string;
  full_name: string;
  emergency_region: string;
  theme_preference: 'dark' | 'light';
  created_at: string;
  updated_at: string;
}

function mapProfile(row: ProfileRow): UserProfile {
  return {
    id: row.id,
    email: row.email ?? '',
    fullName: row.full_name ?? '',
    emergencyRegion: row.emergency_region ?? 'India',
    themePreference: row.theme_preference === 'light' ? 'light' : 'dark',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

interface TrustedContactRow {
  id: string;
  name: string;
  relationship: string;
  phone: string;
}

function mapContact(row: TrustedContactRow): TrustedContact {
  return {
    id: row.id,
    name: row.name,
    relationship: row.relationship,
    phone: row.phone,
  };
}

interface ScamAnalysisRow {
  id: string;
  created_at: string;
  source: 'analyzer' | 'manual' | 'triage';
  phone_number: string;
  caller_claim: string;
  transcript: string;
  score: number;
  level: ThreatLevel;
  matched_signals: MatchedSignal[] | null;
  number_flags: NumberFlag[] | null;
  recommendations: string[] | null;
  reported: boolean;
}

function mapAnalysis(row: ScamAnalysisRow): CallAssessment {
  const validLevels: ThreatLevel[] = ['low', 'moderate', 'high', 'critical'];
  const level: ThreatLevel = validLevels.includes(row.level) ? row.level : 'moderate';
  const validSources: Array<CallAssessment['source']> = ['analyzer', 'manual', 'triage'];
  const source: CallAssessment['source'] = validSources.includes(row.source)
    ? row.source
    : 'analyzer';
  const score = Number(row.score ?? 0);
  return {
    id: row.id,
    timestamp: row.created_at || new Date().toISOString(),
    source,
    phoneNumber: row.phone_number ?? 'Unknown number',
    callerClaim: row.caller_claim ?? 'Unspecified caller',
    transcript: row.transcript ?? '',
    score: Number.isFinite(score) ? Math.min(100, Math.max(0, Math.round(score))) : 0,
    level,
    matchedSignals: Array.isArray(row.matched_signals) ? row.matched_signals : [],
    numberFlags: Array.isArray(row.number_flags) ? row.number_flags : [],
    recommendations: Array.isArray(row.recommendations) ? row.recommendations : [],
    reported: Boolean(row.reported),
  };
}

interface IncidentReportRow {
  id: string;
  analysis_id: string | null;
  title?: string | null;
  scam_type?: string | null;
  risk_level?: ThreatLevel | null;
  reference_number: string;
  phone_number: string;
  caller_claim: string;
  summary: string;
  reported_agency: string;
  financial_loss_amount: number | string;
  currency: string;
  status: IncidentReportStatus;
  incident_date: string;
  created_at: string;
  updated_at: string;
}

function mapIncidentReport(row: IncidentReportRow): IncidentReport {
  const validLevels: ThreatLevel[] = ['low', 'moderate', 'high', 'critical'];
  const riskLevel: ThreatLevel =
    row.risk_level && validLevels.includes(row.risk_level) ? row.risk_level : 'moderate';
  const fallbackDate = row.created_at || row.incident_date || new Date().toISOString();
  const numericLoss = Number(row.financial_loss_amount ?? 0);
  return {
    id: row.id,
    analysisId: row.analysis_id ?? null,
    title: row.title?.trim() || row.caller_claim?.trim() || 'Untitled incident',
    scamType: row.scam_type?.trim() || 'Digital Arrest',
    riskLevel,
    referenceNumber: row.reference_number ?? '',
    phoneNumber: row.phone_number ?? 'Unknown number',
    callerClaim: row.caller_claim ?? 'Unspecified caller',
    summary: row.summary ?? '',
    reportedAgency: row.reported_agency ?? '',
    financialLossAmount: Number.isFinite(numericLoss) ? numericLoss : 0,
    currency: row.currency ?? 'INR',
    status: row.status ?? 'draft',
    incidentDate: row.incident_date || fallbackDate,
    createdAt: fallbackDate,
    updatedAt: row.updated_at || fallbackDate,
  };
}

interface EmergencyAlertRow {
  id: string;
  caller_number: string;
  claim_summary: string;
  alert_message: string;
  checklist_completed: string[] | null;
  status: 'active' | 'resolved';
  created_at: string;
  updated_at: string;
}

function mapEmergencyAlert(row: EmergencyAlertRow): EmergencyAlert {
  return {
    id: row.id,
    callerNumber: row.caller_number ?? '',
    claimSummary: row.claim_summary ?? '',
    alertMessage: row.alert_message ?? '',
    checklistCompleted: Array.isArray(row.checklist_completed) ? row.checklist_completed : [],
    status: row.status === 'resolved' ? 'resolved' : 'active',
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

// =============================================================================
// 1. User Profiles
// =============================================================================

export async function fetchProfile(userId: string): Promise<UserProfile | null> {
  const client = requireClient();
  const { data, error } = await client
    .from('profiles')
    .select('id, email, full_name, emergency_region, theme_preference, created_at, updated_at')
    .eq('id', userId)
    .maybeSingle();

  if (error) throw toSafeError('load profile', error);
  return data ? mapProfile(data as ProfileRow) : null;
}

export async function upsertProfile(
  userId: string,
  updates: {
    email?: string;
    fullName?: string;
    emergencyRegion?: string;
    themePreference?: 'dark' | 'light';
  }
): Promise<UserProfile> {
  const client = requireClient();
  const payload: Record<string, unknown> = { id: userId };
  if (typeof updates.email === 'string') payload.email = updates.email.trim();
  if (typeof updates.fullName === 'string') payload.full_name = updates.fullName.trim().slice(0, 120);
  if (typeof updates.emergencyRegion === 'string') {
    payload.emergency_region = updates.emergencyRegion.trim().slice(0, 80);
  }
  if (updates.themePreference === 'dark' || updates.themePreference === 'light') {
    payload.theme_preference = updates.themePreference;
  }

  const { data, error } = await client
    .from('profiles')
    .upsert(payload, { onConflict: 'id' })
    .select('id, email, full_name, emergency_region, theme_preference, created_at, updated_at')
    .single();

  if (error) throw toSafeError('update profile', error);
  return mapProfile(data as ProfileRow);
}

// =============================================================================
// 2. Trusted Contacts
// =============================================================================

export async function fetchTrustedContacts(userId: string): Promise<TrustedContact[]> {
  const client = requireClient();
  const { data, error } = await client
    .from('trusted_contacts')
    .select('id, name, relationship, phone')
    .eq('user_id', userId)
    .order('created_at', { ascending: true });

  if (error) throw toSafeError('load trusted contacts', error);
  return (data as TrustedContactRow[]).map(mapContact);
}

export async function createTrustedContact(
  userId: string,
  contact: Omit<TrustedContact, 'id'>
): Promise<TrustedContact> {
  const client = requireClient();
  const { data, error } = await client
    .from('trusted_contacts')
    .insert({
      user_id: userId,
      name: contact.name.trim().slice(0, 120),
      relationship: (contact.relationship.trim() || 'Trusted contact').slice(0, 80),
      phone: contact.phone.trim().slice(0, 40),
    })
    .select('id, name, relationship, phone')
    .single();

  if (error) throw toSafeError('save trusted contact', error);
  return mapContact(data as TrustedContactRow);
}

export async function removeTrustedContact(userId: string, contactId: string): Promise<void> {
  const client = requireClient();
  const { error } = await client
    .from('trusted_contacts')
    .delete()
    .eq('id', contactId)
    .eq('user_id', userId);

  if (error) throw toSafeError('delete trusted contact', error);
}

// =============================================================================
// 3. Scam Analysis History
// =============================================================================

export async function fetchScamAnalyses(userId: string): Promise<CallAssessment[]> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const { data, error } = await client
    .from('scam_analyses')
    .select(
      'id, created_at, source, phone_number, caller_claim, transcript, score, level, matched_signals, number_flags, recommendations, reported'
    )
    .eq('user_id', activeUserId)
    .order('created_at', { ascending: false });

  if (error) {
    if (isMissingTableError(error)) {
      console.warn('[CallShield] public.scam_analyses is not created yet; falling back to local browser scan history.');
    } else {
      console.error('[CallShield] fetchScamAnalyses error:', error);
    }
    throw toSafeError('load scan history', error, 'scam_analyses');
  }
  return (Array.isArray(data) ? data : []).map((row) => mapAnalysis(row as ScamAnalysisRow));
}

export async function createScamAnalysis(
  userId: string,
  assessment: CallAssessment
): Promise<CallAssessment> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const { data, error } = await client
    .from('scam_analyses')
    .insert({
      user_id: activeUserId,
      source: assessment.source,
      phone_number: (assessment.phoneNumber || 'Unknown number').slice(0, 80),
      caller_claim: (assessment.callerClaim || 'Unspecified caller').slice(0, 200),
      transcript: (assessment.transcript || '').slice(0, 10000),
      score: Math.min(100, Math.max(0, Math.round(assessment.score))),
      level: assessment.level,
      matched_signals: assessment.matchedSignals,
      number_flags: assessment.numberFlags,
      recommendations: assessment.recommendations,
      reported: Boolean(assessment.reported),
    })
    .select(
      'id, created_at, source, phone_number, caller_claim, transcript, score, level, matched_signals, number_flags, recommendations, reported'
    )
    .single();

  if (error) {
    if (isMissingTableError(error)) {
      console.warn('[CallShield] public.scam_analyses is not created yet; saving scan locally.');
    } else {
      console.error('[CallShield] createScamAnalysis error:', error);
    }
    throw toSafeError('save scan assessment', error, 'scam_analyses');
  }
  return mapAnalysis(data as ScamAnalysisRow);
}

export async function updateScamAnalysisReported(
  userId: string,
  analysisId: string,
  reported: boolean
): Promise<void> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const { error } = await client
    .from('scam_analyses')
    .update({ reported })
    .eq('id', analysisId)
    .eq('user_id', activeUserId);

  if (error) throw toSafeError('update report status', error, 'scam_analyses');
}

export async function removeScamAnalysis(userId: string, analysisId: string): Promise<void> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const { error } = await client
    .from('scam_analyses')
    .delete()
    .eq('id', analysisId)
    .eq('user_id', activeUserId);

  if (error) throw toSafeError('delete scan assessment', error, 'scam_analyses');
}

// =============================================================================
// 4. Incident Reports
// =============================================================================

const INCIDENT_REPORT_SELECT =
  'id, analysis_id, title, scam_type, risk_level, reference_number, phone_number, caller_claim, summary, reported_agency, financial_loss_amount, currency, status, incident_date, created_at, updated_at';

const INCIDENT_REPORT_LEGACY_SELECT =
  'id, analysis_id, reference_number, phone_number, caller_claim, summary, reported_agency, financial_loss_amount, currency, status, incident_date, created_at, updated_at';

export async function fetchIncidentReports(userId: string): Promise<IncidentReport[]> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);

  const { data, error } = await client
    .from('incident_reports')
    .select(INCIDENT_REPORT_SELECT)
    .eq('user_id', activeUserId)
    .order('created_at', { ascending: false });

  if (!error) {
    return (Array.isArray(data) ? data : []).map((row) =>
      mapIncidentReport(row as IncidentReportRow)
    );
  }

  // Fallback for projects running the earlier schema without title/scam_type/risk_level columns
  if (isMissingColumnError(error)) {
    const legacyRes = await client
      .from('incident_reports')
      .select(INCIDENT_REPORT_LEGACY_SELECT)
      .eq('user_id', activeUserId)
      .order('created_at', { ascending: false });

    if (legacyRes.error) {
      console.error('[CallShield] fetchIncidentReports legacy error:', legacyRes.error);
      throw toSafeError('load incident reports', legacyRes.error, 'incident_reports');
    }
    return (Array.isArray(legacyRes.data) ? legacyRes.data : []).map((row) =>
      mapIncidentReport(row as IncidentReportRow)
    );
  }

  console.error('[CallShield] fetchIncidentReports error:', error);
  throw toSafeError('load incident reports', error, 'incident_reports');
}

export async function createIncidentReport(
  userId: string,
  input: {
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
  }
): Promise<IncidentReport> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const safeAnalysisId = toValidUuidOrNull(input.analysisId);
  const amount = Number.isFinite(input.financialLossAmount)
    ? Math.max(0, Number(input.financialLossAmount))
    : 0;
  const cleanTitle = input.title.trim().slice(0, 180) || 'Untitled incident';
  const cleanScamType = input.scamType.trim().slice(0, 100) || 'Digital Arrest';
  const cleanRiskLevel: ThreatLevel = input.riskLevel;
  const cleanSummary = (input.summary ?? '').trim().slice(0, 5000);
  const cleanPhone = ((input.phoneNumber ?? '').trim() || 'Unknown number').slice(0, 80);
  const cleanClaim = ((input.callerClaim ?? '').trim() || cleanTitle || cleanScamType).slice(0, 200);
  const cleanRef = (input.referenceNumber ?? '').trim().slice(0, 100);
  const cleanAgency = (input.reportedAgency ?? '').trim().slice(0, 160);
  const cleanCurrency = (input.currency ?? 'INR').trim().toUpperCase().slice(0, 8);
  const cleanStatus: IncidentReportStatus = input.status ?? 'draft';
  const cleanIncidentDate = input.incidentDate ?? new Date().toISOString();

  const { data, error } = await client
    .from('incident_reports')
    .insert({
      user_id: activeUserId,
      analysis_id: safeAnalysisId,
      title: cleanTitle,
      scam_type: cleanScamType,
      risk_level: cleanRiskLevel,
      reference_number: cleanRef,
      phone_number: cleanPhone,
      caller_claim: cleanClaim,
      summary: cleanSummary,
      reported_agency: cleanAgency,
      financial_loss_amount: amount,
      currency: cleanCurrency,
      status: cleanStatus,
      incident_date: cleanIncidentDate,
    })
    .select(INCIDENT_REPORT_SELECT)
    .single();

  if (!error) {
    return mapIncidentReport(data as IncidentReportRow);
  }

  // Fallback for projects running the earlier schema without title/scam_type/risk_level columns
  if (isMissingColumnError(error)) {
    const legacyRes = await client
      .from('incident_reports')
      .insert({
        user_id: activeUserId,
        analysis_id: safeAnalysisId,
        reference_number: cleanRef,
        phone_number: cleanPhone,
        caller_claim: cleanTitle,
        summary: cleanSummary,
        reported_agency: cleanAgency,
        financial_loss_amount: amount,
        currency: cleanCurrency,
        status: cleanStatus,
        incident_date: cleanIncidentDate,
      })
      .select(INCIDENT_REPORT_LEGACY_SELECT)
      .single();

    if (legacyRes.error) {
      throw toSafeError('create incident report', legacyRes.error);
    }
    const mapped = mapIncidentReport(legacyRes.data as IncidentReportRow);
    return {
      ...mapped,
      title: cleanTitle,
      scamType: cleanScamType,
      riskLevel: cleanRiskLevel,
    };
  }

  throw toSafeError('create incident report', error);
}

export async function updateIncidentReportStatus(
  userId: string,
  reportId: string,
  status: IncidentReportStatus
): Promise<void> {
  const client = requireClient();
  const { error } = await client
    .from('incident_reports')
    .update({ status })
    .eq('id', reportId)
    .eq('user_id', userId);

  if (error) throw toSafeError('update incident report', error);
}

export async function removeIncidentReport(userId: string, reportId: string): Promise<void> {
  const client = requireClient();
  const { error } = await client
    .from('incident_reports')
    .delete()
    .eq('id', reportId)
    .eq('user_id', userId);

  if (error) throw toSafeError('delete incident report', error);
}

// =============================================================================
// 5. Emergency Alerts
// =============================================================================

export async function fetchEmergencyAlerts(userId: string): Promise<EmergencyAlert[]> {
  const client = requireClient();
  const { data, error } = await client
    .from('emergency_alerts')
    .select('id, caller_number, claim_summary, alert_message, checklist_completed, status, created_at, updated_at')
    .eq('user_id', userId)
    .order('created_at', { ascending: false });

  if (error) throw toSafeError('load emergency alerts', error);
  return (data as EmergencyAlertRow[]).map(mapEmergencyAlert);
}

export async function createEmergencyAlert(
  userId: string,
  input: {
    callerNumber: string;
    claimSummary: string;
    alertMessage: string;
    checklistCompleted: string[];
  }
): Promise<EmergencyAlert> {
  const client = requireClient();
  const { data, error } = await client
    .from('emergency_alerts')
    .insert({
      user_id: userId,
      caller_number: input.callerNumber.trim().slice(0, 80),
      claim_summary: input.claimSummary.trim().slice(0, 500),
      alert_message: input.alertMessage.trim().slice(0, 2000),
      checklist_completed: input.checklistCompleted,
      status: 'active',
    })
    .select('id, caller_number, claim_summary, alert_message, checklist_completed, status, created_at, updated_at')
    .single();

  if (error) throw toSafeError('save emergency alert', error);
  return mapEmergencyAlert(data as EmergencyAlertRow);
}

export async function updateEmergencyAlertStatus(
  userId: string,
  alertId: string,
  status: 'active' | 'resolved'
): Promise<void> {
  const client = requireClient();
  const { error } = await client
    .from('emergency_alerts')
    .update({ status })
    .eq('id', alertId)
    .eq('user_id', userId);

  if (error) throw toSafeError('update emergency alert', error);
}

export async function removeEmergencyAlert(userId: string, alertId: string): Promise<void> {
  const client = requireClient();
  const { error } = await client
    .from('emergency_alerts')
    .delete()
    .eq('id', alertId)
    .eq('user_id', userId);

  if (error) throw toSafeError('delete emergency alert', error);
}

// =============================================================================
// 6. Suspicious Caller Checker (public.community_caller_reports + Safe RPCs)
// =============================================================================

interface CommunityCallerReportRow {
  id: string;
  phone_number: string;
  display_number?: string | null;
  country_code?: string | null;
  scam_category: string;
  description?: string | null;
  report_date: string;
  verification_status: CallerVerificationStatus;
  created_at: string;
}

function mapCallerReport(row: CommunityCallerReportRow): CallerReport {
  const validStatus: CallerVerificationStatus[] = ['unverified', 'verified', 'dismissed'];
  return {
    id: row.id,
    phoneE164: row.phone_number,
    displayNumber: row.display_number?.trim() || row.phone_number,
    countryCode: row.country_code?.trim() || '+91',
    scamCategory: row.scam_category || 'Other Suspicious Call',
    description: row.description ?? '',
    incidentDate: row.report_date,
    verificationStatus: validStatus.includes(row.verification_status)
      ? row.verification_status
      : 'unverified',
    createdAt: row.created_at,
  };
}

function mapCommunityEntry(row: {
  id: string;
  phone_number: string;
  scam_category: string;
  report_date: string;
  verification_status: CallerVerificationStatus;
  created_at: string;
}): CommunityCallerReportEntry {
  const validStatus: CallerVerificationStatus[] = ['unverified', 'verified', 'dismissed'];
  return {
    id: row.id,
    phoneNumber: row.phone_number,
    scamCategory: row.scam_category || 'Other Suspicious Call',
    reportDate: row.report_date,
    verificationStatus: validStatus.includes(row.verification_status)
      ? row.verification_status
      : 'unverified',
    createdAt: row.created_at,
  };
}

export function isMissingCallerSchemaError(error: unknown): boolean {
  if (isMissingTableError(error)) return true;
  if (!error || typeof error !== 'object') return false;
  const errObj = error as { code?: unknown; message?: unknown };
  const code = String(errObj.code ?? '');
  const msg = String(errObj.message ?? '');
  return (
    code === 'PGRST202' ||
    code === '42883' ||
    /could not find the function.*(?:lookup_community_caller_summary|get_community_caller_reports)/i.test(
      msg
    ) ||
    /community_caller_reports/i.test(msg) && /does not exist|not found/i.test(msg)
  );
}

export async function lookupCallerReputation(
  phoneE164: string
): Promise<CallerReputationSummary> {
  const client = requireClient();
  const { data, error } = await client.rpc('lookup_community_caller_summary', {
    p_phone_number: phoneE164,
  });

  if (error) {
    if (isMissingCallerSchemaError(error)) {
      throw new MissingTableError(
        'community_caller_reports',
        String((error as { code?: unknown }).code ?? 'PGRST202'),
        'Table "public.community_caller_reports" or lookup_community_caller_summary() was not found. Run supabase/caller_checker.sql in your Supabase SQL Editor.'
      );
    }
    throw toSafeError('check community caller reports', error, 'community_caller_reports');
  }

  const raw = (data ?? {}) as Record<string, unknown>;
  const rawCategories = Array.isArray(raw.categories) ? raw.categories : [];
  const categories: CallerCategoryCount[] = rawCategories
    .map((item) => {
      const obj = (item ?? {}) as Record<string, unknown>;
      return {
        category: String(obj.category ?? 'Other Suspicious Call'),
        count: Math.max(0, Math.round(Number(obj.count ?? 0))),
      };
    })
    .filter((item) => item.count > 0);

  return {
    phoneE164: String(raw.phoneNumber ?? phoneE164),
    totalReports: Math.max(0, Math.round(Number(raw.totalReports ?? 0))),
    verifiedReports: Math.max(0, Math.round(Number(raw.verifiedReports ?? 0))),
    unverifiedReports: Math.max(0, Math.round(Number(raw.unverifiedReports ?? 0))),
    distinctReporters: Math.max(0, Math.round(Number(raw.distinctReporters ?? 0))),
    latestReportDate: raw.latestReportDate ? String(raw.latestReportDate) : null,
    categories,
  };
}

export async function fetchCommunityCallerReports(
  phoneE164: string
): Promise<CommunityCallerReportEntry[]> {
  const client = requireClient();
  const { data, error } = await client.rpc('get_community_caller_reports', {
    p_phone_number: phoneE164,
  });

  if (error) {
    if (isMissingCallerSchemaError(error)) {
      throw new MissingTableError(
        'community_caller_reports',
        String((error as { code?: unknown }).code ?? 'PGRST202'),
        'Function get_community_caller_reports() was not found. Run supabase/caller_checker.sql in your Supabase SQL Editor.'
      );
    }
    throw toSafeError('load community caller report entries', error, 'community_caller_reports');
  }

  return (Array.isArray(data) ? data : []).map((row) =>
    mapCommunityEntry(
      row as {
        id: string;
        phone_number: string;
        scam_category: string;
        report_date: string;
        verification_status: CallerVerificationStatus;
        created_at: string;
      }
    )
  );
}

export async function fetchOwnCallerReports(userId: string): Promise<CallerReport[]> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const { data, error } = await client
    .from('community_caller_reports')
    .select(
      'id, phone_number, display_number, country_code, scam_category, description, report_date, verification_status, created_at'
    )
    .eq('reporting_user_id', activeUserId)
    .order('created_at', { ascending: false });

  if (error) {
    if (isMissingCallerSchemaError(error)) {
      throw new MissingTableError(
        'community_caller_reports',
        String((error as { code?: unknown }).code ?? 'PGRST205'),
        'Table "public.community_caller_reports" does not exist yet. Run supabase/caller_checker.sql in your Supabase SQL Editor.'
      );
    }
    throw toSafeError('load your caller reports', error, 'community_caller_reports');
  }

  return (Array.isArray(data) ? data : []).map((row) =>
    mapCallerReport(row as CommunityCallerReportRow)
  );
}

export async function createCallerReport(
  userId: string,
  input: {
    phoneE164: string;
    displayNumber: string;
    countryCode: string;
    scamCategory: string;
    description: string;
    incidentDate: string;
  }
): Promise<CallerReport> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const { data, error } = await client
    .from('community_caller_reports')
    .insert({
      reporting_user_id: activeUserId,
      phone_number: input.phoneE164,
      display_number: input.displayNumber.trim().slice(0, 32),
      country_code: (input.countryCode.trim() || '+91').slice(0, 5),
      scam_category: input.scamCategory.trim().slice(0, 100),
      description: input.description.trim().slice(0, 1000),
      report_date: input.incidentDate,
      verification_status: 'unverified',
    })
    .select(
      'id, phone_number, display_number, country_code, scam_category, description, report_date, verification_status, created_at'
    )
    .single();

  if (error) {
    if (isMissingCallerSchemaError(error)) {
      throw new MissingTableError(
        'community_caller_reports',
        String((error as { code?: unknown }).code ?? 'PGRST205'),
        'Table "public.community_caller_reports" does not exist yet. Run supabase/caller_checker.sql in your Supabase SQL Editor.'
      );
    }
    throw toSafeError('submit caller report', error, 'community_caller_reports');
  }

  return mapCallerReport(data as CommunityCallerReportRow);
}

export async function removeCallerReport(userId: string, reportId: string): Promise<void> {
  const client = requireClient();
  const activeUserId = await resolveAuthenticatedUserId(userId);
  const { error } = await client
    .from('community_caller_reports')
    .delete()
    .eq('id', reportId)
    .eq('reporting_user_id', activeUserId);

  if (error) throw toSafeError('delete caller report', error, 'community_caller_reports');
}

