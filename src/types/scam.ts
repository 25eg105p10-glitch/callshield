export type ThreatLevel = 'critical' | 'high' | 'moderate' | 'low';

export type SignalCategory =
  | 'authority'
  | 'coercion'
  | 'financial'
  | 'isolation'
  | 'pii'
  | 'number';

export type ViewId =
  | 'overview'
  | 'analyzer'
  | 'caller-check'
  | 'triage'
  | 'emergency'
  | 'log'
  | 'library'
  | 'admin';

export interface MatchedSignal {
  id: string;
  category: SignalCategory;
  label: string;
  phrase: string;
  weight: number;
  explanation: string;
}

export interface NumberFlag {
  label: string;
  detail: string;
  weight: number;
}

export interface CallAssessment {
  id: string;
  timestamp: string;
  source: 'analyzer' | 'manual' | 'triage';
  phoneNumber: string;
  callerClaim: string;
  transcript: string;
  score: number;
  level: ThreatLevel;
  matchedSignals: MatchedSignal[];
  numberFlags: NumberFlag[];
  recommendations: string[];
  notes?: string;
  reported?: boolean;
}

export interface SampleScenario {
  id: string;
  title: string;
  subtitle: string;
  phoneNumber: string;
  callerClaim: string;
  transcript: string;
}

export interface TriageQuestion {
  id: string;
  question: string;
  detail: string;
  legalFact: string;
  weight: number;
  category: SignalCategory;
}

export interface EmergencyStep {
  id: string;
  order: string;
  title: string;
  description: string;
  priority: 'Immediate' | 'First 15 min' | 'Follow-up';
}

export interface HelplineEntry {
  region: string;
  agency: string;
  number: string;
  portalLabel: string;
  portalUrl: string;
  coverage: string;
}

export interface TrustedContact {
  id: string;
  name: string;
  relationship: string;
  phone: string;
}

export type ScamCategoryGroup =
  | 'Digital Arrest'
  | 'Impersonation'
  | 'Banking & KYC'
  | 'Courier & Delivery'
  | 'Investment'
  | 'Remote Access';

export interface TacticExampleMessage {
  channel: 'Phone Call' | 'Video Call' | 'WhatsApp / SMS' | 'Email';
  label: string;
  senderExample: string;
  message: string;
}

export interface TacticEntry {
  id: string;
  number: string;
  title: string;
  shortTitle: string;
  category: ScamCategoryGroup;
  stage: 'Opening Hook' | 'Fear & Isolation' | 'Payment Demand' | 'Remote Access';
  riskLevel: ThreatLevel;
  impersonatedBody: string;
  summary: string;
  howItWorks: string[];
  warningSigns: string[];
  exampleMessages: TacticExampleMessage[];
  protectionTips: string[];
  ifTargetedActions: string[];
  typicalScript: string;
  psychologicalHook: string;
  legalReality: string;
  counterMove: string;
}

export interface CategoryMeta {
  id: SignalCategory;
  label: string;
  shortLabel: string;
  description: string;
}

export interface UserProfile {
  id: string;
  email: string;
  fullName: string;
  emergencyRegion: string;
  themePreference: 'dark' | 'light';
  createdAt: string;
  updatedAt: string;
}

export type IncidentReportStatus = 'draft' | 'submitted' | 'under_review' | 'resolved';

export interface IncidentReport {
  id: string;
  analysisId: string | null;
  title: string;
  scamType: string;
  riskLevel: ThreatLevel;
  referenceNumber: string;
  phoneNumber: string;
  callerClaim: string;
  summary: string;
  reportedAgency: string;
  financialLossAmount: number;
  currency: string;
  status: IncidentReportStatus;
  incidentDate: string;
  createdAt: string;
  updatedAt: string;
}

export interface EmergencyAlert {
  id: string;
  callerNumber: string;
  claimSummary: string;
  alertMessage: string;
  checklistCompleted: string[];
  status: 'active' | 'resolved';
  createdAt: string;
  updatedAt: string;
}

export type CallerRiskLevel = 'low' | 'moderate' | 'high' | 'unknown';

export type CallerVerificationStatus = 'unverified' | 'verified' | 'dismissed';

export interface CallerCategoryCount {
  category: string;
  count: number;
}

export interface CallerReputationSummary {
  phoneE164: string;
  totalReports: number;
  verifiedReports: number;
  unverifiedReports: number;
  distinctReporters: number;
  latestReportDate: string | null;
  categories: CallerCategoryCount[];
}

export interface CallerReport {
  id: string;
  phoneE164: string;
  displayNumber: string;
  countryCode: string;
  scamCategory: string;
  description: string;
  incidentDate: string;
  verificationStatus: CallerVerificationStatus;
  createdAt: string;
}

export interface CommunityCallerReportEntry {
  id: string;
  phoneNumber: string;
  scamCategory: string;
  reportDate: string;
  verificationStatus: CallerVerificationStatus;
  createdAt: string;
}

export interface CallerDemoRecord {
  phoneE164: string;
  countryCode: string;
  nationalNumber: string;
  displayNumber: string;
  label: string;
  riskLevel: CallerRiskLevel;
  verifiedReports: number;
  unverifiedReports: number;
  distinctReporters: number;
  latestReportDate: string | null;
  categories: CallerCategoryCount[];
  reputationNote: string;
}

export type AppRole = 'user' | 'admin';

export type AccountStatus = 'active' | 'suspended';

export type AdminModerationStatus = 'Pending' | 'Reviewed' | 'Rejected';

export type AdminSectionId =
  | 'overview'
  | 'users'
  | 'reports'
  | 'analytics'
  | 'intelligence'
  | 'audit';

export interface AdminRoleInfo {
  role: AppRole;
  accountStatus: AccountStatus;
  isAdmin: boolean;
}

export interface AdminDailyPoint {
  label: string;
  date: string;
  count: number;
}

export interface AdminRecentActivityItem {
  id: string;
  kind: 'caller_report' | 'admin_action';
  title: string;
  subtitle: string;
  createdAt: string;
}

export interface AdminOverviewData {
  totalUsers: number;
  totalAnalyses: number;
  totalCommunityReports: number;
  totalIncidents: number;
  pendingReports: number;
  reviewedReports: number;
  rejectedReports: number;
  dailyActivity: Array<{ day: string; reports: number }>;
  recentActivity: AdminRecentActivityItem[];
}

export interface AdminUserRecord {
  userId: string;
  email: string;
  fullName: string;
  role: AppRole;
  accountStatus: AccountStatus;
  suspensionReason: string;
  createdAt: string;
  lastSignInAt: string | null;
  emailConfirmedAt: string | null;
}

export interface AdminCommunityReportRecord {
  id: string;
  phoneNumber: string;
  displayNumber: string;
  scamCategory: string;
  description: string;
  reportDate: string;
  verificationStatus: CallerVerificationStatus;
  statusLabel: AdminModerationStatus;
  moderatorNote: string;
  reviewedByEmail: string;
  reviewedAt: string | null;
  reporterRef: string;
  createdAt: string;
}

export interface AdminTopNumberRecord {
  phoneNumber: string;
  totalReports: number;
  reviewedReports: number;
  pendingReports: number;
  rejectedReports: number;
  topCategory: string;
  latestDate: string;
}

export interface AdminAnalyticsData {
  categories: CallerCategoryCount[];
  topNumbers: AdminTopNumberRecord[];
  dailyTrends: AdminDailyPoint[];
  monthlyTrends: AdminDailyPoint[];
}

export interface AdminPatternCluster {
  id: string;
  label: string;
  keywords: string[];
  matchCount: number;
  pendingCount: number;
  reviewedCount: number;
  uniqueNumbers: string[];
  categories: string[];
  sampleSnippet: string;
  isEmerging: boolean;
}

export interface AdminActivityLogEntry {
  id: string;
  adminEmail: string;
  action: string;
  targetType: string;
  targetId: string;
  details: Record<string, unknown>;
  createdAt: string;
}
