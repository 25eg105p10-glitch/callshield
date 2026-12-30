import { DEFAULT_ASSESSMENTS } from '../data/knowledgeBase';
import {
  CallAssessment,
  CallerReport,
  EmergencyAlert,
  IncidentReport,
  TrustedContact,
} from '../types/scam';

const STORAGE_KEYS = {
  assessments: 'callshield_assessments_v1',
  checklist: 'callshield_checklist_v1',
  contacts: 'callshield_contacts_v1',
  reports: 'callshield_reports_v1',
  alerts: 'callshield_alerts_v1',
  callerReports: 'callshield_caller_reports_v1',
  theme: 'callshield_theme_v1',
};

export function loadAssessments(): CallAssessment[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.assessments);
    if (!raw) return DEFAULT_ASSESSMENTS;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : DEFAULT_ASSESSMENTS;
  } catch {
    return DEFAULT_ASSESSMENTS;
  }
}

export function saveAssessments(items: CallAssessment[]): void {
  try {
    localStorage.setItem(STORAGE_KEYS.assessments, JSON.stringify(items));
  } catch {
    // ignore quota errors
  }
}

export function loadChecklist(): string[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.checklist);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveChecklist(ids: string[]): void {
  try {
    localStorage.setItem(STORAGE_KEYS.checklist, JSON.stringify(ids));
  } catch {
    // ignore
  }
}

export function loadContacts(): TrustedContact[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.contacts);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveContacts(contacts: TrustedContact[]): void {
  try {
    localStorage.setItem(STORAGE_KEYS.contacts, JSON.stringify(contacts));
  } catch {
    // ignore
  }
}

export function loadTheme(): 'dark' | 'light' {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.theme);
    return raw === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export function saveTheme(theme: 'dark' | 'light'): void {
  try {
    localStorage.setItem(STORAGE_KEYS.theme, theme);
  } catch {
    // ignore
  }
}

export function loadIncidentReports(): IncidentReport[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.reports);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.map((item) => ({
      ...item,
      title: typeof item?.title === 'string' && item.title.trim() ? item.title : (item?.callerClaim || 'Untitled incident'),
      scamType: typeof item?.scamType === 'string' && item.scamType.trim() ? item.scamType : 'Digital Arrest',
      riskLevel: ['low', 'moderate', 'high', 'critical'].includes(item?.riskLevel) ? item.riskLevel : 'moderate',
    })) as IncidentReport[];
  } catch {
    return [];
  }
}

export function saveIncidentReports(reports: IncidentReport[]): void {
  try {
    localStorage.setItem(STORAGE_KEYS.reports, JSON.stringify(reports));
  } catch {
    // ignore
  }
}

export function loadEmergencyAlerts(): EmergencyAlert[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.alerts);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveEmergencyAlerts(alerts: EmergencyAlert[]): void {
  try {
    localStorage.setItem(STORAGE_KEYS.alerts, JSON.stringify(alerts));
  } catch {
    // ignore
  }
}

export function loadCallerReports(): CallerReport[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.callerReports);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as CallerReport[]) : [];
  } catch {
    return [];
  }
}

export function saveCallerReports(reports: CallerReport[]): void {
  try {
    localStorage.setItem(STORAGE_KEYS.callerReports, JSON.stringify(reports));
  } catch {
    // ignore
  }
}
