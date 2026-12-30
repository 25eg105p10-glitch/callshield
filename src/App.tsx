/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useMemo, useState } from 'react';
import { AccountModal } from './components/AccountModal';
import { AdminDashboardView } from './components/AdminDashboardView';
import { AnalyzerView } from './components/AnalyzerView';
import { AuthModal } from './components/AuthModal';
import { CallerCheckerView } from './components/CallerCheckerView';
import { EmergencyView } from './components/EmergencyView';
import { IncidentLogView } from './components/IncidentLogView';
import { OverviewView } from './components/OverviewView';
import { Sidebar } from './components/Sidebar';
import { TacticLibraryView } from './components/TacticLibraryView';
import { TopBar } from './components/TopBar';
import { TriageView } from './components/TriageView';
import { useAuth } from './contexts/AuthContext';
import {
  createEmergencyAlert,
  createIncidentReport,
  createScamAnalysis,
  createTrustedContact,
  fetchEmergencyAlerts,
  fetchIncidentReports,
  fetchScamAnalyses,
  fetchTrustedContacts,
  isMissingTableError,
  removeEmergencyAlert,
  removeIncidentReport,
  removeScamAnalysis,
  removeTrustedContact,
  updateEmergencyAlertStatus,
  updateIncidentReportStatus,
  updateScamAnalysisReported,
} from './services/database';
import {
  CallAssessment,
  EmergencyAlert,
  IncidentReport,
  IncidentReportStatus,
  ThreatLevel,
  TrustedContact,
  ViewId,
} from './types/scam';
import {
  loadAssessments,
  loadChecklist,
  loadContacts,
  loadEmergencyAlerts,
  loadIncidentReports,
  loadTheme,
  saveAssessments,
  saveChecklist,
  saveContacts,
  saveEmergencyAlerts,
  saveIncidentReports,
  saveTheme,
} from './utils/storage';

export default function App() {
  const {
    isConfigured,
    user,
    profile,
    isAdmin,
    roleLoading,
    roleError,
    loading: authLoading,
    updateUserProfile,
    verificationFeedback,
    clearVerificationFeedback,
  } = useAuth();
  const useCloud = Boolean(isConfigured && user);

  const [activeView, setActiveView] = useState<ViewId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [accountModalOpen, setAccountModalOpen] = useState(false);

  const [theme, setTheme] = useState<'dark' | 'light'>(() => loadTheme());
  const [assessments, setAssessments] = useState<CallAssessment[]>(() => loadAssessments());
  const [analysesLoading, setAnalysesLoading] = useState<boolean>(isConfigured);
  const [analysesError, setAnalysesError] = useState<string | null>(null);
  const [analysesLocalFallback, setAnalysesLocalFallback] = useState<boolean>(false);
  const [reports, setReports] = useState<IncidentReport[]>(() => loadIncidentReports());
  const [reportsLoading, setReportsLoading] = useState<boolean>(isConfigured);
  const [reportsError, setReportsError] = useState<string | null>(null);
  const [completedSteps, setCompletedSteps] = useState<string[]>(() => loadChecklist());
  const [contacts, setContacts] = useState<TrustedContact[]>(() => loadContacts());
  const [alerts, setAlerts] = useState<EmergencyAlert[]>(() => loadEmergencyAlerts());

  const [quickAnalyzeText, setQuickAnalyzeText] = useState('');
  const [inspectedAssessment, setInspectedAssessment] = useState<CallAssessment | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const notify = (message: string) => {
    setToast(message);
    window.clearTimeout((window as unknown as { __csToast?: number }).__csToast);
    (window as unknown as { __csToast?: number }).__csToast = window.setTimeout(() => {
      setToast(null);
    }, 3200);
  };

  // Respond to email verification callback result (success -> dashboard, error -> sign-in modal)
  useEffect(() => {
    if (!verificationFeedback) return;
    notify(verificationFeedback.message);
    if (verificationFeedback.status === 'success') {
      setAuthModalOpen(false);
      setActiveView('overview');
    } else {
      setAuthModalOpen(true);
    }
    clearVerificationFeedback();
  }, [verificationFeedback, clearVerificationFeedback]);

  // Surface role lookup permission/network errors clearly instead of failing silently
  useEffect(() => {
    if (roleError) {
      notify(roleError);
    }
  }, [roleError]);

  // Sync theme to document root & local preference
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    saveTheme(theme);
  }, [theme]);

  // Apply profile theme preference once fetched from Supabase
  useEffect(() => {
    if (profile?.themePreference && profile.themePreference !== theme) {
      setTheme(profile.themePreference);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile?.id]);

  // Persist scan history locally when signed out OR while public.scam_analyses isn't created yet
  useEffect(() => {
    if (!authLoading && (!useCloud || analysesLocalFallback)) {
      saveAssessments(assessments);
    }
  }, [assessments, useCloud, authLoading, analysesLocalFallback]);

  useEffect(() => {
    if (!authLoading && !useCloud) saveIncidentReports(reports);
  }, [reports, useCloud, authLoading]);

  useEffect(() => {
    if (!useCloud) saveContacts(contacts);
  }, [contacts, useCloud]);

  useEffect(() => {
    if (!useCloud) saveEmergencyAlerts(alerts);
  }, [alerts, useCloud]);

  useEffect(() => {
    saveChecklist(completedSteps);
  }, [completedSteps]);

  // Fetch scan history independently from public.scam_analyses for the signed-in user
  const refreshAnalyses = useCallback(async () => {
    if (!isConfigured || !user) return;
    setAnalysesLoading(true);
    setAnalysesError(null);
    try {
      const cloudAnalyses = await fetchScamAnalyses(user.id);
      setAnalysesLocalFallback(false);
      setAssessments(cloudAnalyses);
    } catch (err) {
      if (isMissingTableError(err)) {
        setAnalysesLocalFallback(true);
        setAssessments(loadAssessments());
        setAnalysesError(null);
        return;
      }
      const message =
        err instanceof Error ? err.message : 'Unable to load scan history from Supabase.';
      setAnalysesError(message);
    } finally {
      setAnalysesLoading(false);
    }
  }, [isConfigured, user]);

  // Fetch incident reports independently from public.incident_reports for the signed-in user
  const refreshReports = useCallback(async () => {
    if (!isConfigured || !user) return;
    setReportsLoading(true);
    setReportsError(null);
    try {
      const cloudReports = await fetchIncidentReports(user.id);
      setReports(cloudReports);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to load incident reports from Supabase.';
      setReportsError(message);
    } finally {
      setReportsLoading(false);
    }
  }, [isConfigured, user]);

  // Load authenticated user's private records from Supabase (RLS enforced).
  // Uses Promise.allSettled so scan history and incident reports never block each other.
  useEffect(() => {
    if (authLoading) {
      setAnalysesLoading(isConfigured);
      setReportsLoading(isConfigured);
      return;
    }

    if (!useCloud || !user) {
      setAssessments(loadAssessments());
      setAnalysesError(null);
      setAnalysesLocalFallback(false);
      setAnalysesLoading(false);
      setReports(loadIncidentReports());
      setReportsError(null);
      setReportsLoading(false);
      setContacts(loadContacts());
      setAlerts(loadEmergencyAlerts());
      setInspectedAssessment(null);
      return;
    }

    let active = true;
    setAnalysesLoading(true);
    setAnalysesError(null);
    setReportsLoading(true);
    setReportsError(null);

    void Promise.allSettled([
      fetchScamAnalyses(user.id),
      fetchIncidentReports(user.id),
      fetchTrustedContacts(user.id),
      fetchEmergencyAlerts(user.id),
    ]).then(([analysesRes, reportsRes, contactsRes, alertsRes]) => {
      if (!active) return;

      if (analysesRes.status === 'fulfilled') {
        setAnalysesLocalFallback(false);
        setAssessments(analysesRes.value);
        setAnalysesError(null);
      } else if (isMissingTableError(analysesRes.reason)) {
        // Keep scans working across refreshes in localStorage until public.scam_analyses is created
        setAnalysesLocalFallback(true);
        setAssessments(loadAssessments());
        setAnalysesError(null);
      } else {
        const message =
          analysesRes.reason instanceof Error
            ? analysesRes.reason.message
            : 'Unable to load scan history from Supabase.';
        setAnalysesError(message);
        console.error('[CallShield] Scan history load failed:', message);
      }

      if (reportsRes.status === 'fulfilled') {
        setReports(reportsRes.value);
        setReportsError(null);
      } else {
        const message =
          reportsRes.reason instanceof Error
            ? reportsRes.reason.message
            : 'Unable to load incident reports from Supabase.';
        setReportsError(message);
        console.error('[CallShield] Incident reports load failed:', message);
      }

      if (contactsRes.status === 'fulfilled') {
        setContacts(contactsRes.value);
      }

      if (alertsRes.status === 'fulfilled') {
        setAlerts(alertsRes.value);
      }

      setInspectedAssessment(null);
      setAnalysesLoading(false);
      setReportsLoading(false);
    });

    return () => {
      active = false;
    };
  }, [authLoading, isConfigured, useCloud, user?.id]);

  const highRiskCount = useMemo(
    () => assessments.filter((a) => a.level === 'critical' || a.level === 'high').length,
    [assessments]
  );

  const accountLabel = useMemo(() => {
    if (!user) return null;
    return profile?.fullName?.trim() || String(user.user_metadata?.full_name ?? '').trim() || user.email || 'Account';
  }, [profile, user]);

  const handleToggleTheme = () => {
    const next: 'dark' | 'light' = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    if (useCloud) {
      void updateUserProfile({ themePreference: next });
    }
  };

  // --- Scam Analyses ---
  const handleSaveAssessment = async (
    entry: CallAssessment
  ): Promise<{ ok: boolean; saved?: CallAssessment; error?: string; isLocalFallback?: boolean }> => {
    if (useCloud && user && !analysesLocalFallback) {
      try {
        const saved = await createScamAnalysis(user.id, entry);
        setAssessments((prev) => [saved, ...prev.filter((item) => item.id !== saved.id)]);
        setAnalysesError(null);
        return { ok: true, saved };
      } catch (err) {
        if (isMissingTableError(err)) {
          setAnalysesLocalFallback(true);
          setAnalysesError(null);
          setAssessments((prev) => {
            const next = [entry, ...prev.filter((item) => item.id !== entry.id)];
            saveAssessments(next);
            return next;
          });
          return { ok: true, saved: entry, isLocalFallback: true };
        }
        const message =
          err instanceof Error ? err.message : 'Could not save scan analysis to Supabase.';
        setAnalysesError(message);
        notify(message);
        return { ok: false, error: message };
      }
    }
    setAssessments((prev) => {
      const next = [entry, ...prev.filter((item) => item.id !== entry.id)];
      saveAssessments(next);
      return next;
    });
    return { ok: true, saved: entry, isLocalFallback: Boolean(useCloud && user && analysesLocalFallback) };
  };

  const handleToggleReported = (id: string) => {
    const target = assessments.find((a) => a.id === id);
    if (!target) return;
    const nextVal = !target.reported;

    if (useCloud && user && !analysesLocalFallback) {
      updateScamAnalysisReported(user.id, id, nextVal)
        .then(() => {
          setAssessments((prev) =>
            prev.map((item) => (item.id === id ? { ...item, reported: nextVal } : item))
          );
          setInspectedAssessment((prev) =>
            prev && prev.id === id ? { ...prev, reported: nextVal } : prev
          );
        })
        .catch((err) => {
          notify(err instanceof Error ? err.message : 'Could not update status.');
        });
      return;
    }

    setAssessments((prev) =>
      prev.map((item) => (item.id === id ? { ...item, reported: nextVal } : item))
    );
    setInspectedAssessment((prev) =>
      prev && prev.id === id ? { ...prev, reported: nextVal } : prev
    );
  };

  const handleDeleteAssessment = (id: string) => {
    if (useCloud && user && !analysesLocalFallback) {
      removeScamAnalysis(user.id, id)
        .then(() => {
          setAssessments((prev) => prev.filter((item) => item.id !== id));
          setInspectedAssessment((prev) => (prev && prev.id === id ? null : prev));
        })
        .catch((err) => {
          notify(err instanceof Error ? err.message : 'Could not delete assessment.');
        });
      return;
    }
    setAssessments((prev) => prev.filter((item) => item.id !== id));
    setInspectedAssessment((prev) => (prev && prev.id === id ? null : prev));
  };

  // --- Incident Reports ---
  const handleCreateReport = async (input: {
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
  }): Promise<{ ok: boolean; error?: string }> => {
    if (useCloud && user) {
      try {
        const saved = await createIncidentReport(user.id, input);
        setReports((prev) => [saved, ...prev]);
        notify('Incident report saved to your Supabase account.');
        return { ok: true };
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Could not save incident report.';
        notify(message);
        return { ok: false, error: message };
      }
    }

    const now = new Date().toISOString();
    const localReport: IncidentReport = {
      id: `rep-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      analysisId: input.analysisId ?? null,
      title: input.title.trim() || 'Untitled incident',
      scamType: input.scamType.trim() || 'Digital Arrest',
      riskLevel: input.riskLevel,
      referenceNumber: (input.referenceNumber ?? '').trim(),
      phoneNumber: (input.phoneNumber ?? '').trim() || 'Unknown number',
      callerClaim: (input.callerClaim ?? '').trim() || input.scamType || 'Unspecified caller',
      summary: input.summary.trim(),
      reportedAgency: (input.reportedAgency ?? '').trim(),
      financialLossAmount: Number.isFinite(input.financialLossAmount) ? Math.max(0, Number(input.financialLossAmount)) : 0,
      currency: (input.currency ?? 'INR').trim().toUpperCase(),
      status: input.status ?? 'draft',
      incidentDate: input.incidentDate ?? now,
      createdAt: now,
      updatedAt: now,
    };
    setReports((prev) => [localReport, ...prev]);
    notify('Incident report saved locally. Sign in to sync with Supabase.');
    return { ok: true };
  };

  const handleUpdateReportStatus = async (
    id: string,
    status: IncidentReportStatus
  ): Promise<{ ok: boolean; error?: string }> => {
    if (useCloud && user) {
      try {
        await updateIncidentReportStatus(user.id, id, status);
        setReports((prev) =>
          prev.map((r) => (r.id === id ? { ...r, status, updatedAt: new Date().toISOString() } : r))
        );
        notify('Report status updated.');
        return { ok: true };
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Could not update report status.';
        notify(message);
        return { ok: false, error: message };
      }
    }
    setReports((prev) =>
      prev.map((r) => (r.id === id ? { ...r, status, updatedAt: new Date().toISOString() } : r))
    );
    notify('Report status updated.');
    return { ok: true };
  };

  const handleDeleteReport = async (id: string): Promise<{ ok: boolean; error?: string }> => {
    if (useCloud && user) {
      try {
        await removeIncidentReport(user.id, id);
        setReports((prev) => prev.filter((r) => r.id !== id));
        notify('Incident report deleted.');
        return { ok: true };
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Could not delete incident report.';
        notify(message);
        return { ok: false, error: message };
      }
    }
    setReports((prev) => prev.filter((r) => r.id !== id));
    notify('Incident report deleted.');
    return { ok: true };
  };

  // --- Trusted Contacts ---
  const handleAddContact = (contact: Omit<TrustedContact, 'id'>) => {
    if (useCloud && user) {
      createTrustedContact(user.id, contact)
        .then((saved) => {
          setContacts((prev) => [...prev, saved]);
        })
        .catch((err) => {
          notify(err instanceof Error ? err.message : 'Could not save trusted contact.');
        });
      return;
    }
    setContacts((prev) => [...prev, { ...contact, id: `contact-${Date.now()}` }]);
  };

  const handleDeleteContact = (id: string) => {
    if (useCloud && user) {
      removeTrustedContact(user.id, id)
        .then(() => {
          setContacts((prev) => prev.filter((c) => c.id !== id));
        })
        .catch((err) => {
          notify(err instanceof Error ? err.message : 'Could not delete trusted contact.');
        });
      return;
    }
    setContacts((prev) => prev.filter((c) => c.id !== id));
  };

  // --- Emergency Checklist & Alerts ---
  const handleToggleStep = (stepId: string) => {
    setCompletedSteps((prev) =>
      prev.includes(stepId) ? prev.filter((id) => id !== stepId) : [...prev, stepId]
    );
  };

  const handleSaveAlert = (input: {
    callerNumber: string;
    claimSummary: string;
    alertMessage: string;
    checklistCompleted: string[];
  }) => {
    if (useCloud && user) {
      createEmergencyAlert(user.id, input)
        .then((saved) => {
          setAlerts((prev) => [saved, ...prev]);
          notify('Emergency alert saved to your account.');
        })
        .catch((err) => {
          notify(err instanceof Error ? err.message : 'Could not save emergency alert.');
        });
      return;
    }

    const now = new Date().toISOString();
    const localAlert: EmergencyAlert = {
      id: `alert-${Date.now()}`,
      callerNumber: input.callerNumber,
      claimSummary: input.claimSummary,
      alertMessage: input.alertMessage,
      checklistCompleted: input.checklistCompleted,
      status: 'active',
      createdAt: now,
      updatedAt: now,
    };
    setAlerts((prev) => [localAlert, ...prev]);
    notify('Emergency alert saved locally.');
  };

  const handleToggleAlertStatus = (id: string) => {
    const target = alerts.find((a) => a.id === id);
    if (!target) return;
    const nextStatus: 'active' | 'resolved' = target.status === 'resolved' ? 'active' : 'resolved';

    if (useCloud && user) {
      updateEmergencyAlertStatus(user.id, id, nextStatus)
        .then(() => {
          setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, status: nextStatus } : a)));
        })
        .catch((err) => {
          notify(err instanceof Error ? err.message : 'Could not update alert status.');
        });
      return;
    }
    setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, status: nextStatus } : a)));
  };

  const handleDeleteAlert = (id: string) => {
    if (useCloud && user) {
      removeEmergencyAlert(user.id, id)
        .then(() => {
          setAlerts((prev) => prev.filter((a) => a.id !== id));
          notify('Alert removed.');
        })
        .catch((err) => {
          notify(err instanceof Error ? err.message : 'Could not delete alert.');
        });
      return;
    }
    setAlerts((prev) => prev.filter((a) => a.id !== id));
    notify('Alert removed.');
  };

  const handleQuickAnalyze = (text: string) => {
    setQuickAnalyzeText(text);
    setActiveView('analyzer');
  };

  const handleInspectFromOverview = (item: CallAssessment) => {
    setInspectedAssessment(item);
    setActiveView('log');
  };

  const handleOpenAccount = () => {
    if (user) {
      setAccountModalOpen(true);
    } else {
      setAuthModalOpen(true);
    }
  };

  // Automatically exit admin view if user signs out or loses admin role
  useEffect(() => {
    if (activeView === 'admin' && !authLoading && !roleLoading && !isAdmin) {
      setActiveView('overview');
    }
  }, [activeView, authLoading, roleLoading, isAdmin]);

  if (activeView === 'admin') {
    return (
      <>
        <AdminDashboardView
          isAdmin={isAdmin}
          roleLoading={authLoading || roleLoading}
          currentUserId={user?.id ?? null}
          currentUserEmail={user?.email ?? null}
          theme={theme}
          onToggleTheme={handleToggleTheme}
          onExitAdmin={() => setActiveView('overview')}
          onNotify={notify}
        />
        {toast && (
          <div
            role="status"
            aria-live="polite"
            className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl bg-slate-900 dark:bg-[#101A30] text-white border border-slate-700/60 dark:border-[#398BFF]/35 text-xs font-medium shadow-[0_12px_32px_-8px_rgba(8,13,27,0.85)] backdrop-blur-md"
          >
            {toast}
          </div>
        )}
      </>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:text-slate-100 cyber-canvas">
      <Sidebar
        activeView={activeView}
        onSelectView={setActiveView}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        theme={theme}
        onToggleTheme={handleToggleTheme}
        logCount={assessments.length}
        highRiskCount={highRiskCount}
        accountLabel={accountLabel}
        isAdmin={isAdmin}
        onOpenAccount={handleOpenAccount}
      />

      <div className="lg:pl-[264px] flex flex-col min-h-screen">
        <TopBar
          activeView={activeView}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onNavigate={setActiveView}
        />

        <main className="flex-1 w-full max-w-[1320px] mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
          <div key={activeView} className="view-enter">
          {activeView === 'overview' && (
            <OverviewView
              assessments={assessments}
              completedSteps={completedSteps}
              onQuickAnalyze={handleQuickAnalyze}
              onNavigate={setActiveView}
              onInspectAssessment={handleInspectFromOverview}
            />
          )}

          {activeView === 'analyzer' && (
            <AnalyzerView
              initialText={quickAnalyzeText}
              onClearInitialText={() => setQuickAnalyzeText('')}
              assessments={assessments}
              analysesLoading={analysesLoading}
              analysesError={analysesError}
              analysesLocalFallback={analysesLocalFallback}
              isCloudSynced={useCloud && !analysesLocalFallback}
              onRefreshAnalyses={refreshAnalyses}
              onSaveAssessment={handleSaveAssessment}
              onNavigate={setActiveView}
              onNotify={notify}
            />
          )}

          {activeView === 'caller-check' && (
            <CallerCheckerView
              isCloudConfigured={isConfigured}
              userId={user?.id ?? null}
              onOpenAuth={() => setAuthModalOpen(true)}
              onNavigate={setActiveView}
              onCreateIncidentReport={handleCreateReport}
              onNotify={notify}
            />
          )}

          {activeView === 'triage' && (
            <TriageView
              onNavigate={setActiveView}
              onSaveAssessment={handleSaveAssessment}
              onNotify={notify}
            />
          )}

          {activeView === 'emergency' && (
            <EmergencyView
              completedSteps={completedSteps}
              onToggleStep={handleToggleStep}
              onResetSteps={() => setCompletedSteps([])}
              contacts={contacts}
              onAddContact={handleAddContact}
              onDeleteContact={handleDeleteContact}
              alerts={alerts}
              onSaveAlert={handleSaveAlert}
              onToggleAlertStatus={handleToggleAlertStatus}
              onDeleteAlert={handleDeleteAlert}
              onNotify={notify}
            />
          )}

          {activeView === 'log' && (
            <IncidentLogView
              assessments={assessments}
              analysesLoading={analysesLoading}
              analysesError={analysesError}
              onRefreshAnalyses={refreshAnalyses}
              reports={reports}
              reportsLoading={reportsLoading}
              reportsError={reportsError}
              isCloudSynced={useCloud}
              onRefreshReports={refreshReports}
              selectedAssessment={inspectedAssessment}
              onSelectAssessment={setInspectedAssessment}
              onAddAssessment={handleSaveAssessment}
              onToggleReported={handleToggleReported}
              onDeleteAssessment={handleDeleteAssessment}
              onCreateReport={handleCreateReport}
              onUpdateReportStatus={handleUpdateReportStatus}
              onDeleteReport={handleDeleteReport}
              onNotify={notify}
            />
          )}

          {activeView === 'library' && (
            <TacticLibraryView
              onTestInAnalyzer={handleQuickAnalyze}
              onNavigate={setActiveView}
              onNotify={notify}
            />
          )}
          </div>
        </main>

        <footer className="border-t border-slate-200 dark:border-[#398BFF]/15 px-4 sm:px-6 lg:px-8 py-5 text-xs text-slate-500 dark:text-[#8DA2C6]">
          <div className="max-w-[1320px] mx-auto flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <p>
              {useCloud
                ? 'Signed in — your scan history, reports, alerts, and contacts are synced privately.'
                : 'CallShield stores scan history, checklists, and trusted contacts locally until you sign in.'}
            </p>
            <p className="shrink-0">Not legal advice. Report active fraud to official authorities immediately.</p>
          </div>
        </footer>
      </div>

      <AuthModal
        open={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        onNotify={notify}
      />

      <AccountModal
        open={accountModalOpen}
        onClose={() => setAccountModalOpen(false)}
        onNotify={notify}
      />

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl bg-slate-900 dark:bg-[#101A30] text-white border border-slate-700/60 dark:border-[#398BFF]/35 text-xs font-medium shadow-[0_12px_32px_-8px_rgba(8,13,27,0.85)] backdrop-blur-md"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
