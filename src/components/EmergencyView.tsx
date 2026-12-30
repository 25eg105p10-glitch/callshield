import { useMemo, useState } from 'react';
import {
  BookmarkPlus,
  Check,
  CheckSquare,
  Copy,
  ExternalLink,
  PhoneCall,
  Plus,
  RotateCcw,
  ShieldAlert,
  Square,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { EMERGENCY_STEPS, HELPLINES } from '../data/knowledgeBase';
import { EmergencyAlert, TrustedContact } from '../types/scam';

interface EmergencyViewProps {
  completedSteps: string[];
  onToggleStep: (stepId: string) => void;
  onResetSteps: () => void;
  contacts: TrustedContact[];
  onAddContact: (contact: Omit<TrustedContact, 'id'>) => void;
  onDeleteContact: (id: string) => void;
  alerts: EmergencyAlert[];
  onSaveAlert: (input: {
    callerNumber: string;
    claimSummary: string;
    alertMessage: string;
    checklistCompleted: string[];
  }) => void;
  onToggleAlertStatus: (id: string) => void;
  onDeleteAlert: (id: string) => void;
  onNotify: (message: string) => void;
}

export function EmergencyView({
  completedSteps,
  onToggleStep,
  onResetSteps,
  contacts,
  onAddContact,
  onDeleteContact,
  alerts,
  onSaveAlert,
  onToggleAlertStatus,
  onDeleteAlert,
  onNotify,
}: EmergencyViewProps) {
  const [alertNumber, setAlertNumber] = useState('');
  const [alertSummary, setAlertSummary] = useState('Claimed to be Police/CBI regarding a digital arrest warrant');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [newName, setNewName] = useState('');
  const [newRel, setNewRel] = useState('');
  const [newPhone, setNewPhone] = useState('');
  const [showContactForm, setShowContactForm] = useState(false);

  const progressPct = Math.round((completedSteps.length / EMERGENCY_STEPS.length) * 100);

  const alertMessage = useMemo(() => {
    const num = alertNumber.trim() || '[unknown number]';
    const claim = alertSummary.trim() || 'claimed to be law enforcement / customs';
    return `Urgent safety check: I just received a suspected scam call from ${num}. They ${claim}. I am pausing all calls and payments to verify safely. Please call me right away on my regular line so we can double-check together.`;
  }, [alertNumber, alertSummary]);

  const copyText = async (key: string, value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      onNotify(`${label} copied.`);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      onNotify('Could not access clipboard. Select and copy manually.');
    }
  };

  const handleAddContact = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newPhone.trim()) {
      onNotify('Enter both name and phone number.');
      return;
    }
    onAddContact({
      name: newName.trim(),
      relationship: newRel.trim() || 'Trusted contact',
      phone: newPhone.trim(),
    });
    setNewName('');
    setNewRel('');
    setNewPhone('');
    setShowContactForm(false);
    onNotify('Trusted contact saved.');
  };

  return (
    <div className="space-y-6">
      {/* Commanding Red-Orange Emergency Banner */}
      <section className="relative overflow-hidden rounded-2xl bg-[radial-gradient(65%_85%_at_12%_10%,rgba(255,77,94,0.38),transparent_65%),radial-gradient(50%_80%_at_90%_85%,rgba(255,122,61,0.32),transparent_65%),linear-gradient(135deg,#2A0E1B_0%,#1C1129_55%,#140E21_100%)] border border-[#FF5D6C]/40 shadow-[0_18px_45px_-20px_rgba(255,77,94,0.45)] p-6 sm:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="space-y-2.5 max-w-2xl">
          <p className="inline-flex items-center gap-2 text-xs font-semibold text-[#FF9B7A]">
            <ShieldAlert className="w-4 h-4 shrink-0 text-[#FF5D6C]" aria-hidden="true" />
            <span>Immediate Emergency Lockdown</span>
          </p>
          <h2 className="font-display text-2xl sm:text-3xl font-bold text-white leading-tight">
            Hang up immediately — &ldquo;digital arrest&rdquo; does not exist.
          </h2>
          <p className="text-sm text-[#E5C9D1] leading-relaxed">
            You cannot be arrested for ending a suspicious call. Stop any transfer, disconnect remote access apps, and report fraud during the golden hour.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <a
            href="tel:1930"
            className="inline-flex items-center gap-2 px-5 py-3 rounded-xl bg-gradient-to-r from-[#FF4D5E] to-[#FF7A3D] hover:from-[#FF5F6E] hover:to-[#FF8B54] text-white text-sm font-semibold shadow-[0_8px_22px_-6px_rgba(255,77,94,0.65)] transition-all whitespace-nowrap"
          >
            <PhoneCall className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Call 1930</span>
          </a>
          <a
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 px-4 py-3 rounded-xl bg-white/10 hover:bg-white/18 border border-white/20 text-white text-sm font-medium backdrop-blur-md transition-colors whitespace-nowrap"
          >
            <span>cybercrime.gov.in</span>
            <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          </a>
        </div>
      </section>

      {/* Checklist */}
      <section className="rounded-2xl cyber-card overflow-hidden">
        <div className="px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-white/[0.07] space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              6-Step Lockdown Checklist
            </h3>
            <div className="flex items-center gap-3">
              <span className="font-mono tabular-nums text-xs font-semibold text-slate-700 dark:text-[#D5E2F7]">
                {completedSteps.length}/{EMERGENCY_STEPS.length} complete ({progressPct}%)
              </span>
              {completedSteps.length > 0 && (
                <button
                  type="button"
                  onClick={onResetSteps}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium text-slate-600 dark:text-[#B4C4DF] border border-slate-200 dark:border-white/[0.12] hover:bg-slate-100 dark:hover:bg-white/[0.06] whitespace-nowrap transition-colors"
                >
                  <RotateCcw className="w-3 h-3" aria-hidden="true" />
                  <span>Reset</span>
                </button>
              )}
            </div>
          </div>
          <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-white/[0.07] overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-[#FF5D6C] via-[#F5B749] to-[#25D9C2] transition-all duration-300"
              style={{ width: `${progressPct}%` }}
            />
          </div>
        </div>

        <ul className="divide-y divide-slate-200 dark:divide-white/[0.06]">
          {EMERGENCY_STEPS.map((step) => {
            const done = completedSteps.includes(step.id);
            return (
              <li key={step.id}>
                <button
                  type="button"
                  onClick={() => onToggleStep(step.id)}
                  className={`w-full text-left px-5 sm:px-6 py-4 flex items-start gap-3.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#FF7A3D] ${
                    done
                      ? 'bg-teal-500/[0.04] dark:bg-[#25D9C2]/[0.05]'
                      : 'hover:bg-slate-50 dark:hover:bg-white/[0.04]'
                  }`}
                  aria-pressed={done}
                >
                  <span className="mt-0.5 shrink-0 text-slate-400 dark:text-[#7F94B8]">
                    {done ? (
                      <CheckSquare className="w-5 h-5 text-[#25D9C2]" aria-hidden="true" />
                    ) : (
                      <Square className="w-5 h-5" aria-hidden="true" />
                    )}
                  </span>
                  <div className="space-y-1 flex-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono tabular-nums text-xs text-slate-500 dark:text-[#8DA2C6]">
                        Step {step.order}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded-md border text-[11px] font-semibold ${
                          step.priority === 'Immediate'
                            ? 'bg-rose-500/12 border-[#FF5D6C]/30 text-rose-700 dark:text-[#FF8DA0]'
                            : step.priority === 'First 15 min'
                            ? 'bg-orange-500/12 border-[#FF7A3D]/30 text-orange-700 dark:text-[#FFB07D]'
                            : 'bg-[#398BFF]/12 border-[#398BFF]/30 text-blue-700 dark:text-[#7BB5FF]'
                        }`}
                      >
                        {step.priority}
                      </span>
                    </div>
                    <p
                      className={`text-sm font-semibold leading-snug ${
                        done
                          ? 'line-through text-slate-400 dark:text-[#7F94B8]'
                          : 'text-slate-900 dark:text-white'
                      }`}
                    >
                      {step.title}
                    </p>
                    <p className="text-xs text-slate-600 dark:text-[#98A8C8] leading-relaxed">
                      {step.description}
                    </p>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        {/* Family Alert Message Builder */}
        <section className="rounded-2xl cyber-card p-5 sm:p-6 space-y-4">
          <div className="space-y-0.5">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Break Isolation — Family Alert Builder
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
              Quickly copy a clear message to send via SMS or WhatsApp to someone you trust.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="alert-number" className="block text-xs font-medium text-slate-700 dark:text-[#C4D3ED]">
                Caller number
              </label>
              <input
                id="alert-number"
                type="text"
                value={alertNumber}
                onChange={(e) => setAlertNumber(e.target.value)}
                placeholder="+91 98201 44120"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs font-mono tabular-nums text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="alert-summary" className="block text-xs font-medium text-slate-700 dark:text-[#C4D3ED]">
                Caller claim
              </label>
              <input
                id="alert-summary"
                type="text"
                value={alertSummary}
                onChange={(e) => setAlertSummary(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
              />
            </div>
          </div>

          <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#080D1B]/85 border border-slate-200 dark:border-[#FF7A3D]/25 text-xs text-slate-700 dark:text-[#D5E2F7] leading-relaxed">
            {alertMessage}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => copyText('alert', alertMessage, 'Family alert message')}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] text-white text-xs font-semibold shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] transition-all whitespace-nowrap"
            >
              {copiedKey === 'alert' ? <Check className="w-3.5 h-3.5" aria-hidden="true" /> : <Copy className="w-3.5 h-3.5" aria-hidden="true" />}
              <span>{copiedKey === 'alert' ? 'Message Copied' : 'Copy Alert Message'}</span>
            </button>

            <button
              type="button"
              onClick={() =>
                onSaveAlert({
                  callerNumber: alertNumber.trim() || 'Unknown number',
                  claimSummary: alertSummary.trim() || 'Suspected scam call',
                  alertMessage,
                  checklistCompleted: completedSteps,
                })
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#398BFF]/25 text-xs font-medium text-slate-700 dark:text-[#D5E2F7] hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors whitespace-nowrap"
            >
              <BookmarkPlus className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Save Alert</span>
            </button>
          </div>

          {alerts.length > 0 && (
            <div className="pt-3 border-t border-slate-200 dark:border-white/[0.07] space-y-2">
              <p className="text-xs font-medium text-slate-500 dark:text-[#8DA2C6]">
                Saved Alerts ({alerts.length})
              </p>
              <ul className="divide-y divide-slate-200 dark:divide-white/[0.06]">
                {alerts.slice(0, 4).map((alert) => (
                  <li key={alert.id} className="py-2.5 flex items-start justify-between gap-3">
                    <div className="min-w-0 space-y-0.5">
                      <p className="text-xs font-medium text-slate-900 dark:text-white truncate">
                        {alert.callerNumber || 'Unknown number'} ·{' '}
                        <span
                          className={
                            alert.status === 'resolved'
                              ? 'text-teal-600 dark:text-[#25D9C2]'
                              : 'text-orange-600 dark:text-[#FFB07D]'
                          }
                        >
                          {alert.status === 'resolved' ? 'Resolved' : 'Active'}
                        </span>
                      </p>
                      <p className="text-[11px] text-slate-500 dark:text-[#8DA2C6] truncate">
                        {alert.claimSummary}
                      </p>
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        onClick={() => onToggleAlertStatus(alert.id)}
                        className="px-2 py-1 rounded-lg text-[11px] font-medium text-slate-600 dark:text-[#B4C4DF] hover:bg-slate-100 dark:hover:bg-white/[0.08]"
                      >
                        {alert.status === 'resolved' ? 'Reopen' : 'Resolve'}
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteAlert(alert.id)}
                        className="p-1 rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-[#FF8DA0] hover:bg-rose-500/10"
                        aria-label="Delete saved alert"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        {/* Personal Trusted Contacts */}
        <section className="rounded-2xl cyber-card p-5 sm:p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="space-y-0.5">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                Trusted Contacts
              </h3>
              <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">
                Keep family or bank contacts ready for fast verification calls.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setShowContactForm((prev) => !prev)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-slate-200 dark:border-[#398BFF]/25 text-xs font-medium text-slate-700 dark:text-[#D5E2F7] hover:bg-slate-100 dark:hover:bg-white/[0.06] whitespace-nowrap transition-colors"
            >
              <Plus className="w-3.5 h-3.5 text-[#25D9C2]" aria-hidden="true" />
              <span>Add</span>
            </button>
          </div>

          {showContactForm && (
            <form onSubmit={handleAddContact} className="space-y-3 pb-4 border-b border-slate-200 dark:border-white/[0.07]">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <input
                  type="text"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="Full name"
                  aria-label="Contact name"
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
                <input
                  type="text"
                  value={newRel}
                  onChange={(e) => setNewRel(e.target.value)}
                  placeholder="Role (e.g. Spouse, Sibling)"
                  aria-label="Relationship"
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={newPhone}
                  onChange={(e) => setNewPhone(e.target.value)}
                  placeholder="Phone number"
                  aria-label="Phone number"
                  className="flex-1 px-3 py-2 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/20 text-xs font-mono tabular-nums text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-gradient-to-r from-[#25D9C2] to-[#398BFF] text-slate-950 text-xs font-semibold hover:opacity-95 whitespace-nowrap"
                >
                  <UserPlus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Save</span>
                </button>
              </div>
            </form>
          )}

          {contacts.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-[#8DA2C6] py-6 text-center">
              No trusted contacts saved yet. Add a family member, friend, or bank manager you can call if pressured.
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-white/[0.06]">
              {contacts.map((c) => (
                <li key={c.id} className="py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-900 dark:text-white truncate">
                      {c.name}{' '}
                      <span className="text-xs font-normal text-slate-500 dark:text-[#8DA2C6]">
                        · {c.relationship}
                      </span>
                    </p>
                    <p className="text-xs font-mono tabular-nums text-slate-600 dark:text-[#25D9C2]">
                      {c.phone}
                    </p>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      onClick={() => copyText(c.id, c.phone, `${c.name}'s number`)}
                      className="p-2 rounded-xl text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-[#98A8C8] dark:hover:text-white dark:hover:bg-white/[0.08]"
                      aria-label={`Copy ${c.name}'s phone number`}
                    >
                      {copiedKey === c.id ? <Check className="w-4 h-4 text-[#25D9C2]" /> : <Copy className="w-4 h-4" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteContact(c.id)}
                      className="p-2 rounded-xl text-slate-500 hover:text-rose-600 hover:bg-rose-500/10 dark:text-[#98A8C8] dark:hover:text-[#FF8DA0]"
                      aria-label={`Delete ${c.name}`}
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {/* Verified Official Helplines */}
      <section className="rounded-2xl cyber-card overflow-hidden">
        <div className="px-5 sm:px-6 py-4 border-b border-slate-200 dark:border-white/[0.07]">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
            Verified Official Cybercrime Helplines
          </h3>
          <p className="text-xs text-slate-500 dark:text-[#8DA2C6] mt-0.5">
            Only report scams through official government portals and verified phone numbers below.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-white/[0.07] text-xs font-medium text-slate-500 dark:text-[#8DA2C6] bg-slate-50/50 dark:bg-white/[0.02]">
                <th className="px-5 sm:px-6 py-3">Region</th>
                <th className="px-4 py-3">Agency &amp; Scope</th>
                <th className="px-4 py-3">Helpline</th>
                <th className="px-5 sm:px-6 py-3 text-right">Official Portal</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-white/[0.06] text-sm">
              {HELPLINES.map((h) => (
                <tr key={h.portalUrl} className="hover:bg-slate-50 dark:hover:bg-[#398BFF]/[0.06] transition-colors">
                  <td className="px-5 sm:px-6 py-3.5 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                    {h.region}
                  </td>
                  <td className="px-4 py-3.5">
                    <p className="font-medium text-slate-900 dark:text-white">{h.agency}</p>
                    <p className="text-xs text-slate-500 dark:text-[#8DA2C6]">{h.coverage}</p>
                  </td>
                  <td className="px-4 py-3.5 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => copyText(h.number, h.number, `${h.agency} number`)}
                      className="inline-flex items-center gap-1.5 font-mono tabular-nums text-xs font-semibold text-teal-700 dark:text-[#25D9C2] hover:underline"
                    >
                      <span>{h.number}</span>
                      {copiedKey === h.number ? (
                        <Check className="w-3.5 h-3.5 text-[#25D9C2]" aria-hidden="true" />
                      ) : (
                        <Copy className="w-3 h-3" aria-hidden="true" />
                      )}
                    </button>
                  </td>
                  <td className="px-5 sm:px-6 py-3.5 text-right whitespace-nowrap">
                    <a
                      href={h.portalUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#398BFF] dark:text-[#7BB5FF] hover:underline transition-colors"
                    >
                      <span>{h.portalLabel}</span>
                      <ExternalLink className="w-3 h-3" aria-hidden="true" />
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
