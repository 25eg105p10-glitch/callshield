import { useEffect, useState } from 'react';
import { LogOut, UserCheck, X } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';

interface AccountModalProps {
  open: boolean;
  onClose: () => void;
  onNotify: (message: string) => void;
}

const REGION_OPTIONS = ['India', 'United States', 'United Kingdom', 'Singapore', 'Other'];

export function AccountModal({ open, onClose, onNotify }: AccountModalProps) {
  const { user, profile, updateUserProfile, signOut } = useAuth();
  const [fullName, setFullName] = useState('');
  const [region, setRegion] = useState('India');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setFullName(profile?.fullName ?? String(user?.user_metadata?.full_name ?? ''));
      setRegion(profile?.emergencyRegion ?? 'India');
      setError(null);
    }
  }, [open, profile, user]);

  if (!open || !user) return null;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const res = await updateUserProfile({
        fullName,
        emergencyRegion: region,
      });
      if (res.error) {
        setError(res.error);
        return;
      }
      onNotify('Profile updated.');
      onClose();
    } finally {
      setSaving(false);
    }
  };

  const handleSignOut = async () => {
    const res = await signOut();
    if (res.error) {
      setError(res.error);
      return;
    }
    onNotify('Signed out.');
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="account-modal-title">
      <div
        className="fixed inset-0 bg-slate-950/65 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative w-full max-w-md rounded-2xl bg-white dark:bg-[#101A30] border border-slate-200 dark:border-[#398BFF]/25 shadow-[0_24px_60px_-18px_rgba(0,0,0,0.75)] p-6 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <span className="w-9 h-9 rounded-xl bg-gradient-to-br from-[#25D9C2] via-[#398BFF] to-[#9B6BFF] shadow-[0_0_16px_rgba(57,139,255,0.35)] text-white flex items-center justify-center shrink-0">
              <UserCheck className="w-4 h-4" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <h2 id="account-modal-title" className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                Account &amp; Profile
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                {user.email}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="p-1.5 -mr-1 -mt-1 rounded-lg text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
            aria-label="Close account dialog"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSave} className="space-y-4">
          <div className="space-y-1">
            <label htmlFor="profile-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Full Name
            </label>
            <input
              id="profile-name"
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              placeholder="Your name"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="profile-region" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Preferred Helpline Region
            </label>
            <select
              id="profile-region"
              value={region}
              onChange={(e) => setRegion(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
            >
              {REGION_OPTIONS.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </div>

          {error && (
            <p role="alert" className="text-xs text-red-600 dark:text-red-400">
              {error}
            </p>
          )}

          <div className="flex items-center justify-between gap-3 pt-2 border-t border-slate-200 dark:border-slate-800/80">
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-500/10 transition-colors whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Sign Out</span>
            </button>

            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] disabled:opacity-60 text-white text-xs font-semibold transition-colors whitespace-nowrap"
            >
              {saving ? 'Saving...' : 'Save Profile'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
