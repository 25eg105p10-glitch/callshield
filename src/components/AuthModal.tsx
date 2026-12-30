import { useState } from 'react';
import { Eye, EyeOff, KeyRound, Shield, X } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
  onNotify: (message: string) => void;
}

export function AuthModal({ open, onClose, onNotify }: AuthModalProps) {
  const { isConfigured, signIn, signUp } = useAuth();
  const [mode, setMode] = useState<'signin' | 'signup'>('signin');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!open) return null;

  const resetFeedback = () => {
    setError(null);
    setNotice(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    resetFeedback();

    if (!isConfigured) {
      setError('Supabase environment variables are not configured yet.');
      return;
    }

    setSubmitting(true);
    try {
      if (mode === 'signin') {
        const res = await signIn({ email, password });
        if (res.error) {
          setError(res.error);
          return;
        }
        onNotify('Signed in. Your private records are synced.');
        setPassword('');
        onClose();
      } else {
        const res = await signUp({ email, password, fullName });
        if (res.error) {
          setError(res.error);
          return;
        }
        if (res.needsEmailConfirmation) {
          setNotice('Account created. Check your inbox to confirm your email before signing in.');
          setPassword('');
        } else {
          onNotify('Account created and signed in.');
          setPassword('');
          onClose();
        }
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title">
      <div
        className="fixed inset-0 bg-slate-950/65 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div className="relative w-full max-w-md rounded-2xl bg-white dark:bg-[#101A30] border border-slate-200 dark:border-[#398BFF]/25 shadow-[0_24px_60px_-18px_rgba(0,0,0,0.75)] p-6 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <span className="w-9 h-9 rounded-xl bg-gradient-to-br from-[#25D9C2] via-[#398BFF] to-[#9B6BFF] shadow-[0_0_16px_rgba(57,139,255,0.35)] text-white flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4" aria-hidden="true" />
            </span>
            <div>
              <h2 id="auth-modal-title" className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                {mode === 'signin' ? 'Sign in to CallShield' : 'Create CallShield Account'}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Sync scan history, reports, alerts, and contacts securely.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="p-1.5 -mr-1 -mt-1 rounded-lg text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
            aria-label="Close sign in dialog"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {!isConfigured ? (
          <div className="rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-slate-800/80 p-4 space-y-3 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
            <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
              <KeyRound className="w-4 h-4 text-amber-500 shrink-0" aria-hidden="true" />
              <span>Connect your Supabase project</span>
            </div>
            <p>
              To enable accounts and private cloud storage, set the two public environment variables in your environment settings and restart the preview:
            </p>
            <ul className="font-mono text-[11px] space-y-1 text-slate-800 dark:text-slate-200 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800/80 rounded-md p-2.5">
              <li>VITE_SUPABASE_URL</li>
              <li>VITE_SUPABASE_ANON_KEY</li>
            </ul>
            <p>
              Then run <span className="font-mono text-slate-800 dark:text-slate-200">supabase/schema.sql</span> in your Supabase SQL Editor to create all five tables and Row Level Security policies. Until configured, CallShield continues working in browser storage.
            </p>
            <button
              type="button"
              onClick={onClose}
              className="w-full py-2 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] text-white text-xs font-semibold transition-colors"
            >
              Continue in Local Mode
            </button>
          </div>
        ) : (
          <>
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
              <button
                type="button"
                onClick={() => {
                  setMode('signin');
                  resetFeedback();
                }}
                className={`flex-1 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  mode === 'signin'
                    ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('signup');
                  resetFeedback();
                }}
                className={`flex-1 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  mode === 'signup'
                    ? 'bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                Create Account
              </button>
            </div>

            <form onSubmit={handleSubmit} className="space-y-3.5">
              {mode === 'signup' && (
                <div className="space-y-1">
                  <label htmlFor="auth-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Full Name
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    required
                    autoComplete="name"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Your full name"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                  />
                </div>
              )}

              <div className="space-y-1">
                <label htmlFor="auth-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Email Address
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                />
              </div>

              <div className="space-y-1">
                <label htmlFor="auth-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Password
                </label>
                <div className="relative">
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={mode === 'signup' ? 8 : 1}
                    autoComplete={mode === 'signin' ? 'current-password' : 'new-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === 'signup' ? 'At least 8 characters' : 'Enter your password'}
                    className="w-full pl-3.5 pr-10 py-2.5 rounded-lg bg-slate-50 dark:bg-[#080D1B]/90 border border-slate-200 dark:border-[#398BFF]/25 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-[#398BFF]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 absolute right-2 top-1/2 -translate-y-1/2"
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {error && (
                <p role="alert" className="text-xs text-red-600 dark:text-red-400 leading-relaxed">
                  {error}
                </p>
              )}

              {notice && (
                <p role="status" className="text-xs text-emerald-600 dark:text-emerald-400 leading-relaxed">
                  {notice}
                </p>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-lg bg-gradient-to-r from-[#398BFF] to-[#9B6BFF] hover:from-[#4C98FF] hover:to-[#AD82FF] shadow-[0_6px_18px_-6px_rgba(57,139,255,0.5)] disabled:opacity-60 text-white text-sm font-semibold transition-colors"
              >
                {submitting
                  ? mode === 'signin'
                    ? 'Signing in...'
                    : 'Creating account...'
                  : mode === 'signin'
                  ? 'Sign In'
                  : 'Create Account'}
              </button>
            </form>
          </>
        )}
      </div>
    </div>
  );
}
