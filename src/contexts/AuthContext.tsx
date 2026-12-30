import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { EmailOtpType, Session, User } from '@supabase/supabase-js';
import { getAuthRedirectUrl, isSupabaseConfigured, supabase } from '../lib/supabase';
import { fetchMyRole } from '../services/admin';
import { fetchProfile, upsertProfile } from '../services/database';
import { AccountStatus, AppRole, UserProfile } from '../types/scam';

interface AuthResult {
  error: string | null;
  needsEmailConfirmation?: boolean;
}

export interface VerificationFeedback {
  status: 'success' | 'error';
  message: string;
}

interface AuthContextValue {
  isConfigured: boolean;
  session: Session | null;
  user: User | null;
  profile: UserProfile | null;
  role: AppRole;
  accountStatus: AccountStatus;
  isAdmin: boolean;
  roleLoading: boolean;
  roleError: string | null;
  refreshRole: () => Promise<void>;
  loading: boolean;
  verificationFeedback: VerificationFeedback | null;
  clearVerificationFeedback: () => void;
  signUp: (params: { email: string; password: string; fullName: string }) => Promise<AuthResult>;
  signIn: (params: { email: string; password: string }) => Promise<AuthResult>;
  signOut: () => Promise<AuthResult>;
  updateUserProfile: (updates: {
    fullName?: string;
    emergencyRegion?: string;
    themePreference?: 'dark' | 'light';
  }) => Promise<AuthResult>;
}

const ALLOWED_OTP_TYPES = new Set<EmailOtpType>([
  'signup',
  'invite',
  'magiclink',
  'recovery',
  'email_change',
  'email',
]);

function stripAuthParamsFromUrl() {
  if (typeof window === 'undefined') return;
  const cleanUrl = window.location.pathname || '/';
  window.history.replaceState({}, document.title, cleanUrl);
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [role, setRole] = useState<AppRole>('user');
  const [accountStatus, setAccountStatus] = useState<AccountStatus>('active');
  const [isAdmin, setIsAdmin] = useState<boolean>(false);
  const [roleLoading, setRoleLoading] = useState<boolean>(isSupabaseConfigured);
  const [roleError, setRoleError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(isSupabaseConfigured);
  const [verificationFeedback, setVerificationFeedback] = useState<VerificationFeedback | null>(null);
  const callbackHandledRef = useRef(false);

  const clearVerificationFeedback = useCallback(() => {
    setVerificationFeedback(null);
  }, []);

  const loadRole = useCallback(async (user: User | null) => {
    if (!user || !isSupabaseConfigured) {
      setRole('user');
      setAccountStatus('active');
      setIsAdmin(false);
      setRoleError(null);
      setRoleLoading(false);
      return;
    }
    setRoleLoading(true);
    setRoleError(null);
    try {
      const info = await fetchMyRole(user.id);
      setRole(info.role);
      setAccountStatus(info.accountStatus);
      setIsAdmin(info.isAdmin);
    } catch (err) {
      setRole('user');
      setAccountStatus('active');
      setIsAdmin(false);
      setRoleError(
        err instanceof Error ? err.message : 'Unable to verify administrator role.'
      );
    } finally {
      setRoleLoading(false);
    }
  }, []);

  const refreshRole = useCallback(async () => {
    await loadRole(session?.user ?? null);
  }, [loadRole, session?.user]);

  const loadUserProfile = useCallback(async (user: User | null) => {
    if (!user || !isSupabaseConfigured) {
      setProfile(null);
      await loadRole(null);
      return;
    }
    void loadRole(user);
    try {
      const existing = await fetchProfile(user.id);
      if (existing) {
        setProfile(existing);
      } else {
        const created = await upsertProfile(user.id, {
          email: user.email ?? '',
          fullName: String(user.user_metadata?.full_name ?? ''),
        });
        setProfile(created);
      }
    } catch {
      setProfile(null);
    }
  }, [loadRole]);

  useEffect(() => {
    if (!supabase) {
      setLoading(false);
      return;
    }

    let mounted = true;
    const client = supabase;

    const initializeAuth = async () => {
      try {
        // Process email verification callback parameters once on arrival
        if (!callbackHandledRef.current && typeof window !== 'undefined') {
          const searchParams = new URLSearchParams(window.location.search);
          const rawHash = window.location.hash.startsWith('#')
            ? window.location.hash.slice(1)
            : window.location.hash;
          const hashParams = new URLSearchParams(rawHash);

          const errorDesc =
            searchParams.get('error_description') || hashParams.get('error_description');
          const errorCode = searchParams.get('error') || hashParams.get('error');
          const authCode = searchParams.get('code');
          const tokenHash = searchParams.get('token_hash');
          const otpType = (searchParams.get('type') || hashParams.get('type') || '') as EmailOtpType;
          const accessToken = hashParams.get('access_token');
          const refreshToken = hashParams.get('refresh_token');

          if (errorCode || errorDesc) {
            callbackHandledRef.current = true;
            stripAuthParamsFromUrl();
            if (mounted) {
              setVerificationFeedback({
                status: 'error',
                message: errorDesc
                  ? errorDesc
                  : 'Email verification failed or the link has expired. Please try signing in again.',
              });
            }
          } else if (authCode) {
            callbackHandledRef.current = true;
            const { data, error } = await client.auth.exchangeCodeForSession(authCode);
            stripAuthParamsFromUrl();
            if (mounted) {
              if (error) {
                setVerificationFeedback({
                  status: 'error',
                  message: error.message || 'Could not verify your email link. Please sign in or request a new link.',
                });
              } else {
                setSession(data.session ?? null);
                await loadUserProfile(data.session?.user ?? null);
                setVerificationFeedback({
                  status: 'success',
                  message: 'Email verified successfully. Welcome to CallShield.',
                });
                if (mounted) setLoading(false);
                return;
              }
            }
          } else if (tokenHash && ALLOWED_OTP_TYPES.has(otpType)) {
            callbackHandledRef.current = true;
            const { data, error } = await client.auth.verifyOtp({
              token_hash: tokenHash,
              type: otpType,
            });
            stripAuthParamsFromUrl();
            if (mounted) {
              if (error) {
                setVerificationFeedback({
                  status: 'error',
                  message: error.message || 'Email verification failed or link expired.',
                });
              } else {
                setSession(data.session ?? null);
                await loadUserProfile(data.session?.user ?? null);
                setVerificationFeedback({
                  status: 'success',
                  message: 'Email verified successfully. Welcome to CallShield.',
                });
                if (mounted) setLoading(false);
                return;
              }
            }
          } else if (accessToken && refreshToken) {
            callbackHandledRef.current = true;
            const { data, error } = await client.auth.setSession({
              access_token: accessToken,
              refresh_token: refreshToken,
            });
            stripAuthParamsFromUrl();
            if (mounted) {
              if (error) {
                setVerificationFeedback({
                  status: 'error',
                  message: error.message || 'Could not complete sign-in from verification link.',
                });
              } else {
                setSession(data.session ?? null);
                await loadUserProfile(data.session?.user ?? null);
                setVerificationFeedback({
                  status: 'success',
                  message:
                    otpType === 'signup' || otpType === 'email'
                      ? 'Email verified successfully. Welcome to CallShield.'
                      : 'Signed in successfully.',
                });
                if (mounted) setLoading(false);
                return;
              }
            }
          }
        }

        const { data } = await client.auth.getSession();
        if (!mounted) return;
        setSession(data.session ?? null);
        await loadUserProfile(data.session?.user ?? null);
      } catch {
        // Leave user unauthenticated on unexpected init failure
      } finally {
        if (mounted) setLoading(false);
      }
    };

    void initializeAuth();

    const { data: listener } = client.auth.onAuthStateChange((_event, nextSession) => {
      if (!mounted) return;
      setSession(nextSession);
      void loadUserProfile(nextSession?.user ?? null);
    });

    return () => {
      mounted = false;
      listener.subscription.unsubscribe();
    };
  }, [loadUserProfile]);

  const signUp = useCallback(
    async ({ email, password, fullName }: { email: string; password: string; fullName: string }): Promise<AuthResult> => {
      if (!supabase) {
        return { error: 'Supabase credentials are not configured yet.' };
      }
      const cleanEmail = email.trim().toLowerCase();
      if (!cleanEmail || !password) {
        return { error: 'Email and password are required.' };
      }
      if (password.length < 8) {
        return { error: 'Password must be at least 8 characters.' };
      }

      const emailRedirectTo = getAuthRedirectUrl();
      if (!emailRedirectTo) {
        return { error: 'Unable to determine application URL for email verification.' };
      }

      const { data, error } = await supabase.auth.signUp({
        email: cleanEmail,
        password,
        options: {
          emailRedirectTo,
          data: { full_name: fullName.trim().slice(0, 120) },
        },
      });

      if (error) {
        return { error: error.message };
      }

      return {
        error: null,
        needsEmailConfirmation: !data.session,
      };
    },
    []
  );

  const signIn = useCallback(
    async ({ email, password }: { email: string; password: string }): Promise<AuthResult> => {
      if (!supabase) {
        return { error: 'Supabase credentials are not configured yet.' };
      }
      const cleanEmail = email.trim().toLowerCase();
      if (!cleanEmail || !password) {
        return { error: 'Email and password are required.' };
      }

      const { error } = await supabase.auth.signInWithPassword({
        email: cleanEmail,
        password,
      });

      if (error) {
        return { error: error.message };
      }
      return { error: null };
    },
    []
  );

  const signOut = useCallback(async (): Promise<AuthResult> => {
    if (!supabase) return { error: null };
    const { error } = await supabase.auth.signOut();
    if (error) {
      return { error: error.message };
    }
    setProfile(null);
    setRole('user');
    setAccountStatus('active');
    setIsAdmin(false);
    setRoleError(null);
    return { error: null };
  }, []);

  const updateUserProfile = useCallback(
    async (updates: {
      fullName?: string;
      emergencyRegion?: string;
      themePreference?: 'dark' | 'light';
    }): Promise<AuthResult> => {
      const currentUser = session?.user;
      if (!currentUser || !supabase) {
        return { error: 'Sign in to update your profile.' };
      }
      try {
        const next = await upsertProfile(currentUser.id, {
          email: currentUser.email ?? '',
          ...updates,
        });
        setProfile(next);
        return { error: null };
      } catch (err) {
        return { error: err instanceof Error ? err.message : 'Could not update profile.' };
      }
    },
    [session]
  );

  return (
    <AuthContext.Provider
      value={{
        isConfigured: isSupabaseConfigured,
        session,
        user: session?.user ?? null,
        profile,
        role,
        accountStatus,
        isAdmin,
        roleLoading,
        roleError,
        refreshRole,
        loading,
        verificationFeedback,
        clearVerificationFeedback,
        signUp,
        signIn,
        signOut,
        updateUserProfile,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
