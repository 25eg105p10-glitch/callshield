import { createClient, SupabaseClient } from '@supabase/supabase-js';

const rawUrl = (import.meta.env.VITE_SUPABASE_URL as string | undefined)?.trim() ?? '';
const rawAnonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined)?.trim() ?? '';

function isValidSupabaseUrl(value: string): boolean {
  if (!value || value.includes('YOUR_SUPABASE') || value.includes('your-project')) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function isValidAnonKey(value: string): boolean {
  return Boolean(value && value.length > 20 && !value.includes('YOUR_SUPABASE'));
}

/**
 * Returns a validated dynamic origin for Supabase emailRedirectTo callbacks.
 * Never returns a hardcoded localhost URL or the string "null".
 */
export function getAuthRedirectUrl(): string | undefined {
  if (typeof window === 'undefined') return undefined;

  const origin = window.location.origin;
  if (origin && origin !== 'null' && /^https?:\/\//i.test(origin)) {
    return origin;
  }

  const { protocol, host } = window.location;
  if (host && (protocol === 'https:' || protocol === 'http:')) {
    return `${protocol}//${host}`;
  }

  return undefined;
}

export const isSupabaseConfigured = isValidSupabaseUrl(rawUrl) && isValidAnonKey(rawAnonKey);

export const supabase: SupabaseClient | null = isSupabaseConfigured
  ? createClient(rawUrl, rawAnonKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
      },
    })
  : null;
