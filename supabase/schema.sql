-- CallShield — Phase 2 Supabase PostgreSQL Schema & Row Level Security (RLS)
-- Run this script in your Supabase Dashboard -> SQL Editor.
-- Safe to run once on a fresh project (uses IF NOT EXISTS where applicable).

-- Enable pgcrypto for gen_random_uuid() if not already active
create extension if not exists "pgcrypto";

-- =============================================================================
-- Helper trigger function to maintain updated_at timestamps
-- =============================================================================
create or replace function public.handle_updated_at()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  new.updated_at = timezone('utc', now());
  return new;
end;
$$;

-- =============================================================================
-- 1. User Profiles
-- =============================================================================
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null default '',
  full_name text not null default '',
  emergency_region text not null default 'India',
  theme_preference text not null default 'dark'
    check (theme_preference in ('dark', 'light')),
  created_at timestamptz not null default timezone('utc', now()),
  updated_at timestamptz not null default timezone('utc', now())
);

alter table public.profiles enable row level security;

drop policy if exists "Users can view own profile" on public.profiles;
create policy "Users can view own profile"
  on public.profiles for select
  using (auth.uid() = id);

drop policy if exists "Users can insert own profile" on public.profiles;
create policy "Users can insert own profile"
  on public.profiles for insert
  with check (auth.uid() = id);

drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile"
  on public.profiles for update
  using (auth.uid() = id)
  with check (auth.uid() = id);

drop trigger if exists set_profiles_updated_at on public.profiles;
create trigger set_profiles_updated_at
  before update on public.profiles
  for each row execute function public.handle_updated_at();

-- Auto-create profile row when a new user signs up via Supabase Auth
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, full_name)
  values (
    new.id,
    coalesce(new.email, ''),
    coalesce(new.raw_user_meta_data ->> 'full_name', '')
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- =============================================================================
-- 2. Trusted Contacts
-- =============================================================================
create table if not exists public.trusted_contacts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null check (char_length(trim(name)) between 1 and 120),
  relationship text not null default 'Trusted contact' check (char_length(relationship) <= 80),
  phone text not null check (char_length(trim(phone)) between 3 and 40),
  created_at timestamptz not null default timezone('utc', now())
);

create index if not exists idx_trusted_contacts_user_id
  on public.trusted_contacts(user_id);

alter table public.trusted_contacts enable row level security;

drop policy if exists "Users can view own trusted contacts" on public.trusted_contacts;
create policy "Users can view own trusted contacts"
  on public.trusted_contacts for select
  using (auth.uid() = user_id);

drop policy if exists "Users can insert own trusted contacts" on public.trusted_contacts;
create policy "Users can insert own trusted contacts"
  on public.trusted_contacts for insert
  with check (auth.uid() = user_id);

drop policy if exists "Users can update own trusted contacts" on public.trusted_contacts;
create policy "Users can update own trusted contacts"
  on public.trusted_contacts for update
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

drop policy if exists "Users can delete own trusted contacts" on public.trusted_contacts;
create policy "Users can delete own trusted contacts"
  on public.trusted_contacts for delete
  using (auth.uid() = user_id);

-- =============================================================================
-- 3. Scam Analysis History
-- =============================================================================
create table if not exists public.scam_analyses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  source text not null default 'analyzer'
    check (source in ('analyzer', 'manual', 'triage')),
  phone_number text not null default 'Unknown number' check (char_length(phone_number) <= 80),
  caller_claim text not null default 'Unspecified caller' check (char_length(caller_claim) <= 200),
  transcript text not null default '' check (char_length(transcript) <= 10000),
  score integer not null check (score between 0 and 100),
  level text not null check (level in ('critical', 'high', 'moderate', 'low')),
  matched_signals jsonb not null default '[]'::jsonb,
  number_flags jsonb not null default '[]'::jsonb,
  recommendations jsonb not null default '[]'::jsonb,
  reported boolean not null default false,
  created_at timestamptz not null default timezone('utc', now())
);

create index if not exists idx_scam_analyses_user_created
  on public.scam_analyses(user_id, created_at desc);

alter table public.scam_analyses enable row level security;

drop policy if exists "Users can view own scam analyses" on public.scam_analyses;
create policy "Users can view own scam analyses"
  on public.scam_analyses for select
  to authenticated
  using (auth.uid() = user_id);

drop policy if exists "Users can insert own scam analyses" on public.scam_analyses;
create policy "Users can insert own scam analyses"
  on public.scam_analyses for insert
  to authenticated
  with check (auth.uid() = user_id);

drop policy if exists "Users can update own scam analyses" on public.scam_analyses;
create policy "Users can update own scam analyses"
  on public.scam_analyses for update
  to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

drop policy if exists "Users can delete own scam analyses" on public.scam_analyses;
create policy "Users can delete own scam analyses"
  on public.scam_analyses for delete
  to authenticated
  using (auth.uid() = user_id);

grant select, insert, update, delete on table public.scam_analyses to authenticated;

-- =============================================================================
-- 4. Incident Reports
-- =============================================================================
create table if not exists public.incident_reports (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  analysis_id uuid references public.scam_analyses(id) on delete set null,
  title text not null default 'Untitled incident' check (char_length(trim(title)) between 1 and 180),
  scam_type text not null default 'Digital Arrest' check (char_length(trim(scam_type)) between 1 and 100),
  risk_level text not null default 'moderate' check (risk_level in ('low', 'moderate', 'high', 'critical')),
  reference_number text not null default '' check (char_length(reference_number) <= 100),
  phone_number text not null default 'Unknown number' check (char_length(phone_number) <= 80),
  caller_claim text not null default 'Unspecified caller' check (char_length(caller_claim) <= 200),
  summary text not null default '' check (char_length(summary) <= 5000),
  reported_agency text not null default '' check (char_length(reported_agency) <= 160),
  financial_loss_amount numeric(14, 2) not null default 0 check (financial_loss_amount >= 0),
  currency text not null default 'INR' check (char_length(currency) between 3 and 8),
  status text not null default 'draft'
    check (status in ('draft', 'submitted', 'under_review', 'resolved')),
  incident_date timestamptz not null default timezone('utc', now()),
  created_at timestamptz not null default timezone('utc', now()),
  updated_at timestamptz not null default timezone('utc', now())
);

-- Safe migration for projects that already ran the initial schema
alter table public.incident_reports
  add column if not exists title text not null default 'Untitled incident';
alter table public.incident_reports
  add column if not exists scam_type text not null default 'Digital Arrest';
alter table public.incident_reports
  add column if not exists risk_level text not null default 'moderate';

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'incident_reports_risk_level_check'
  ) then
    alter table public.incident_reports
      add constraint incident_reports_risk_level_check
      check (risk_level in ('low', 'moderate', 'high', 'critical'));
  end if;
end $$;

create index if not exists idx_incident_reports_user_created
  on public.incident_reports(user_id, created_at desc);

alter table public.incident_reports enable row level security;

drop policy if exists "Users can view own incident reports" on public.incident_reports;
create policy "Users can view own incident reports"
  on public.incident_reports for select
  using (auth.uid() = user_id);

drop policy if exists "Users can insert own incident reports" on public.incident_reports;
create policy "Users can insert own incident reports"
  on public.incident_reports for insert
  with check (auth.uid() = user_id);

drop policy if exists "Users can update own incident reports" on public.incident_reports;
create policy "Users can update own incident reports"
  on public.incident_reports for update
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

drop policy if exists "Users can delete own incident reports" on public.incident_reports;
create policy "Users can delete own incident reports"
  on public.incident_reports for delete
  using (auth.uid() = user_id);

drop trigger if exists set_incident_reports_updated_at on public.incident_reports;
create trigger set_incident_reports_updated_at
  before update on public.incident_reports
  for each row execute function public.handle_updated_at();

grant select, insert, update, delete on table public.incident_reports to authenticated;

-- Reload PostgREST schema cache so newly created tables/columns are immediately available
notify pgrst, 'reload schema';

-- =============================================================================
-- 5. Emergency Alerts & Lockdown Snapshots
-- =============================================================================
create table if not exists public.emergency_alerts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  caller_number text not null default '' check (char_length(caller_number) <= 80),
  claim_summary text not null default '' check (char_length(claim_summary) <= 500),
  alert_message text not null default '' check (char_length(alert_message) <= 2000),
  checklist_completed jsonb not null default '[]'::jsonb,
  status text not null default 'active'
    check (status in ('active', 'resolved')),
  created_at timestamptz not null default timezone('utc', now()),
  updated_at timestamptz not null default timezone('utc', now())
);

create index if not exists idx_emergency_alerts_user_created
  on public.emergency_alerts(user_id, created_at desc);

alter table public.emergency_alerts enable row level security;

drop policy if exists "Users can view own emergency alerts" on public.emergency_alerts;
create policy "Users can view own emergency alerts"
  on public.emergency_alerts for select
  using (auth.uid() = user_id);

drop policy if exists "Users can insert own emergency alerts" on public.emergency_alerts;
create policy "Users can insert own emergency alerts"
  on public.emergency_alerts for insert
  with check (auth.uid() = user_id);

drop policy if exists "Users can update own emergency alerts" on public.emergency_alerts;
create policy "Users can update own emergency alerts"
  on public.emergency_alerts for update
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

drop policy if exists "Users can delete own emergency alerts" on public.emergency_alerts;
create policy "Users can delete own emergency alerts"
  on public.emergency_alerts for delete
  using (auth.uid() = user_id);

drop trigger if exists set_emergency_alerts_updated_at on public.emergency_alerts;
create trigger set_emergency_alerts_updated_at
  before update on public.emergency_alerts
  for each row execute function public.handle_updated_at();

grant select, insert, update, delete on table public.emergency_alerts to authenticated;

notify pgrst, 'reload schema';
