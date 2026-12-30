-- =============================================================================
-- CallShield — Suspicious Caller Checker: community_caller_reports
-- Run manually in Supabase Dashboard -> SQL Editor.
-- Does NOT modify, recreate, or delete incident_reports, scam_analyses,
-- or any other existing CallShield tables.
-- =============================================================================

create extension if not exists "pgcrypto";

create table if not exists public.community_caller_reports (
  id uuid primary key default gen_random_uuid(),
  phone_number text not null
    check (phone_number ~ '^\+[1-9][0-9]{5,14}$'),
  display_number text not null default ''
    check (char_length(display_number) <= 32),
  country_code text not null default '+91'
    check (country_code ~ '^\+[0-9]{1,4}$'),
  scam_category text not null
    check (char_length(trim(scam_category)) between 2 and 100),
  description text not null default ''
    check (char_length(description) <= 1000),
  reporting_user_id uuid not null references auth.users(id) on delete cascade,
  report_date date not null default current_date
    check (report_date <= current_date),
  verification_status text not null default 'unverified'
    check (verification_status in ('unverified', 'verified', 'dismissed')),
  created_at timestamptz not null default timezone('utc', now())
);

create index if not exists idx_community_caller_reports_phone_number
  on public.community_caller_reports(phone_number);

create index if not exists idx_community_caller_reports_user_created
  on public.community_caller_reports(reporting_user_id, created_at desc);

create index if not exists idx_community_caller_reports_status_date
  on public.community_caller_reports(verification_status, report_date desc);

alter table public.community_caller_reports enable row level security;

revoke all on table public.community_caller_reports from anon;
revoke all on table public.community_caller_reports from authenticated;

drop policy if exists "Users can view own community caller reports" on public.community_caller_reports;
create policy "Users can view own community caller reports"
  on public.community_caller_reports
  for select
  to authenticated
  using (auth.uid() = reporting_user_id);

drop policy if exists "Authenticated users can submit community caller reports" on public.community_caller_reports;
create policy "Authenticated users can submit community caller reports"
  on public.community_caller_reports
  for insert
  to authenticated
  with check (
    auth.uid() = reporting_user_id
    and verification_status = 'unverified'
  );

drop policy if exists "Users can delete own community caller reports" on public.community_caller_reports;
create policy "Users can delete own community caller reports"
  on public.community_caller_reports
  for delete
  to authenticated
  using (auth.uid() = reporting_user_id);

grant select, insert, delete on table public.community_caller_reports to authenticated;

create or replace function public.lookup_community_caller_summary(p_phone_number text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_clean text := regexp_replace(coalesce(p_phone_number, ''), '[^+0-9]', '', 'g');
  v_total integer := 0;
  v_verified integer := 0;
  v_unverified integer := 0;
  v_distinct_reporters integer := 0;
  v_latest_date date := null;
  v_categories jsonb := '[]'::jsonb;
begin
  if v_clean !~ '^\+[1-9][0-9]{5,14}$' then
    raise exception 'Invalid phone number format. Expected E.164 format (e.g., +919876543210).';
  end if;

  select
    count(*)::integer,
    count(*) filter (where r.verification_status = 'verified')::integer,
    count(*) filter (where r.verification_status = 'unverified')::integer,
    count(distinct r.reporting_user_id)::integer,
    max(r.report_date)
  into
    v_total,
    v_verified,
    v_unverified,
    v_distinct_reporters,
    v_latest_date
  from public.community_caller_reports r
  where r.phone_number = v_clean
    and r.verification_status in ('verified', 'unverified');

  select coalesce(
    jsonb_agg(
      jsonb_build_object('category', sub.scam_category, 'count', sub.cnt)
      order by sub.cnt desc, sub.scam_category asc
    ),
    '[]'::jsonb
  )
  into v_categories
  from (
    select r.scam_category, count(*)::integer as cnt
    from public.community_caller_reports r
    where r.phone_number = v_clean
      and r.verification_status in ('verified', 'unverified')
    group by r.scam_category
    order by cnt desc
    limit 6
  ) sub;

  return jsonb_build_object(
    'phoneNumber', v_clean,
    'totalReports', v_total,
    'verifiedReports', v_verified,
    'unverifiedReports', v_unverified,
    'distinctReporters', v_distinct_reporters,
    'latestReportDate', v_latest_date,
    'categories', v_categories
  );
end;
$$;

revoke all on function public.lookup_community_caller_summary(text) from public;
grant execute on function public.lookup_community_caller_summary(text) to anon, authenticated;

create or replace function public.get_community_caller_reports(p_phone_number text)
returns table (
  id uuid,
  phone_number text,
  scam_category text,
  report_date date,
  verification_status text,
  created_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_clean text := regexp_replace(coalesce(p_phone_number, ''), '[^+0-9]', '', 'g');
begin
  if v_clean !~ '^\+[1-9][0-9]{5,14}$' then
    raise exception 'Invalid phone number format. Expected E.164 format (e.g., +919876543210).';
  end if;

  return query
  select
    r.id,
    r.phone_number,
    r.scam_category,
    r.report_date,
    r.verification_status,
    r.created_at
  from public.community_caller_reports r
  where r.phone_number = v_clean
    and r.verification_status in ('verified', 'unverified')
  order by r.report_date desc, r.created_at desc
  limit 25;
end;
$$;

revoke all on function public.get_community_caller_reports(text) from public;
grant execute on function public.get_community_caller_reports(text) to authenticated;

notify pgrst, 'reload schema';
