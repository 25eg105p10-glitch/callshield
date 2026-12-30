-- =============================================================================
-- CallShield — Admin Dashboard RBAC, Moderation, & Immutable Audit Log
-- Run this standalone script manually in Supabase Dashboard -> SQL Editor.
--
-- SAFETY GUARANTEES:
-- - Does NOT drop, recreate, or alter incident_reports, scam_analyses,
--   community_caller_reports, profiles, trusted_contacts, or emergency_alerts.
-- - Adds separate tables: user_roles, caller_report_moderation, admin_activity_logs.
-- - Enforces trusted server-side ADMIN authorization on every admin RPC.
-- - Ordinary users can NEVER promote themselves or read/modify admin data.
-- =============================================================================

create extension if not exists "pgcrypto";

-- =============================================================================
-- 1. Role-Based Access Control Table (Locked Down)
-- =============================================================================
create table if not exists public.user_roles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'user'
    check (role in ('user', 'admin')),
  account_status text not null default 'active'
    check (account_status in ('active', 'inactive', 'suspended')),
  suspension_reason text not null default ''
    check (char_length(suspension_reason) <= 300),
  assigned_by uuid references auth.users(id) on delete set null,
  assigned_at timestamptz not null default timezone('utc', now()),
  updated_at timestamptz not null default timezone('utc', now())
);

create index if not exists idx_user_roles_role_status
  on public.user_roles(role, account_status);

alter table public.user_roles enable row level security;

revoke all on table public.user_roles from anon;
revoke all on table public.user_roles from authenticated;

-- Users can ONLY read their own role row (never anyone else's)
drop policy if exists "Users can view own role" on public.user_roles;
create policy "Users can view own role"
  on public.user_roles for select
  to authenticated
  using (auth.uid() = user_id);

-- Intentionally NO INSERT, UPDATE, or DELETE policies for anon/authenticated.
-- Roles can ONLY be assigned by the database owner in SQL Editor / service role
-- or through verified admin RPCs below.
grant select on table public.user_roles to authenticated;

-- =============================================================================
-- 2. Trusted Authorization Helper Functions
-- =============================================================================
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.user_roles ur
    where ur.user_id = auth.uid()
      and ur.role = 'admin'
      and ur.account_status = 'active'
  );
$$;

revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to authenticated;

create or replace function public.get_my_role()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_role text := 'user';
  v_status text := 'active';
begin
  if v_uid is null then
    return jsonb_build_object('role', 'user', 'accountStatus', 'active', 'isAdmin', false);
  end if;

  select ur.role, ur.account_status
  into v_role, v_status
  from public.user_roles ur
  where ur.user_id = v_uid;

  v_role := coalesce(v_role, 'user');
  v_status := coalesce(v_status, 'active');

  return jsonb_build_object(
    'role', v_role,
    'accountStatus', v_status,
    'isAdmin', (v_role = 'admin' and v_status = 'active')
  );
end;
$$;

revoke all on function public.get_my_role() from public;
grant execute on function public.get_my_role() to authenticated;

-- =============================================================================
-- 3. Community Report Moderation Metadata Table (Separate — Keeps Existing Table Intact)
-- Maps UI statuses cleanly onto community_caller_reports.verification_status:
--   Pending  <-> 'unverified'
--   Reviewed <-> 'verified'
--   Rejected <-> 'dismissed'
-- =============================================================================
create table if not exists public.caller_report_moderation (
  report_id uuid primary key references public.community_caller_reports(id) on delete cascade,
  status_label text not null default 'Pending'
    check (status_label in ('Pending', 'Reviewed', 'Rejected')),
  moderator_note text not null default ''
    check (char_length(moderator_note) <= 1000),
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_by_email text not null default '',
  reviewed_at timestamptz not null default timezone('utc', now())
);

alter table public.caller_report_moderation enable row level security;

revoke all on table public.caller_report_moderation from anon;
revoke all on table public.caller_report_moderation from authenticated;

drop policy if exists "Admins can view report moderation" on public.caller_report_moderation;
create policy "Admins can view report moderation"
  on public.caller_report_moderation for select
  to authenticated
  using (public.is_admin());

-- Direct writes revoked; all moderation writes go through admin_moderate_caller_report()
grant select on table public.caller_report_moderation to authenticated;

-- =============================================================================
-- 4. Immutable Admin Activity Audit Log
-- =============================================================================
create table if not exists public.admin_activity_logs (
  id uuid primary key default gen_random_uuid(),
  admin_user_id uuid references auth.users(id) on delete set null,
  admin_email text not null default '',
  action text not null check (char_length(trim(action)) between 2 and 120),
  target_type text not null check (target_type in ('caller_report', 'user', 'system')),
  target_id text not null default '' check (char_length(target_id) <= 120),
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default timezone('utc', now())
);

create index if not exists idx_admin_activity_logs_created_at
  on public.admin_activity_logs(created_at desc);

alter table public.admin_activity_logs enable row level security;

revoke all on table public.admin_activity_logs from anon;
revoke all on table public.admin_activity_logs from authenticated;

-- Only active admins can read audit logs; NO insert/update/delete policies exist
-- for client roles so records cannot be forged, edited, or deleted from the frontend.
drop policy if exists "Admins can view activity logs" on public.admin_activity_logs;
create policy "Admins can view activity logs"
  on public.admin_activity_logs for select
  to authenticated
  using (public.is_admin());

grant select on table public.admin_activity_logs to authenticated;

-- Internal helper to write an audit log entry inside SECURITY DEFINER RPCs
create or replace function public._record_admin_audit(
  p_action text,
  p_target_type text,
  p_target_id text,
  p_details jsonb default '{}'::jsonb
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_email text := '';
begin
  select coalesce(u.email, '')
  into v_email
  from auth.users u
  where u.id = auth.uid();

  insert into public.admin_activity_logs (
    admin_user_id,
    admin_email,
    action,
    target_type,
    target_id,
    details
  ) values (
    auth.uid(),
    v_email,
    p_action,
    p_target_type,
    coalesce(p_target_id, ''),
    coalesce(p_details, '{}'::jsonb)
  );
end;
$$;

revoke all on function public._record_admin_audit(text, text, text, jsonb) from public;
revoke all on function public._record_admin_audit(text, text, text, jsonb) from anon;
revoke all on function public._record_admin_audit(text, text, text, jsonb) from authenticated;

-- =============================================================================
-- 5. Admin RPC — Platform Overview (Real Counts & Recent Activity Only)
-- =============================================================================
create or replace function public.admin_get_overview()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_total_users integer := 0;
  v_total_analyses integer := 0;
  v_total_community_reports integer := 0;
  v_total_incidents integer := 0;
  v_pending_reports integer := 0;
  v_reviewed_reports integer := 0;
  v_rejected_reports integer := 0;
  v_daily_activity jsonb := '[]'::jsonb;
  v_recent_activity jsonb := '[]'::jsonb;
begin
  if not public.is_admin() then
    raise exception 'Forbidden: Administrator privileges required.' using errcode = '42501';
  end if;

  select count(*)::integer into v_total_users from auth.users;

  if to_regclass('public.scam_analyses') is not null then
    execute 'select count(*)::integer from public.scam_analyses' into v_total_analyses;
  end if;

  if to_regclass('public.incident_reports') is not null then
    execute 'select count(*)::integer from public.incident_reports' into v_total_incidents;
  end if;

  if to_regclass('public.community_caller_reports') is not null then
    select
      count(*)::integer,
      count(*) filter (where verification_status = 'unverified')::integer,
      count(*) filter (where verification_status = 'verified')::integer,
      count(*) filter (where verification_status = 'dismissed')::integer
    into
      v_total_community_reports,
      v_pending_reports,
      v_reviewed_reports,
      v_rejected_reports
    from public.community_caller_reports;

    select coalesce(
      jsonb_agg(
        jsonb_build_object(
          'day', to_char(d.day, 'YYYY-MM-DD'),
          'reports', coalesce(c.cnt, 0)
        )
        order by d.day asc
      ),
      '[]'::jsonb
    )
    into v_daily_activity
    from (
      select generate_series(current_date - interval '13 days', current_date, interval '1 day')::date as day
    ) d
    left join (
      select created_at::date as day, count(*)::integer as cnt
      from public.community_caller_reports
      where created_at >= current_date - interval '13 days'
      group by created_at::date
    ) c on c.day = d.day;
  end if;

  if to_regclass('public.community_caller_reports') is not null then
    select coalesce(
      jsonb_agg(item order by item_time desc),
      '[]'::jsonb
    )
    into v_recent_activity
    from (
      (
        select
          r.created_at as item_time,
          jsonb_build_object(
            'id', r.id::text,
            'kind', 'caller_report',
            'title', 'Community report: ' || r.scam_category,
            'subtitle', r.phone_number || ' (' ||
              case r.verification_status
                when 'verified' then 'Reviewed'
                when 'dismissed' then 'Rejected'
                else 'Pending'
              end || ')',
            'createdAt', r.created_at
          ) as item
        from public.community_caller_reports r
        order by r.created_at desc
        limit 6
      )
      union all
      (
        select
          l.created_at as item_time,
          jsonb_build_object(
            'id', l.id::text,
            'kind', 'admin_action',
            'title', l.action,
            'subtitle', coalesce(nullif(l.admin_email, ''), 'Administrator') || ' · ' || l.target_type,
            'createdAt', l.created_at
          ) as item
        from public.admin_activity_logs l
        order by l.created_at desc
        limit 6
      )
      limit 10
    ) feed;
  else
    select coalesce(
      jsonb_agg(
        jsonb_build_object(
          'id', l.id::text,
          'kind', 'admin_action',
          'title', l.action,
          'subtitle', coalesce(nullif(l.admin_email, ''), 'Administrator') || ' · ' || l.target_type,
          'createdAt', l.created_at
        )
        order by l.created_at desc
      ),
      '[]'::jsonb
    )
    into v_recent_activity
    from (
      select * from public.admin_activity_logs order by created_at desc limit 10
    ) l;
  end if;

  return jsonb_build_object(
    'totalUsers', v_total_users,
    'totalAnalyses', v_total_analyses,
    'totalCommunityReports', v_total_community_reports,
    'totalIncidents', v_total_incidents,
    'pendingReports', v_pending_reports,
    'reviewedReports', v_reviewed_reports,
    'rejectedReports', v_rejected_reports,
    'dailyActivity', v_daily_activity,
    'recentActivity', v_recent_activity
  );
end;
$$;

revoke all on function public.admin_get_overview() from public;
grant execute on function public.admin_get_overview() to authenticated;

-- =============================================================================
-- 6. Admin RPC — User Management (NO passwords, NO tokens, NO auth secrets)
-- =============================================================================
create or replace function public.admin_list_users()
returns table (
  user_id uuid,
  email text,
  full_name text,
  role text,
  account_status text,
  suspension_reason text,
  created_at timestamptz,
  last_sign_in_at timestamptz,
  email_confirmed_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not public.is_admin() then
    raise exception 'Forbidden: Administrator privileges required.' using errcode = '42501';
  end if;

  return query
  select
    u.id as user_id,
    coalesce(u.email, '')::text as email,
    coalesce(p.full_name, u.raw_user_meta_data ->> 'full_name', '')::text as full_name,
    coalesce(ur.role, 'user')::text as role,
    coalesce(ur.account_status, 'active')::text as account_status,
    coalesce(ur.suspension_reason, '')::text as suspension_reason,
    u.created_at,
    u.last_sign_in_at,
    u.email_confirmed_at
  from auth.users u
  left join public.profiles p on p.id = u.id
  left join public.user_roles ur on ur.user_id = u.id
  order by u.created_at desc
  limit 200;
end;
$$;

revoke all on function public.admin_list_users() from public;
grant execute on function public.admin_list_users() to authenticated;

create or replace function public.admin_update_user_status(
  p_target_user_id uuid,
  p_status text,
  p_reason text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_clean_reason text := left(trim(coalesce(p_reason, '')), 300);
begin
  if not public.is_admin() then
    raise exception 'Forbidden: Administrator privileges required.' using errcode = '42501';
  end if;

  if p_status not in ('active', 'suspended') then
    raise exception 'Invalid account status. Use active or suspended.';
  end if;

  if p_target_user_id = auth.uid() and p_status = 'suspended' then
    raise exception 'Administrators cannot suspend their own account.';
  end if;

  insert into public.user_roles (
    user_id,
    role,
    account_status,
    suspension_reason,
    assigned_by,
    updated_at
  ) values (
    p_target_user_id,
    'user',
    p_status,
    case when p_status = 'suspended' then v_clean_reason else '' end,
    auth.uid(),
    timezone('utc', now())
  )
  on conflict (user_id) do update set
    account_status = excluded.account_status,
    suspension_reason = excluded.suspension_reason,
    assigned_by = excluded.assigned_by,
    updated_at = excluded.updated_at;

  perform public._record_admin_audit(
    case when p_status = 'suspended' then 'USER_SUSPENDED' else 'USER_REACTIVATED' end,
    'user',
    p_target_user_id::text,
    jsonb_build_object('status', p_status, 'reason', v_clean_reason)
  );

  return jsonb_build_object('ok', true, 'userId', p_target_user_id, 'accountStatus', p_status);
end;
$$;

revoke all on function public.admin_update_user_status(uuid, text, text) from public;
grant execute on function public.admin_update_user_status(uuid, text, text) to authenticated;

-- =============================================================================
-- 7. Admin RPC — Community Report Management & Moderation
-- =============================================================================
create or replace function public.admin_list_community_reports()
returns table (
  id uuid,
  phone_number text,
  display_number text,
  scam_category text,
  description text,
  report_date date,
  verification_status text,
  status_label text,
  moderator_note text,
  reviewed_by_email text,
  reviewed_at timestamptz,
  reporter_ref text,
  created_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not public.is_admin() then
    raise exception 'Forbidden: Administrator privileges required.' using errcode = '42501';
  end if;

  return query
  select
    r.id,
    r.phone_number,
    coalesce(nullif(r.display_number, ''), r.phone_number) as display_number,
    r.scam_category,
    r.description,
    r.report_date,
    r.verification_status,
    coalesce(
      m.status_label,
      case r.verification_status
        when 'verified' then 'Reviewed'
        when 'dismissed' then 'Rejected'
        else 'Pending'
      end
    ) as status_label,
    coalesce(m.moderator_note, '') as moderator_note,
    coalesce(m.reviewed_by_email, '') as reviewed_by_email,
    m.reviewed_at,
    -- Short non-reversible hash reference instead of raw reporting_user_id
    substr(encode(pg_catalog.sha256(pg_catalog.convert_to(r.reporting_user_id::text, 'UTF8')), 'hex'), 1, 10) as reporter_ref,
    r.created_at
  from public.community_caller_reports r
  left join public.caller_report_moderation m on m.report_id = r.id
  order by r.created_at desc
  limit 250;
end;
$$;

revoke all on function public.admin_list_community_reports() from public;
grant execute on function public.admin_list_community_reports() to authenticated;

create or replace function public.admin_moderate_caller_report(
  p_report_id uuid,
  p_status_label text,
  p_note text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_db_status text;
  v_prev_status text;
  v_phone text;
  v_admin_email text := '';
  v_clean_note text := left(trim(coalesce(p_note, '')), 1000);
begin
  if not public.is_admin() then
    raise exception 'Forbidden: Administrator privileges required.' using errcode = '42501';
  end if;

  v_db_status := case p_status_label
    when 'Pending' then 'unverified'
    when 'Reviewed' then 'verified'
    when 'Rejected' then 'dismissed'
    else null
  end;

  if v_db_status is null then
    raise exception 'Invalid moderation status. Allowed values: Pending, Reviewed, Rejected.';
  end if;

  select verification_status, phone_number
  into v_prev_status, v_phone
  from public.community_caller_reports
  where id = p_report_id;

  if not found then
    raise exception 'Community caller report not found.';
  end if;

  select coalesce(email, '') into v_admin_email from auth.users where id = auth.uid();

  update public.community_caller_reports
  set verification_status = v_db_status
  where id = p_report_id;

  insert into public.caller_report_moderation (
    report_id,
    status_label,
    moderator_note,
    reviewed_by,
    reviewed_by_email,
    reviewed_at
  ) values (
    p_report_id,
    p_status_label,
    v_clean_note,
    auth.uid(),
    v_admin_email,
    timezone('utc', now())
  )
  on conflict (report_id) do update set
    status_label = excluded.status_label,
    moderator_note = excluded.moderator_note,
    reviewed_by = excluded.reviewed_by,
    reviewed_by_email = excluded.reviewed_by_email,
    reviewed_at = excluded.reviewed_at;

  perform public._record_admin_audit(
    'REPORT_STATUS_' || upper(p_status_label),
    'caller_report',
    p_report_id::text,
    jsonb_build_object(
      'phoneNumber', v_phone,
      'previousStatus', v_prev_status,
      'newStatus', v_db_status,
      'statusLabel', p_status_label,
      'note', v_clean_note
    )
  );

  return jsonb_build_object(
    'ok', true,
    'reportId', p_report_id,
    'statusLabel', p_status_label,
    'verificationStatus', v_db_status
  );
end;
$$;

revoke all on function public.admin_moderate_caller_report(uuid, text, text) from public;
grant execute on function public.admin_moderate_caller_report(uuid, text, text) to authenticated;

-- =============================================================================
-- 8. Admin RPC — Scam Analytics (Real Aggregates Only)
-- =============================================================================
create or replace function public.admin_get_scam_analytics()
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_categories jsonb := '[]'::jsonb;
  v_top_numbers jsonb := '[]'::jsonb;
  v_daily jsonb := '[]'::jsonb;
  v_monthly jsonb := '[]'::jsonb;
begin
  if not public.is_admin() then
    raise exception 'Forbidden: Administrator privileges required.' using errcode = '42501';
  end if;

  if to_regclass('public.community_caller_reports') is not null then
    select coalesce(
      jsonb_agg(jsonb_build_object('category', s.scam_category, 'count', s.cnt) order by s.cnt desc),
      '[]'::jsonb
    )
    into v_categories
    from (
      select scam_category, count(*)::integer as cnt
      from public.community_caller_reports
      group by scam_category
      order by cnt desc
      limit 10
    ) s;

    select coalesce(
      jsonb_agg(
        jsonb_build_object(
          'phoneNumber', s.phone_number,
          'totalReports', s.total_cnt,
          'reviewedReports', s.reviewed_cnt,
          'pendingReports', s.pending_cnt,
          'rejectedReports', s.rejected_cnt,
          'topCategory', s.top_category,
          'latestDate', s.latest_date
        )
        order by s.total_cnt desc
      ),
      '[]'::jsonb
    )
    into v_top_numbers
    from (
      select
        r.phone_number,
        count(*)::integer as total_cnt,
        count(*) filter (where r.verification_status = 'verified')::integer as reviewed_cnt,
        count(*) filter (where r.verification_status = 'unverified')::integer as pending_cnt,
        count(*) filter (where r.verification_status = 'dismissed')::integer as rejected_cnt,
        max(r.scam_category) as top_category,
        max(r.report_date) as latest_date
      from public.community_caller_reports r
      group by r.phone_number
      order by total_cnt desc
      limit 10
    ) s;

    select coalesce(
      jsonb_agg(
        jsonb_build_object('label', to_char(d.day, 'Mon DD'), 'date', to_char(d.day, 'YYYY-MM-DD'), 'count', coalesce(c.cnt, 0))
        order by d.day asc
      ),
      '[]'::jsonb
    )
    into v_daily
    from (
      select generate_series(current_date - interval '13 days', current_date, interval '1 day')::date as day
    ) d
    left join (
      select report_date as day, count(*)::integer as cnt
      from public.community_caller_reports
      where report_date >= current_date - interval '13 days'
      group by report_date
    ) c on c.day = d.day;

    select coalesce(
      jsonb_agg(
        jsonb_build_object('label', to_char(m.month_start, 'Mon YYYY'), 'date', to_char(m.month_start, 'YYYY-MM'), 'count', coalesce(c.cnt, 0))
        order by m.month_start asc
      ),
      '[]'::jsonb
    )
    into v_monthly
    from (
      select generate_series(date_trunc('month', current_date) - interval '5 months', date_trunc('month', current_date), interval '1 month')::date as month_start
    ) m
    left join (
      select date_trunc('month', report_date)::date as month_start, count(*)::integer as cnt
      from public.community_caller_reports
      where report_date >= date_trunc('month', current_date) - interval '5 months'
      group by date_trunc('month', report_date)::date
    ) c on c.month_start = m.month_start;
  end if;

  return jsonb_build_object(
    'categories', v_categories,
    'topNumbers', v_top_numbers,
    'dailyTrends', v_daily,
    'monthlyTrends', v_monthly
  );
end;
$$;

revoke all on function public.admin_get_scam_analytics() from public;
grant execute on function public.admin_get_scam_analytics() to authenticated;

-- =============================================================================
-- 9. Admin RPC — Immutable Activity Log Reader
-- =============================================================================
create or replace function public.admin_get_activity_logs()
returns table (
  id uuid,
  admin_email text,
  action text,
  target_type text,
  target_id text,
  details jsonb,
  created_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not public.is_admin() then
    raise exception 'Forbidden: Administrator privileges required.' using errcode = '42501';
  end if;

  return query
  select
    l.id,
    l.admin_email,
    l.action,
    l.target_type,
    l.target_id,
    l.details,
    l.created_at
  from public.admin_activity_logs l
  order by l.created_at desc
  limit 150;
end;
$$;

revoke all on function public.admin_get_activity_logs() from public;
grant execute on function public.admin_get_activity_logs() to authenticated;

-- =============================================================================
-- 10. INITIAL ADMIN ASSIGNMENT (Run manually AFTER replacing the email below)
-- =============================================================================
-- Replace 'admin@example.com' with the Supabase Auth email you want to promote:
--
-- insert into public.user_roles (user_id, role, account_status)
-- select id, 'admin', 'active'
-- from auth.users
-- where email = 'admin@example.com'
-- on conflict (user_id) do update set role = 'admin', account_status = 'active';

notify pgrst, 'reload schema';
