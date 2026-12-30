-- Prerequisites for safely provisioning Supabase Auth accounts.
-- Apply after 20261229144500_rls_auth_foundation.sql.

alter table public.pkek_users
  add column if not exists password_change_required boolean not null default false,
  add column if not exists member_default_password_version integer,
  add column if not exists password_changed_at timestamptz;

alter table public.pkek_people
  add column if not exists is_deceased boolean not null default false;

create unique index if not exists pkek_users_username_lower_uidx
  on public.pkek_users (lower(username));

create unique index if not exists pkek_users_person_uidx
  on public.pkek_users (person_id)
  where person_id is not null;

create table if not exists public.pkek_bootstrap_state (
  id smallint primary key default 1 check (id = 1),
  claimed boolean not null default false,
  claimed_at timestamptz,
  claimed_by_user_id text references public.pkek_users(id) on delete set null
);

insert into public.pkek_bootstrap_state (id, claimed)
values (1, false)
on conflict (id) do nothing;

alter table public.pkek_bootstrap_state enable row level security;
revoke all on public.pkek_bootstrap_state from public, anon, authenticated;
grant select, update on public.pkek_bootstrap_state to service_role;

comment on table public.pkek_bootstrap_state is
  'One-time claim lock for creating the first Super Admin through the provisioning Edge Function.';
