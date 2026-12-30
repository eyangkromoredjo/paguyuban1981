-- PKEK New Gen3 initial Supabase schema.
-- Run in the Supabase SQL Editor. This creates schema only; it imports no app data.
-- RLS is enabled with no client policies yet, so API clients cannot access these tables.

create table if not exists public.pkek_settings (
  id smallint primary key default 1 check (id = 1),
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.pkek_people (
  id text primary key,
  name text not null,
  nickname text not null default '',
  gender text not null default '',
  birth_date date,
  death_date date,
  father_id text references public.pkek_people(id) on delete set null,
  mother_id text references public.pkek_people(id) on delete set null,
  child_order integer,
  occupation text not null default '',
  address text not null default '',
  notes text not null default '',
  is_founder boolean not null default false,
  is_adopted boolean not null default false,
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.pkek_marriages (
  id text primary key,
  person_a_id text not null references public.pkek_people(id) on delete cascade,
  person_b_id text not null references public.pkek_people(id) on delete cascade,
  status text not null default '',
  extra jsonb not null default '{}'::jsonb,
  check (person_a_id <> person_b_id)
);

create unique index if not exists pkek_marriages_pair_idx
  on public.pkek_marriages (least(person_a_id, person_b_id), greatest(person_a_id, person_b_id));

create table if not exists public.pkek_members (
  id text primary key,
  name text not null,
  person_id text references public.pkek_people(id) on delete set null,
  phone text not null default '',
  address text not null default '',
  joined_on date,
  dues_agreed boolean not null default false,
  active boolean not null default true,
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists pkek_members_person_id_idx on public.pkek_members (person_id);

create table if not exists public.pkek_users (
  id text primary key,
  auth_user_id uuid unique references auth.users(id) on delete set null,
  username text not null unique,
  display_name text not null,
  role text not null default 'member',
  active boolean not null default true,
  person_id text references public.pkek_people(id) on delete set null,
  permission_overrides jsonb not null default '{}'::jsonb,
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists pkek_users_person_id_idx on public.pkek_users (person_id);

create table if not exists public.pkek_rules (
  id text primary key,
  article text not null default '',
  title text not null,
  content text not null default '',
  effective_on date,
  active boolean not null default true,
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.pkek_dues_payments (
  id text primary key,
  member_id text not null references public.pkek_members(id) on delete restrict,
  period text not null check (period ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
  paid boolean not null default false,
  total_amount numeric(14,2) not null default 0,
  cash_amount numeric(14,2) not null default 0,
  social_fund_amount numeric(14,2) not null default 0,
  paid_on date,
  note text not null default '',
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (member_id, period)
);

create index if not exists pkek_dues_payments_period_idx
  on public.pkek_dues_payments (period);

create table if not exists public.pkek_cash_expenses (
  id text primary key,
  expense_date date,
  amount numeric(14,2) not null default 0,
  category text not null default '',
  description text not null default '',
  cancelled boolean not null default false,
  cancelled_by text references public.pkek_users(id) on delete set null,
  cancelled_at timestamptz,
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.pkek_financial_transactions (
  id text primary key,
  transaction_date date,
  kind text not null default '',
  category text not null default '',
  fund_source text not null default '',
  amount numeric(14,2) not null default 0,
  description text not null default '',
  proof jsonb,
  cancelled boolean not null default false,
  cancelled_by text references public.pkek_users(id) on delete set null,
  cancelled_at timestamptz,
  history jsonb not null default '[]'::jsonb,
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists pkek_financial_transactions_date_idx
  on public.pkek_financial_transactions (transaction_date);
create index if not exists pkek_financial_transactions_active_date_idx
  on public.pkek_financial_transactions (transaction_date)
  where cancelled = false;

create table if not exists public.pkek_events (
  id text primary key,
  program_year integer,
  quarter smallint not null default 0 check (quarter between 0 and 4),
  name text not null,
  event_date date,
  status text not null default 'perencanaan',
  data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index if not exists pkek_events_year_quarter_idx
  on public.pkek_events (program_year, quarter)
  where quarter between 1 and 4;

create table if not exists public.pkek_anjangsana (
  id text primary key,
  name text not null,
  visit_date date,
  location text not null default '',
  status text not null default 'draft',
  data jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.pkek_arisan (
  id smallint primary key default 1 check (id = 1),
  contribution_amount numeric(14,2) not null default 0,
  number_of_months integer not null default 0,
  start_period text,
  drawn boolean not null default false,
  drawn_at timestamptz,
  drawn_by text references public.pkek_users(id) on delete set null,
  extra jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.pkek_arisan_participants (
  id text primary key,
  member_id text references public.pkek_members(id) on delete set null,
  person_id text references public.pkek_people(id) on delete set null,
  draw_key text not null default '',
  name text not null,
  extra jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.pkek_arisan_schedule (
  id text primary key,
  slot_index integer not null unique,
  winner_participant_id text references public.pkek_arisan_participants(id) on delete set null,
  period text,
  paid_by_ids jsonb not null default '[]'::jsonb,
  disbursed boolean not null default false,
  transfer_proof jsonb,
  extra jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.pkek_change_requests (
  id text primary key,
  request_type text not null,
  target_type text not null default '',
  target_id text not null default '',
  status text not null default 'pending',
  applicant_user_id text references public.pkek_users(id) on delete set null,
  reviewer_user_id text references public.pkek_users(id) on delete set null,
  submitted_at timestamptz not null default now(),
  reviewed_at timestamptz,
  data jsonb not null default '{}'::jsonb,
  extra jsonb not null default '{}'::jsonb
);

create index if not exists pkek_change_requests_status_idx
  on public.pkek_change_requests (status, submitted_at desc);

create table if not exists public.pkek_audit_log (
  id text primary key,
  action text not null,
  detail text not null default '',
  actor_user_id text references public.pkek_users(id) on delete set null,
  occurred_at timestamptz not null default now(),
  extra jsonb not null default '{}'::jsonb
);

create index if not exists pkek_audit_log_occurred_at_idx
  on public.pkek_audit_log (occurred_at desc);

alter table public.pkek_settings enable row level security;
alter table public.pkek_people enable row level security;
alter table public.pkek_marriages enable row level security;
alter table public.pkek_members enable row level security;
alter table public.pkek_users enable row level security;
alter table public.pkek_rules enable row level security;
alter table public.pkek_dues_payments enable row level security;
alter table public.pkek_cash_expenses enable row level security;
alter table public.pkek_financial_transactions enable row level security;
alter table public.pkek_events enable row level security;
alter table public.pkek_anjangsana enable row level security;
alter table public.pkek_arisan enable row level security;
alter table public.pkek_arisan_participants enable row level security;
alter table public.pkek_arisan_schedule enable row level security;
alter table public.pkek_change_requests enable row level security;
alter table public.pkek_audit_log enable row level security;
