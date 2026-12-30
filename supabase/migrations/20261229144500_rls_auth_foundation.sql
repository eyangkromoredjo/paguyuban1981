-- PKEK New Gen3 Auth/RLS foundation.
-- Apply after 20261229143000_initial_schema.sql.
-- No client write policy is added for user profiles; account provisioning will
-- be handled by a trusted server-side function in a later migration.

insert into public.pkek_settings (id, data)
values (1, '{"rbac":{"roles":{},"customRoles":{}}}'::jsonb)
on conflict (id) do nothing;

create table if not exists public.pkek_public_content (
  id smallint primary key default 1 check (id = 1),
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

insert into public.pkek_public_content (id, data)
values (1, '{}'::jsonb)
on conflict (id) do nothing;

alter table public.pkek_users
  drop constraint if exists pkek_users_permission_overrides_object,
  add constraint pkek_users_permission_overrides_object
    check (jsonb_typeof(permission_overrides) = 'object'),
  drop constraint if exists pkek_users_no_credentials_in_extra,
  add constraint pkek_users_no_credentials_in_extra
    check (not (extra ?| array['passHash', 'authKey', 'password', 'password_hash', 'passwordHash']));

create table if not exists public.pkek_event_rsvps (
  event_id text not null references public.pkek_events(id) on delete cascade,
  member_id text not null references public.pkek_members(id) on delete cascade,
  rsvp text not null default '',
  submitted_by text references public.pkek_users(id) on delete set null,
  updated_at timestamptz not null default now(),
  primary key (event_id, member_id)
);

create or replace function public.pkek_current_app_user_id()
returns text
language sql
stable
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
  select u.id
  from public.pkek_users as u
  where u.auth_user_id = auth.uid()
    and u.active
  limit 1
$$;

create or replace function public.pkek_is_superadmin()
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
  select exists (
    select 1
    from public.pkek_users as u
    where u.auth_user_id = auth.uid()
      and u.active
      and u.role = 'superadmin'
  )
$$;

create or replace function public.pkek_my_member_id()
returns text
language sql
stable
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
  select m.id
  from public.pkek_users as u
  join public.pkek_members as m on m.person_id = u.person_id
  where u.auth_user_id = auth.uid()
    and u.active
    and m.active
  limit 1
$$;

create or replace function public.pkek_has_permission(p_permission text)
returns boolean
language plpgsql
stable
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_role text;
  v_overrides jsonb;
  v_settings jsonb;
  v_permissions jsonb;
begin
  if p_permission is null or p_permission = '' then
    return false;
  end if;

  select u.role, coalesce(u.permission_overrides, '{}'::jsonb)
    into v_role, v_overrides
  from public.pkek_users as u
  where u.auth_user_id = auth.uid()
    and u.active
  limit 1;

  if v_role is null then
    return false;
  end if;

  if v_overrides ? p_permission then
    return v_overrides -> p_permission = 'true'::jsonb;
  end if;

  if v_role = 'superadmin' then
    return true;
  end if;

  select s.data into v_settings
  from public.pkek_settings as s
  where s.id = 1;

  v_permissions := v_settings #> array['rbac', 'customRoles', v_role, 'perms'];
  if v_permissions is null then
    v_permissions := v_settings #> array['rbac', 'roles', v_role];
  end if;

  if v_permissions is null then
    case v_role
      when 'member' then
        v_permissions := '["members.view","genealogy.view","events.view","finance.view_own","arisan.view"]'::jsonb;
      when 'management' then
        v_permissions := '["members.view","members.create","members.update","members.approve","genealogy.view","genealogy.update","genealogy.approve","events.view","events.manage","organisasi.manage","finance.view_all","arisan.view","audit.view","approvals.manage"]'::jsonb;
      when 'treasurer' then
        v_permissions := '["members.view","genealogy.view","events.view","finance.view_all","finance.create","finance.update","finance.approve","finance.delete","arisan.view","arisan.manage","audit.view"]'::jsonb;
      when 'admin' then
        v_permissions := '["members.view","members.create","members.update","members.delete","members.approve","genealogy.view","genealogy.update","genealogy.approve","events.view","events.manage","organisasi.manage","arisan.view","users.view","users.manage","approvals.manage","audit.view","settings.manage","system.configure","privacy.manage","backup.manage"]'::jsonb;
      else
        v_permissions := '[]'::jsonb;
    end case;
  end if;

  return jsonb_typeof(v_permissions) = 'array'
    and v_permissions @> jsonb_build_array(p_permission);
end
$$;

create or replace function public.pkek_guard_settings_rbac()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
begin
  if new.data -> 'rbac' is distinct from old.data -> 'rbac'
     and not public.pkek_has_permission('roles.manage') then
    raise exception 'Only a roles manager can change RBAC settings'
      using errcode = '42501';
  end if;
  return new;
end
$$;

create or replace function public.pkek_guard_change_request_review()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
begin
  if new.id is distinct from old.id
     or new.request_type is distinct from old.request_type
     or new.target_type is distinct from old.target_type
     or new.target_id is distinct from old.target_id
     or new.applicant_user_id is distinct from old.applicant_user_id
     or new.submitted_at is distinct from old.submitted_at
     or new.data is distinct from old.data then
    raise exception 'Submitted change request data is immutable'
      using errcode = '42501';
  end if;

  if old.status <> 'pending' or new.status not in ('approved', 'rejected') then
    raise exception 'Only pending requests can be reviewed once'
      using errcode = '42501';
  end if;
  return new;
end
$$;

drop trigger if exists pkek_settings_guard_rbac on public.pkek_settings;
create trigger pkek_settings_guard_rbac
before update on public.pkek_settings
for each row execute function public.pkek_guard_settings_rbac();

drop trigger if exists pkek_change_request_guard_review on public.pkek_change_requests;
create trigger pkek_change_request_guard_review
before update on public.pkek_change_requests
for each row execute function public.pkek_guard_change_request_review();

revoke all on function public.pkek_current_app_user_id() from public, anon;
revoke all on function public.pkek_is_superadmin() from public, anon;
revoke all on function public.pkek_my_member_id() from public, anon;
revoke all on function public.pkek_has_permission(text) from public, anon;
grant execute on function public.pkek_current_app_user_id() to authenticated, service_role;
grant execute on function public.pkek_is_superadmin() to authenticated, service_role;
grant execute on function public.pkek_my_member_id() to authenticated, service_role;
grant execute on function public.pkek_has_permission(text) to authenticated, service_role;

grant select, insert, update, delete on
  public.pkek_settings,
  public.pkek_people,
  public.pkek_marriages,
  public.pkek_members,
  public.pkek_users,
  public.pkek_rules,
  public.pkek_dues_payments,
  public.pkek_cash_expenses,
  public.pkek_financial_transactions,
  public.pkek_events,
  public.pkek_anjangsana,
  public.pkek_arisan,
  public.pkek_arisan_participants,
  public.pkek_arisan_schedule,
  public.pkek_change_requests,
  public.pkek_audit_log,
  public.pkek_event_rsvps
to authenticated, service_role;
grant select on public.pkek_public_content to anon, authenticated, service_role;
grant insert, update, delete on public.pkek_public_content to authenticated, service_role;

alter table public.pkek_public_content enable row level security;
alter table public.pkek_event_rsvps enable row level security;

drop policy if exists pkek_settings_read on public.pkek_settings;
create policy pkek_settings_read on public.pkek_settings
  for select to authenticated
  using (auth.uid() is not null);
drop policy if exists pkek_settings_insert on public.pkek_settings;
create policy pkek_settings_insert on public.pkek_settings
  for insert to authenticated
  with check (public.pkek_has_permission('settings.manage'));
drop policy if exists pkek_settings_update on public.pkek_settings;
create policy pkek_settings_update on public.pkek_settings
  for update to authenticated
  using (public.pkek_has_permission('settings.manage'))
  with check (public.pkek_has_permission('settings.manage'));

drop policy if exists pkek_people_read on public.pkek_people;
create policy pkek_people_read on public.pkek_people
  for select to authenticated
  using (public.pkek_has_permission('genealogy.view'));
drop policy if exists pkek_people_insert on public.pkek_people;
create policy pkek_people_insert on public.pkek_people
  for insert to authenticated
  with check (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'));
drop policy if exists pkek_people_update on public.pkek_people;
create policy pkek_people_update on public.pkek_people
  for update to authenticated
  using (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'))
  with check (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'));
drop policy if exists pkek_people_delete on public.pkek_people;
create policy pkek_people_delete on public.pkek_people
  for delete to authenticated
  using (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'));

drop policy if exists pkek_marriages_read on public.pkek_marriages;
create policy pkek_marriages_read on public.pkek_marriages
  for select to authenticated
  using (public.pkek_has_permission('genealogy.view'));
drop policy if exists pkek_marriages_insert on public.pkek_marriages;
create policy pkek_marriages_insert on public.pkek_marriages
  for insert to authenticated
  with check (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'));
drop policy if exists pkek_marriages_update on public.pkek_marriages;
create policy pkek_marriages_update on public.pkek_marriages
  for update to authenticated
  using (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'))
  with check (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'));
drop policy if exists pkek_marriages_delete on public.pkek_marriages;
create policy pkek_marriages_delete on public.pkek_marriages
  for delete to authenticated
  using (public.pkek_is_superadmin() or public.pkek_has_permission('genealogy.direct'));

drop policy if exists pkek_members_read on public.pkek_members;
create policy pkek_members_read on public.pkek_members
  for select to authenticated
  using (public.pkek_has_permission('members.view'));
drop policy if exists pkek_members_insert on public.pkek_members;
create policy pkek_members_insert on public.pkek_members
  for insert to authenticated
  with check (public.pkek_is_superadmin());
drop policy if exists pkek_members_update on public.pkek_members;
create policy pkek_members_update on public.pkek_members
  for update to authenticated
  using (public.pkek_is_superadmin())
  with check (public.pkek_is_superadmin());
drop policy if exists pkek_members_delete on public.pkek_members;
create policy pkek_members_delete on public.pkek_members
  for delete to authenticated
  using (public.pkek_is_superadmin());

drop policy if exists pkek_users_read on public.pkek_users;
create policy pkek_users_read on public.pkek_users
  for select to authenticated
  using (
    auth_user_id = auth.uid()
    or public.pkek_has_permission('users.view')
  );

drop policy if exists pkek_rules_read on public.pkek_rules;
create policy pkek_rules_read on public.pkek_rules
  for select to authenticated
  using (auth.uid() is not null);
drop policy if exists pkek_rules_insert on public.pkek_rules;
create policy pkek_rules_insert on public.pkek_rules
  for insert to authenticated
  with check (public.pkek_has_permission('organisasi.manage'));
drop policy if exists pkek_rules_update on public.pkek_rules;
create policy pkek_rules_update on public.pkek_rules
  for update to authenticated
  using (public.pkek_has_permission('organisasi.manage'))
  with check (public.pkek_has_permission('organisasi.manage'));
drop policy if exists pkek_rules_delete on public.pkek_rules;
create policy pkek_rules_delete on public.pkek_rules
  for delete to authenticated
  using (public.pkek_has_permission('organisasi.manage'));

drop policy if exists pkek_dues_read_all on public.pkek_dues_payments;
create policy pkek_dues_read_all on public.pkek_dues_payments
  for select to authenticated
  using (public.pkek_has_permission('finance.view_all'));
drop policy if exists pkek_dues_read_own on public.pkek_dues_payments;
create policy pkek_dues_read_own on public.pkek_dues_payments
  for select to authenticated
  using (
    public.pkek_has_permission('finance.view_own')
    and member_id = public.pkek_my_member_id()
  );
drop policy if exists pkek_dues_insert on public.pkek_dues_payments;
create policy pkek_dues_insert on public.pkek_dues_payments
  for insert to authenticated
  with check (public.pkek_has_permission('finance.create'));
drop policy if exists pkek_dues_update on public.pkek_dues_payments;
create policy pkek_dues_update on public.pkek_dues_payments
  for update to authenticated
  using (public.pkek_has_permission('finance.update'))
  with check (public.pkek_has_permission('finance.update'));
drop policy if exists pkek_dues_delete on public.pkek_dues_payments;
create policy pkek_dues_delete on public.pkek_dues_payments
  for delete to authenticated
  using (public.pkek_has_permission('finance.delete'));

drop policy if exists pkek_cash_read on public.pkek_cash_expenses;
create policy pkek_cash_read on public.pkek_cash_expenses
  for select to authenticated
  using (public.pkek_has_permission('finance.view_all'));
drop policy if exists pkek_cash_insert on public.pkek_cash_expenses;
create policy pkek_cash_insert on public.pkek_cash_expenses
  for insert to authenticated
  with check (public.pkek_has_permission('finance.create'));
drop policy if exists pkek_cash_update on public.pkek_cash_expenses;
create policy pkek_cash_update on public.pkek_cash_expenses
  for update to authenticated
  using (public.pkek_has_permission('finance.update'))
  with check (public.pkek_has_permission('finance.update'));
drop policy if exists pkek_cash_delete_cancelled on public.pkek_cash_expenses;
create policy pkek_cash_delete_cancelled on public.pkek_cash_expenses
  for delete to authenticated
  using (cancelled and public.pkek_has_permission('finance.delete'));

drop policy if exists pkek_financial_read on public.pkek_financial_transactions;
create policy pkek_financial_read on public.pkek_financial_transactions
  for select to authenticated
  using (public.pkek_has_permission('finance.view_all'));
drop policy if exists pkek_financial_insert on public.pkek_financial_transactions;
create policy pkek_financial_insert on public.pkek_financial_transactions
  for insert to authenticated
  with check (public.pkek_has_permission('finance.create'));
drop policy if exists pkek_financial_update on public.pkek_financial_transactions;
create policy pkek_financial_update on public.pkek_financial_transactions
  for update to authenticated
  using (public.pkek_has_permission('finance.update'))
  with check (public.pkek_has_permission('finance.update'));
drop policy if exists pkek_financial_delete_cancelled on public.pkek_financial_transactions;
create policy pkek_financial_delete_cancelled on public.pkek_financial_transactions
  for delete to authenticated
  using (cancelled and public.pkek_has_permission('finance.delete'));

drop policy if exists pkek_events_read on public.pkek_events;
create policy pkek_events_read on public.pkek_events
  for select to authenticated
  using (public.pkek_has_permission('events.view'));
drop policy if exists pkek_events_insert on public.pkek_events;
create policy pkek_events_insert on public.pkek_events
  for insert to authenticated
  with check (public.pkek_has_permission('events.manage'));
drop policy if exists pkek_events_update on public.pkek_events;
create policy pkek_events_update on public.pkek_events
  for update to authenticated
  using (public.pkek_has_permission('events.manage'))
  with check (public.pkek_has_permission('events.manage'));
drop policy if exists pkek_events_delete on public.pkek_events;
create policy pkek_events_delete on public.pkek_events
  for delete to authenticated
  using (public.pkek_is_superadmin());

drop policy if exists pkek_anjangsana_read on public.pkek_anjangsana;
create policy pkek_anjangsana_read on public.pkek_anjangsana
  for select to authenticated
  using (public.pkek_has_permission('events.view'));
drop policy if exists pkek_anjangsana_insert on public.pkek_anjangsana;
create policy pkek_anjangsana_insert on public.pkek_anjangsana
  for insert to authenticated
  with check (public.pkek_has_permission('events.manage'));
drop policy if exists pkek_anjangsana_update on public.pkek_anjangsana;
create policy pkek_anjangsana_update on public.pkek_anjangsana
  for update to authenticated
  using (public.pkek_has_permission('events.manage'))
  with check (public.pkek_has_permission('events.manage'));
drop policy if exists pkek_anjangsana_delete on public.pkek_anjangsana;
create policy pkek_anjangsana_delete on public.pkek_anjangsana
  for delete to authenticated
  using (public.pkek_is_superadmin());

drop policy if exists pkek_arisan_read on public.pkek_arisan;
create policy pkek_arisan_read on public.pkek_arisan
  for select to authenticated
  using (public.pkek_has_permission('arisan.view'));
drop policy if exists pkek_arisan_insert on public.pkek_arisan;
create policy pkek_arisan_insert on public.pkek_arisan
  for insert to authenticated
  with check (public.pkek_has_permission('arisan.manage'));
drop policy if exists pkek_arisan_update on public.pkek_arisan;
create policy pkek_arisan_update on public.pkek_arisan
  for update to authenticated
  using (public.pkek_has_permission('arisan.manage'))
  with check (public.pkek_has_permission('arisan.manage'));

drop policy if exists pkek_arisan_participants_read on public.pkek_arisan_participants;
create policy pkek_arisan_participants_read on public.pkek_arisan_participants
  for select to authenticated
  using (public.pkek_has_permission('arisan.view'));
drop policy if exists pkek_arisan_participants_insert on public.pkek_arisan_participants;
create policy pkek_arisan_participants_insert on public.pkek_arisan_participants
  for insert to authenticated
  with check (public.pkek_has_permission('arisan.manage'));
drop policy if exists pkek_arisan_participants_update on public.pkek_arisan_participants;
create policy pkek_arisan_participants_update on public.pkek_arisan_participants
  for update to authenticated
  using (public.pkek_has_permission('arisan.manage'))
  with check (public.pkek_has_permission('arisan.manage'));
drop policy if exists pkek_arisan_participants_delete on public.pkek_arisan_participants;
create policy pkek_arisan_participants_delete on public.pkek_arisan_participants
  for delete to authenticated
  using (public.pkek_has_permission('arisan.manage'));

drop policy if exists pkek_arisan_schedule_read on public.pkek_arisan_schedule;
create policy pkek_arisan_schedule_read on public.pkek_arisan_schedule
  for select to authenticated
  using (public.pkek_has_permission('arisan.view'));
drop policy if exists pkek_arisan_schedule_insert on public.pkek_arisan_schedule;
create policy pkek_arisan_schedule_insert on public.pkek_arisan_schedule
  for insert to authenticated
  with check (public.pkek_has_permission('arisan.manage'));
drop policy if exists pkek_arisan_schedule_update on public.pkek_arisan_schedule;
create policy pkek_arisan_schedule_update on public.pkek_arisan_schedule
  for update to authenticated
  using (public.pkek_has_permission('arisan.manage'))
  with check (public.pkek_has_permission('arisan.manage'));
drop policy if exists pkek_arisan_schedule_delete on public.pkek_arisan_schedule;
create policy pkek_arisan_schedule_delete on public.pkek_arisan_schedule
  for delete to authenticated
  using (public.pkek_has_permission('arisan.manage'));

drop policy if exists pkek_change_requests_read on public.pkek_change_requests;
create policy pkek_change_requests_read on public.pkek_change_requests
  for select to authenticated
  using (
    applicant_user_id = public.pkek_current_app_user_id()
    or public.pkek_has_permission('approvals.manage')
    or (target_type = 'anggota' and public.pkek_has_permission('members.approve'))
    or (target_type = 'silsilah' and public.pkek_has_permission('genealogy.approve'))
  );
drop policy if exists pkek_change_requests_insert on public.pkek_change_requests;
create policy pkek_change_requests_insert on public.pkek_change_requests
  for insert to authenticated
  with check (
    applicant_user_id = public.pkek_current_app_user_id()
    and status = 'pending'
    and reviewer_user_id is null
    and reviewed_at is null
  );
drop policy if exists pkek_change_requests_review on public.pkek_change_requests;
create policy pkek_change_requests_review on public.pkek_change_requests
  for update to authenticated
  using (
    status = 'pending'
    and
    applicant_user_id <> public.pkek_current_app_user_id()
    and (public.pkek_has_permission('approvals.manage')
      or (target_type = 'anggota' and public.pkek_has_permission('members.approve'))
      or (target_type = 'silsilah' and public.pkek_has_permission('genealogy.approve')))
  )
  with check (
    applicant_user_id <> public.pkek_current_app_user_id()
    and reviewer_user_id = public.pkek_current_app_user_id()
    and status in ('approved', 'rejected')
  );

drop policy if exists pkek_audit_read on public.pkek_audit_log;
create policy pkek_audit_read on public.pkek_audit_log
  for select to authenticated
  using (public.pkek_has_permission('audit.view'));
drop policy if exists pkek_audit_insert on public.pkek_audit_log;
create policy pkek_audit_insert on public.pkek_audit_log
  for insert to authenticated
  with check (actor_user_id = public.pkek_current_app_user_id());

drop policy if exists pkek_public_content_read on public.pkek_public_content;
create policy pkek_public_content_read on public.pkek_public_content
  for select to anon, authenticated
  using (true);
drop policy if exists pkek_public_content_insert on public.pkek_public_content;
create policy pkek_public_content_insert on public.pkek_public_content
  for insert to authenticated
  with check (public.pkek_has_permission('privacy.manage'));
drop policy if exists pkek_public_content_update on public.pkek_public_content;
create policy pkek_public_content_update on public.pkek_public_content
  for update to authenticated
  using (public.pkek_has_permission('privacy.manage'))
  with check (public.pkek_has_permission('privacy.manage'));

drop policy if exists pkek_event_rsvps_read on public.pkek_event_rsvps;
create policy pkek_event_rsvps_read on public.pkek_event_rsvps
  for select to authenticated
  using (
    public.pkek_has_permission('events.view')
    and exists (
      select 1
      from public.pkek_events as e
      where e.id = event_id
    )
  );
drop policy if exists pkek_event_rsvps_insert_own on public.pkek_event_rsvps;
create policy pkek_event_rsvps_insert_own on public.pkek_event_rsvps
  for insert to authenticated
  with check (
    member_id = public.pkek_my_member_id()
    and submitted_by = public.pkek_current_app_user_id()
    and public.pkek_has_permission('events.view')
    and exists (
      select 1
      from public.pkek_events as e
      where e.id = event_id
        and e.data -> 'konfirmasiBuka' = 'true'::jsonb
    )
  );
drop policy if exists pkek_event_rsvps_update_own on public.pkek_event_rsvps;
create policy pkek_event_rsvps_update_own on public.pkek_event_rsvps
  for update to authenticated
  using (
    member_id = public.pkek_my_member_id()
    and public.pkek_has_permission('events.view')
  )
  with check (
    member_id = public.pkek_my_member_id()
    and submitted_by = public.pkek_current_app_user_id()
    and public.pkek_has_permission('events.view')
    and exists (
      select 1
      from public.pkek_events as e
      where e.id = event_id
        and e.data -> 'konfirmasiBuka' = 'true'::jsonb
    )
  );

comment on table public.pkek_public_content is
  'Public-safe projection only; never copy private settings or member data here.';
comment on table public.pkek_event_rsvps is
  'Separate RSVP rows prevent members from updating the full event record.';
