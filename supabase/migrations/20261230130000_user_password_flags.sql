-- Allow a signed-in user to clear their own password_change_required flag
-- after changing the password through Supabase Auth (auth.updateUser).
-- Only the flag columns are writable; every other column stays protected by
-- the absence of an UPDATE grant and by RLS row restriction to own account.
-- Apply after 20261229145500_auth_provisioning_prerequisites.sql.

revoke update on public.pkek_users from authenticated;
grant update (password_change_required, password_changed_at)
  on public.pkek_users to authenticated;

drop policy if exists pkek_users_update_own on public.pkek_users;
create policy pkek_users_update_own on public.pkek_users
  for update to authenticated
  using (auth_user_id = auth.uid())
  with check (auth_user_id = auth.uid());
