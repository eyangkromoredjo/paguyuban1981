# Supabase setup (PKEK)

## Database migrations

Run these files in order in the Supabase SQL Editor:

1. `migrations/20261229143000_initial_schema.sql`
2. `migrations/20261229144500_rls_auth_foundation.sql`
3. `migrations/20261229145500_auth_provisioning_prerequisites.sql`
4. `migrations/20261230130000_user_password_flags.sql`

They create an empty schema; they do not import application data.

## Auth and account provisioning

The app will keep username/password login. It does not need real email addresses:
the provisioning function derives an internal Supabase Auth email alias from the
username. Passwords are managed by Supabase Auth and are never stored in
`pkek_users`.

1. Enable the Email provider in **Authentication → Providers**. Disable public
   sign-ups; accounts are created by the server-side function.
2. Deploy `functions/provision-user/index.ts` as the `provision-user` Edge
   Function. Its `verify_jwt` setting is false because it supports first-admin
   bootstrap; the function verifies signed-in callers itself and requires a
   separate bootstrap secret for the one-time bootstrap request.
3. Configure `PKEK_BOOTSTRAP_SECRET` as a high-entropy Edge Function secret.
   Never put it in the app, SQL, or a request URL. Supabase supplies
   `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` to Edge Functions; the
   service-role key must remain server-side.
4. Call the function once with the bootstrap secret header and JSON body:

   ```json
   {
     "username": "admin",
     "display_name": "Super Admin",
     "password": "<temporary-password>",
     "role": "superadmin"
   }
   ```

   Bootstrap is allowed only while `pkek_users` is empty. The password must be
   at least 8 characters. The function creates the first Super Admin in both
   Supabase Auth and `pkek_users`, then records the action in the audit log.
5. Remove `PKEK_BOOTSTRAP_SECRET` after the first account is created. Later
   account creation requires an authenticated app user with `users.manage`;
   only a Super Admin can assign privileged or custom roles.

### One-time initial admin password rotation

If the initial Super Admin password must be replaced before app login is
integrated, deploy the current `provision-user` function and set
`PKEK_PASSWORD_ROTATION_SECRET` as a temporary Edge Function secret. Call the
function with the `x-pkek-password-rotation-secret` header and this JSON shape:

```json
{
  "action": "rotate_initial_admin_password",
  "new_password": "<new-password>"
}
```

The action only works once for the bootstrap Super Admin while its profile
still requires a password change. It accepts passwords of 12–128 characters,
updates Supabase Auth, clears `password_change_required`, and writes an audit
record. Remove `PKEK_PASSWORD_ROTATION_SECRET` after a successful rotation.
Never put either secret or password in the app, SQL, a URL, or chat.

Newly provisioned profiles start with `password_change_required` set. When the
app runs in Supabase mode, the client clears the flag itself after
`auth.updateUser({ password })` via a column-restricted UPDATE grant
(`20261230130000_user_password_flags.sql`). This migration does not switch the
app away from Firebase by itself; the in-app provider picker does that.
