import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

type JsonRecord = Record<string, unknown>;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, apikey, content-type, x-client-info, x-pkek-bootstrap-secret, x-pkek-password-rotation-secret",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const fixedRoles = new Set([
  "member",
  "management",
  "treasurer",
  "admin",
  "superadmin",
]);

const defaultPermissions: Record<string, string[]> = {
  member: [
    "members.view",
    "genealogy.view",
    "events.view",
    "finance.view_own",
    "arisan.view",
  ],
  management: [
    "members.view",
    "members.create",
    "members.update",
    "members.approve",
    "genealogy.view",
    "genealogy.update",
    "genealogy.approve",
    "events.view",
    "events.manage",
    "organisasi.manage",
    "finance.view_all",
    "arisan.view",
    "audit.view",
    "approvals.manage",
  ],
  treasurer: [
    "members.view",
    "genealogy.view",
    "events.view",
    "finance.view_all",
    "finance.create",
    "finance.update",
    "finance.approve",
    "finance.delete",
    "arisan.view",
    "arisan.manage",
    "audit.view",
  ],
  admin: [
    "members.view",
    "members.create",
    "members.update",
    "members.delete",
    "members.approve",
    "genealogy.view",
    "genealogy.update",
    "genealogy.approve",
    "events.view",
    "events.manage",
    "organisasi.manage",
    "arisan.view",
    "users.view",
    "users.manage",
    "approvals.manage",
    "audit.view",
    "settings.manage",
    "system.configure",
    "privacy.manage",
    "backup.manage",
  ],
};

function recordOf(value: unknown): JsonRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as JsonRecord
    : {};
}

function jsonResponse(status: number, body: JsonRecord): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function normalizedUsername(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function safeEqual(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left[i] ^ right[i];
  return diff === 0;
}

async function authEmailForUsername(username: string): Promise<string> {
  const input = new TextEncoder().encode("pkek-login:" + username.toLowerCase());
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return "u-" + hex.slice(0, 62) + "@pkek.paguyuban";
}

function userHasPermission(
  profile: JsonRecord,
  rbac: JsonRecord,
  permission: string,
): boolean {
  const overrides = recordOf(profile.permission_overrides);
  if (Object.prototype.hasOwnProperty.call(overrides, permission)) {
    return overrides[permission] === true;
  }
  if (profile.role === "superadmin") return true;

  const role = String(profile.role || "");
  const customRoles = recordOf(rbac.customRoles);
  const customRole = recordOf(customRoles[role]);
  if (Array.isArray(customRole.perms)) {
    return customRole.perms.includes(permission);
  }

  const roleOverrides = recordOf(rbac.roles);
  const configured = roleOverrides[role];
  if (Array.isArray(configured)) return configured.includes(permission);
  return (defaultPermissions[role] || []).includes(permission);
}

Deno.serve(async (request: Request): Promise<Response> => {
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return jsonResponse(405, { error: "Method not allowed." });
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !serviceRoleKey) {
    return jsonResponse(500, { error: "Server-side Supabase configuration is incomplete." });
  }

  let body: JsonRecord;
  try {
    body = recordOf(await request.json());
  } catch {
    return jsonResponse(400, { error: "Request body must be valid JSON." });
  }

  const username = normalizedUsername(body.username);
  const displayName = typeof body.display_name === "string" ? body.display_name.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (body.action === "rotate_initial_admin_password") {
    const rotationSecret = request.headers.get("x-pkek-password-rotation-secret") || "";
    const expectedSecret = Deno.env.get("PKEK_PASSWORD_ROTATION_SECRET") || "";
    if (!expectedSecret || !safeEqual(rotationSecret, expectedSecret)) {
      return jsonResponse(401, { error: "Invalid password rotation authorization." });
    }

    const newPassword = typeof body.new_password === "string" ? body.new_password : "";
    if (newPassword.length < 12 || newPassword.length > 128) {
      return jsonResponse(400, { error: "New password must be between 12 and 128 characters." });
    }

    const service = createClient(supabaseUrl, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    let profileId: string | null = null;
    let claimHeld = false;
    let authUpdateAttempted = false;

    try {
      const { data: bootstrapState, error: bootstrapStateError } = await service
        .from("pkek_bootstrap_state")
        .select("claimed, claimed_by_user_id")
        .eq("id", 1)
        .maybeSingle();
      if (bootstrapStateError) throw new Error("Could not verify the initial admin account.");
      if (!bootstrapState?.claimed || !bootstrapState.claimed_by_user_id) {
        return jsonResponse(409, { error: "The initial admin account is not available for password rotation." });
      }

      const { data: profile, error: profileError } = await service
        .from("pkek_users")
        .select("id, auth_user_id, role, active, password_change_required, password_changed_at")
        .eq("id", bootstrapState.claimed_by_user_id)
        .maybeSingle();
      if (profileError) throw new Error("Could not load the initial admin profile.");
      if (
        !profile || profile.role !== "superadmin" || profile.active !== true ||
        profile.password_change_required !== true || profile.password_changed_at !== null ||
        typeof profile.auth_user_id !== "string"
      ) {
        return jsonResponse(409, { error: "The initial admin password has already been rotated or is unavailable." });
      }

      profileId = String(profile.id);
      const changedAt = new Date().toISOString();
      const { data: claimedProfile, error: claimError } = await service
        .from("pkek_users")
        .update({ password_changed_at: changedAt })
        .eq("id", profileId)
        .eq("password_change_required", true)
        .is("password_changed_at", null)
        .select("id")
        .maybeSingle();
      if (claimError) throw new Error("Could not claim the one-time password rotation.");
      if (!claimedProfile) {
        return jsonResponse(409, { error: "The initial admin password has already been rotated or is being changed." });
      }
      claimHeld = true;

      authUpdateAttempted = true;
      const { error: passwordUpdateError } = await service.auth.admin.updateUserById(
        profile.auth_user_id,
        { password: newPassword },
      );
      if (passwordUpdateError) {
        authUpdateAttempted = false;
        const { error: resetClaimError } = await service
          .from("pkek_users")
          .update({ password_changed_at: null })
          .eq("id", profileId)
          .eq("password_change_required", true)
          .eq("password_changed_at", changedAt);
        if (resetClaimError) {
          console.error("Password rotation claim reset failed:", resetClaimError.message);
        } else {
          claimHeld = false;
        }
        return jsonResponse(500, { error: "Supabase Auth rejected the password update." });
      }

      const { data: finalizedProfile, error: finalizeError } = await service
        .from("pkek_users")
        .update({ password_change_required: false })
        .eq("id", profileId)
        .eq("password_change_required", true)
        .eq("password_changed_at", changedAt)
        .select("id")
        .maybeSingle();
      if (finalizeError || !finalizedProfile) {
        if (finalizeError) console.error("Password rotation profile update failed:", finalizeError.message);
        return jsonResponse(500, {
          error: "Password was updated, but the profile could not be finalized. Do not repeat this request.",
        });
      }

      const { error: auditError } = await service.from("pkek_audit_log").insert({
        id: "au_" + crypto.randomUUID().replaceAll("-", ""),
        action: "akun-password-rotasi",
        detail: "Initial Super Admin password rotated.",
        actor_user_id: profileId,
      });
      if (auditError) {
        console.error("Password rotation audit log failed:", auditError.message);
        return jsonResponse(500, {
          error: "Password was updated, but audit logging failed. Do not repeat this request.",
        });
      }

      return jsonResponse(200, { ok: true });
    } catch (error) {
      if (claimHeld && !authUpdateAttempted && profileId) {
        const { error: resetClaimError } = await service
          .from("pkek_users")
          .update({ password_changed_at: null })
          .eq("id", profileId)
          .eq("password_change_required", true);
        if (resetClaimError) {
          console.error("Password rotation claim reset failed:", resetClaimError.message);
        }
      }
      const message = error instanceof Error
        ? error.message
        : "Password rotation failed.";
      console.error("Initial Super Admin password rotation failed:", message);
      return jsonResponse(500, {
        error: authUpdateAttempted
          ? "Password update outcome could not be confirmed. Do not repeat this request."
          : message,
      });
    }
  }

  const requestedRole = typeof body.role === "string" ? body.role : "";
  const personId = typeof body.person_id === "string" && body.person_id.trim()
    ? body.person_id.trim()
    : null;
  const bootstrapSecret = request.headers.get("x-pkek-bootstrap-secret") || "";
  const isBootstrap = bootstrapSecret.length > 0;

  if (!username || username.length > 64 || /[\u0000-\u001f\u007f]/.test(username)) {
    return jsonResponse(400, { error: "Username is required and must be at most 64 characters." });
  }
  if (!displayName || displayName.length > 120) {
    return jsonResponse(400, { error: "Display name is required and must be at most 120 characters." });
  }
  if (password.length < 8 || password.length > 128) {
    return jsonResponse(400, { error: "Password must be between 8 and 128 characters." });
  }

  const service = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  let bootstrapClaimed = false;
  let createdAuthUserId: string | null = null;
  let createdProfileId: string | null = null;

  try {
    let actorUserId: string | null = null;
    let role = requestedRole;
    const appUserId = "u_" + crypto.randomUUID().replaceAll("-", "");

    if (isBootstrap) {
      const expectedSecret = Deno.env.get("PKEK_BOOTSTRAP_SECRET") || "";
      if (!expectedSecret || !safeEqual(bootstrapSecret, expectedSecret)) {
        return jsonResponse(401, { error: "Invalid bootstrap authorization." });
      }

      const { data: existingUsers, error: existingUsersError } = await service
        .from("pkek_users")
        .select("id")
        .limit(1);
      if (existingUsersError) throw new Error("Could not verify bootstrap state.");
      if (existingUsers?.length) {
        return jsonResponse(409, { error: "Bootstrap is already complete." });
      }
      role = "superadmin";
    } else {
      const authorization = request.headers.get("authorization") || "";
      const tokenMatch = authorization.match(/^Bearer\s+(.+)$/i);
      if (!tokenMatch) return jsonResponse(401, { error: "A signed-in Super Admin or user manager is required." });

      const { data: authData, error: authError } = await service.auth.getUser(tokenMatch[1]);
      if (authError || !authData.user) {
        return jsonResponse(401, { error: "The Supabase session is invalid or expired." });
      }

      const { data: profile, error: profileError } = await service
        .from("pkek_users")
        .select("id, role, active, permission_overrides")
        .eq("auth_user_id", authData.user.id)
        .maybeSingle();
      if (profileError) throw new Error("Could not load the caller's application profile.");
      if (!profile || profile.active !== true) {
        return jsonResponse(403, { error: "The signed-in account is not an active application user." });
      }
      actorUserId = String(profile.id);

      const { data: settings, error: settingsError } = await service
        .from("pkek_settings")
        .select("data")
        .eq("id", 1)
        .maybeSingle();
      if (settingsError) throw new Error("Could not load role configuration.");
      const rbac = recordOf(recordOf(settings?.data).rbac);
      const isSuperAdmin = profile.role === "superadmin";
      if (!userHasPermission(profile, rbac, "users.manage")) {
        return jsonResponse(403, { error: "You do not have permission to create application users." });
      }

      const customRole = recordOf(rbac.customRoles)[role];
      if (!fixedRoles.has(role) && !customRole) {
        return jsonResponse(400, { error: "The requested role does not exist." });
      }
      if ((role === "admin" || role === "superadmin" || customRole) && !isSuperAdmin) {
        return jsonResponse(403, { error: "Only a Super Admin can assign privileged or custom roles." });
      }
      if (!isSuperAdmin && !["member", "management", "treasurer"].includes(role)) {
        return jsonResponse(403, { error: "This account manager cannot assign the requested role." });
      }
    }

    if (isBootstrap && requestedRole && requestedRole !== "superadmin") {
      return jsonResponse(400, { error: "Bootstrap can create only the first Super Admin." });
    }

    const { data: existingProfiles, error: duplicateCheckError } = await service
      .from("pkek_users")
      .select("id, username")
      .limit(5000);
    if (duplicateCheckError) throw new Error("Could not check for duplicate usernames.");
    if ((existingProfiles || []).some((profile) =>
      String(profile.username || "").toLowerCase() === username.toLowerCase()
    )) {
      return jsonResponse(409, { error: "That username is already in use." });
    }

    if (personId) {
      const { data: person, error: personError } = await service
        .from("pkek_people")
        .select("id, death_date, is_deceased")
        .eq("id", personId)
        .maybeSingle();
      if (personError) throw new Error("Could not verify the linked family member.");
      if (!person) return jsonResponse(400, { error: "The linked family member was not found." });
      if (person.death_date || person.is_deceased) {
        return jsonResponse(400, { error: "An account cannot be linked to a deceased person." });
      }
      const { data: linkedProfiles, error: linkedProfilesError } = await service
        .from("pkek_users")
        .select("id")
        .eq("person_id", personId)
        .limit(1);
      if (linkedProfilesError) throw new Error("Could not check whether the person already has an account.");
      if (linkedProfiles?.length) {
        return jsonResponse(409, { error: "That person is already linked to an application account." });
      }
    } else if (role !== "admin" && role !== "superadmin") {
      return jsonResponse(400, { error: "This role must be linked to a living person in the family tree." });
    }

    if (isBootstrap) {
      const { data: claim, error: claimError } = await service
        .from("pkek_bootstrap_state")
        .update({ claimed: true, claimed_at: new Date().toISOString() })
        .eq("id", 1)
        .eq("claimed", false)
        .select("id")
        .maybeSingle();
      if (claimError) throw new Error("Could not claim the bootstrap lock.");
      if (!claim) return jsonResponse(409, { error: "Bootstrap is already in progress or complete." });
      bootstrapClaimed = true;
    }

    const email = await authEmailForUsername(username);
    const { data: authCreated, error: authCreateError } = await service.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      app_metadata: { pkek_user_id: appUserId },
      user_metadata: { username },
    });
    if (authCreateError || !authCreated.user) {
      throw new Error("Supabase Auth could not create the account.");
    }
    createdAuthUserId = authCreated.user.id;

    const { error: profileInsertError } = await service.from("pkek_users").insert({
      id: appUserId,
      auth_user_id: authCreated.user.id,
      username,
      display_name: displayName,
      role,
      active: true,
      person_id: personId,
      permission_overrides: {},
      password_change_required: true,
      member_default_password_version: 1,
      extra: {},
    });
    if (profileInsertError) {
      throw new Error("The application profile could not be created.");
    }
    createdProfileId = appUserId;

    if (bootstrapClaimed) {
      const { error: markClaimError } = await service
        .from("pkek_bootstrap_state")
        .update({ claimed_by_user_id: appUserId })
        .eq("id", 1);
      if (markClaimError) throw new Error("The account was created but bootstrap completion could not be recorded.");
    }

    const { error: auditError } = await service.from("pkek_audit_log").insert({
      id: "au_" + crypto.randomUUID().replaceAll("-", ""),
      action: "akun-tambah",
      detail: "Supabase Auth account created: " + username + " (role " + role + ")",
      actor_user_id: actorUserId || appUserId,
    });
    if (auditError) throw new Error("The account was created but its audit record could not be written.");

    return jsonResponse(201, {
      user: {
        id: appUserId,
        username,
        display_name: displayName,
        role,
        active: true,
        person_id: personId,
        password_change_required: true,
      },
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Account provisioning failed.";
    console.error("Supabase account provisioning failed:", message);

    if (createdProfileId) {
      const { error: profileCleanupError } = await service
        .from("pkek_users")
        .delete()
        .eq("id", createdProfileId);
      if (profileCleanupError) console.error("Profile rollback failed:", profileCleanupError.message);
    }
    if (createdAuthUserId) {
      const { error: authCleanupError } = await service.auth.admin.deleteUser(createdAuthUserId);
      if (authCleanupError) console.error("Auth rollback failed:", authCleanupError.message);
    }
    if (bootstrapClaimed) {
      const { error: claimResetError } = await service
        .from("pkek_bootstrap_state")
        .update({ claimed: false, claimed_at: null, claimed_by_user_id: null })
        .eq("id", 1);
      if (claimResetError) console.error("Bootstrap lock reset failed:", claimResetError.message);
    }
    return jsonResponse(500, { error: message });
  }
});
