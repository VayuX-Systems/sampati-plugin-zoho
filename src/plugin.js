import { fileURLToPath } from "node:url";
import { createZohoClient } from "./client.js";
import { buildEvidenceRecord, sanitizeErrorMessage, servePlatformPlugin } from "./sdk.js";

export const PLUGIN_ID = "zoho.org";

export function getManifest() {
  return {
    schema_version: "1.0.0",
    id: PLUGIN_ID,
    name: "Zoho",
    version: "0.1.0",
    plugin_type: "platform",
    sdk_version: ">=0.1.0,<0.2.0",
    runtime: "node",
    entrypoint: "src/plugin.js",
    command: ["node", "src/plugin.js"],
    description:
      "Official Sampati platform plugin for Zoho — collects read-only users, roles, MFA status, audit logs, and data backup metadata across India and global Zoho data centers.",
    author: "VayuX Systems LLP",
    license: "MIT",
    homepage: "https://github.com/VayuX-Systems/sampati-plugin-zoho",
    permissions: [
      { scope: "ZohoCRM.users.READ", reason: "Inventory Zoho organization users, status, and profiles.", read_only: true },
      { scope: "ZohoCRM.settings.roles.READ", reason: "Inspect Zoho role hierarchy and least-privilege indicators.", read_only: true },
      { scope: "ZohoCRM.settings.data_backup.READ", reason: "Read scheduled data backup configuration metadata.", read_only: true },
      { scope: "ZohoCRM.settings.READ", reason: "Verify audit log export availability and org security metadata.", read_only: true },
    ],
    provides_evidence_types: [
      "identity_config",
      "access_control_config",
      "logging_config",
      "backup_config",
      "security_config",
    ],
    config_schema: [
      { name: "region", label: "Zoho Data Center Region", type: "select", description: "Select the Zoho data center hosting your organization (India defaults to 'in').", required: true, default: "in", options: ["in", "com", "eu", "au", "jp", "ca"] },
      { name: "client_id", label: "OAuth Client ID", type: "string", description: "Zoho API Console Self Client or Server-based OAuth Client ID.", required: true },
      { name: "api_base_url", label: "API Base URL Override", type: "url", description: "Optional override for Zoho API base URL (auto-derived from region if blank).", required: false },
      { name: "accounts_base_url", label: "Accounts Base URL Override", type: "url", description: "Optional override for Zoho OAuth accounts URL (auto-derived from region if blank).", required: false },
      { name: "client_secret", label: "OAuth Client Secret", type: "secret", description: "Zoho OAuth Client Secret. Never logged or stored in evidence.", required: true, secret: true },
      { name: "refresh_token", label: "OAuth Refresh Token", type: "secret", description: "Read-only OAuth refresh token for automatic access token refresh.", required: true, secret: true },
    ],
  };
}

export function createZohoPlugin(fetchImpl = globalThis.fetch) {
  function buildClient(ctx) {
    const region = String(ctx.config?.region ?? "in").trim() || "in";
    const clientId = String(ctx.config?.client_id ?? "").trim();
    const clientSecret = String(ctx.secrets?.client_secret ?? "").trim();
    const refreshToken = String(ctx.secrets?.refresh_token ?? "").trim();
    if (!clientId || !clientSecret || !refreshToken) {
      throw new Error("Missing required client_id, client_secret, or refresh_token");
    }
    const client = createZohoClient({
      region,
      clientId,
      clientSecret,
      refreshToken,
      apiBaseUrl: ctx.config?.api_base_url,
      accountsBaseUrl: ctx.config?.accounts_base_url,
      fetchImpl,
    });
    return { client, region, secretValues: [clientSecret, refreshToken] };
  }

  return {
    manifest: getManifest,

    async healthCheck(ctx) {
      try {
        const { client, region } = buildClient(ctx);
        const orgRes = await client.getOrg();
        const org = orgRes.data?.org?.[0];
        return {
          ok: true,
          message: `Connected to Zoho org '${org?.company_name ?? region}'`,
          details: { region, org_id: org?.zgid ?? org?.id ?? null, company_name: org?.company_name ?? null },
        };
      } catch (err) {
        return { ok: false, message: sanitizeErrorMessage(err, Object.values(ctx.secrets ?? {})) };
      }
    },

    async collect(ctx) {
      const { client, region, secretValues } = buildClient(ctx);
      const records = [];
      const errors = [];

      const orgRes = await client.getOrg();
      const org = orgRes.data?.org?.[0] ?? {};
      const orgId = String(org.zgid ?? org.id ?? `region-${region}`);
      const orgName = String(org.company_name ?? `Zoho (${region})`);

      const usersRes = await client.listUsers();
      const users = Array.isArray(usersRes.data?.users) ? usersRes.data.users : [];
      const activeUsers = users.filter((u) => u.status === "active");
      const admins = activeUsers.filter((u) => String(u.profile?.name ?? "").toLowerCase().includes("admin"));
      const mfaFieldsPresent = users.some((u) => typeof u.mfa_enabled === "boolean");
      const adminsWithMfa = admins.filter((u) => u.mfa_enabled === true);
      const adminMfaOk = mfaFieldsPresent ? (admins.length === 0 || adminsWithMfa.length === admins.length) : false;

      const idRaw = ctx.sanitize({
        org_id: orgId,
        region,
        total_users: users.length,
        active_users: activeUsers.length,
        admin_count: admins.length,
        mfa_status_exposed: mfaFieldsPresent,
        admins_with_mfa_count: mfaFieldsPresent ? adminsWithMfa.length : null,
      });

      records.push(
        buildEvidenceRecord({
          evidence_type: "identity_config",
          resource_id: `zoho:org:${orgId}:identity`,
          resource_name: `${orgName} users & MFA`,
          source_plugin_id: PLUGIN_ID,
          collection_status: mfaFieldsPresent ? "complete" : "partial",
          collection_error: mfaFieldsPresent
            ? null
            : "Per-user MFA flag not exposed by Zoho CRM users response; enable Zoho Directory MFA reporting or verify in Zoho Accounts Admin.",
          raw: idRaw,
          normalized: {
            ...idRaw,
            mfa_enabled_for_admins: adminMfaOk,
            account_inventory_current: true,
          },
        }),
      );

      let acStatus = "complete";
      let acError = null;
      const rolesRes = await client.listRoles().catch((e) => {
        acStatus = "partial";
        acError = sanitizeErrorMessage(e, secretValues);
        return { ok: false, status: 500, data: null };
      });
      const roles = rolesRes.ok && Array.isArray(rolesRes.data?.roles) ? rolesRes.data.roles : [];
      if (!rolesRes.ok) {
        acStatus = "partial";
        acError = acError ?? `Roles endpoint HTTP ${rolesRes.status}`;
        errors.push(`Roles: ${acError}`);
      }
      const acRaw = ctx.sanitize({ org_id: orgId, role_count: roles.length, admin_count: admins.length });
      records.push(
        buildEvidenceRecord({
          evidence_type: "access_control_config",
          resource_id: `zoho:org:${orgId}:roles`,
          resource_name: `${orgName} roles & access control`,
          source_plugin_id: PLUGIN_ID,
          collection_status: acStatus,
          collection_error: acError,
          raw: acRaw,
          normalized: {
            ...acRaw,
            least_privilege_enforced: roles.length >= 2 && admins.length <= Math.max(2, Math.ceil(activeUsers.length * 0.25)),
            access_control_policy_enforced: roles.length >= 2,
          },
        }),
      );

      let logStatus = "complete";
      let logError = null;
      const auditRes = await client.getAuditLogExport().catch((e) => {
        logStatus = "partial";
        logError = sanitizeErrorMessage(e, secretValues);
        return { ok: false, status: 500, data: null };
      });
      if (!auditRes.ok) {
        logStatus = "partial";
        logError = logError ?? `Audit log export endpoint HTTP ${auditRes.status}`;
        errors.push(`AuditLogs: ${logError}`);
      }
      const exportJobs = auditRes.ok && Array.isArray(auditRes.data?.audit_log_export)
        ? auditRes.data.audit_log_export.length
        : 0;
      const logRaw = ctx.sanitize({
        org_id: orgId,
        audit_log_export_available: auditRes.ok,
        audit_log_export_jobs_count: exportJobs,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "logging_config",
          resource_id: `zoho:org:${orgId}:audit-logs`,
          resource_name: `${orgName} audit logs`,
          source_plugin_id: PLUGIN_ID,
          collection_status: logStatus,
          collection_error: logError,
          raw: logRaw,
          normalized: {
            ...logRaw,
            central_logging_active: auditRes.ok,
            security_monitoring_active: auditRes.ok,
          },
        }),
      );

      let backupStatus = "complete";
      let backupError = null;
      const backupRes = await client.getDataBackup().catch((e) => {
        backupStatus = "partial";
        backupError = sanitizeErrorMessage(e, secretValues);
        return { ok: false, status: 500, data: null };
      });
      const backupInfo = backupRes.ok ? (backupRes.data?.data_backup ?? backupRes.data ?? {}) : {};
      const backupsEnabled = backupRes.ok && Boolean(backupInfo.enabled || backupInfo.status === "completed" || backupInfo.scheduled_time);
      if (!backupRes.ok) {
        backupStatus = "partial";
        backupError = backupError ?? `Data backup endpoint HTTP ${backupRes.status}`;
        errors.push(`Backup: ${backupError}`);
      }
      const backupRaw = ctx.sanitize({
        org_id: orgId,
        data_backup_enabled: backupsEnabled,
        backup_schedule: backupInfo.repeat_type ?? null,
      });
      records.push(
        buildEvidenceRecord({
          evidence_type: "backup_config",
          resource_id: `zoho:org:${orgId}:backup`,
          resource_name: `${orgName} data backups`,
          source_plugin_id: PLUGIN_ID,
          collection_status: backupStatus,
          collection_error: backupError,
          raw: backupRaw,
          normalized: {
            ...backupRaw,
            automated_backups_enabled: backupsEnabled,
          },
        }),
      );

      records.push(
        buildEvidenceRecord({
          evidence_type: "security_config",
          resource_id: `zoho:org:${orgId}:posture`,
          resource_name: `${orgName} security posture`,
          source_plugin_id: PLUGIN_ID,
          collection_status: [mfaFieldsPresent ? "complete" : "partial", acStatus, logStatus, backupStatus].includes("partial")
            ? "partial"
            : "complete",
          raw: ctx.sanitize({
            org_id: orgId,
            region,
            admin_mfa_enforced: adminMfaOk,
            audit_logging_active: auditRes.ok,
            backups_enabled: backupsEnabled,
          }),
          normalized: {
            mfa_enabled_for_admins: adminMfaOk,
            security_logging_enabled: auditRes.ok,
            backups_enabled: backupsEnabled,
          },
        }),
      );

      return {
        status: records.some((r) => r.collection_status === "partial") ? "partial" : "complete",
        records,
        errors,
      };
    },
  };
}

export const plugin = createZohoPlugin();

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  await servePlatformPlugin(plugin);
}
