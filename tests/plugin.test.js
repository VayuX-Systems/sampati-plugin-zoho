import assert from "node:assert/strict";
import { test } from "node:test";
import { createZohoPlugin } from "../src/plugin.js";
import { createCollectContext, findSecretLeaks } from "../src/sdk.js";

const CS = "zoho-client-secret-12345";
const RT = "zoho-refresh-token-67890";

function makeMockFetch({ exposeMfa = true } = {}) {
  return async (url) => {
    const u = String(url);
    if (u.includes("/oauth/v2/token")) {
      return new Response(JSON.stringify({ access_token: "zoho-access-mock" }), { status: 200 });
    }
    if (u.endsWith("/crm/v6/org")) {
      return new Response(JSON.stringify({ org: [{ zgid: "1001", company_name: "Acme India" }] }), { status: 200 });
    }
    if (u.includes("/crm/v6/users")) {
      return new Response(JSON.stringify({
        users: [
          { status: "active", profile: { name: "Administrator" }, ...(exposeMfa ? { mfa_enabled: true } : {}) },
          { status: "active", profile: { name: "Standard" }, ...(exposeMfa ? { mfa_enabled: true } : {}) },
        ],
      }), { status: 200 });
    }
    if (u.includes("/crm/v6/settings/roles")) {
      return new Response(JSON.stringify({ roles: [{ name: "CEO" }, { name: "Ops" }] }), { status: 200 });
    }
    if (u.includes("/crm/v6/settings/audit_log_export")) {
      return new Response(JSON.stringify({ audit_log_export: [{ id: "j1" }] }), { status: 200 });
    }
    if (u.includes("/crm/v6/settings/data_backup")) {
      return new Response(JSON.stringify({ data_backup: { enabled: true, repeat_type: "weekly" } }), { status: 200 });
    }
    return new Response("Not Found", { status: 404 });
  };
}

test("manifest declares read-only Zoho scopes and no secret defaults", () => {
  const m = createZohoPlugin().manifest();
  assert.equal(m.id, "zoho.org");
  assert.ok(m.permissions.every((p) => p.read_only === true));
  assert.ok(m.config_schema.filter((f) => f.secret).every((f) => f.default === undefined));
});

test("collect gathers complete Zoho evidence with zero secret leaks", async () => {
  const plugin = createZohoPlugin(makeMockFetch({ exposeMfa: true }));
  const batch = await plugin.collect(createCollectContext({
    config: { region: "in", client_id: "z-cid" },
    secrets: { client_secret: CS, refresh_token: RT },
  }));
  assert.equal(batch.status, "complete");
  assert.equal(batch.records.length, 5);
  for (const rec of batch.records) {
    assert.match(rec.content_hash, /^[0-9a-f]{64}$/);
    assert.deepEqual(findSecretLeaks(rec, [CS, RT, "zoho-access-mock"]), []);
  }
  assert.equal(batch.records.find((r) => r.evidence_type === "backup_config").normalized.automated_backups_enabled, true);
});

test("collect reports partial honestly when MFA status is not exposed", async () => {
  const plugin = createZohoPlugin(makeMockFetch({ exposeMfa: false }));
  const batch = await plugin.collect(createCollectContext({
    config: { region: "in", client_id: "z-cid" },
    secrets: { client_secret: CS, refresh_token: RT },
  }));
  assert.equal(batch.status, "partial");
  assert.equal(batch.records.find((r) => r.evidence_type === "identity_config").collection_status, "partial");
});
