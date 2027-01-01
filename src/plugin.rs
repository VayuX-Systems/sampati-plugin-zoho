use std::collections::BTreeMap;

use chrono::Utc;
use sampati_sdk::protocol::BoxFut;
use sampati_sdk::{
    redact_string, CollectContext, CollectionStatus, ConfigField, ConfigFieldType, EvidenceBatch,
    EvidenceRecord, HealthCheckResult, PermissionDecl, PlatformPlugin, PluginManifest, PluginType,
    RuntimeKind, V1_SCHEMA_VERSION,
};
use serde_json::{json, Map, Value};

use crate::client::{ApiResponse, ZohoClient};

pub const PLUGIN_ID: &str = "zoho.org";
pub const PLUGIN_VERSION: &str = "0.2.0";

#[allow(clippy::too_many_arguments)]
fn config_field(
    name: &str,
    label: &str,
    field_type: ConfigFieldType,
    description: &str,
    required: bool,
    secret: bool,
    default: Option<Value>,
    options: Vec<String>,
) -> ConfigField {
    ConfigField {
        name: name.to_string(),
        label: label.to_string(),
        field_type,
        description: description.to_string(),
        required,
        secret,
        default,
        placeholder: None,
        options,
        min_value: None,
        max_value: None,
    }
}

pub fn get_manifest() -> PluginManifest {
    PluginManifest {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        id: PLUGIN_ID.to_string(),
        name: "Zoho".to_string(),
        version: PLUGIN_VERSION.to_string(),
        plugin_type: PluginType::Platform,
        sdk_version: ">=0.1.0,<0.2.0".to_string(),
        entrypoint: "bin/sampati-plugin-zoho".to_string(),
        command: vec!["./bin/sampati-plugin-zoho".to_string()],
        runtime: Some(RuntimeKind::Binary),
        description: "Official Sampati platform plugin for Zoho — collects read-only users, roles, MFA status, audit logs, and data backup metadata across India and global Zoho data centers.".to_string(),
        author: "VayuX Systems LLP".to_string(),
        license: "MIT".to_string(),
        homepage: Some("https://github.com/VayuX-Systems/sampati-plugin-zoho".to_string()),
        is_reference_fixture: false,
        permissions: vec![
            PermissionDecl { scope: "ZohoCRM.users.READ".to_string(), reason: "Inventory Zoho organization users, status, and profiles.".to_string(), read_only: true },
            PermissionDecl { scope: "ZohoCRM.settings.roles.READ".to_string(), reason: "Inspect Zoho role hierarchy and least-privilege indicators.".to_string(), read_only: true },
            PermissionDecl { scope: "ZohoCRM.settings.data_backup.READ".to_string(), reason: "Read scheduled data backup configuration metadata.".to_string(), read_only: true },
            PermissionDecl { scope: "ZohoCRM.settings.READ".to_string(), reason: "Verify audit log export availability and org security metadata.".to_string(), read_only: true },
        ],
        allowed_hosts: vec![
            "www.zohoapis.in".to_string(), "accounts.zoho.in".to_string(),
            "www.zohoapis.com".to_string(), "accounts.zoho.com".to_string(),
            "www.zohoapis.eu".to_string(), "accounts.zoho.eu".to_string(),
            "www.zohoapis.com.au".to_string(), "accounts.zoho.com.au".to_string(),
            "www.zohoapis.jp".to_string(), "accounts.zoho.jp".to_string(),
            "www.zohoapis.ca".to_string(), "accounts.zoho.ca".to_string(),
        ],
        provides_evidence_types: vec![
            "identity_config".to_string(),
            "access_control_config".to_string(),
            "logging_config".to_string(),
            "backup_config".to_string(),
            "security_config".to_string(),
        ],
        requires_evidence_types: Vec::new(),
        provides_common_controls: Vec::new(),
        provides_controls: Vec::new(),
        mapping_file: None,
        common_controls_version: None,
        framework: None,
        framework_version: None,
        config_schema: vec![
            config_field("region", "Zoho Data Center Region", ConfigFieldType::Select, "Select the Zoho data center hosting your organization (India defaults to 'in').", true, false, Some(json!("in")), vec!["in".into(), "com".into(), "eu".into(), "au".into(), "jp".into(), "ca".into()]),
            config_field("client_id", "OAuth Client ID", ConfigFieldType::String, "Zoho API Console Self Client or Server-based OAuth Client ID.", true, false, None, Vec::new()),
            config_field("api_base_url", "API Base URL Override", ConfigFieldType::Url, "Optional override for Zoho API base URL (auto-derived from region if blank).", false, false, None, Vec::new()),
            config_field("accounts_base_url", "Accounts Base URL Override", ConfigFieldType::Url, "Optional override for Zoho OAuth accounts URL (auto-derived from region if blank).", false, false, None, Vec::new()),
            config_field("client_secret", "OAuth Client Secret", ConfigFieldType::Secret, "Zoho OAuth Client Secret. Never logged or stored in evidence.", true, true, None, Vec::new()),
            config_field("refresh_token", "OAuth Refresh Token", ConfigFieldType::Secret, "Read-only OAuth refresh token for automatic access token refresh.", true, true, None, Vec::new()),
        ],
    }
}

fn config_str(ctx: &CollectContext, name: &str) -> Option<String> {
    ctx.config
        .get(name)
        .and_then(Value::as_str)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn build_client(ctx: &CollectContext) -> Result<(ZohoClient, String, Vec<String>), String> {
    let region = config_str(ctx, "region").unwrap_or_else(|| "in".to_string());
    let client_id = config_str(ctx, "client_id").unwrap_or_default();
    let client_secret = ctx
        .secrets
        .get("client_secret")
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    let refresh_token = ctx
        .secrets
        .get("refresh_token")
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    if client_id.is_empty() || client_secret.is_empty() || refresh_token.is_empty() {
        return Err("Missing required client_id, client_secret, or refresh_token".to_string());
    }
    let client = ZohoClient::new(
        &region,
        client_id,
        client_secret.clone(),
        refresh_token.clone(),
        config_str(ctx, "api_base_url").as_deref(),
        config_str(ctx, "accounts_base_url").as_deref(),
    )?;
    Ok((client, region, vec![client_secret, refresh_token]))
}

fn sanitize_error(err: &str, secrets: &[String]) -> String {
    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
    redact_string(err, &refs).chars().take(1000).collect()
}

fn to_map(value: Value) -> BTreeMap<String, Value> {
    match value {
        Value::Object(map) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

fn record(
    evidence_type: &str,
    resource_id: String,
    resource_name: String,
    status: CollectionStatus,
    error: Option<String>,
    raw: Value,
    normalized: Value,
) -> EvidenceRecord {
    EvidenceRecord {
        schema_version: V1_SCHEMA_VERSION.to_string(),
        evidence_type: evidence_type.chars().take(128).collect(),
        resource_id: resource_id.chars().take(256).collect(),
        resource_name: resource_name.chars().take(256).collect(),
        source_plugin_id: PLUGIN_ID.to_string(),
        collection_status: status,
        collected_at: Utc::now(),
        raw: to_map(raw),
        normalized: to_map(normalized),
        collection_error: error.map(|e| e.chars().take(1000).collect()),
        content_hash: None,
    }
    .with_computed_hash()
}

fn merge(base: &Value, extra: Value) -> Value {
    let mut map: Map<String, Value> = match base {
        Value::Object(m) => m.clone(),
        _ => Map::new(),
    };
    if let Value::Object(extra_map) = extra {
        for (k, v) in extra_map {
            map.insert(k, v);
        }
    }
    Value::Object(map)
}

async fn health(ctx: &CollectContext) -> HealthCheckResult {
    let secret_values: Vec<String> = ctx.secrets.values().cloned().collect();
    match build_client(ctx) {
        Err(err) => HealthCheckResult {
            ok: false,
            message: sanitize_error(&err, &secret_values),
            details: BTreeMap::new(),
        },
        Ok((client, region, _)) => match client.get_org().await {
            Ok(res) => {
                let org = res
                    .data
                    .as_ref()
                    .and_then(|d| d.get("org"))
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .cloned()
                    .unwrap_or(Value::Null);
                let company = org.get("company_name").and_then(Value::as_str);
                let mut details = BTreeMap::new();
                details.insert("region".to_string(), json!(region));
                details.insert(
                    "org_id".to_string(),
                    org.get("zgid")
                        .or_else(|| org.get("id"))
                        .cloned()
                        .unwrap_or(Value::Null),
                );
                details.insert(
                    "company_name".to_string(),
                    company.map(|c| json!(c)).unwrap_or(Value::Null),
                );
                HealthCheckResult {
                    ok: true,
                    message: format!("Connected to Zoho org '{}'", company.unwrap_or(&region)),
                    details,
                }
            }
            Err(err) => HealthCheckResult {
                ok: false,
                message: sanitize_error(&err, &secret_values),
                details: BTreeMap::new(),
            },
        },
    }
}

struct Section {
    status: CollectionStatus,
    error: Option<String>,
    resp: ApiResponse,
}

async fn section(
    result: Result<ApiResponse, String>,
    label: &str,
    secret_values: &[String],
    errors: &mut Vec<String>,
) -> Section {
    match result {
        Ok(resp) if resp.ok => Section {
            status: CollectionStatus::Complete,
            error: None,
            resp,
        },
        Ok(resp) => {
            let error = format!("{label} endpoint HTTP {}", resp.status);
            errors.push(format!("{label}: {error}"));
            Section {
                status: CollectionStatus::Partial,
                error: Some(error),
                resp,
            }
        }
        Err(err) => {
            let error = sanitize_error(&err, secret_values);
            errors.push(format!("{label}: {error}"));
            Section {
                status: CollectionStatus::Partial,
                error: Some(error),
                resp: ApiResponse {
                    ok: false,
                    status: 500,
                    data: None,
                },
            }
        }
    }
}

async fn collect(ctx: &CollectContext) -> Result<EvidenceBatch, String> {
    let (client, region, secret_values) = build_client(ctx)?;
    let mut records = Vec::new();
    let mut errors = Vec::new();

    let org_res = client.get_org().await?;
    let org = org_res
        .data
        .as_ref()
        .and_then(|d| d.get("org"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let org_id = org
        .get("zgid")
        .or_else(|| org.get("id"))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| format!("region-{region}"));
    let org_name = org
        .get("company_name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("Zoho ({region})"));

    let users_res = client.list_users().await?;
    let users: Vec<Value> = users_res
        .data
        .as_ref()
        .and_then(|d| d.get("users"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let active: Vec<&Value> = users
        .iter()
        .filter(|u| u.get("status").and_then(Value::as_str) == Some("active"))
        .collect();
    let admins: Vec<&&Value> = active
        .iter()
        .filter(|u| {
            u.get("profile")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_lowercase()
                .contains("admin")
        })
        .collect();
    let mfa_present = users
        .iter()
        .any(|u| u.get("mfa_enabled").map(Value::is_boolean).unwrap_or(false));
    let admins_with_mfa = admins
        .iter()
        .filter(|u| u.get("mfa_enabled").and_then(Value::as_bool) == Some(true))
        .count();
    let admin_mfa_ok = mfa_present && (admins.is_empty() || admins_with_mfa == admins.len());

    let id_raw = ctx.sanitize(&json!({
        "org_id": org_id,
        "region": region,
        "total_users": users.len(),
        "active_users": active.len(),
        "admin_count": admins.len(),
        "mfa_status_exposed": mfa_present,
        "admins_with_mfa_count": if mfa_present { json!(admins_with_mfa) } else { Value::Null },
    }));
    records.push(record(
        "identity_config",
        format!("zoho:org:{org_id}:identity"),
        format!("{org_name} users & MFA"),
        if mfa_present {
            CollectionStatus::Complete
        } else {
            CollectionStatus::Partial
        },
        if mfa_present {
            None
        } else {
            Some("Per-user MFA flag not exposed by Zoho CRM users response; enable Zoho Directory MFA reporting or verify in Zoho Accounts Admin.".to_string())
        },
        id_raw.clone(),
        merge(&id_raw, json!({
            "mfa_enabled_for_admins": admin_mfa_ok,
            "account_inventory_current": true,
        })),
    ));

    let roles_section = section(
        client.list_roles().await,
        "Roles",
        &secret_values,
        &mut errors,
    )
    .await;
    let roles: Vec<Value> = if roles_section.resp.ok {
        roles_section
            .resp
            .data
            .as_ref()
            .and_then(|d| d.get("roles"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let ac_raw = ctx.sanitize(&json!({
        "org_id": org_id,
        "role_count": roles.len(),
        "admin_count": admins.len(),
    }));
    let admin_cap = std::cmp::max(2, (active.len() as f64 * 0.25).ceil() as usize);
    records.push(record(
        "access_control_config",
        format!("zoho:org:{org_id}:roles"),
        format!("{org_name} roles & access control"),
        roles_section.status.clone(),
        roles_section.error.clone(),
        ac_raw.clone(),
        merge(
            &ac_raw,
            json!({
                "least_privilege_enforced": roles.len() >= 2 && admins.len() <= admin_cap,
                "access_control_policy_enforced": roles.len() >= 2,
            }),
        ),
    ));

    let audit_section = section(
        client.get_audit_log_export().await,
        "AuditLogs",
        &secret_values,
        &mut errors,
    )
    .await;
    let export_jobs = if audit_section.resp.ok {
        audit_section
            .resp
            .data
            .as_ref()
            .and_then(|d| d.get("audit_log_export"))
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0)
    } else {
        0
    };
    let log_raw = ctx.sanitize(&json!({
        "org_id": org_id,
        "audit_log_export_available": audit_section.resp.ok,
        "audit_log_export_jobs_count": export_jobs,
    }));
    records.push(record(
        "logging_config",
        format!("zoho:org:{org_id}:audit-logs"),
        format!("{org_name} audit logs"),
        audit_section.status.clone(),
        audit_section.error.clone(),
        log_raw.clone(),
        merge(
            &log_raw,
            json!({
                "central_logging_active": audit_section.resp.ok,
                "security_monitoring_active": audit_section.resp.ok,
            }),
        ),
    ));

    let backup_section = section(
        client.get_data_backup().await,
        "Backup",
        &secret_values,
        &mut errors,
    )
    .await;
    let backup_info = if backup_section.resp.ok {
        backup_section
            .resp
            .data
            .as_ref()
            .and_then(|d| d.get("data_backup").cloned().or_else(|| Some(d.clone())))
            .unwrap_or_else(|| json!({}))
    } else {
        json!({})
    };
    let backups_enabled = backup_section.resp.ok
        && (backup_info
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || backup_info.get("status").and_then(Value::as_str) == Some("completed")
            || backup_info.get("scheduled_time").is_some());
    let backup_raw = ctx.sanitize(&json!({
        "org_id": org_id,
        "data_backup_enabled": backups_enabled,
        "backup_schedule": backup_info.get("repeat_type").cloned().unwrap_or(Value::Null),
    }));
    records.push(record(
        "backup_config",
        format!("zoho:org:{org_id}:backup"),
        format!("{org_name} data backups"),
        backup_section.status.clone(),
        backup_section.error.clone(),
        backup_raw.clone(),
        merge(
            &backup_raw,
            json!({
                "automated_backups_enabled": backups_enabled,
            }),
        ),
    ));

    let posture_partial = !mfa_present
        || roles_section.status == CollectionStatus::Partial
        || audit_section.status == CollectionStatus::Partial
        || backup_section.status == CollectionStatus::Partial;
    records.push(record(
        "security_config",
        format!("zoho:org:{org_id}:posture"),
        format!("{org_name} security posture"),
        if posture_partial {
            CollectionStatus::Partial
        } else {
            CollectionStatus::Complete
        },
        None,
        ctx.sanitize(&json!({
            "org_id": org_id,
            "region": region,
            "admin_mfa_enforced": admin_mfa_ok,
            "audit_logging_active": audit_section.resp.ok,
            "backups_enabled": backups_enabled,
        })),
        json!({
            "mfa_enabled_for_admins": admin_mfa_ok,
            "security_logging_enabled": audit_section.resp.ok,
            "backups_enabled": backups_enabled,
        }),
    ));

    let status = if records
        .iter()
        .any(|r| r.collection_status == CollectionStatus::Partial)
    {
        CollectionStatus::Partial
    } else {
        CollectionStatus::Complete
    };
    Ok(EvidenceBatch {
        status,
        records,
        errors,
    })
}

pub struct ZohoPlugin;

impl PlatformPlugin for ZohoPlugin {
    fn manifest(&self) -> PluginManifest {
        get_manifest()
    }

    fn health_check<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, HealthCheckResult> {
        Box::pin(async move { Ok(health(context).await) })
    }

    fn collect<'a>(&'a self, context: &'a CollectContext) -> BoxFut<'a, EvidenceBatch> {
        Box::pin(async move { collect(context).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sampati_sdk::find_secret_leaks;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    const CS: &str = "zoho-client-secret-12345";
    const RT: &str = "zoho-refresh-token-67890";

    fn mock_server(expose_mfa: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if req.contains("/oauth/v2/token") {
                    json!({"access_token": "zoho-access-mock"}).to_string()
                } else if req.contains("/crm/v6/org") {
                    json!({"org": [{"zgid": "1001", "company_name": "Acme India"}]}).to_string()
                } else if req.contains("/crm/v6/users") {
                    let mfa = if expose_mfa {
                        json!({"mfa_enabled": true})
                    } else {
                        json!({})
                    };
                    let mut u1 = json!({"status": "active", "profile": {"name": "Administrator"}});
                    let mut u2 = json!({"status": "active", "profile": {"name": "Standard"}});
                    if let (Value::Object(a), Value::Object(b)) = (&mut u1, &mfa) {
                        a.extend(b.clone());
                    }
                    if let (Value::Object(a), Value::Object(b)) = (&mut u2, &mfa) {
                        a.extend(b.clone());
                    }
                    json!({"users": [u1, u2]}).to_string()
                } else if req.contains("/crm/v6/settings/roles") {
                    json!({"roles": [{"name": "CEO"}, {"name": "Ops"}]}).to_string()
                } else if req.contains("/crm/v6/settings/audit_log_export") {
                    json!({"audit_log_export": [{"id": "j1"}]}).to_string()
                } else if req.contains("/crm/v6/settings/data_backup") {
                    json!({"data_backup": {"enabled": true, "repeat_type": "weekly"}}).to_string()
                } else {
                    "{}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    fn ctx(base: &str) -> CollectContext {
        let mut config = BTreeMap::new();
        config.insert("region".to_string(), json!("in"));
        config.insert("client_id".to_string(), json!("z-cid"));
        config.insert("api_base_url".to_string(), json!(base));
        config.insert("accounts_base_url".to_string(), json!(base));
        let mut secrets = HashMap::new();
        secrets.insert("client_secret".to_string(), CS.to_string());
        secrets.insert("refresh_token".to_string(), RT.to_string());
        CollectContext {
            instance_id: "default".to_string(),
            org_id: "default".to_string(),
            entity_id: "default".to_string(),
            config,
            secrets,
        }
    }

    #[test]
    fn manifest_declares_read_only_scopes_and_no_secret_defaults() {
        let m = get_manifest();
        assert_eq!(m.id, "zoho.org");
        assert!(m.permissions.iter().all(|p| p.read_only));
        assert!(m
            .config_schema
            .iter()
            .filter(|f| f.secret)
            .all(|f| f.default.is_none()));
    }

    #[tokio::test]
    async fn collect_gathers_complete_evidence_with_zero_secret_leaks() {
        let base = mock_server(true);
        let batch = collect(&ctx(&base)).await.expect("collect");
        assert_eq!(batch.status, CollectionStatus::Complete);
        assert_eq!(batch.records.len(), 5);
        for rec in &batch.records {
            let hash = rec.content_hash.as_deref().unwrap_or("");
            assert_eq!(hash.len(), 64);
            assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
            let value = serde_json::to_value(rec).expect("serialise");
            assert!(find_secret_leaks(&value, &[CS, RT, "zoho-access-mock"]).is_empty());
        }
        let backup = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "backup_config")
            .expect("backup record");
        assert_eq!(
            backup.normalized.get("automated_backups_enabled"),
            Some(&json!(true))
        );
    }

    #[tokio::test]
    async fn collect_reports_partial_when_mfa_not_exposed() {
        let base = mock_server(false);
        let batch = collect(&ctx(&base)).await.expect("collect");
        assert_eq!(batch.status, CollectionStatus::Partial);
        let identity = batch
            .records
            .iter()
            .find(|r| r.evidence_type == "identity_config")
            .expect("identity record");
        assert_eq!(identity.collection_status, CollectionStatus::Partial);
    }
}
