use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

pub fn region_domains(region: &str) -> (&'static str, &'static str) {
    match region {
        "com" => ("https://www.zohoapis.com", "https://accounts.zoho.com"),
        "eu" => ("https://www.zohoapis.eu", "https://accounts.zoho.eu"),
        "au" => (
            "https://www.zohoapis.com.au",
            "https://accounts.zoho.com.au",
        ),
        "jp" => ("https://www.zohoapis.jp", "https://accounts.zoho.jp"),
        "ca" => ("https://www.zohoapis.ca", "https://accounts.zoho.ca"),
        _ => ("https://www.zohoapis.in", "https://accounts.zoho.in"),
    }
}

pub fn normalize_base_url(value: Option<&str>, fallback: &str) -> String {
    let raw = value.map(str::trim).filter(|v| !v.is_empty());
    match raw {
        Some(v) if v.starts_with("http://") || v.starts_with("https://") => {
            v.trim_end_matches('/').to_string()
        }
        _ => fallback.trim_end_matches('/').to_string(),
    }
}

fn http_error(status: u16, what: &str, body: &str) -> String {
    let snippet: String = body.chars().take(200).collect();
    format!("{what} failed with HTTP {status}: {snippet}")
}

#[derive(Debug, Clone)]
pub struct ApiResponse {
    pub ok: bool,
    pub status: u16,
    pub data: Option<Value>,
}

pub struct ZohoClient {
    api_base: String,
    accounts_base: String,
    client_id: String,
    client_secret: String,
    refresh_token: String,
    http: reqwest::Client,
    cached_token: Mutex<Option<String>>,
}

impl ZohoClient {
    pub fn new(
        region: &str,
        client_id: String,
        client_secret: String,
        refresh_token: String,
        api_base_url: Option<&str>,
        accounts_base_url: Option<&str>,
    ) -> Result<Self, String> {
        let (api_default, accounts_default) = region_domains(region);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(8000))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("Failed to build HTTP client: {e}"))?;
        Ok(Self {
            api_base: normalize_base_url(api_base_url, api_default),
            accounts_base: normalize_base_url(accounts_base_url, accounts_default),
            client_id,
            client_secret,
            refresh_token,
            http,
            cached_token: Mutex::new(None),
        })
    }

    async fn access_token(&self) -> Result<String, String> {
        if let Ok(guard) = self.cached_token.lock() {
            if let Some(token) = guard.as_ref() {
                return Ok(token.clone());
            }
        }
        let body = format!(
            "refresh_token={}&client_id={}&client_secret={}&grant_type=refresh_token",
            url_encode(&self.refresh_token),
            url_encode(&self.client_id),
            url_encode(&self.client_secret)
        );
        let res = self
            .http
            .post(format!("{}/oauth/v2/token", self.accounts_base))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("Zoho OAuth token refresh failed: {e}"))?;
        let status = res.status().as_u16();
        if !res.status().is_success() {
            let text = res.text().await.unwrap_or_default();
            return Err(http_error(status, "Zoho OAuth token refresh", &text));
        }
        let data: Value = res
            .json()
            .await
            .map_err(|e| format!("Zoho OAuth response was not valid JSON: {e}"))?;
        let token = data
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::to_string);
        match token {
            Some(token) => {
                if let Ok(mut guard) = self.cached_token.lock() {
                    *guard = Some(token.clone());
                }
                Ok(token)
            }
            None => match data.get("error").and_then(Value::as_str) {
                Some(err) => Err(format!("Zoho OAuth error: {err}")),
                None => Err("Zoho OAuth response missing access_token".to_string()),
            },
        }
    }

    async fn request_json(
        &self,
        path: &str,
        allow_statuses: &[u16],
    ) -> Result<ApiResponse, String> {
        let token = self.access_token().await?;
        let url = format!(
            "{}{}{}",
            self.api_base,
            if path.starts_with('/') { "" } else { "/" },
            path
        );
        let mut last_err = String::new();
        for attempt in 1..=3u32 {
            match self.request_once(&url, &token, allow_statuses).await {
                Ok(resp) => return Ok(resp),
                Err((status, err)) => {
                    last_err = err;
                    let retryable = status == 429 || status >= 500 || status == 0;
                    if attempt == 3 || !retryable {
                        break;
                    }
                    let delay = std::cmp::min(2000, 150 * 2u64.pow(attempt - 1));
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
        }
        Err(last_err)
    }

    async fn request_once(
        &self,
        url: &str,
        token: &str,
        allow_statuses: &[u16],
    ) -> Result<ApiResponse, (u16, String)> {
        let res = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .header("Authorization", format!("Zoho-oauthtoken {token}"))
            .send()
            .await
            .map_err(|e| (0u16, format!("Zoho API {url} failed: {e}")))?;
        let status = res.status().as_u16();
        if allow_statuses.contains(&status) {
            return Ok(ApiResponse {
                ok: false,
                status,
                data: None,
            });
        }
        if status == 204 {
            return Ok(ApiResponse {
                ok: true,
                status,
                data: Some(Value::Object(Default::default())),
            });
        }
        if !res.status().is_success() {
            let text = res.text().await.unwrap_or_default();
            return Err((
                status,
                http_error(status, &format!("Zoho API {url}"), &text),
            ));
        }
        let data: Value = res
            .json()
            .await
            .map_err(|e| (status, format!("Zoho API {url} returned invalid JSON: {e}")))?;
        Ok(ApiResponse {
            ok: true,
            status,
            data: Some(data),
        })
    }

    pub async fn get_org(&self) -> Result<ApiResponse, String> {
        self.request_json("/crm/v6/org", &[]).await
    }

    pub async fn list_users(&self) -> Result<ApiResponse, String> {
        self.request_json("/crm/v6/users?type=AllUsers", &[]).await
    }

    pub async fn list_roles(&self) -> Result<ApiResponse, String> {
        self.request_json("/crm/v6/settings/roles", &[403, 404])
            .await
    }

    pub async fn get_audit_log_export(&self) -> Result<ApiResponse, String> {
        self.request_json("/crm/v6/settings/audit_log_export", &[403, 404])
            .await
    }

    pub async fn get_data_backup(&self) -> Result<ApiResponse, String> {
        self.request_json("/crm/v6/settings/data_backup", &[403, 404])
            .await
    }
}

fn url_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_domains_default_to_india() {
        assert_eq!(region_domains("in").0, "https://www.zohoapis.in");
        assert_eq!(region_domains("unknown").1, "https://accounts.zoho.in");
        assert_eq!(region_domains("eu").0, "https://www.zohoapis.eu");
    }

    #[test]
    fn normalize_base_url_trims_and_falls_back() {
        assert_eq!(
            normalize_base_url(Some("https://example.com///"), "https://fallback"),
            "https://example.com"
        );
        assert_eq!(
            normalize_base_url(Some("not-a-url"), "https://fallback"),
            "https://fallback"
        );
        assert_eq!(
            normalize_base_url(None, "https://fallback/"),
            "https://fallback"
        );
    }
}
