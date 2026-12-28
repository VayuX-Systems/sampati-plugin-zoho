import { httpError, normalizeBaseUrl, retryAsync, safeFetch } from "./sdk.js";

const REGION_DOMAINS = {
  in: { api: "https://www.zohoapis.in", accounts: "https://accounts.zoho.in" },
  com: { api: "https://www.zohoapis.com", accounts: "https://accounts.zoho.com" },
  eu: { api: "https://www.zohoapis.eu", accounts: "https://accounts.zoho.eu" },
  au: { api: "https://www.zohoapis.com.au", accounts: "https://accounts.zoho.com.au" },
  jp: { api: "https://www.zohoapis.jp", accounts: "https://accounts.zoho.jp" },
  ca: { api: "https://www.zohoapis.ca", accounts: "https://accounts.zoho.ca" },
};

export function createZohoClient({
  region = "in",
  clientId,
  clientSecret,
  refreshToken,
  apiBaseUrl,
  accountsBaseUrl,
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
}) {
  const defaults = REGION_DOMAINS[region] ?? REGION_DOMAINS.in;
  const apiBase = normalizeBaseUrl(apiBaseUrl, defaults.api);
  const accountsBase = normalizeBaseUrl(accountsBaseUrl, defaults.accounts);
  let cachedToken = null;

  async function getAccessToken() {
    if (cachedToken) return cachedToken;
    const body = new URLSearchParams({
      refresh_token: refreshToken,
      client_id: clientId,
      client_secret: clientSecret,
      grant_type: "refresh_token",
    }).toString();

    const res = await safeFetch(
      `${accountsBase}/oauth/v2/token`,
      {
        method: "POST",
        timeoutMs,
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
      },
      fetchImpl,
    );
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw httpError(res.status, "Zoho OAuth token refresh", text);
    }
    const data = await res.json();
    if (!data?.access_token) {
      throw new Error(data?.error ? `Zoho OAuth error: ${data.error}` : "Zoho OAuth response missing access_token");
    }
    cachedToken = data.access_token;
    return cachedToken;
  }

  async function requestJson(path, { allowStatuses = [] } = {}) {
    const token = await getAccessToken();
    const url = `${apiBase}${path.startsWith("/") ? "" : "/"}${path}`;
    return retryAsync(async () => {
      const res = await safeFetch(
        url,
        {
          method: "GET",
          timeoutMs,
          headers: { Accept: "application/json", Authorization: `Zoho-oauthtoken ${token}` },
        },
        fetchImpl,
      );
      if (allowStatuses.includes(res.status)) {
        return { ok: false, status: res.status, data: null };
      }
      if (res.status === 204) {
        return { ok: true, status: 204, data: {} };
      }
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        throw httpError(res.status, `Zoho API ${url}`, text);
      }
      return { ok: true, status: res.status, data: await res.json() };
    });
  }

  return {
    getOrg: () => requestJson("/crm/v6/org"),
    listUsers: () => requestJson("/crm/v6/users?type=AllUsers"),
    listRoles: () => requestJson("/crm/v6/settings/roles", { allowStatuses: [403, 404] }),
    getAuditLogExport: () => requestJson("/crm/v6/settings/audit_log_export", { allowStatuses: [403, 404] }),
    getDataBackup: () => requestJson("/crm/v6/settings/data_backup", { allowStatuses: [403, 404] }),
  };
}
