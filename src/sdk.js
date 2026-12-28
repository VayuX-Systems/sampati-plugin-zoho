import { createHash } from "node:crypto";

export const SDK_VERSION = "0.1.0";
export const V1_SCHEMA_VERSION = "1.0.0";
export const PROTOCOL_VERSION = "1.0.0";

const SENSITIVE_KEY_WORDS = [
  "token",
  "secret",
  "password",
  "passwd",
  "api_key",
  "apikey",
  "auth_key",
  "authkey",
  "private_key",
  "access_key",
  "client_secret",
  "authorization",
  "cookie",
  "credential",
  "bearer",
];

const SECRET_PATTERNS = [
  /AKIA[0-9A-Z]{16}/g,
  /ASIA[0-9A-Z]{16}/g,
  /gh[pousr]_[A-Za-z0-9_]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /xox[baprs]-[A-Za-z0-9-]{10,}/g,
  /sk-[A-Za-z0-9_-]{20,}/g,
  /rzp_(?:test|live)_[A-Za-z0-9]{10,}/g,
  /AIza[0-9A-Za-z\-_]{30,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
  /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
];

function isSensitiveKey(key) {
  const lower = String(key).toLowerCase();
  return SENSITIVE_KEY_WORDS.some((word) => lower.includes(word));
}

export function redactString(value, knownSecrets = []) {
  let out = String(value);
  for (const secret of knownSecrets) {
    if (secret && String(secret).length >= 4) {
      out = out.split(String(secret)).join("[REDACTED]");
    }
  }
  for (const pattern of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, "[REDACTED]");
  }
  return out;
}

export function redactSecrets(payload, knownSecrets = []) {
  const secrets = Array.from(knownSecrets).filter(Boolean);
  const visit = (val) => {
    if (typeof val === "string") {
      return redactString(val, secrets);
    }
    if (Array.isArray(val)) {
      return val.map(visit);
    }
    if (val !== null && typeof val === "object") {
      const result = {};
      for (const [k, v] of Object.entries(val)) {
        result[k] = isSensitiveKey(k) && typeof v === "string" && v !== "" ? "[REDACTED]" : visit(v);
      }
      return result;
    }
    return val;
  };
  return visit(payload);
}

export function findSecretLeaks(payload, knownSecrets = []) {
  const secrets = Array.from(knownSecrets).filter(Boolean);
  const leaks = [];

  const walk = (val, path) => {
    if (typeof val === "string") {
      if (val === "[REDACTED]") return;
      for (const secret of secrets) {
        if (String(secret).length >= 4 && val.includes(String(secret))) {
          leaks.push(`${path}: contains known secret value`);
        }
      }
      for (const pattern of SECRET_PATTERNS) {
        pattern.lastIndex = 0;
        if (pattern.test(val)) {
          leaks.push(`${path}: matches secret pattern`);
        }
      }
      return;
    }
    if (Array.isArray(val)) {
      val.forEach((item, idx) => walk(item, `${path}[${idx}]`));
      return;
    }
    if (val !== null && typeof val === "object") {
      for (const [k, v] of Object.entries(val)) {
        const nextPath = path ? `${path}.${k}` : k;
        if (isSensitiveKey(k) && typeof v === "string" && v !== "" && v !== "[REDACTED]") {
          leaks.push(`${nextPath}: unredacted sensitive key`);
          continue;
        }
        walk(v, nextPath);
      }
    }
  };

  walk(payload, "");
  return leaks;
}

function canonicalize(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value !== null && typeof value === "object") {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      sorted[key] = canonicalize(value[key]);
    }
    return sorted;
  }
  return value;
}

export function computeEvidenceHash(input) {
  const canonical = canonicalize({
    collection_status: input.collection_status,
    evidence_type: input.evidence_type,
    normalized: input.normalized,
    raw: input.raw,
    resource_id: input.resource_id,
    source_plugin_id: input.source_plugin_id,
  });
  return createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

export function truncate(str, maxLen) {
  const s = String(str ?? "");
  return s.length > maxLen ? s.slice(0, maxLen) : s;
}

export function buildEvidenceRecord(input) {
  const record = {
    schema_version: input.schema_version ?? V1_SCHEMA_VERSION,
    evidence_type: truncate(input.evidence_type, 128),
    resource_id: truncate(input.resource_id, 256),
    resource_name: truncate(input.resource_name, 256),
    source_plugin_id: truncate(input.source_plugin_id, 128),
    collection_status: input.collection_status ?? "complete",
    collected_at: input.collected_at ?? new Date().toISOString(),
    raw: input.raw ?? {},
    normalized: input.normalized ?? {},
    collection_error: input.collection_error ? truncate(input.collection_error, 1000) : null,
    content_hash: null,
  };
  record.content_hash = computeEvidenceHash(record);
  return record;
}

export function createCollectContext(raw) {
  const secrets = raw?.secrets ?? {};
  const secretValues = Object.values(secrets).filter((v) => typeof v === "string" && v.length > 0);
  return {
    instance_id: String(raw?.instance_id ?? "default"),
    org_id: String(raw?.org_id ?? "default"),
    entity_id: String(raw?.entity_id ?? "default"),
    config: raw?.config ?? {},
    secrets,
    sanitize(payload) {
      return redactSecrets(payload, secretValues);
    },
  };
}

export function sanitizeErrorMessage(err, knownSecrets = []) {
  const msg = err instanceof Error ? err.message : String(err);
  return truncate(redactString(msg, knownSecrets), 1000);
}

export async function retryAsync(fn, opts = {}) {
  const maxAttempts = Math.max(1, opts.maxAttempts ?? 3);
  const baseDelayMs = opts.baseDelayMs ?? 150;
  const maxDelayMs = opts.maxDelayMs ?? 2000;
  const shouldRetry = opts.shouldRetry ?? ((err) => {
    const status = err?.status;
    return status === 429 || (typeof status === "number" && status >= 500) || err?.name === "AbortError";
  });
  const sleep = opts.sleepFn ?? ((ms) => new Promise((r) => setTimeout(r, ms)));

  let lastError;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      if (attempt === maxAttempts || !shouldRetry(err)) {
        break;
      }
      const exp = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      await sleep(exp);
    }
  }
  throw lastError;
}

export async function safeFetch(url, options = {}, fetchImpl = globalThis.fetch) {
  const timeoutMs = options.timeoutMs ?? 8000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const { timeoutMs: _unused, ...fetchOpts } = options;
    return await fetchImpl(url, {
      ...fetchOpts,
      redirect: fetchOpts.redirect ?? "error",
      signal: fetchOpts.signal ?? controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function paginateCursor(fetchPage, opts = {}) {
  const maxPages = Math.max(1, opts.maxPages ?? 20);
  const items = [];
  const seen = new Set();
  let cursor = null;

  for (let i = 0; i < maxPages; i += 1) {
    const [pageItems, nextCursor] = await fetchPage(cursor);
    if (Array.isArray(pageItems)) {
      items.push(...pageItems);
    }
    if (!nextCursor) {
      return items;
    }
    if (seen.has(nextCursor)) {
      throw new Error(`Pagination loop detected on cursor '${nextCursor}'`);
    }
    seen.add(nextCursor);
    cursor = nextCursor;
  }

  throw new Error(`Pagination exceeded maxPages=${maxPages}`);
}

export function normalizeBaseUrl(rawUrl, fallback) {
  const candidate = String(rawUrl || fallback || "").trim().replace(/\/+$/, "");
  const parsed = new URL(candidate);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported URL protocol '${parsed.protocol}'`);
  }
  return candidate;
}

export function httpError(status, label, bodyText = "") {
  const err = new Error(`${label} failed with HTTP ${status}${bodyText ? `: ${bodyText.slice(0, 200)}` : ""}`);
  err.status = status;
  return err;
}

function readAllStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on("data", (chunk) => chunks.push(chunk));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

export async function handleProtocolRequest(plugin, req) {
  if (!req || req.protocol_version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported protocol_version '${req?.protocol_version}'`);
  }
  if (req.method === "manifest") {
    return { ok: true, result: plugin.manifest() };
  }
  if (req.method === "health_check") {
    if (!req.context) throw new Error("Missing context for health_check");
    const result = await plugin.healthCheck(createCollectContext(req.context));
    return { ok: true, result };
  }
  if (req.method === "collect") {
    if (!req.context) throw new Error("Missing context for collect");
    const result = await plugin.collect(createCollectContext(req.context));
    return { ok: true, result };
  }
  throw new Error(`Unsupported method '${req.method}' for platform plugin`);
}

export async function servePlatformPlugin(plugin) {
  let knownSecrets = [];
  try {
    const input = (await readAllStdin()).trim();
    const req = JSON.parse(input);
    if (req?.context?.secrets) {
      knownSecrets = Object.values(req.context.secrets).filter((v) => typeof v === "string");
    }
    const response = await handleProtocolRequest(plugin, req);
    process.stdout.write(JSON.stringify(response) + "\n");
  } catch (err) {
    const msg = sanitizeErrorMessage(err, knownSecrets);
    process.stdout.write(JSON.stringify({ ok: false, error: msg }) + "\n");
  }
}
