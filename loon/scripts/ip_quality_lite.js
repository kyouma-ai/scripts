/**
 * IP 纯净度与 AI 解锁检测（Loon Generic Script · 面向海外 AI / 流媒体场景）
 * 净室独立实现：所有代码与接口调用均基于公开免 Key 服务与标准 HTTP 探测。
 *
 * 情报数据源（均为公开免 Key 接口）：
 * 1. my.ippure.com/v1/info      （走被测节点）出口 IP、IPPure 风险分、家宽/机房、原生/广播
 * 2. ip.net.coffee/api/iprisk   （默认分流，失败回退节点）/24 网段信任分、滥用度与风险因子
 * 3. proxycheck.io/v2           （默认分流，失败回退节点）VPN/代理专项风险分与类型
 * 4. ip-api.com + Loon $utils   （默认分流 + 本地离线）中文地名、移动蜂窝标记与离线兜底
 *
 * AI 真实解锁实测（强制走被测节点，与风险库解耦并行，动态并发池峰值 <= 3）：
 * - Claude  : api.anthropic.com/v1/messages + claude.ai/cdn-cgi/trace（按需回退 claude.ai/）
 * - ChatGPT : api.openai.com/compliance/cookie_requirements + ios.chat.openai.com/ + chat.openai.com/cdn-cgi/trace
 * - Gemini  : gemini.google.com/app?hl=en
 * - Grok    : grok.com/（200 且带 x-country-code 直接完成；挑战/失败/缺地区按需补查 api.x.ai 或 trace）
 */

const UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";

const DESKTOP_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

const NODE_POOL_LIMIT = 3;
const TLS_RETRY_DELAY_MS = 150;

const DIAG_BODY_MARKERS = [
  [/unsupported_country/i, "unsupported_country"],
  [/app-unavailable-in-region/i, "app-unavailable-in-region"],
  [/google\.com\/sorry/i, "google.com/sorry"],
  [/just a moment/i, "just a moment"],
  [/attention required/i, "attention required"],
  [/\bVPN\b/, "VPN"],
];

const COLORS = {
  green: "#22C55E",
  amber: "#F59E0B",
  red: "#EF4444",
  muted: "#9CA3AF",
};

const CLAUDE_UNSUPPORTED_REGIONS = new Set(["CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"]);
const CHATGPT_UNSUPPORTED_REGIONS = new Set(["CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"]);
const GEMINI_UNSUPPORTED_REGIONS = new Set(["CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"]);
const GROK_UNSUPPORTED_REGIONS = new Set(["CN", "RU", "BY", "IR", "KP", "SY", "CU"]);

const ISO3_TO_ISO2 = {
  USA: "US", GBR: "GB", JPN: "JP", CHN: "CN", HKG: "HK", MAC: "MO", TWN: "TW", SGP: "SG",
  KOR: "KR", PRK: "KP", DEU: "DE", FRA: "FR", NLD: "NL", CAN: "CA", AUS: "AU", NZL: "NZ",
  IND: "IN", RUS: "RU", BLR: "BY", UKR: "UA", ITA: "IT", ESP: "ES", CHE: "CH", AUT: "AT",
  SWE: "SE", NOR: "NO", FIN: "FI", DNK: "DK", IRL: "IE", BEL: "BE", POL: "PL", PRT: "PT",
  CZE: "CZ", TUR: "TR", ISR: "IL", ARE: "AE", SAU: "SA", IRN: "IR", SYR: "SY", CUB: "CU",
  THA: "TH", VNM: "VN", MYS: "MY", IDN: "ID", PHL: "PH", BRA: "BR", MEX: "MX", ARG: "AR",
  CHL: "CL", COL: "CO", ZAF: "ZA",
};

let finished = false;
function finish(result) {
  if (finished) return;
  finished = true;
  $done(result);
}

function toBool(val, fallback = false) {
  if (typeof val === "boolean") return val;
  if (typeof val === "number") return val === 1;
  if (typeof val === "string") {
    const s = val.trim().toLowerCase();
    if (s === "true" || s === "1" || s === "yes" || s === "on") return true;
    if (s === "false" || s === "0" || s === "no" || s === "off" || s === "") return false;
  }
  return fallback;
}

function toNumber(val, fallback) {
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val === "string" && val.trim() !== "") {
    const n = Number(val.trim());
    if (Number.isFinite(n)) return n;
  }
  return fallback;
}

function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch (_) {
    return s;
  }
}

function parseQueryString(str) {
  const out = {};
  for (const pair of str.split("&")) {
    if (!pair) continue;
    const idx = pair.indexOf("=");
    if (idx === -1) {
      out[safeDecode(pair.trim())] = "true";
    } else {
      const k = safeDecode(pair.slice(0, idx).trim());
      const v = safeDecode(pair.slice(idx + 1).trim());
      out[k] = v;
    }
  }
  return out;
}

function parseArgs() {
  const defaults = { timeout: 15, check_ai: true, mask_ip: false, notify: false };
  if (typeof $argument === "undefined" || $argument === null) return defaults;
  let obj = null;
  if (typeof $argument === "object") {
    obj = $argument;
  } else if (typeof $argument === "string" && $argument.trim()) {
    const raw = $argument.trim();
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") obj = parsed;
    } catch (_) {
      if (raw.includes("=")) obj = parseQueryString(raw);
    }
  }
  if (!obj) return defaults;
  const rawTimeout = toNumber(obj.timeout, defaults.timeout);
  const clampedTimeout = Math.min(120, Math.max(4, rawTimeout));
  return {
    timeout: clampedTimeout,
    check_ai: toBool(obj.check_ai, defaults.check_ai),
    mask_ip: toBool(obj.mask_ip, defaults.mask_ip),
    notify: toBool(obj.notify, defaults.notify),
  };
}

function createBudget(timeoutSec) {
  const startTime = Date.now();
  const totalMs = Math.max(4000, Math.round(timeoutSec * 1000));
  const safetyMarginMs = Math.min(1500, Math.max(800, Math.floor(totalMs * 0.12)));
  const budgetMs = totalMs - safetyMarginMs;
  const deadline = startTime + budgetMs;

  return {
    startTime,
    totalMs,
    budgetMs,
    deadline,
    elapsedMs() {
      return Math.max(0, Date.now() - startTime);
    },
    remainingMs() {
      return Math.max(0, deadline - Date.now());
    },
    allocate(desiredMs, minMs = 600) {
      const rem = Math.max(0, deadline - Date.now());
      if (rem < minMs) return 0;
      return Math.min(desiredMs, rem);
    },
  };
}

// 动态并发池：任一在途请求完成立即补位下一条，严格限制峰值并发 <= maxConcurrency
function createConcurrencyPool(maxConcurrency = NODE_POOL_LIMIT) {
  const limit = Math.max(1, maxConcurrency);
  let active = 0;
  let peak = 0;
  const queue = [];

  const pump = () => {
    while (active < limit && queue.length > 0) {
      const job = queue.shift();
      active += 1;
      if (active > peak) peak = active;
      Promise.resolve()
        .then(() => job.fn())
        .then(
          (val) => {
            active -= 1;
            pump();
            job.resolve(val);
          },
          (err) => {
            active -= 1;
            pump();
            job.reject(err);
          }
        );
    }
  };

  return {
    run(fn) {
      return new Promise((resolve, reject) => {
        queue.push({ fn, resolve, reject });
        pump();
      });
    },
    getActive() {
      return active;
    },
    getPeak() {
      return peak;
    },
  };
}

function truncateLabel(str, maxLen = 36) {
  if (!str || str.length <= maxLen) return str;
  return str.slice(0, maxLen - 1) + "…";
}

function getTargetContext() {
  const fallback = { requestTarget: "", displayLabel: "当前路由" };
  if (typeof $environment === "undefined" || !$environment || !$environment.params) return fallback;
  const params = $environment.params;

  if (typeof params === "string") {
    const s = params.trim();
    return s ? { requestTarget: s, displayLabel: truncateLabel(s) } : fallback;
  }

  if (typeof params === "object") {
    const node = typeof params.node === "string" ? params.node.trim() : "";
    const policyGroup = typeof params.policyGroup === "string" ? params.policyGroup.trim() : "";
    const nodeInfoName =
      params.nodeInfo && typeof params.nodeInfo === "object" && typeof params.nodeInfo.name === "string"
        ? params.nodeInfo.name.trim()
        : "";
    const nodeInfoStr = typeof params.nodeInfo === "string" ? params.nodeInfo.trim() : "";
    const chainName =
      params.proxyChainInfo && typeof params.proxyChainInfo === "object" && typeof params.proxyChainInfo.name === "string"
        ? params.proxyChainInfo.name.trim()
        : typeof params.proxyChainInfo === "string"
        ? params.proxyChainInfo.trim()
        : "";

    const requestTarget = node || nodeInfoName || policyGroup || chainName || nodeInfoStr;
    let displayLabel =
      node ||
      nodeInfoName ||
      (policyGroup ? `策略组:${policyGroup}` : "") ||
      (chainName ? `链式:${chainName}` : "");
    if (!displayLabel && nodeInfoStr) {
      displayLabel = nodeInfoStr.split("=")[0].trim() || nodeInfoStr;
    }
    return {
      requestTarget,
      displayLabel: truncateLabel(displayLabel || "当前路由"),
    };
  }

  return fallback;
}

function formatClientError(err) {
  if (err == null) return "";
  if (typeof err === "string") return err;
  if (err instanceof Error) return err.message || String(err);
  if (typeof err === "object") {
    if (typeof err.message === "string" && err.message) return err.message;
    try {
      return JSON.stringify(err);
    } catch (_) {
      return String(err);
    }
  }
  return String(err);
}

function shortenError(err) {
  const msg = formatClientError(err) || "错误";
  const httpMatch = msg.match(/HTTP\s*(\d{3})/i);
  if (httpMatch) return httpMatch[1];
  if (/timeout|timed?\s*out|budget|超时|-1001/i.test(msg)) return "超时";
  if (/network|connect|dns|ssl|tls/i.test(msg)) return "网络错";
  return msg.slice(0, 10);
}

function isTimeoutError(err) {
  const msg = formatClientError(err);
  return /timeout|timed?\s*out|budget|超时|-1001/i.test(msg);
}

function getHeader(headers, name) {
  if (!headers || typeof headers !== "object") return "";
  const target = String(name).toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      const val = headers[key];
      return Array.isArray(val) ? String(val[0] || "") : String(val == null ? "" : val);
    }
  }
  return "";
}

function parseCloudflareTraceLoc(text) {
  if (!text) return "";
  const m = String(text).match(/(?:^|\r?\n)loc=([A-Za-z]{2})\b/);
  return m ? m[1].toUpperCase() : "";
}

function normalizeCountryCode(code) {
  if (!code || typeof code !== "string") return "";
  const clean = code.trim().toUpperCase();
  if (/^[A-Z]{2}$/.test(clean) && clean !== "XX" && clean !== "ZZ") return clean;
  return "";
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function httpRequest({
  method = "get",
  url,
  node = "",
  headers = {},
  body,
  timeoutMs = 4500,
  autoRedirect = true,
  insecure,
  alpn,
  budget = null,
  pool = null,
}) {
  const queuedAt = Date.now();

  const execute = (inFlight) => {
    const startMs = budget ? budget.elapsedMs() : 0;
    const t0 = Date.now();
    const queueMs = Math.max(0, t0 - queuedAt);

    if (finished) {
      const err = new Error("timeout: script finished");
      err.meta = { startMs, costMs: 0, queueMs, inFlight };
      return Promise.reject(err);
    }

    const effectiveTimeout = budget ? budget.allocate(timeoutMs) : timeoutMs;
    if (effectiveTimeout <= 0) {
      const err = new Error("timeout: budget exhausted");
      err.meta = { startMs, costMs: 0, queueMs, inFlight };
      return Promise.reject(err);
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      const doneResolve = (val) => {
        if (settled) return;
        settled = true;
        val.meta = { startMs, costMs: Math.max(0, Date.now() - t0), queueMs, inFlight };
        resolve(val);
      };
      const doneReject = (err) => {
        if (settled) return;
        settled = true;
        const e = err instanceof Error ? err : new Error(String(err));
        e.meta = { startMs, costMs: Math.max(0, Date.now() - t0), queueMs, inFlight };
        reject(e);
      };

      const req = {
        url,
        timeout: effectiveTimeout,
        "auto-redirect": autoRedirect,
        headers: Object.assign(
          {
            "User-Agent": UA,
            Accept: "application/json,text/plain,*/*",
          },
          headers
        ),
      };
      if (node) req.node = node;
      if (typeof body !== "undefined") req.body = body;
      if (typeof insecure === "boolean") req.insecure = insecure;
      if (alpn) req.alpn = alpn;

      // 客户端兜底超时，防止底层回调异常挂起
      setTimeout(() => {
        doneReject(new Error("timeout"));
      }, effectiveTimeout + 250);

      const fn = $httpClient[method] || $httpClient.get;
      try {
        fn.call($httpClient, req, (error, response, data) => {
          if (error) {
            doneReject(new Error(formatClientError(error) || "request error"));
            return;
          }
          const status = Number((response && (response.status || response.statusCode)) || 0);
          const respHeaders = (response && response.headers) || {};
          doneResolve({
            status,
            headers: respHeaders,
            data: typeof data === "string" ? data : "",
          });
        });
      } catch (e) {
        doneReject(e instanceof Error ? e : new Error(String(e)));
      }
    });
  };

  if (pool) {
    return pool.run(() => execute(pool.getActive()));
  }
  return execute(1);
}

async function httpGet(url, node, timeoutMs = 4500, budget = null, pool = null) {
  const res = await httpRequest({
    method: "get",
    url,
    node,
    timeoutMs,
    autoRedirect: true,
    budget,
    pool,
  });
  if (res.status && res.status >= 400) {
    throw new Error(`HTTP ${res.status}`);
  }
  return res.data;
}

// 情报查询默认走当前分流路由（降低脏节点被限流/拦截概率，不占 targetNode 并发池）；
// 失败时再回退走被测节点，并纳入 targetNode 并发池避免突破并发上限
async function queryWithFallback(ctx, url, timeoutMs, fallbackTimeoutMs) {
  try {
    const raw = await httpGet(url, "", timeoutMs, ctx.budget, null);
    return { raw, fallback: false, primaryErr: "" };
  } catch (firstErr) {
    const primaryErr = formatClientError(firstErr);
    if (!ctx.node) {
      firstErr.fallback = false;
      throw firstErr;
    }
    const retryBudget = ctx.budget.allocate(fallbackTimeoutMs, 800);
    if (retryBudget <= 0) {
      firstErr.fallback = false;
      throw firstErr;
    }
    try {
      const raw = await httpGet(url, ctx.node, retryBudget, ctx.budget, ctx.pool);
      return { raw, fallback: true, primaryErr };
    } catch (secondErr) {
      secondErr.fallback = true;
      secondErr.primaryErr = primaryErr;
      throw secondErr;
    }
  }
}

function isValidIp(ip) {
  if (!ip || ip.length > 45) return false;
  return /^[0-9a-fA-F:.]+$/.test(ip) && (ip.includes(".") || ip.includes(":"));
}

function maskIp(ip) {
  if (!ip) return "-";
  if (ip.includes(".")) {
    const parts = ip.split(".");
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
  } else if (ip.includes(":")) {
    const head = ip.split(":").filter(Boolean).slice(0, 2);
    if (head.length) return `${head.join(":")}:*:*`;
  }
  return ip;
}

function escapeHtml(str) {
  return String(str == null ? "" : str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function riskScoreMeta(score) {
  if (score >= 70) return { label: "极高", color: COLORS.red };
  if (score >= 50) return { label: "高", color: COLORS.red };
  if (score >= 25) return { label: "中", color: COLORS.amber };
  return { label: "低", color: COLORS.green };
}

function trustScoreMeta(score) {
  if (score >= 80) return { label: "高", color: COLORS.green };
  if (score >= 60) return { label: "中", color: COLORS.amber };
  return { label: "低", color: COLORS.red };
}

// 1. 主入口（必须走被测节点）：IPPure 一步拿 IP + 纯净度分 + 家宽/机房 + 原生/广播
async function fetchIpPure(ctx) {
  try {
    const raw = await httpGet("https://my.ippure.com/v1/info", ctx.node, 4000, ctx.budget, ctx.pool);
    const json = JSON.parse(raw);
    if (json && isValidIp(String(json.ip || "").trim())) {
      return { data: json, error: null };
    }
    return { data: null, error: "无IP" };
  } catch (e) {
    console.log("IPPure error: " + e.message);
    return { data: null, error: shortenError(e) };
  }
}

// IPPure 失败时兜底拿出口 IP（优先 IPv4）
async function fetchFallbackIp(ctx) {
  const endpoints = [
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://ipinfo.io/ip",
  ];
  let lastErr = null;
  for (const url of endpoints) {
    if (ctx.budget.remainingMs() < 900) break;
    try {
      const text = (await httpGet(url, ctx.node, 2500, ctx.budget, ctx.pool)).trim();
      if (isValidIp(text)) return text;
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error("无法获取出口 IP");
}

async function fetchIntelJson({ name, url, ctx, timeoutMs, fallbackTimeoutMs, timingEntry, parse }) {
  const t0 = Date.now();
  timingEntry.startMs = ctx.budget.elapsedMs();
  try {
    const { raw, fallback, primaryErr } = await queryWithFallback(ctx, url, timeoutMs, fallbackTimeoutMs);
    const parsed = parse(JSON.parse(raw));
    const ok = parsed.data !== null;
    Object.assign(timingEntry, {
      costMs: Math.max(0, Date.now() - t0),
      ok,
      fallback,
      err: ok ? "" : String(parsed.err || "无数据"),
      primaryErr: fallback ? primaryErr : "",
      done: true,
    });
    return ok ? { data: parsed.data, error: null } : { data: null, error: parsed.err || "无数据" };
  } catch (e) {
    console.log(`${name} error: ${e.message}`);
    Object.assign(timingEntry, {
      costMs: Math.max(0, Date.now() - t0),
      ok: false,
      fallback: Boolean(e.fallback),
      err: formatClientError(e),
      primaryErr: e.primaryErr || "",
      done: true,
    });
    return { data: null, error: shortenError(e) };
  }
}

// 2. Net.Coffee（/24 网段信任分、滥用度与风险因子）
function fetchNetCoffee(ip, ctx, timingEntry) {
  return fetchIntelJson({
    name: "NetCoffee",
    url: `https://ip.net.coffee/api/iprisk/${encodeURIComponent(ip)}`,
    ctx,
    timeoutMs: 2800,
    fallbackTimeoutMs: 2500,
    timingEntry,
    parse: (json) =>
      json && typeof json === "object" && !json.error
        ? { data: json }
        : { data: null, err: (json && json.error) || "无数据" },
  });
}

// 3. ProxyCheck（VPN/Proxy/Tor 专项评分）
function fetchProxyCheck(ip, ctx, timingEntry) {
  return fetchIntelJson({
    name: "ProxyCheck",
    url: `https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1`,
    ctx,
    timeoutMs: 2800,
    fallbackTimeoutMs: 2500,
    timingEntry,
    parse: (json) => {
      const item = json && json[ip];
      if (!item || typeof item !== "object") {
        return { data: null, err: (json && json.status) || "无数据" };
      }
      const risk = Number(item.risk);
      const typeLower = String(item.type || "").toLowerCase();
      return {
        data: {
          risk: Number.isFinite(risk) ? risk : null,
          proxy: item.proxy === "yes" ? true : item.proxy === "no" ? false : null,
          type: item.type || "",
          countryCode: normalizeCountryCode(item.isocode),
          isVpn: typeLower === "vpn" ? true : item.proxy === "no" ? false : null,
          isTor: typeLower === "tor" ? true : item.proxy === "no" ? false : null,
          isHosting: typeLower === "hosting" ? true : typeLower === "residential" ? false : null,
          isResidential: typeLower === "residential" ? true : null,
        },
      };
    },
  });
}

// 4. ip-api.com（中文地名 + 移动蜂窝/代理/机房交叉参考）
function fetchIpApi(ip, ctx, timingEntry) {
  return fetchIntelJson({
    name: "ip-api",
    url: `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting&lang=zh-CN`,
    ctx,
    timeoutMs: 2500,
    fallbackTimeoutMs: 2200,
    timingEntry,
    parse: (json) =>
      json && json.status === "success"
        ? { data: json }
        : { data: null, err: (json && json.message) || "非 success" },
  });
}

// ============================================================================
// AI 服务真实解锁并发探测（强制走被测节点，通过动态并发池控制峰值 <= 3）
// ============================================================================

function aiResult(name, status, region = "", detail = "") {
  return { name, status, region, detail };
}

function failAiResult(name, probes, region = "") {
  const list = probes.filter(Boolean);
  const timedOut = list.some((p) => p.timeout);
  const detail = list.map((p) => p.error).find(Boolean) || "失败";
  return aiResult(name, timedOut ? "timeout" : "error", region, detail);
}

function isTlsCertError(err) {
  return /certificate verify failed|LNGCDAsyncSocketTLSError|0A000086|SSL routines|unable to get local issuer|self[- ]signed|hostname mismatch/i.test(
    formatClientError(err)
  );
}

function isCfChallenge(probe) {
  if (!probe.ok) return false;
  if (getHeader(probe.headers, "cf-mitigated").toLowerCase().includes("challenge")) return true;
  if (probe.status !== 403 && probe.status !== 503) return false;
  return /just a moment|attention required|challenge-platform/i.test(probe.data);
}

function extractProbeReasonText(probe, tag) {
  if (!probe.ok) {
    if (probe.retriedH2 && probe.tlsError && probe.tlsError !== probe.rawError) {
      return `tls=${probe.tlsError} | h2Retry=${probe.rawError}`;
    }
    return probe.rawError || probe.error;
  }

  const parts = [];
  if (probe.retriedH2 && probe.tlsError) parts.push(`tlsH2Retry=${probe.tlsError}`);

  const cfMit = getHeader(probe.headers, "cf-mitigated");
  if (cfMit) parts.push(`cf-mitigated=${cfMit}`);

  const loc = getHeader(probe.headers, "location");
  if (loc) parts.push(`location=${loc}`);

  const xcc = getHeader(probe.headers, "x-country-code");
  if (xcc) parts.push(`x-country-code=${xcc}`);

  if (tag === "trace") {
    const traceLoc = parseCloudflareTraceLoc(probe.data);
    const hostMatch = probe.data.match(/(?:^|\r?\n)h=([^\r\n]+)/i);
    if (traceLoc) parts.push(`loc=${traceLoc}`);
    if (hostMatch) parts.push(`h=${hostMatch[1].trim()}`);
    if (!traceLoc && probe.data.trim()) parts.push(`body=${probe.data.replace(/\s+/g, " ").trim()}`);
    return parts.join("; ");
  }

  const trimmed = probe.data.trim();
  if (!trimmed) return parts.join("; ");

  const ct = getHeader(probe.headers, "content-type").toLowerCase();
  const looksJson = ct.includes("json") || (trimmed.startsWith("{") && trimmed.endsWith("}"));
  if (looksJson) {
    const normalized = trimmed.replace(/\s+/g, " ");
    if (
      probe.status >= 400 ||
      /unsupported|forbidden|denied|error|invalid|unauthenticated|vpn|blocked/i.test(normalized) ||
      normalized.length <= 500
    ) {
      parts.push(`body=${normalized}`);
    }
    return parts.join("; ");
  }

  const matchedMarkers = DIAG_BODY_MARKERS.filter(([re]) => re.test(trimmed)).map(([, label]) => label);
  if (probe.status < 400 && !cfMit && matchedMarkers.length === 0) {
    return parts.join("; ");
  }

  const titleMatch = trimmed.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (titleMatch && titleMatch[1].trim()) {
    parts.push(`title=${titleMatch[1].replace(/\s+/g, " ").trim()}`);
  }
  if (matchedMarkers.length > 0) {
    parts.push(`matched=${matchedMarkers.join(",")}`);
  } else if (!titleMatch) {
    const plain = trimmed.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
    if (plain) parts.push(`text=${plain.slice(0, 1000)}`);
  }

  return parts.join("; ");
}

function logProbeDiag(service, tag, probe) {
  const { meta } = probe;
  const entry = {
    service,
    tag,
    startMs: meta.startMs,
    costMs: meta.costMs,
    queueMs: meta.queueMs,
    inFlight: meta.inFlight,
    ok: probe.ok,
    status: probe.status,
    retriedH2: probe.retriedH2,
    server: getHeader(probe.headers, "server"),
    cfRay: getHeader(probe.headers, "cf-ray"),
    error: probe.ok ? "" : probe.rawError || probe.error,
    reasonText: extractProbeReasonText(probe, tag),
  };
  if (probe.tlsError) entry.tlsError = probe.tlsError;
  console.log("[ProbeDiag] " + JSON.stringify(entry));
}

async function sendProbeOnce(reqOpts) {
  try {
    const res = await httpRequest(reqOpts);
    return {
      ok: true,
      status: res.status,
      headers: res.headers,
      data: res.data,
      timeout: false,
      error: "",
      rawError: "",
      retriedH2: false,
      tlsError: "",
      meta: res.meta,
    };
  } catch (e) {
    return {
      ok: false,
      status: 0,
      headers: {},
      data: "",
      timeout: isTimeoutError(e),
      error: shortenError(e),
      rawError: formatClientError(e),
      retriedH2: false,
      tlsError: "",
      meta: e.meta || { startMs: 0, costMs: 0, queueMs: 0, inFlight: 0 },
    };
  }
}

// 统一 AI 子请求探测入口：所有 AI 服务共用 TLS 报错（0A000086 等）停顿后切换 HTTP/2 建连重试，
// 且仅在失败或触发重试时输出 [ProbeDiag]，保持常规成功路径日志精简
async function probeRequest(ctx, service, tag, { url, headers = {}, timeoutMs = 3500, method = "get" }) {
  const reqOpts = {
    method,
    url,
    node: ctx.node,
    headers,
    timeoutMs,
    autoRedirect: false,
    budget: ctx.budget,
    pool: ctx.pool,
  };

  const first = await sendProbeOnce(reqOpts);
  let result = first;

  if (!first.ok && isTlsCertError(first.rawError)) {
    if (ctx.budget.remainingMs() >= 900 + TLS_RETRY_DELAY_MS) {
      // Loon $httpClient 默认 insecure=true；偶发 0A000086 时短暂停顿后换 alpn:"h2" 发起全新 HTTP/2 建连重试
      await delay(TLS_RETRY_DELAY_MS);
      const retry = await sendProbeOnce({
        ...reqOpts,
        alpn: "h2",
        insecure: true,
        timeoutMs: Math.min(timeoutMs, 3000),
      });
      result = {
        ...retry,
        retriedH2: true,
        tlsError: first.rawError,
        meta: {
          startMs: first.meta.startMs,
          costMs: Math.max(
            first.meta.costMs + retry.meta.costMs,
            retry.meta.startMs - first.meta.startMs + retry.meta.costMs
          ),
          queueMs: first.meta.queueMs + retry.meta.queueMs,
          inFlight: Math.max(first.meta.inFlight, retry.meta.inFlight),
        },
      };
    } else {
      result = { ...first, tlsError: first.rawError };
    }
  }

  if (!result.ok || result.retriedH2) {
    logProbeDiag(service, tag, result);
  }
  return result;
}

async function probeClaude(ctx) {
  // 优先并发两条轻量请求（API + CF Trace）；仅在无法直接判定时再按需回退重的 GET https://claude.ai/
  const [api, trace] = await Promise.all([
    probeRequest(ctx, "Claude", "api", {
      url: "https://api.anthropic.com/v1/messages",
      headers: { "User-Agent": DESKTOP_UA },
      timeoutMs: 3500,
    }),
    probeRequest(ctx, "Claude", "trace", {
      url: "https://claude.ai/cdn-cgi/trace",
      headers: { "User-Agent": DESKTOP_UA },
      timeoutMs: 2500,
    }),
  ]);

  const region = trace.ok ? parseCloudflareTraceLoc(trace.data) : "";
  const apiAllowed = api.status === 400 || api.status === 401 || api.status === 405;

  if (region === "CN") return aiResult("Claude", "cn", "CN");
  if (region && CLAUDE_UNSUPPORTED_REGIONS.has(region)) return aiResult("Claude", "blocked", region);
  if (api.status === 403) return aiResult("Claude", "blocked", region);
  if (apiAllowed && region) return aiResult("Claude", "ok", region);

  // 按需回退：API 异常/非预期状态，或缺少 trace 地区码时，补发 claude.ai/ 核验
  const web =
    ctx.budget.remainingMs() >= 900
      ? await probeRequest(ctx, "Claude", "web", {
          url: "https://claude.ai/",
          headers: { "User-Agent": DESKTOP_UA, Accept: "text/html,*/*" },
          timeoutMs: 3200,
        })
      : null;

  if (!api.ok && !(web && web.ok) && !trace.ok) {
    return failAiResult("Claude", [api, web]);
  }

  if (web && web.ok) {
    const webLoc = getHeader(web.headers, "location").toLowerCase();
    const webBody = web.data.toLowerCase();
    if (
      webLoc.includes("app-unavailable-in-region") ||
      webLoc.includes("unavailable") ||
      webBody.includes("app-unavailable-in-region")
    ) {
      return aiResult("Claude", "blocked", region);
    }
  }

  if (apiAllowed) return aiResult("Claude", "ok", region);
  if (web && web.ok && web.status >= 200 && web.status < 400) return aiResult("Claude", "ok", region);
  if (web && isCfChallenge(web)) return aiResult("Claude", "captcha", region);

  const fallback = failAiResult("Claude", [api, web], region);
  return api.status ? aiResult("Claude", fallback.status, region, `HTTP ${api.status}`) : fallback;
}

async function probeChatGPT(ctx) {
  // 3 条轻量端点分别负责 Web 合规、iOS App/VPN 拦截与 CF 边缘地区码，保留 仅网页/仅APP 判别精度
  const [api, ios, trace] = await Promise.all([
    probeRequest(ctx, "ChatGPT", "api", {
      url: "https://api.openai.com/compliance/cookie_requirements",
      headers: {
        "User-Agent": DESKTOP_UA,
        Origin: "https://platform.openai.com",
        Referer: "https://platform.openai.com/",
      },
      timeoutMs: 3500,
    }),
    probeRequest(ctx, "ChatGPT", "ios", {
      url: "https://ios.chat.openai.com/",
      headers: { "User-Agent": DESKTOP_UA, Accept: "text/html,*/*" },
      timeoutMs: 3500,
    }),
    probeRequest(ctx, "ChatGPT", "trace", {
      url: "https://chat.openai.com/cdn-cgi/trace",
      headers: { "User-Agent": DESKTOP_UA },
      timeoutMs: 2500,
    }),
  ]);

  const region = trace.ok ? parseCloudflareTraceLoc(trace.data) : "";
  if (!api.ok && !ios.ok && !trace.ok) return failAiResult("ChatGPT", [api, ios]);
  if (region === "CN") return aiResult("ChatGPT", "cn", "CN");

  const apiLoc = getHeader(api.headers, "location").toLowerCase();
  const iosLoc = getHeader(ios.headers, "location").toLowerCase();
  const unsupportedRegion = Boolean(region && CHATGPT_UNSUPPORTED_REGIONS.has(region));

  let webBlocked =
    /unsupported_country/i.test(api.data) ||
    apiLoc.includes("unsupported_country") ||
    (api.status === 403 && /forbidden|unsupported|denied/i.test(api.data));
  const appBlocked = /\bVPN\b|unsupported_country/i.test(ios.data) || iosLoc.includes("unsupported_country");

  // 二次核验：cookie_requirements 提示不支持时检查 chatgpt.com/favicon.ico 是否放行
  if (webBlocked && !unsupportedRegion && ctx.budget.remainingMs() >= 900) {
    const icon = await probeRequest(ctx, "ChatGPT", "favicon", {
      url: "https://chatgpt.com/favicon.ico",
      headers: { "User-Agent": DESKTOP_UA, Referer: "https://chatgpt.com/" },
      timeoutMs: 2200,
    });
    if (icon.ok && icon.status !== 403) webBlocked = false;
  }

  if (unsupportedRegion && (webBlocked || appBlocked || api.ok || ios.ok)) {
    return aiResult("ChatGPT", "blocked", region);
  }
  if (webBlocked && appBlocked) return aiResult("ChatGPT", "blocked", region);
  if (!webBlocked && appBlocked && api.ok) return aiResult("ChatGPT", "web", region);
  if (webBlocked && !appBlocked && ios.ok) return aiResult("ChatGPT", "app", region);
  if (!webBlocked && !appBlocked && (api.ok || ios.ok)) return aiResult("ChatGPT", "ok", region);

  return failAiResult("ChatGPT", [api, ios], region);
}

async function probeGemini(ctx) {
  const headers = {
    "User-Agent": DESKTOP_UA,
    Accept: "text/html,application/xhtml+xml,*/*",
    "Accept-Language": "en-US,en;q=0.9",
    Cookie: "CONSENT=YES+cb.20220301-11-p0.en+FX+700",
  };

  let res = await probeRequest(ctx, "Gemini", "app", {
    url: "https://gemini.google.com/app?hl=en",
    headers,
    timeoutMs: 4000,
  });
  if (!res.ok) return failAiResult("Gemini", [res]);

  let location = getHeader(res.headers, "location");
  let locLower = location.toLowerCase();

  // 仅当站内跳转（如 /app -> /app?...）且非阻断页时做一次跟进
  const shouldFollowHop =
    res.status >= 300 &&
    res.status < 400 &&
    /^https?:\/\/gemini\.google\.com\//i.test(location) &&
    !locLower.includes("google.cn") &&
    !locLower.includes("google.com/sorry") &&
    !/(\/faq|unavailable|support\.google\.com|not-available)/i.test(locLower) &&
    ctx.budget.remainingMs() >= 900;

  if (shouldFollowHop) {
    const hop = await probeRequest(ctx, "Gemini", "hop", {
      url: location,
      headers,
      timeoutMs: 2800,
    });
    if (hop.ok) {
      res = hop;
      location = getHeader(res.headers, "location");
      locLower = location.toLowerCase();
    }
  }

  const iso3Match = res.data.match(/,2,1,200,"([A-Z]{3})"/);
  const region = iso3Match && ISO3_TO_ISO2[iso3Match[1]] ? ISO3_TO_ISO2[iso3Match[1]] : "";

  if (region === "CN" || locLower.includes("google.cn") || res.data.includes("www.google.cn")) {
    return aiResult("Gemini", "cn", "CN");
  }
  if (res.status === 429 || locLower.includes("google.com/sorry") || res.data.includes("google.com/sorry")) {
    return aiResult("Gemini", "captcha", region);
  }
  if (
    res.status === 403 ||
    res.status === 451 ||
    /(\/faq|unavailable|support\.google\.com|not-available)/i.test(locLower) ||
    (region && GEMINI_UNSUPPORTED_REGIONS.has(region))
  ) {
    return aiResult("Gemini", "blocked", region);
  }
  if (res.status === 200 || locLower.includes("consent.google.com") || locLower.includes("accounts.google.com")) {
    return aiResult("Gemini", "ok", region);
  }

  return aiResult("Gemini", "error", region, res.status ? `HTTP ${res.status}` : "失败");
}

async function probeGrok(ctx) {
  // 1) 优先请求 GET https://grok.com/：若直接拿到 200 且带 x-country-code 地区头则单请求完成
  const web = await probeRequest(ctx, "Grok", "web", {
    url: "https://grok.com/",
    headers: {
      "User-Agent": DESKTOP_UA,
      Accept: "text/html,application/xhtml+xml,*/*",
      "Accept-Language": "en-US,en;q=0.9",
    },
    timeoutMs: 3500,
  });

  const webChallenge = isCfChallenge(web);
  const webCountry = normalizeCountryCode(getHeader(web.headers, "x-country-code"));
  const webLoc = getHeader(web.headers, "location").toLowerCase();
  const webDirectlyOk = web.status === 200 && !webChallenge;
  const webDirectlyBlocked =
    web.status === 451 ||
    webLoc.includes("unavailable") ||
    webLoc.includes("not-available") ||
    webLoc.includes("blocked");

  // 快速路径：200 且拿到地区头，无需补发任何子请求
  if (webDirectlyOk && webCountry) {
    if (webCountry === "CN") return aiResult("Grok", "cn", "CN");
    if (GROK_UNSUPPORTED_REGIONS.has(webCountry)) return aiResult("Grok", "blocked", webCountry);
    return aiResult("Grok", "ok", webCountry);
  }

  // 2) 仅当遇到 CF 403/429 挑战、失败或其他非 200/阻断状态时，按需顺序补查 api.x.ai/v1/models
  const api =
    !webDirectlyOk && !webDirectlyBlocked && ctx.budget.remainingMs() >= 900
      ? await probeRequest(ctx, "Grok", "api", {
          url: "https://api.x.ai/v1/models",
          headers: {
            "User-Agent": DESKTOP_UA,
            Accept: "application/json",
            // 携带占位 Bearer 触发 xAI 返回 400（而非缺少 WWW-Authenticate 的 401），避免客户端按鉴权异常报错
            Authorization: "Bearer xai-probe",
          },
          timeoutMs: 3500,
        })
      : null;

  // 3) 若仍缺地区码，按需顺序补查轻量 grok.com/cdn-cgi/trace
  const trace =
    !webCountry && ctx.budget.remainingMs() >= 900
      ? await probeRequest(ctx, "Grok", "trace", {
          url: "https://grok.com/cdn-cgi/trace",
          headers: { "User-Agent": DESKTOP_UA },
          timeoutMs: 2500,
        })
      : null;

  const region = webCountry || (trace && trace.ok ? parseCloudflareTraceLoc(trace.data) : "");

  if (!web.ok && !(api && api.ok) && !(trace && trace.ok)) {
    return failAiResult("Grok", [web, api]);
  }
  if (region === "CN") return aiResult("Grok", "cn", "CN");
  if (region && GROK_UNSUPPORTED_REGIONS.has(region)) return aiResult("Grok", "blocked", region);
  if (webDirectlyBlocked) return aiResult("Grok", "blocked", region);
  if (webDirectlyOk) return aiResult("Grok", "ok", region);

  if (api && api.ok) {
    if (api.status === 200 || api.status === 400 || api.status === 401) return aiResult("Grok", "ok", region);
    if (api.status === 429 || isCfChallenge(api)) return aiResult("Grok", "captcha", region);
    if (api.status === 403) return aiResult("Grok", "blocked", region);
  }

  if (web.status >= 200 && web.status < 400 && !webChallenge) return aiResult("Grok", "ok", region);
  if (web.status === 429 || webChallenge) return aiResult("Grok", "captcha", region);
  if (web.status === 403) return aiResult("Grok", "blocked", region);

  const statusCode = (api && api.status) || web.status;
  if (statusCode > 0) return aiResult("Grok", "limited", region, `HTTP ${statusCode}`);

  return failAiResult("Grok", [web, api], region);
}

function getLocalFallback(ip) {
  if (typeof $utils === "undefined" || !$utils) return { country: "", asn: "", aso: "" };
  const safeCall = (fn) => {
    try {
      return typeof fn === "function" ? fn(ip) || "" : "";
    } catch (_) {
      return "";
    }
  };
  return {
    country: normalizeCountryCode(safeCall($utils.geoip)),
    asn: safeCall($utils.ipasn),
    aso: safeCall($utils.ipaso),
  };
}

// 多源风险因子聚合与投票（区分高置信硬红线与单源预警）
function aggregateFactor(sources, { hardOnSingle = false } = {}) {
  const known = [];
  const hits = [];
  for (const s of sources) {
    if (typeof s.val === "boolean") {
      known.push(s);
      if (s.val === true) hits.push(s);
    }
  }
  const knownCount = known.length;
  const hitCount = hits.length;
  const hitTags = hits.map((s) => s.tag);

  let level = "unknown";
  if (knownCount === 0) {
    level = "unknown";
  } else if (hitCount === 0) {
    level = "clean";
  } else if (hardOnSingle || hitCount >= 2 || (knownCount === 1 && hitCount === 1)) {
    level = "high";
  } else {
    level = "warn";
  }

  let text = "未知";
  if (knownCount === 0) {
    text = "未知";
  } else if (hitCount === 0) {
    text = "否";
  } else if (knownCount === 1) {
    text = `是(${hitTags[0]})`;
  } else {
    text = `${hitCount}/${knownCount}(${hitTags.join("/")})`;
  }

  return { knownCount, hitCount, hitTags, level, text };
}

function parseAbuseLevel(abuserScoreStr) {
  if (!abuserScoreStr) return { text: "未知", level: "", color: COLORS.muted, isHigh: false };
  const s = String(abuserScoreStr).trim();
  const numMatch = s.match(/^([0-9.]+)/);
  const num = numMatch ? numMatch[1] : s;
  const low = s.toLowerCase();
  if (low.includes("very high")) return { text: `${num}(极高)`, level: "极高", color: COLORS.red, isHigh: true };
  if (low.includes("high")) return { text: `${num}(高)`, level: "高", color: COLORS.red, isHigh: true };
  if (low.includes("elevated")) return { text: `${num}(较高)`, level: "较高", color: COLORS.amber, isHigh: false };
  if (low.includes("very low")) return { text: `${num}(极低)`, level: "极低", color: COLORS.green, isHigh: false };
  if (low.includes("low")) return { text: `${num}(低)`, level: "低", color: COLORS.green, isHigh: false };
  return { text: s, level: "", color: COLORS.muted, isHigh: false };
}

function analyzeRegionConsistency({ pure, nc, pc, ipapi, aiResults }) {
  const entries = [];
  const push = (tag, code) => {
    const cc = normalizeCountryCode(code);
    if (cc) entries.push({ tag, code: cc });
  };

  if (pure) push("IPPure", pure.countryCode);
  if (nc) push("NC", nc.countryCode);
  if (pc) push("PC", pc.countryCode);
  if (ipapi) push("API", ipapi.countryCode);

  const cnAiNames = [];
  if (aiResults) {
    for (const key of ["claude", "chatgpt", "gemini", "grok"]) {
      const item = aiResults[key];
      if (!item) continue;
      if (item.region) push(item.name, item.region);
      if (item.status === "cn") cnAiNames.push(item.name);
    }
  }

  const byCode = {};
  for (const e of entries) {
    if (!byCode[e.code]) byCode[e.code] = [];
    if (!byCode[e.code].includes(e.tag)) byCode[e.code].push(e.tag);
  }

  const codes = Object.keys(byCode);
  const cnSources = byCode.CN ? byCode.CN.slice() : [];
  for (const n of cnAiNames) {
    if (!cnSources.includes(n)) cnSources.push(n);
  }

  if (cnSources.length > 0) {
    return {
      status: "cn",
      color: COLORS.red,
      text: `送中预警（${cnSources.join("/")} 识别为 CN）`,
      codes,
    };
  }

  if (codes.length >= 2) {
    const parts = codes.map((c) => {
      const list = byCode[c];
      return list.length > 3 ? `${list.length}源:${c}` : `${list.join("/")}:${c}`;
    });
    return {
      status: "drift",
      color: COLORS.amber,
      text: `地区漂移（${parts.join(" vs ")}）`,
      codes,
    };
  }

  return {
    status: "consistent",
    color: COLORS.green,
    text: "",
    codes,
  };
}

function aiStatusMeta(item) {
  if (!item) return { label: "未测", color: COLORS.muted };
  switch (item.status) {
    case "ok":
      return { label: "解锁", color: COLORS.green };
    case "web":
      return { label: "仅网页", color: COLORS.amber };
    case "app":
      return { label: "仅APP", color: COLORS.amber };
    case "captcha":
      return { label: "需验证", color: COLORS.amber };
    case "limited":
      return { label: "受限", color: COLORS.amber };
    case "cn":
      return { label: "送中", color: COLORS.red };
    case "blocked":
      return { label: "屏蔽", color: COLORS.red };
    case "timeout":
      return { label: "超时", color: COLORS.amber };
    default:
      return { label: "失败", color: COLORS.muted };
  }
}

function formatAiItemPlain(item) {
  const meta = aiStatusMeta(item);
  const reg = item && item.region ? `[${item.region}]` : "";
  return `${item.name}${reg ? " " + reg : ""} ${meta.label}`;
}

function formatAiItemHtml(item) {
  const meta = aiStatusMeta(item);
  const reg = item && item.region ? ` [${escapeHtml(item.region)}]` : "";
  return `${escapeHtml(item.name)}${reg} <b><span style="color:${meta.color}">${escapeHtml(meta.label)}</span></b>`;
}

// 面向「海外 AI（Claude/ChatGPT/Gemini/Grok）& 流媒体」的综合可用性评估
function evaluateSuitability({
  fraudScore,
  pcRisk,
  trustScore,
  abuseMeta,
  isResidential,
  isMobile,
  isBroadcast,
  factors,
  regionCheck,
  aiResults,
}) {
  const hasAnyScore = fraudScore !== null || pcRisk !== null || trustScore !== null;
  const aiList = aiResults
    ? [aiResults.claude, aiResults.chatgpt, aiResults.gemini, aiResults.grok].filter(Boolean)
    : [];
  const hasAnyAi = aiList.some((x) => !["timeout", "error"].includes(x.status));

  if (!hasAnyScore && !hasAnyAi) return { text: "数据不足", color: COLORS.muted };

  const blockedAi = aiList.filter((x) => x.status === "blocked" || x.status === "cn");
  const okAi = aiList.filter((x) => x.status === "ok" || x.status === "web" || x.status === "app");
  const captchaAi = aiList.filter((x) => x.status === "captcha" || x.status === "limited");
  const claudeBlocked = aiResults && aiResults.claude && (aiResults.claude.status === "blocked" || aiResults.claude.status === "cn");
  const chatgptBlocked = aiResults && aiResults.chatgpt && (aiResults.chatgpt.status === "blocked" || aiResults.chatgpt.status === "cn");

  // 1. 送中一票否决
  if (regionCheck.status === "cn") {
    return { text: "不可用（检测到送中，海外 AI / 流媒体受限）", color: COLORS.red };
  }

  // 2. 高置信硬红线（Tor 任一命中，代理/VPN 多源命中或单源库命中，高风险分/高滥用）
  const hardBlock =
    factors.tor.level === "high" ||
    factors.proxy.level === "high" ||
    factors.vpn.level === "high" ||
    factors.abuser.level === "high" ||
    abuseMeta.isHigh ||
    (fraudScore !== null && fraudScore >= 70) ||
    (pcRisk !== null && pcRisk >= 66) ||
    (trustScore !== null && trustScore < 50);

  if (hardBlock) {
    if (blockedAi.length > 0) {
      return {
        text: `高风险（风控分高，${blockedAi.map((x) => x.name).join("/")} 已受限）`,
        color: COLORS.red,
      };
    }
    if (okAi.length > 0) {
      return {
        text: `高风险（风控分高，实测 ${okAi.map((x) => x.name).join("/")} 暂可达，慎用）`,
        color: COLORS.red,
      };
    }
    return { text: "高风险（易触发 Claude / 流媒体风控）", color: COLORS.red };
  }

  // 3. AI 实测核心服务明确被拒（即便风险分很低，例如 HK 纯净家宽）
  if (claudeBlocked && chatgptBlocked) {
    return { text: "AI 区域受限（Claude / ChatGPT 均被拒）", color: COLORS.red };
  }
  if (claudeBlocked) {
    const okNote = okAi.length > 0 ? `，${okAi.map((x) => x.name).join("/")} 可用` : "";
    return { text: `部分受限（Claude 被拒${okNote}）`, color: COLORS.amber };
  }
  if (blockedAi.length > 0) {
    return {
      text: `部分受限（${blockedAi.map((x) => x.name).join("/")} 被拒，其余可用）`,
      color: COLORS.amber,
    };
  }

  const singleSourceWarn = factors.proxy.level === "warn" || factors.vpn.level === "warn";
  const isCleanScore =
    (fraudScore === null || fraudScore < 30) &&
    (pcRisk === null || pcRisk < 25) &&
    (trustScore === null || trustScore >= 80);

  const isCleanConsumerNet =
    (isMobile === true || isResidential === true) &&
    factors.datacenter.level !== "high" &&
    factors.datacenter.level !== "warn";

  // 4. 极佳：低分 + 原生家宽/移动蜂窝 + 无预警 + AI 实测无异常
  if (
    isCleanScore &&
    isCleanConsumerNet &&
    isBroadcast === false &&
    !singleSourceWarn &&
    captchaAi.length === 0 &&
    regionCheck.status !== "drift"
  ) {
    const netLabel = isMobile === true ? "原生移动" : "原生家宽";
    const aiTag = okAi.length > 0 ? "AI 实测畅通" : "适合 Claude / 全流媒体";
    return { text: `极佳（${netLabel}，${aiTag}）`, color: COLORS.green };
  }

  // 5. 中等风险 / 单源代理预警 / AI 弹验证
  const isMediumRisk =
    singleSourceWarn ||
    captchaAi.length > 0 ||
    (fraudScore !== null && fraudScore >= 40) ||
    (pcRisk !== null && pcRisk >= 33) ||
    (trustScore !== null && trustScore < 70) ||
    abuseMeta.level === "较高";

  if (isMediumRisk) {
    const reasons = [];
    if (singleSourceWarn) reasons.push("单源预警");
    if (captchaAi.length > 0) reasons.push(`${captchaAi.map((x) => x.name).join("/")} 需验证`);
    if (reasons.length === 0) reasons.push("风险偏高");
    return { text: `一般（${reasons.join("，")}，AI 注意风控）`, color: COLORS.amber };
  }

  // 6. 机房 / 广播 / 地区漂移
  const isDc = factors.datacenter.level === "high" || isResidential === false;
  if (isDc || isBroadcast === true || regionCheck.status === "drift") {
    const reasons = [];
    if (isDc && isMobile !== true) reasons.push("机房");
    if (isBroadcast === true) reasons.push("广播");
    if (regionCheck.status === "drift") reasons.push("地区漂移");
    const aiTail = okAi.length > 0 ? "AI 实测可用" : "AI 注意风控";
    return { text: `可用但非最优（${reasons.join("/")}，${aiTail}）`, color: COLORS.amber };
  }

  const okTail = okAi.length > 0 ? "AI 实测畅通" : "适合 AI / 流媒体";
  return { text: `良好（较纯净，${okTail}）`, color: COLORS.green };
}

function buildReport({
  nodeLabel,
  ip,
  displayIp,
  pureRes,
  ncRes,
  pcRes,
  ipapiRes,
  aiResults,
  elapsedMs,
  partialTimeout,
}) {
  const pure = pureRes.data;
  const nc = ncRes.data;
  const pc = pcRes.data;
  const ipapi = ipapiRes.data;
  const local = getLocalFallback(ip);

  // 基础属性：原生/广播 + 移动蜂窝/家宽/机房
  const isBroadcast =
    pure && typeof pure.isBroadcast === "boolean"
      ? pure.isBroadcast
      : nc && typeof nc.isBroadcast === "boolean"
      ? nc.isBroadcast
      : null;

  const isResidential =
    pure && typeof pure.isResidential === "boolean"
      ? pure.isResidential
      : nc && typeof nc.isResidential === "boolean"
      ? nc.isResidential
      : pc && pc.isResidential === true
      ? true
      : null;

  const isMobile = ipapi && typeof ipapi.mobile === "boolean" ? ipapi.mobile : null;

  const originText = isBroadcast === false ? "原生" : isBroadcast === true ? "广播" : "属性未知";
  const originColor = isBroadcast === false ? COLORS.green : isBroadcast === true ? COLORS.amber : COLORS.muted;

  // 多源风险因子（带命中数与来源标注）
  const factors = {
    proxy: aggregateFactor([
      { tag: "NC", val: nc && typeof nc.is_proxy === "boolean" ? nc.is_proxy : null },
      { tag: "PC", val: pc && typeof pc.proxy === "boolean" ? pc.proxy : null },
      { tag: "API", val: ipapi && typeof ipapi.proxy === "boolean" ? ipapi.proxy : null },
    ]),
    vpn: aggregateFactor([
      { tag: "NC", val: nc && typeof nc.is_vpn === "boolean" ? nc.is_vpn : null },
      { tag: "PC", val: pc && typeof pc.isVpn === "boolean" ? pc.isVpn : null },
    ]),
    tor: aggregateFactor(
      [
        { tag: "NC", val: nc && typeof nc.is_tor === "boolean" ? nc.is_tor : null },
        { tag: "PC", val: pc && typeof pc.isTor === "boolean" ? pc.isTor : null },
      ],
      { hardOnSingle: true }
    ),
    datacenter: aggregateFactor([
      { tag: "NC", val: nc && typeof nc.is_datacenter === "boolean" ? nc.is_datacenter : null },
      { tag: "PC", val: pc && typeof pc.isHosting === "boolean" ? pc.isHosting : null },
      { tag: "API", val: ipapi && typeof ipapi.hosting === "boolean" ? ipapi.hosting : null },
      {
        tag: "Pure",
        val: pure && typeof pure.isResidential === "boolean" ? !pure.isResidential : null,
      },
    ]),
    abuser: aggregateFactor(
      [{ tag: "NC", val: nc && typeof nc.is_abuser === "boolean" ? nc.is_abuser : null }],
      { hardOnSingle: true }
    ),
  };

  const isDcConfirmed = factors.datacenter.level === "high";
  let netTypeText = "类型未知";
  let netTypeColor = COLORS.muted;
  if (isMobile === true && !isDcConfirmed) {
    netTypeText = "移动蜂窝";
    netTypeColor = COLORS.green;
  } else if (isMobile === true && isDcConfirmed) {
    netTypeText = "移动/机房";
    netTypeColor = COLORS.amber;
  } else if (isResidential === true && !isDcConfirmed) {
    netTypeText = "家宽";
    netTypeColor = COLORS.green;
  } else if (isDcConfirmed || isResidential === false) {
    netTypeText = "机房";
    netTypeColor = COLORS.amber;
  }

  // 地理与 ASN
  const countryCode = (
    normalizeCountryCode(ipapi && ipapi.countryCode) ||
    normalizeCountryCode(pure && pure.countryCode) ||
    normalizeCountryCode(nc && nc.countryCode) ||
    normalizeCountryCode(pc && pc.countryCode) ||
    local.country ||
    ""
  ).toUpperCase();
  const countryName = (ipapi && ipapi.country) || "";
  const region = (ipapi && ipapi.regionName) || (pure && pure.region) || (nc && nc.region) || "";
  const city = (ipapi && ipapi.city) || (pure && pure.city) || (nc && nc.city) || "";
  const locationStr =
    [countryCode ? `[${countryCode}]` : "", countryName, region, city].filter(Boolean).join(" ").trim() || "未知";

  const rawAsn = (pure && pure.asn) || (nc && nc.asn) || local.asn || "";
  const asnCode = rawAsn ? `AS${String(rawAsn).replace(/^AS/i, "")}` : "";
  const asnOrg =
    (pure && pure.asOrganization) ||
    (nc && (nc.asOrganization || nc.company_name)) ||
    (ipapi && (ipapi.as || ipapi.org || ipapi.isp)) ||
    local.aso ||
    "未知";
  const asnStr = asnCode && !String(asnOrg).includes(asnCode) ? `${asnCode} ${asnOrg}` : asnOrg;

  // 多维评分
  const fraudScore = pure && typeof pure.fraudScore === "number" ? pure.fraudScore : null;
  const pureMeta = fraudScore !== null ? riskScoreMeta(fraudScore) : null;
  const pureText = pureMeta ? `${fraudScore}(${pureMeta.label})` : `失败(${pureRes.error || "未知"})`;
  const pureColor = pureMeta ? pureMeta.color : COLORS.muted;

  const pcRisk = pc && pc.risk !== null ? pc.risk : null;
  const pcMeta = pcRisk !== null ? riskScoreMeta(pcRisk) : null;
  const pcText = pcMeta ? `${pcRisk}(${pcMeta.label})` : `失败(${pcRes.error || "未知"})`;
  const pcColor = pcMeta ? pcMeta.color : COLORS.muted;

  const trustScore = nc && typeof nc.trust_score === "number" ? nc.trust_score : null;
  const trustMeta = trustScore !== null ? trustScoreMeta(trustScore) : null;
  const trustText = trustMeta ? `${trustScore}` : `失败(${ncRes.error || "未知"})`;
  const trustColor = trustMeta ? trustMeta.color : COLORS.muted;

  const abuseMeta = parseAbuseLevel(nc && nc.abuser_score);

  // 多源与 AI 实测地区一致性校验
  const regionCheck = analyzeRegionConsistency({ pure, nc, pc, ipapi, aiResults });

  const verdict = evaluateSuitability({
    fraudScore,
    pcRisk,
    trustScore,
    abuseMeta,
    isResidential,
    isMobile,
    isBroadcast,
    factors,
    regionCheck,
    aiResults,
  });

  const factorList = [
    { label: "代理", f: factors.proxy },
    { label: "VPN", f: factors.vpn },
    { label: "Tor", f: factors.tor },
    { label: "机房", f: factors.datacenter, dcStyle: true },
    { label: "滥用", f: factors.abuser },
  ];

  const factorColor = (item) => {
    if (item.f.level === "unknown") return COLORS.muted;
    if (item.f.level === "clean") return COLORS.green;
    if (item.f.level === "warn") return COLORS.amber;
    return item.dcStyle ? COLORS.amber : COLORS.red;
  };

  const plainRiskLine = factorList.map((item) => `${item.label}:${item.f.text}`).join(" | ");
  const htmlRiskLine = factorList
    .map((item) => {
      const color = factorColor(item);
      const isAlert = item.f.level === "high" || item.f.level === "warn";
      const vHtml = isAlert
        ? `<b><span style="color:${color}">${escapeHtml(item.f.text)}</span></b>`
        : `<span style="color:${color}">${escapeHtml(item.f.text)}</span>`;
      return `${escapeHtml(item.label)}:${vHtml}`;
    })
    .join("&nbsp;&nbsp;");

  const elapsedSec = (Math.max(100, elapsedMs || 0) / 1000).toFixed(1);
  const timeoutBadgePlain = partialTimeout ? " [提前结算]" : "";
  const timeoutBadgeHtml = partialTimeout
    ? ` <span style="color:${COLORS.amber}">[提前结算]</span>`
    : "";

  const plainLines = [
    `节点：${nodeLabel}（${elapsedSec}s${timeoutBadgePlain}）`,
    `结论：${verdict.text}`,
    `出口 IP：${displayIp}（${originText} · ${netTypeText}）`,
    `地区：${locationStr}`,
  ];
  if (regionCheck.text) {
    plainLines.push(`预警：${regionCheck.text}`);
  }
  plainLines.push(
    `ASN：${asnStr}`,
    `风险分：IPPure ${pureText} ｜ PC ${pcText}`,
    `网段：信任 ${trustText} ｜ 滥用 ${abuseMeta.text}`,
    `风险：${plainRiskLine}`
  );

  if (aiResults) {
    const row1 = [aiResults.claude, aiResults.chatgpt].map(formatAiItemPlain).join(" ｜ ");
    const row2 = [aiResults.gemini, aiResults.grok].map(formatAiItemPlain).join(" ｜ ");
    plainLines.push("AI 解锁：", row1, row2);
  }

  const plainText = plainLines.join("\n");

  // Loon 弹窗底层使用 NSAttributedString 渲染 HTML，避免 background/padding/border-radius
  const htmlLines = [
    `<p style="text-align:left;font-family:-apple-system;font-size:13px;line-height:1.6;margin:0;">`,
    `<b>节点：</b>${escapeHtml(nodeLabel)} <span style="color:${COLORS.muted}">(${elapsedSec}s)</span>${timeoutBadgeHtml}<br>`,
    `<b>结论：</b><b><span style="color:${verdict.color}">${escapeHtml(verdict.text)}</span></b><br>`,
    `<b>出口 IP：</b>${escapeHtml(displayIp)}　<b><span style="color:${originColor}">${originText}</span></b> · <b><span style="color:${netTypeColor}">${netTypeText}</span></b><br>`,
    `<b>地区：</b>${escapeHtml(locationStr)}<br>`,
  ];
  if (regionCheck.text) {
    htmlLines.push(
      `<b>预警：</b><b><span style="color:${regionCheck.color}">${escapeHtml(regionCheck.text)}</span></b><br>`
    );
  }
  htmlLines.push(
    `<b>ASN：</b>${escapeHtml(asnStr)}<br>`,
    `<b>风险分：</b>IPPure <b><span style="color:${pureColor}">${escapeHtml(pureText)}</span></b> ｜ PC <b><span style="color:${pcColor}">${escapeHtml(pcText)}</span></b><br>`,
    `<b>网段：</b>信任 <b><span style="color:${trustColor}">${escapeHtml(trustText)}</span></b> ｜ 滥用 <span style="color:${abuseMeta.color}">${escapeHtml(abuseMeta.text)}</span><br>`,
    `<b>风险：</b>${htmlRiskLine}`
  );
  if (aiResults) {
    const htmlRow1 = [aiResults.claude, aiResults.chatgpt].map(formatAiItemHtml).join(" ｜ ");
    const htmlRow2 = [aiResults.gemini, aiResults.grok].map(formatAiItemHtml).join(" ｜ ");
    htmlLines.push(`<br><b>AI 解锁：</b><br>${htmlRow1}<br>${htmlRow2}`);
  }
  htmlLines.push(`</p>`);

  const htmlMessage = htmlLines.join("");

  return {
    title: "IP 纯净度检测",
    subtitle: `${displayIp} | ${verdict.text}`,
    plainText,
    htmlMessage,
  };
}

function snapshotIntelTiming(entry, nowElapsedMs) {
  if (entry.startMs === null) {
    return { startMs: null, costMs: 0, ok: false, fallback: false, err: "not_started" };
  }
  const out = {
    startMs: entry.startMs,
    costMs: entry.done ? entry.costMs : Math.max(0, nowElapsedMs - entry.startMs),
    ok: entry.ok,
    fallback: entry.fallback,
    err: entry.done ? entry.err : "timeout (in-flight)",
  };
  if (entry.primaryErr) out.primaryErr = entry.primaryErr;
  return out;
}

function snapshotAiTiming(entry, resultItem, nowElapsedMs) {
  if (entry.startMs === null) {
    return { startMs: null, costMs: 0, status: resultItem.status, region: resultItem.region };
  }
  return {
    startMs: entry.startMs,
    costMs: entry.done ? entry.costMs : Math.max(0, nowElapsedMs - entry.startMs),
    status: entry.done ? entry.status : resultItem.status,
    region: entry.done ? entry.region : resultItem.region,
  };
}

let timingLogged = false;
function emitTimingLog({ state, args, displayLabel, ctx, timing }) {
  if (timingLogged) return;
  timingLogged = true;
  const totalMs = ctx.budget.elapsedMs();
  const payload = {
    node: displayLabel,
    target: ctx.node || "default",
    totalMs,
    budgetMs: ctx.budget.budgetMs,
    partialTimeout: state.partialTimeout,
    peakNodeConc: ctx.pool.getPeak(),
    ippureMs: timing.ippureMs,
    intel: {
      netCoffee: snapshotIntelTiming(timing.intel.netCoffee, totalMs),
      proxyCheck: snapshotIntelTiming(timing.intel.proxyCheck, totalMs),
      ipApi: snapshotIntelTiming(timing.intel.ipApi, totalMs),
    },
    ai: args.check_ai
      ? {
          claude: snapshotAiTiming(timing.ai.claude, state.aiResults.claude, totalMs),
          chatgpt: snapshotAiTiming(timing.ai.chatgpt, state.aiResults.chatgpt, totalMs),
          gemini: snapshotAiTiming(timing.ai.gemini, state.aiResults.gemini, totalMs),
          grok: snapshotAiTiming(timing.ai.grok, state.aiResults.grok, totalMs),
        }
      : null,
  };
  if (timing.fallbackIpMs !== null) payload.fallbackIpMs = timing.fallbackIpMs;
  console.log("[Timing] " + JSON.stringify(payload));
}

function finalizeReport(state, args, displayLabel, ctx, timing) {
  emitTimingLog({ state, args, displayLabel, ctx, timing });

  const displayIp = args.mask_ip ? maskIp(state.ip) : state.ip;
  const report = buildReport({
    nodeLabel: displayLabel,
    ip: state.ip,
    displayIp,
    pureRes: state.pureRes,
    ncRes: state.ncRes,
    pcRes: state.pcRes,
    ipapiRes: state.ipapiRes,
    aiResults: state.aiResults,
    elapsedMs: ctx.budget.elapsedMs(),
    partialTimeout: state.partialTimeout,
  });

  if (args.notify && typeof $notification !== "undefined") {
    $notification.post(report.title, report.subtitle, report.plainText, {
      clipboard: report.plainText,
    });
  }

  // title/content 为 Loon 官方文档记录的 Generic 返回字段；message/htmlMessage 用于 Loon 弹窗富文本展示
  finish({
    title: report.title,
    content: report.plainText,
    message: report.plainText,
    htmlMessage: report.htmlMessage,
  });
}

(async () => {
  const args = parseArgs();
  const { requestTarget, displayLabel } = getTargetContext();
  const ctx = {
    node: requestTarget,
    budget: createBudget(args.timeout),
    pool: createConcurrencyPool(NODE_POOL_LIMIT),
  };

  const makeIntelTiming = () => ({
    startMs: null,
    costMs: 0,
    ok: false,
    fallback: false,
    err: "",
    primaryErr: "",
    done: false,
  });

  const makeAiTiming = () => ({
    startMs: null,
    costMs: 0,
    status: "timeout",
    region: "",
    done: false,
  });

  const timing = {
    ippureMs: null,
    fallbackIpMs: null,
    intel: {
      netCoffee: makeIntelTiming(),
      proxyCheck: makeIntelTiming(),
      ipApi: makeIntelTiming(),
    },
    ai: {
      claude: makeAiTiming(),
      chatgpt: makeAiTiming(),
      gemini: makeAiTiming(),
      grok: makeAiTiming(),
    },
  };

  const state = {
    ip: "",
    pureRes: { data: null, error: "超时" },
    ncRes: { data: null, error: "超时" },
    pcRes: { data: null, error: "超时" },
    ipapiRes: { data: null, error: "超时" },
    aiResults: args.check_ai
      ? {
          claude: aiResult("Claude", "timeout", "", "超时"),
          chatgpt: aiResult("ChatGPT", "timeout", "", "超时"),
          gemini: aiResult("Gemini", "timeout", "", "超时"),
          grok: aiResult("Grok", "timeout", "", "超时"),
        }
      : null,
    partialTimeout: false,
  };

  // 全局总超时提前结算兜底，避免 Loon 强杀脚本导致无输出
  setTimeout(() => {
    if (finished) return;
    state.partialTimeout = true;
    if (state.ip) {
      finalizeReport(state, args, displayLabel, ctx, timing);
      return;
    }
    emitTimingLog({ state, args, displayLabel, ctx, timing });
    const errMsg = `检测超时（${displayLabel}）：未能在 ${args.timeout}s 内获取出口 IP`;
    console.log(errMsg);
    finish({
      title: "IP 纯净度检测超时",
      content: errMsg,
      message: errMsg,
      htmlMessage: `<p style="text-align:left;font-family:-apple-system;font-size:13px;color:${COLORS.amber};margin:0;">${escapeHtml(errMsg)}</p>`,
    });
  }, Math.max(500, ctx.budget.remainingMs()));

  const runAiTask = (key, probeFn) => {
    const entry = timing.ai[key];
    entry.startMs = ctx.budget.elapsedMs();
    const t0 = Date.now();
    return probeFn(ctx).then((res) => {
      Object.assign(entry, {
        costMs: Math.max(0, Date.now() - t0),
        status: res.status,
        region: res.region,
        done: true,
      });
      state.aiResults[key] = res;
    });
  };

  try {
    const ipPureT0 = Date.now();
    const pureRes = await fetchIpPure(ctx);
    timing.ippureMs = Math.max(0, Date.now() - ipPureT0);
    state.pureRes = pureRes;

    let ip = pureRes.data && pureRes.data.ip ? String(pureRes.data.ip).trim() : "";
    if (!ip) {
      const fbT0 = Date.now();
      ip = await fetchFallbackIp(ctx);
      timing.fallbackIpMs = Math.max(0, Date.now() - fbT0);
    }
    state.ip = ip;

    if (finished) return;

    // 风险情报源（默认分流，失败回退并纳入 targetNode 并发池）与 4 个 AI 探测完全解耦并行
    const tasks = [
      fetchNetCoffee(ip, ctx, timing.intel.netCoffee).then((r) => {
        state.ncRes = r;
      }),
      fetchProxyCheck(ip, ctx, timing.intel.proxyCheck).then((r) => {
        state.pcRes = r;
      }),
      fetchIpApi(ip, ctx, timing.intel.ipApi).then((r) => {
        state.ipapiRes = r;
      }),
    ];

    if (args.check_ai) {
      // Grok 与 Gemini 先占位启动，Claude/ChatGPT 紧随进入动态并发池（峰值 <= 3，任一完成即补位）
      tasks.push(
        runAiTask("grok", probeGrok),
        runAiTask("gemini", probeGemini),
        runAiTask("claude", probeClaude),
        runAiTask("chatgpt", probeChatGPT)
      );
    }

    await Promise.all(tasks);

    if (finished) return;
    finalizeReport(state, args, displayLabel, ctx, timing);
  } catch (err) {
    if (finished) return;
    emitTimingLog({ state, args, displayLabel, ctx, timing });
    const errMsg = `检测失败（${displayLabel}）：${shortenError(err)}`;
    console.log(errMsg);
    finish({
      title: "IP 纯净度检测失败",
      content: errMsg,
      message: errMsg,
      htmlMessage: `<p style="text-align:left;font-family:-apple-system;font-size:13px;color:${COLORS.red};margin:0;">${escapeHtml(errMsg)}</p>`,
    });
  }
})();
