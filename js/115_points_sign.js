/*
 * 跨端脚本（Loon / Surge / Stash / Shadowrocket）- 115 积分签到 (proapi.115.com/ios/2.0/user/points_sign)
 * 支持：自动捕获凭据（防抖与防自触发） + 动态生成 SHA-1 签名定时签到 + 凭据失效提醒去重
 */

const AUTH_STORAGE_KEY = "115_points_sign_auth_v1";
const EXPIRED_NOTIFY_KEY = "115_points_sign_expired_notified_v1";
const NOTIFY_TITLE = "115 积分签到";
const DEFAULT_URL = "https://proapi.115.com/ios/2.0/user/points_sign";
const DEFAULT_UA = "Mozilla/5.0; Darwin/10.0; UDown/36.2.19";
const DEFAULT_ACCEPT_LANGUAGE = "zh-Hans-CN;q=1.0";
const DEFAULT_CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8";
const SIGN_SALT = "Points_Sign@#115";
const REQUEST_TIMEOUT_MS = 10000;
const PROBE_HEADER = "X-115-Probe";
const PROBE_HEADER_VALUE = "1";
const LOG_SNIPPET_MAX_LEN = 240;

const ALREADY_SIGNED_PATTERN = /已签到|已经签到|今日已签|重复签到|already\s*sign/i;
const AUTH_EXPIRED_PATTERN = /登录|过期|失效|未登录|cookie|token|sign|auth/i;
const AUTH_COMPARE_FIELDS = [
  "url",
  "cookie",
  "userId",
  "deviceId",
  "deviceName",
  "userAgent",
  "acceptLanguage",
];

function isLoonRuntime() {
  return typeof $loon !== "undefined";
}

function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch (_) {
    return value;
  }
}

function parseArguments(raw) {
  if (raw === null || raw === undefined) return {};
  if (typeof raw === "object") {
    return Array.isArray(raw) ? {} : Object.assign({}, raw);
  }
  if (typeof raw !== "string") return {};

  const trimmed = raw.trim();
  if (!trimmed) return {};

  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed;
      }
    } catch (_) {
      // 非合法 JSON，继续按 query string 解析
    }
  }

  const result = {};
  const pairs = trimmed.split("&");
  for (let i = 0; i < pairs.length; i++) {
    const pair = pairs[i];
    if (!pair) continue;

    const eqIdx = pair.indexOf("=");
    const rawKey = eqIdx >= 0 ? pair.slice(0, eqIdx) : pair;
    const rawVal = eqIdx >= 0 ? pair.slice(eqIdx + 1) : "";
    const key = safeDecodeURIComponent(rawKey).trim();
    if (!key) continue;

    result[key] = safeDecodeURIComponent(rawVal).trim();
  }
  return result;
}

function readBooleanArg(args, key, fallback) {
  if (!args || typeof args !== "object" || !Object.prototype.hasOwnProperty.call(args, key)) {
    return fallback;
  }
  const raw = args[key];
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "number") {
    if (raw === 1) return true;
    if (raw === 0) return false;
    return fallback;
  }
  if (typeof raw === "string") {
    const lowered = raw.trim().toLowerCase();
    if (lowered === "true" || lowered === "1") return true;
    if (lowered === "false" || lowered === "0") return false;
  }
  return fallback;
}

function readNumberArg(args, key, fallback) {
  if (!args || typeof args !== "object" || !Object.prototype.hasOwnProperty.call(args, key)) {
    return fallback;
  }
  const raw = args[key];
  if (typeof raw === "number") {
    return Number.isFinite(raw) ? raw : fallback;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return fallback;
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  return fallback;
}

function buildHttpOptions({
  url,
  headers,
  body,
  timeoutMs = REQUEST_TIMEOUT_MS,
  direct = false,
  autoCookie = false,
} = {}) {
  const isLoon = isLoonRuntime();
  const options = {
    url,
    timeout: isLoon ? timeoutMs : Math.max(1, Math.ceil(timeoutMs / 1000)),
    "auto-cookie": Boolean(autoCookie),
  };

  if (headers !== undefined) {
    options.headers = headers;
  }
  if (body !== undefined) {
    options.body = body;
  }
  if (direct) {
    if (isLoon) {
      options.node = "DIRECT";
    } else {
      options.policy = "DIRECT";
    }
  }

  return options;
}

function createFinisher() {
  let doneCalled = false;
  return function finish(result) {
    if (doneCalled) return;
    doneCalled = true;
    if (arguments.length > 0) {
      $done(result);
    } else {
      $done();
    }
  };
}

function notify(subtitle, body, title = NOTIFY_TITLE) {
  $notification.post(title, subtitle, body);
}

function getHeader(headers, name) {
  if (!headers || typeof headers !== "object") return undefined;
  const target = name.toLowerCase();
  const keys = Object.keys(headers);
  for (let i = 0; i < keys.length; i++) {
    if (keys[i].toLowerCase() === target) {
      return headers[keys[i]];
    }
  }
  return undefined;
}

function normalizeCookie(rawCookie) {
  if (!rawCookie) return "";
  if (Array.isArray(rawCookie)) {
    return rawCookie
      .map((part) => String(part).trim())
      .filter(Boolean)
      .join("; ");
  }
  return String(rawCookie).trim();
}

function truncateText(text, maxLen = LOG_SNIPPET_MAX_LEN) {
  const str = String(text === undefined || text === null ? "" : text)
    .replace(/\s+/g, " ")
    .trim();
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen) + "...";
}

function toUtf8Bytes(str) {
  const input = String(str);
  const bytes = [];
  for (let i = 0; i < input.length; i++) {
    let code = input.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
      const low = input.charCodeAt(i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        i++;
        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        bytes.push(
          0xf0 | (code >> 18),
          0x80 | ((code >> 12) & 0x3f),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
      } else {
        bytes.push(0xef, 0xbf, 0xbd);
      }
    } else if (code >= 0xd800 && code <= 0xdfff) {
      bytes.push(0xef, 0xbf, 0xbd);
    } else {
      bytes.push(
        0xe0 | (code >> 12),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f)
      );
    }
  }
  return bytes;
}

function rotateLeft(value, bits) {
  return (value << bits) | (value >>> (32 - bits));
}

function toHex8(value) {
  const hex = (value >>> 0).toString(16);
  return hex.length < 8 ? "00000000".slice(hex.length) + hex : hex;
}

/**
 * 轻量纯 JS SHA-1 实现（UTF-8 编码，返回 40 位小写十六进制）
 */
function sha1(str) {
  const bytes = toUtf8Bytes(str);
  const bitLen = bytes.length * 8;

  bytes.push(0x80);
  while (bytes.length % 64 !== 56) {
    bytes.push(0x00);
  }

  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  bytes.push(
    (highBits >>> 24) & 0xff,
    (highBits >>> 16) & 0xff,
    (highBits >>> 8) & 0xff,
    highBits & 0xff,
    (lowBits >>> 24) & 0xff,
    (lowBits >>> 16) & 0xff,
    (lowBits >>> 8) & 0xff,
    lowBits & 0xff
  );

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;
  const words = new Array(80);

  for (let offset = 0; offset < bytes.length; offset += 64) {
    for (let i = 0; i < 16; i++) {
      const idx = offset + i * 4;
      words[i] =
        (bytes[idx] << 24) |
        (bytes[idx + 1] << 16) |
        (bytes[idx + 2] << 8) |
        bytes[idx + 3];
    }
    for (let i = 16; i < 80; i++) {
      words[i] = rotateLeft(
        words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16],
        1
      );
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i++) {
      let f;
      let k;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }

      const temp = (rotateLeft(a, 5) + f + e + k + words[i]) | 0;
      e = d;
      d = c;
      c = rotateLeft(b, 30);
      b = a;
      a = temp;
    }

    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
  }

  return toHex8(h0) + toHex8(h1) + toHex8(h2) + toHex8(h3) + toHex8(h4);
}

/**
 * 从 Cookie 中大小写无关提取 UID 的开头数字段（如 UID=12345678_D1_1700000000 -> "12345678"）
 */
function extractUserIdFromCookie(rawCookie) {
  const cookie = normalizeCookie(rawCookie);
  if (!cookie) return "";

  const segments = cookie.split(";");
  for (let i = 0; i < segments.length; i++) {
    const segment = segments[i].trim();
    if (!segment) continue;

    const eqIdx = segment.indexOf("=");
    if (eqIdx <= 0) continue;

    const name = segment.slice(0, eqIdx).trim().toLowerCase();
    if (name !== "uid") continue;

    const value = segment.slice(eqIdx + 1).trim();
    const match = value.match(/^(\d+)/);
    if (match && !/^0+$/.test(match[1])) {
      return match[1];
    }
    return "";
  }
  return "";
}

function safeDecodeFormComponent(value) {
  const normalized = String(value).replace(/\+/g, " ");
  try {
    return decodeURIComponent(normalized);
  } catch (_) {
    return normalized;
  }
}

function parseFormBody(body) {
  const params = {};
  if (typeof body !== "string" || !body.trim()) {
    return params;
  }

  const pairs = body.split("&");
  for (let i = 0; i < pairs.length; i++) {
    const pair = pairs[i];
    if (!pair) continue;

    const eqIdx = pair.indexOf("=");
    const rawKey = eqIdx >= 0 ? pair.slice(0, eqIdx) : pair;
    const rawVal = eqIdx >= 0 ? pair.slice(eqIdx + 1) : "";
    const key = safeDecodeFormComponent(rawKey).trim();
    if (!key) continue;

    params[key] = safeDecodeFormComponent(rawVal).trim();
  }
  return params;
}

function generateSignToken(userId, tokenTime) {
  return sha1(`${userId}-${SIGN_SALT}-${tokenTime}`);
}

function buildSignBody(auth, nowSeconds) {
  const tokenTime = Number.isFinite(nowSeconds)
    ? Math.floor(nowSeconds)
    : Math.floor(Date.now() / 1000);
  const token = generateSignToken(auth.userId, tokenTime);
  const pairs = [];

  if (auth.deviceId) {
    pairs.push(["device_id", auth.deviceId]);
  }
  if (auth.deviceName) {
    pairs.push(["device_name", auth.deviceName]);
  }
  pairs.push(["token", token]);
  pairs.push(["token_time", String(tokenTime)]);

  return pairs
    .map(([key, val]) => `${encodeURIComponent(key)}=${encodeURIComponent(val)}`)
    .join("&");
}

function parseNotifyAlways(argument) {
  const args = parseArguments(argument);
  return readBooleanArg(args, "notifyAlways", true);
}

function normalizeStoredAuth(rawObj) {
  if (!rawObj || typeof rawObj !== "object") return null;

  const cookie = normalizeCookie(rawObj.cookie);
  const userId = extractUserIdFromCookie(cookie);
  if (!cookie || !userId) return null;

  const trimOrEmpty = (v) => (typeof v === "string" ? v.trim() : "");
  return {
    url: DEFAULT_URL,
    cookie,
    userId,
    deviceId: trimOrEmpty(rawObj.deviceId),
    deviceName: trimOrEmpty(rawObj.deviceName),
    userAgent: trimOrEmpty(rawObj.userAgent) || DEFAULT_UA,
    acceptLanguage: trimOrEmpty(rawObj.acceptLanguage) || DEFAULT_ACCEPT_LANGUAGE,
    contentType: trimOrEmpty(rawObj.contentType) || DEFAULT_CONTENT_TYPE,
  };
}

function loadAuth() {
  const rawAuth = $persistentStore.read(AUTH_STORAGE_KEY);
  if (!rawAuth) {
    return { ok: false, reason: "missing" };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawAuth);
  } catch (_) {
    return { ok: false, reason: "corrupted" };
  }

  const auth = normalizeStoredAuth(parsed);
  if (!auth) {
    return { ok: false, reason: "invalid" };
  }

  return { ok: true, auth };
}

function isSameAuth(prev, next) {
  if (!prev || !next) return false;
  for (let i = 0; i < AUTH_COMPARE_FIELDS.length; i++) {
    const field = AUTH_COMPARE_FIELDS[i];
    if (prev[field] !== next[field]) {
      return false;
    }
  }
  return true;
}

function buildCapturedAuth(req, method, cookie, userId, existingAuth) {
  const headers = req.headers || {};
  const sameUser = Boolean(existingAuth && existingAuth.userId === userId);
  const form = method === "POST" && typeof req.body === "string" ? parseFormBody(req.body) : {};

  const deviceId = form.device_id || (sameUser ? existingAuth.deviceId : "");
  const deviceName = form.device_name || (sameUser ? existingAuth.deviceName : "");
  const userAgent =
    String(getHeader(headers, "user-agent") || "").trim() ||
    (sameUser ? existingAuth.userAgent : "") ||
    DEFAULT_UA;
  const acceptLanguage =
    String(getHeader(headers, "accept-language") || "").trim() ||
    (sameUser ? existingAuth.acceptLanguage : "") ||
    DEFAULT_ACCEPT_LANGUAGE;
  const contentType =
    String(getHeader(headers, "content-type") || "").trim() ||
    (sameUser ? existingAuth.contentType : "") ||
    DEFAULT_CONTENT_TYPE;

  return {
    url: DEFAULT_URL,
    cookie,
    userId,
    deviceId,
    deviceName,
    userAgent,
    acceptLanguage,
    contentType,
  };
}

/**
 * 模式一：从 115 App 积分签到请求中捕获 Cookie 与可选设备参数
 */
function saveAuth() {
  const finish = createFinisher();
  try {
    const req = typeof $request !== "undefined" && $request !== null ? $request : null;
    if (!req || typeof req.url !== "string" || !req.url.trim()) {
      return;
    }

    const headers = req.headers || {};
    if (String(getHeader(headers, PROBE_HEADER) || "") === PROBE_HEADER_VALUE) {
      console.log("检测到脚本自发签到请求，跳过凭据捕获");
      return;
    }

    const method = String(req.method || "").trim().toUpperCase();
    if (method !== "GET" && method !== "POST") {
      return;
    }

    const cookie = normalizeCookie(getHeader(headers, "cookie"));
    const userId = extractUserIdFromCookie(cookie);
    if (!cookie || !userId) {
      console.log("请求头中未找到有效 Cookie 或 UID，跳过保存");
      return;
    }

    const existingResult = loadAuth();
    const existingAuth = existingResult.ok ? existingResult.auth : null;
    const nextAuth = buildCapturedAuth(req, method, cookie, userId, existingAuth);

    if (isSameAuth(existingAuth, nextAuth)) {
      console.log("115 签到凭据无变化，跳过重复保存与通知");
      return;
    }

    $persistentStore.write(JSON.stringify(nextAuth), AUTH_STORAGE_KEY);
    $persistentStore.write(undefined, EXPIRED_NOTIFY_KEY);
    console.log(
      `115 签到凭据保存成功（method=${method}, hasDeviceId=${Boolean(nextAuth.deviceId)}）`
    );
    notify("凭据获取成功", "可在插件面板中关闭「获取凭据」开关");
  } catch (err) {
    console.log("捕获凭据异常: " + (err && err.message ? err.message : String(err)));
  } finally {
    finish({});
  }
}

function sendSignRequest(auth, callback) {
  const requestOptions = buildHttpOptions({
    url: DEFAULT_URL,
    timeoutMs: REQUEST_TIMEOUT_MS,
    direct: true,
    autoCookie: false,
    headers: {
      "Content-Type": auth.contentType || DEFAULT_CONTENT_TYPE,
      Accept: "*/*",
      "Accept-Encoding": "identity",
      "Accept-Language": auth.acceptLanguage || DEFAULT_ACCEPT_LANGUAGE,
      "User-Agent": auth.userAgent || DEFAULT_UA,
      Cookie: auth.cookie,
      [PROBE_HEADER]: PROBE_HEADER_VALUE,
    },
    body: buildSignBody(auth),
  });
  $httpClient.post(requestOptions, callback);
}

function extractResponseMessage(json) {
  const candidates = [json.message, json.msg, json.error, json.err_msg, json.errmsg];
  for (let i = 0; i < candidates.length; i++) {
    if (typeof candidates[i] === "string" && candidates[i].trim()) {
      return candidates[i].trim();
    }
  }
  return "";
}

function pickFirstPresent(obj, keys) {
  if (!obj || typeof obj !== "object") return null;
  for (let i = 0; i < keys.length; i++) {
    const val = obj[keys[i]];
    if (val !== undefined && val !== null && String(val).trim() !== "") {
      return String(val).trim();
    }
  }
  return null;
}

function formatSuccessDetail(json, fallbackMessage) {
  const data = json.data && typeof json.data === "object" ? json.data : {};
  const points = pickFirstPresent(data, ["points_num", "add_points", "points"]);
  const continuousDay = pickFirstPresent(data, ["continuous_day"]);
  const parts = [];

  if (points !== null) {
    const prefix = /^[+-]/.test(points) ? "" : "+";
    parts.push(`获得积分: ${prefix}${points}`);
  }
  if (continuousDay !== null) {
    parts.push(`连续签到: ${continuousDay} 天`);
  }

  if (parts.length > 0) {
    return parts.join(" | ");
  }
  return truncateText(fallbackMessage) || "今日积分签到已完成";
}

function parseSignResponse(status, rawData, responseHeaders) {
  if (status === 401 || status === 403) {
    return {
      kind: "auth_expired",
      detail: `HTTP ${status}`,
      snippet: truncateText(rawData),
    };
  }

  if (status < 200 || status >= 300) {
    return {
      kind: "http_error",
      status,
      snippet: truncateText(rawData),
    };
  }

  const contentType =
    String(getHeader(responseHeaders, "content-type") || "").trim() || "未知";
  const contentEncoding =
    String(getHeader(responseHeaders, "content-encoding") || "").trim() || "未知";

  let json;
  try {
    json = JSON.parse(rawData);
  } catch (err) {
    return {
      kind: "parse_error",
      message: err && err.message ? err.message : String(err),
      contentType,
      contentEncoding,
      snippet: truncateText(rawData),
    };
  }

  if (!json || typeof json !== "object" || Array.isArray(json)) {
    return {
      kind: "parse_error",
      message: "响应 JSON 不是有效对象",
      contentType,
      contentEncoding,
      snippet: truncateText(rawData),
    };
  }

  const message = extractResponseMessage(json);
  const stateExplicitlyFalse = json.state === false || json.state === 0;
  const isSuccess =
    json.state === true ||
    json.state === 1 ||
    (!stateExplicitlyFalse && (json.code === 0 || json.errno === 0));

  if (isSuccess) {
    return {
      kind: "success",
      detail: formatSuccessDetail(json, message),
    };
  }

  if (ALREADY_SIGNED_PATTERN.test(message)) {
    return {
      kind: "already_signed",
      detail: truncateText(message) || "今日已完成积分签到",
    };
  }

  if (AUTH_EXPIRED_PATTERN.test(message)) {
    return {
      kind: "auth_expired",
      detail: truncateText(message),
      snippet: truncateText(rawData),
    };
  }

  return {
    kind: "failed",
    detail: truncateText(message) || "接口返回异常，请查看 Loon 日志",
    snippet: truncateText(rawData),
  };
}

function clearExpiredNotifyFlag() {
  if ($persistentStore.read(EXPIRED_NOTIFY_KEY)) {
    $persistentStore.write(undefined, EXPIRED_NOTIFY_KEY);
  }
}

function handleExpiredAuth(outcome) {
  const detail = outcome.detail || outcome.snippet || "鉴权失效";
  console.log("凭据或鉴权失效: " + detail);
  if ($persistentStore.read(EXPIRED_NOTIFY_KEY)) {
    console.log("已发送过凭据失效提醒，本次跳过重复推送");
    return;
  }
  $persistentStore.write("1", EXPIRED_NOTIFY_KEY);
  notify("凭据已失效", "请重新开启「获取凭据」并打开 115 App 积分签到页");
}

function handleSignOutcome(outcome, notifyAlways) {
  if (outcome.kind === "success") {
    clearExpiredNotifyFlag();
    console.log("签到成功 | " + outcome.detail);
    if (notifyAlways) {
      notify("签到成功", outcome.detail);
    } else {
      console.log("已关闭成功推送，本次跳过通知");
    }
    return;
  }

  if (outcome.kind === "already_signed") {
    clearExpiredNotifyFlag();
    console.log("今日已签到 | " + outcome.detail);
    if (notifyAlways) {
      notify("今日已签到", outcome.detail);
    } else {
      console.log("已关闭成功推送，本次跳过通知");
    }
    return;
  }

  if (outcome.kind === "auth_expired") {
    handleExpiredAuth(outcome);
    return;
  }

  if (outcome.kind === "http_error") {
    console.log("HTTP 状态异常，响应摘要: " + outcome.snippet);
    notify("签到失败", `接口返回异常状态码 (${outcome.status || "未知"})，请稍后重试`);
    return;
  }

  if (outcome.kind === "parse_error") {
    console.log(
      `JSON 解析失败: ${outcome.message} | content-type=${outcome.contentType} | content-encoding=${outcome.contentEncoding} | 响应摘要: ${outcome.snippet}`
    );
    notify("签到失败", "接口响应格式异常，请查看 Loon 日志");
    return;
  }

  console.log(`签到失败: ${outcome.detail} | 响应摘要: ${outcome.snippet}`);
  notify("签到失败", outcome.detail);
}

/**
 * 模式二：使用本地凭据实时生成签名并执行每日积分签到
 */
function runSign() {
  const finish = createFinisher();
  try {
    const authResult = loadAuth();
    if (!authResult.ok) {
      if (authResult.reason === "missing") {
        console.log("本地无凭据，请先开启「获取凭据」并打开 115 App 积分签到页");
        notify("签到失败", "本地无凭据，请先开启「获取凭据」并打开 115 App 积分签到页");
      } else {
        console.log("本地凭据异常: " + authResult.reason);
        notify("凭据读取异常", "请重新开启「获取凭据」并打开 115 App 积分签到页");
      }
      finish();
      return;
    }

    const notifyAlways = parseNotifyAlways(typeof $argument !== "undefined" ? $argument : undefined);

    sendSignRequest(authResult.auth, function (errormsg, response, data) {
      try {
        if (errormsg) {
          console.log("签到请求失败: " + errormsg);
          notify("签到失败", "网络请求异常，请查看 Loon 日志");
          return;
        }

        const status = response && typeof response.status === "number" ? response.status : 0;
        console.log("Response Status: " + status);
        const outcome = parseSignResponse(status, data, response && response.headers);
        handleSignOutcome(outcome, notifyAlways);
      } catch (err) {
        console.log("处理签到响应异常: " + (err && err.message ? err.message : String(err)));
        notify("签到异常", "脚本处理响应时出错，请查看 Loon 日志");
      } finally {
        finish();
      }
    });
  } catch (err) {
    console.log("发起签到异常: " + (err && err.message ? err.message : String(err)));
    notify("签到异常", "脚本初始化失败，请查看 Loon 日志");
    finish();
  }
}

function main() {
  if (typeof $request !== "undefined" && $request !== null) {
    saveAuth();
  } else {
    runSign();
  }
}

if (typeof module === "undefined" || !module.exports) {
  main();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    AUTH_STORAGE_KEY,
    EXPIRED_NOTIFY_KEY,
    DEFAULT_URL,
    DEFAULT_UA,
    DEFAULT_ACCEPT_LANGUAGE,
    DEFAULT_CONTENT_TYPE,
    SIGN_SALT,
    PROBE_HEADER,
    PROBE_HEADER_VALUE,
    isLoonRuntime,
    parseArguments,
    readBooleanArg,
    readNumberArg,
    buildHttpOptions,
    createFinisher,
    getHeader,
    normalizeCookie,
    truncateText,
    sha1,
    extractUserIdFromCookie,
    parseFormBody,
    generateSignToken,
    buildSignBody,
    parseNotifyAlways,
    loadAuth,
    isSameAuth,
    saveAuth,
    sendSignRequest,
    parseSignResponse,
    handleSignOutcome,
    runSign,
    main,
  };
}
