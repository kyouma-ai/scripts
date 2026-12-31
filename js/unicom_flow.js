/*
 * 跨端脚本（Loon / Surge / Stash / Shadowrocket）- 中国联通首页余量查询 (queryUserInfoSeven)
 * 支持：自动抓取凭据（防抖与防自触发） + 定时查询与低流量阈值预警 + 凭据过期提醒去重
 */

const AUTH_STORAGE_KEY = "unicom_home_auth_v1";
const EXPIRED_NOTIFY_KEY = "unicom_home_expired_notified_v1";
const NOTIFY_TITLE = "中国联通";
const ALERT_TITLE = "⚠️ 联通流量预警";
const NORMAL_TITLE = "中国联通余量提醒";
const UNPARSEABLE_TITLE = "中国联通余量提醒（无法校验阈值）";
const DEFAULT_UA = "ChinaUnicom4.x/13.2";
const REQUEST_TIMEOUT_MS = 10000;
const PROBE_HEADER = "X-Unicom-Probe";
const PROBE_HEADER_VALUE = "1";
const SUCCESS_CODE = "Y";
const LOG_SNIPPET_MAX_LEN = 240;

const UNIT_TO_GB = {
  TB: 1024,
  T: 1024,
  GB: 1,
  G: 1,
  MB: 1 / 1024,
  M: 1 / 1024,
  KB: 1 / (1024 * 1024),
  K: 1 / (1024 * 1024),
  B: 1 / (1024 * 1024 * 1024),
};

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

function parseLowFlowThreshold(argument) {
  const args = parseArguments(argument);
  const value = readNumberArg(args, "lowFlowGB", 0);
  return value > 0 ? value : 0;
}

/**
 * 将接口返回的流量数值统一换算为 GB；无法识别的数值或单位返回 null
 */
function parseToGB(flowItem) {
  if (!flowItem || flowItem.number === undefined || flowItem.number === null) {
    return null;
  }
  const cleaned = String(flowItem.number).replace(/[\s,]/g, "");
  if (!cleaned) return null;
  const val = Number(cleaned);
  if (!Number.isFinite(val)) return null;

  const unit = String(flowItem.unit || "").trim().toUpperCase();
  if (!Object.prototype.hasOwnProperty.call(UNIT_TO_GB, unit)) {
    return null;
  }
  return val * UNIT_TO_GB[unit];
}

function findItemByType(dataList, type) {
  return dataList.find((item) => item && item.type === type) || null;
}

function formatMetric(item, fallback = "未知") {
  if (!item || item.number === undefined || item.number === null) {
    return fallback;
  }
  const numText = String(item.number).trim();
  if (!numText) return fallback;
  const unitText = item.unit !== undefined && item.unit !== null ? String(item.unit).trim() : "";
  return unitText ? `${numText} ${unitText}` : numText;
}

function loadAuth() {
  const rawAuth = $persistentStore.read(AUTH_STORAGE_KEY);
  if (!rawAuth) {
    return { ok: false, reason: "missing" };
  }

  let auth;
  try {
    auth = JSON.parse(rawAuth);
  } catch (_) {
    return { ok: false, reason: "corrupted" };
  }

  if (
    !auth ||
    typeof auth !== "object" ||
    typeof auth.url !== "string" ||
    !auth.url.trim() ||
    typeof auth.cookie !== "string" ||
    !auth.cookie.trim()
  ) {
    return { ok: false, reason: "invalid" };
  }

  return {
    ok: true,
    auth: {
      url: auth.url.trim(),
      cookie: auth.cookie.trim(),
      ua: typeof auth.ua === "string" && auth.ua.trim() ? auth.ua.trim() : DEFAULT_UA,
    },
  };
}

/**
 * 模式一：从联通 App 首页请求中自动提取 URL、Cookie 和 User-Agent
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
      console.log("检测到脚本自发探测请求，跳过凭据抓取");
      return;
    }

    const cookieStr = normalizeCookie(getHeader(headers, "cookie"));
    if (!cookieStr) {
      console.log("请求头中未找到有效 Cookie，跳过保存");
      return;
    }

    const ua = String(getHeader(headers, "user-agent") || DEFAULT_UA).trim() || DEFAULT_UA;
    const serialized = JSON.stringify({
      url: req.url.trim(),
      cookie: cookieStr,
      ua: ua,
    });
    const existingRaw = $persistentStore.read(AUTH_STORAGE_KEY);

    if (existingRaw === serialized) {
      console.log("联通首页凭据无变化，跳过重复保存与通知");
      return;
    }

    $persistentStore.write(serialized, AUTH_STORAGE_KEY);
    $persistentStore.write(undefined, EXPIRED_NOTIFY_KEY);
    console.log("联通首页凭据保存成功");
    notify("凭据获取成功", "可在插件面板中关闭「获取凭据」开关");
  } catch (err) {
    console.log("抓取凭据异常: " + (err && err.message ? err.message : String(err)));
  } finally {
    finish({});
  }
}

function fetchUserInfo(auth, callback) {
  const requestOptions = buildHttpOptions({
    url: auth.url,
    timeoutMs: REQUEST_TIMEOUT_MS,
    direct: true,
    autoCookie: false,
    headers: {
      cookie: auth.cookie,
      "user-agent": auth.ua,
      accept: "*/*",
      "accept-language": "zh-Hans-CN;q=1.0",
      [PROBE_HEADER]: PROBE_HEADER_VALUE,
    },
  });
  if (isLoonRuntime()) {
    requestOptions.alpn = "h2";
  }
  $httpClient.get(requestOptions, callback);
}

function parseAccountSummary(rawData) {
  let res;
  try {
    res = JSON.parse(rawData);
  } catch (err) {
    return {
      ok: false,
      reason: "parse_error",
      message: err && err.message ? err.message : String(err),
    };
  }

  if (!res || typeof res !== "object") {
    return { ok: false, reason: "parse_error", message: "响应 JSON 不是有效对象" };
  }

  const dataList =
    res.code === SUCCESS_CODE && res.data && Array.isArray(res.data.dataList)
      ? res.data.dataList
      : null;

  if (!dataList) {
    return {
      ok: false,
      reason: "expired",
      code: res.code !== undefined ? String(res.code) : "unknown",
      desc: truncateText(res.desc || res.message || res.msg || ""),
    };
  }

  const flowItem = findItemByType(dataList, "flow");
  const feeItem = findItemByType(dataList, "fee");
  const voiceItem = findItemByType(dataList, "voice");
  const pointItem = findItemByType(dataList, "point");

  return {
    ok: true,
    summary: {
      flowText: formatMetric(flowItem),
      feeText: formatMetric(feeItem),
      voiceText: formatMetric(voiceItem),
      pointText: formatMetric(pointItem),
      flushTime: typeof res.flush_date_time === "string" ? res.flush_date_time.trim() : "",
      flowGB: parseToGB(flowItem),
    },
  };
}

function formatSummaryText(summary) {
  const subtitle = `剩余通用流量: ${summary.flowText} | 话费: ${summary.feeText}`;
  const body = [
    `语音: ${summary.voiceText} | 积分: ${summary.pointText}`,
    summary.flushTime,
  ]
    .filter(Boolean)
    .join("\n");
  return { subtitle, body };
}

function evaluateNotification(summary, lowFlowGB) {
  if (lowFlowGB <= 0) {
    return { shouldNotify: true, title: NORMAL_TITLE, reason: "always" };
  }
  if (summary.flowGB === null) {
    return { shouldNotify: true, title: UNPARSEABLE_TITLE, reason: "unparseable_flow" };
  }
  if (summary.flowGB < lowFlowGB) {
    return { shouldNotify: true, title: ALERT_TITLE, reason: "below_threshold" };
  }
  return { shouldNotify: false, title: null, reason: "above_threshold" };
}

function handleExpiredAuth(parsed) {
  const detail = parsed.desc ? `code=${parsed.code}, desc=${parsed.desc}` : `code=${parsed.code}`;
  console.log("登录态失效或接口异常: " + detail);
  if ($persistentStore.read(EXPIRED_NOTIFY_KEY)) {
    console.log("已发送过凭据过期提醒，本次跳过重复推送");
    return;
  }
  $persistentStore.write("1", EXPIRED_NOTIFY_KEY);
  notify("凭据已过期", "请重新开启「获取凭据」并打开联通 App 首页");
}

/**
 * 模式二：使用保存的凭据发起 GET 请求查询余量
 */
function queryUserInfo() {
  const finish = createFinisher();
  try {
    const authResult = loadAuth();
    if (!authResult.ok) {
      if (authResult.reason === "missing") {
        console.log("本地无凭据，请先开启「获取凭据」并打开联通 App 首页");
        notify("查询失败", "本地无凭据，请先打开联通 App 首页刷新");
      } else {
        console.log("本地凭据异常: " + authResult.reason);
        notify("凭据读取异常", "请重新开启「获取凭据」并打开联通 App 首页");
      }
      finish();
      return;
    }

    const lowFlowGB = parseLowFlowThreshold(typeof $argument !== "undefined" ? $argument : undefined);

    fetchUserInfo(authResult.auth, function (errormsg, response, data) {
      try {
        if (errormsg) {
          console.log("请求失败: " + errormsg);
          notify("余量查询失败", "网络请求异常，请查看 Loon 日志");
          return;
        }

        const status = response && typeof response.status === "number" ? response.status : 0;
        console.log("Response Status: " + status);
        if (status < 200 || status >= 300) {
          console.log("HTTP 状态异常，响应摘要: " + truncateText(data));
          notify("余量查询失败", `接口返回异常状态码 (${status || "未知"})，请稍后重试`);
          return;
        }

        const parsed = parseAccountSummary(data);
        if (!parsed.ok) {
          if (parsed.reason === "expired") {
            handleExpiredAuth(parsed);
          } else {
            console.log("JSON 解析失败: " + parsed.message + " | 响应摘要: " + truncateText(data));
            notify("数据解析失败", "接口响应格式异常，请查看 Loon 日志");
          }
          return;
        }

        if ($persistentStore.read(EXPIRED_NOTIFY_KEY)) {
          $persistentStore.write(undefined, EXPIRED_NOTIFY_KEY);
        }

        const { summary } = parsed;
        const { subtitle, body } = formatSummaryText(summary);
        console.log(`${subtitle} | ${body.replace(/\n/g, " | ")}`);

        const decision = evaluateNotification(summary, lowFlowGB);
        if (decision.shouldNotify) {
          if (decision.reason === "unparseable_flow") {
            console.log(`剩余流量原文「${summary.flowText}」无法换算为 GB，已兜底推送提醒`);
          }
          notify(subtitle, body, decision.title);
        } else {
          console.log(`当前剩余 ${summary.flowText}，未低于预警阈值 ${lowFlowGB} GB，跳过推送`);
        }
      } catch (err) {
        console.log("处理查询响应异常: " + (err && err.message ? err.message : String(err)));
        notify("余量查询异常", "脚本处理响应时出错，请查看 Loon 日志");
      } finally {
        finish();
      }
    });
  } catch (err) {
    console.log("发起余量查询异常: " + (err && err.message ? err.message : String(err)));
    notify("余量查询异常", "脚本初始化失败，请查看 Loon 日志");
    finish();
  }
}

function main() {
  if (typeof $request !== "undefined" && $request !== null) {
    saveAuth();
  } else {
    queryUserInfo();
  }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    AUTH_STORAGE_KEY,
    EXPIRED_NOTIFY_KEY,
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
    parseToGB,
    parseLowFlowThreshold,
    loadAuth,
    saveAuth,
    fetchUserInfo,
    parseAccountSummary,
    formatMetric,
    formatSummaryText,
    evaluateNotification,
    queryUserInfo,
    main,
  };
} else {
  main();
}
