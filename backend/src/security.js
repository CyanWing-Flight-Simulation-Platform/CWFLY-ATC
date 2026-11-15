/**
 * ATC 后端通用安全工具（2026-11-07 审计 P2-23 整改）
 *
 * 职责：
 *   1. 邮件收件人 / 按钮 URL 白名单校验（防止平台邮件被当作钓鱼信道）
 *   2. HTML 转义（邮件模板注入：body / action 文本）
 *   3. 轻量内存限流（不引入新的 npm 依赖，仅作敏感端点的兜底）
 *
 * 说明：本模块只做纯校验，不发起任何网络请求、不读写数据库。
 */

/** HTML 转义：拼接进邮件 HTML 模板的动态文本必须经过此函数 */
export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

/** 多行纯文本 → 转义后保留换行（邮件正文） */
export function escapeTextarea(value) {
  return escapeHtml(String(value ?? '').replace(/\r\n?/g, '\n')).replace(/\n/g, '<br>')
}

/** 单行文本清洗：去掉 CR/LF 与首尾空白，限制长度（防邮件头注入 / 超长内容） */
export function sanitizeLine(value, maxLen = 200) {
  return String(value ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen)
}

// RFC 5321 简化校验：单地址、无列表分隔符、无头注入字符
const EMAIL_RE =
  /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/

/**
 * 校验并规范化「单个」收件人邮箱。
 * 明确拒绝：多个地址（, ;）、显示名（<>）、头注入字符（CR/LF/Tab）、超长地址。
 * @returns {string|null} 规范化后的小写邮箱，非法返回 null
 */
export function normalizeEmail(value) {
  if (typeof value !== 'string') return null
  const email = value.trim().toLowerCase()
  if (!email || email.length > 254) return null
  if (/[,;:<>"'\\\s]/.test(email)) return null
  if (!EMAIL_RE.test(email)) return null
  return email
}

/** 允许的收件人域名白名单（来自环境变量，逗号分隔，小写、去空） */
export function getRecipientAllowedDomains() {
  return new Set(
    String(process.env.MAIL_RECIPIENT_ALLOWED_DOMAINS || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  )
}

/**
 * 邮件按钮 URL 主机白名单：
 * ATC_URL / FRONTEND_URL / MAIN_API 的主机 + MAIL_ACTION_URL_ALLOWED_HOSTS 显式补充。
 */
export function getActionUrlAllowedHosts() {
  const hosts = new Set()
  const addUrl = (raw) => {
    if (!raw) return
    try {
      const host = new URL(String(raw)).hostname.toLowerCase()
      if (host) hosts.add(host)
    } catch {
      /* 配置不是合法 URL 时忽略 */
    }
  }
  addUrl(process.env.ATC_URL || 'http://localhost:5176')
  addUrl(process.env.FRONTEND_URL)
  addUrl(process.env.MAIN_API || 'https://api.cwflysim.cn/api')
  for (const item of String(process.env.MAIL_ACTION_URL_ALLOWED_HOSTS || '').split(',')) {
    const host = item.trim().toLowerCase()
    if (host) hosts.add(host)
  }
  return hosts
}

/**
 * 邮件按钮 URL 校验：必须是 http(s) 绝对地址、不含凭据、主机在白名单内。
 * @returns {boolean}
 */
export function isAllowedActionUrl(value) {
  if (typeof value !== 'string' || !value) return false
  let parsed
  try {
    parsed = new URL(value)
  } catch {
    return false
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false
  if (parsed.username || parsed.password) return false
  return getActionUrlAllowedHosts().has(parsed.hostname.toLowerCase())
}

// ===== 轻量内存限流（敏感端点兜底；PM2 多实例下按实例计数，不作为唯一防线） =====
const rateBuckets = new Map()

/**
 * 命中限流返回 true。
 * @param {string} key 限流键（如 `mail:${ip}`）
 * @param {number} max 窗口内最大次数
 * @param {number} windowMs 窗口毫秒
 */
export function hitRateLimit(key, max, windowMs) {
  const now = Date.now()
  const hits = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs)
  if (hits.length >= max) {
    rateBuckets.set(key, hits)
    return true
  }
  hits.push(now)
  rateBuckets.set(key, hits)
  // 防内存膨胀：桶过多时清理已过期的键
  if (rateBuckets.size > 5000) {
    for (const [k, v] of rateBuckets) {
      if (!v.length || now - v[v.length - 1] > windowMs) rateBuckets.delete(k)
    }
  }
  return false
}
