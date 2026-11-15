import nodemailer from 'nodemailer'
import { escapeHtml, escapeTextarea, sanitizeLine, isAllowedActionUrl, normalizeEmail } from './security.js'

const SMTP_USER = process.env.SMTP_USERNAME
const SMTP_PASS = process.env.SMTP_PASSWORD
const FROM_EMAIL = process.env.SMTP_FROM_EMAIL || 'atc@dwflysim.cn'
const FROM_NAME = process.env.SMTP_FROM_NAME || 'ATC 管制员中心'
const ATC_URL = process.env.ATC_URL || 'http://localhost:5176'

let transporter = null

if (SMTP_USER && SMTP_PASS) {
  const SMTP_PORT = parseInt(process.env.SMTP_PORT || '587')
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST || 'smtp-relay.brevo.com',
    port: SMTP_PORT,
    secure: SMTP_PORT === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  })
  transporter.verify().catch(() => { transporter = null })
}

// 异步队列
const queue = []
let processing = false
async function processQueue() {
  if (processing || queue.length === 0) return
  processing = true
  while (queue.length > 0) {
    const task = queue.shift()
    try { await transporter.sendMail(task) } catch {}
  }
  processing = false
}
function enqueue(opts) { queue.push(opts); if (transporter) processQueue() }

function html({ title, body, action, actionUrl }) {
  // 安全(2026-11-07 审计 P2-23): 模板中的所有动态内容必须转义，
  // 否则调用方传入的 body/action 可注入任意 HTML（钓鱼链接、伪造表单）。
  const safeBody = body ? escapeTextarea(body) : ''
  const safeAction = action ? escapeHtml(action) : ''
  const safeActionUrl = actionUrl ? escapeHtml(actionUrl) : ''
  return `
    <div style="max-width:600px;margin:0 auto;font-family:sans-serif;">
      <div style="background:#0d47a1;padding:20px;text-align:center;border-radius:10px 10px 0 0;">
        <h1 style="color:#fff;margin:0;font-size:20px;">${escapeHtml(FROM_NAME)}</h1>
      </div>
      <div style="padding:30px;border:1px solid #e2e6ed;border-top:0;border-radius:0 0 10px 10px;">
        ${safeBody ? `<p style="font-size:14px;color:#1f2a3a;line-height:1.7;">${safeBody}</p>` : ''}
        ${safeAction && safeActionUrl ? `
          <div style="text-align:center;margin:24px 0;">
            <a href="${safeActionUrl}" style="display:inline-block;padding:12px 28px;background:#0d47a1;color:#fff;font-size:15px;font-weight:600;border-radius:8px;text-decoration:none;">${safeAction}</a>
          </div>
        ` : ''}
        <hr style="border:none;border-top:1px solid #f0f2f5;margin:24px 0;">
        <p style="font-size:12px;color:#8e96a4;text-align:center;">&copy; 2026 CW 模拟飞行 ATC 管制员中心</p>
      </div>
    </div>
  `
}

async function send(options) {
  if (!transporter) {
    console.log(`[Mailer Dev] To: ${options.to} | Subject: ${options.subject}`)
    return { success: true, devMode: true }
  }
  enqueue(options)
  return { success: true, queued: true }
}

/** 发送 ATC 通知邮件 */
export async function sendAtcMail(to, { subject, body, action, actionUrl }) {
  // 安全(2026-11-07 审计 P2-23): 邮件出口再做一次收敛——
  // 收件人必须是单个合法邮箱、按钮 URL 必须在白名单主机内，否则丢弃按钮（不发可疑链接）。
  const recipient = normalizeEmail(to)
  if (!recipient) {
    console.warn('[Mailer] 拒绝发送: 收件人不是单个合法邮箱')
    return { success: false, error: 'INVALID_RECIPIENT' }
  }
  let safeActionUrl = actionUrl || ''
  if (safeActionUrl && !isAllowedActionUrl(safeActionUrl)) {
    console.warn('[Mailer] 按钮 URL 主机不在白名单，已丢弃该按钮:', safeActionUrl)
    safeActionUrl = ''
  }
  return send({
    to: recipient,
    subject: `[ATC 管制员中心] ${sanitizeLine(subject, 120)}`,
    html: html({ title: subject, body, action, actionUrl: safeActionUrl }),
    from: `${FROM_NAME} <${FROM_EMAIL}>`
  })
}
