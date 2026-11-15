import jwt from 'jsonwebtoken'
// 安全(2026-11-07 审计 P1-13): 删除硬编码兜底密钥，统一从 config.js 导入。
// config.js 在 JWT_SECRET 缺失/过短/命中已知弱默认值时会直接退出进程（fail-closed），
// 因此这里拿到的密钥一定存在，漏配环境变量时服务根本不会启动。
import { JWT_SECRET } from '../config.js'

export function authenticate(req, res, next) {
  const header = req.headers.authorization
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: '请先登录' })
  }
  try {
    // 显式限定算法白名单，避免 alg 混淆类攻击
    const decoded = jwt.verify(header.slice('Bearer '.length), JWT_SECRET, { algorithms: ['HS256'] })
    req.user = decoded
    next()
  } catch {
    return res.status(401).json({ success: false, message: '登录已过期' })
  }
}

export function requireInstructor(req, res, next) {
  const allowed = [8, 9, 10, 11, 12]  // I1, I2, I3, SUP, ADM
  if (!allowed.includes(req.user?.fsdLevel ?? 0)) {
    return res.status(403).json({ success: false, message: '需要教员或管理员权限' })
  }
  next()
}

export function requireAdmin(req, res, next) {
  if ((req.user?.fsdLevel ?? 0) < 11) {
    return res.status(403).json({ success: false, message: '需要管理员权限' })
  }
  next()
}
