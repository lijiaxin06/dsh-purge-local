/**
 * 性价比模型
 *
 *   cost_benefit = value / cost
 *
 * 排序用 cost_benefit，不用 CVSS，也不只用 impact —— 因为：
 *   · 高 CVSS 但需要管理员登录的 SQLi，不如一个未授权上传
 *   · RCE 落地不了（磁盘满 / disable_functions）等于零
 *   · 纯静态页的「钱包站」数据价值远低于有真实用户的站
 *
 * 四个必须自动推断、不能靠人填的字段：defense / landing / scale / spread。
 * 这一轮的 0 战果，全是因为 defense 估低了、landing 漏了、scale 虚高了。
 */

export const IMPACT_RANK = {
  rce: 100,
  'file-write': 90,
  sqli: 80,
  unauth: 70,
  'file-read': 60,
  ssrf: 50,
  privesc: 45,
  'info-leak': 25,
  dos: 5,
  xss: 3,
}

export const REACH_WEIGHT = {
  unauth: 1.0,
  /* 弱口令可达：宝塔 / phpStudy / phpMyAdmin 这类面板。
     它确实过了认证，但一道 8 位以内的口令挡不住字典，
     不能和「需要真实账号」同等对待，否则宝塔会被排到 PHP 后面去。 */
  'weak-cred': 1.6,
  'auth-user': 0.45,
  'auth-admin': 0.25,
  local: 0.05,
}

/** 业务类型 → 数据价值系数（1.0–3.0） */
export const BUSINESS_VALUE = {
  博彩: 3.0, 体育: 3.0, 棋牌: 3.0, 真人: 3.0, 电子: 2.8,
  钱包: 3.0, 加密: 2.8, 交易: 2.8, 支付: 3.0,
  成人: 2.2, 直播: 2.0,
  电商: 1.8, 金融: 1.8, 股票: 1.8,
  影视盗版: 1.2, 小说漫画: 1.2, 资源: 1.2,
  企业: 0.6, 通用: 1.0,
}

/** 漏洞类型 → 基础利用成本（1–10） */
export const BASE_COST = {
  'default-cred': 1.0,
  unauth: 1.5,
  'poc-rce': 2.0,
  'poc-upload': 3.0,
  sqli: 3.5,
  'ssrf-echo': 4.0,
  'ssrf-blind': 6.0,
  logic: 7.0,
  memory: 9.0,
  'engine-uaf': 10.0,
}

/** 落地限制（最贵的一项：拿到 RCE 但落不了地 = 0） */
export const LANDING_SIGNATURES = [
  { re: /No space left on device/i, level: 20.0, label: '磁盘 100% 满' },
  { re: /Read-only file system/i, level: 15.0, label: '只读文件系统' },
  { re: /open_basedir restriction in effect/i, level: 2.5, label: 'open_basedir 限制' },
  { re: /has been disabled for security reasons/i, level: 3.5, label: 'disable_functions' },
  { re: /Permission denied[^\n]{0,40}\/tmp/i, level: 3.0, label: '临时目录不可写' },
  { re: /Operation not permitted[^\n]{0,40}(execve|fork)/i, level: 3.5, label: 'exec 被禁' },
]

/** 防守强度特征 */
export const DEFENSE_SIGNATURES = [
  { re: /cf-ray|cloudflare/i, level: 4.0, label: 'Cloudflare' },
  { re: /TencentEdgeOne/i, level: 4.0, label: '腾讯 EdgeOne' },
  { re: /Ali-CDN|aliyuncs/i, level: 3.5, label: '阿里云 CDN' },
  { re: /safedog|安全狗/i, level: 3.5, label: '安全狗' },
  { re: /360wzws|360WebSafe/i, level: 3.0, label: '360 网站卫士' },
  { re: /yunsuo|云锁/i, level: 3.0, label: '云锁' },
  { re: /waf|拦截|blocked|访问被拒绝|安全验证/i, level: 3.0, label: 'WAF 拦截' },
]

function num(x, d = 1) {
  const n = Number(x)
  return Number.isFinite(n) && n > 0 ? n : d
}

/**
 * 收益侧
 * @param {object} p
 * @param {string} p.impact          漏洞影响类型（IMPACT_RANK 的 key）
 * @param {string} p.business        业务类型
 * @param {number} p.scale           规模系数 0.5–3.0
 * @param {number} p.spread          扩散系数 1.0–2.5
 * @param {number} p.controlChain    拿到后继续横向 1.0–1.5
 * @param {object} p.flags           { isStatic, vhostIdentical, hasAuth, hasPayment }
 */
export function calcValue(p) {
  const impactRank = IMPACT_RANK[p.impact] ?? 25
  let dataValue = BUSINESS_VALUE[p.business] ?? 1.0
  const f = p.flags || {}
  if (f.isStatic) dataValue *= 0.3
  if (f.vhostIdentical) dataValue *= 0.3
  if (f.hasAuth || f.hasPayment) dataValue *= 1.5
  dataValue = Math.min(Math.max(dataValue, 0.3), 3.0)

  const scale = num(p.scale, 1.0)
  const spread = num(p.spread, 1.0)
  const controlChain = num(p.controlChain, 1.0)
  const score = impactRank * dataValue * scale * spread * controlChain

  return {
    score: Math.round(score),
    breakdown: { impactRank, dataValue: +dataValue.toFixed(2), scale, spread, controlChain },
  }
}

/**
 * 成本侧
 * @param {object} p
 * @param {number} p.baseCost        1–10
 * @param {number} p.precondition    1.0–3.0
 * @param {number} p.defense         1.0–5.0
 * @param {number} p.landing         1.0–20.0
 * @param {number} p.timing          1.0–3.0
 */
export function calcCost(p) {
  const baseCost = num(p.baseCost, 3)
  const precondition = num(p.precondition, 1.0)
  const defense = num(p.defense, 1.0)
  const landing = num(p.landing, 1.0)
  const timing = num(p.timing, 1.0)
  const score = baseCost * precondition * defense * landing * timing
  return {
    score: +score.toFixed(2),
    breakdown: { baseCost, precondition, defense, landing, timing },
  }
}

export function gradeOf(cb) {
  if (!Number.isFinite(cb)) return 'D'
  if (cb >= 30) return 'S'
  if (cb >= 15) return 'A'
  if (cb >= 6) return 'B'
  if (cb >= 2) return 'C'
  return 'D'
}

export const GRADE_ACTION = {
  S: '立刻打',
  A: '优先打',
  B: '排队打',
  C: '有空再说',
  D: '放弃',
}

/** 从任意文本识别落地限制（错误页 / phpinfo / 报错信息） */
export function detectLanding(text) {
  const s = String(text || '')
  for (const sig of LANDING_SIGNATURES) {
    if (sig.re.test(s)) return { level: sig.level, label: sig.label }
  }
  return { level: 1.0, label: '无落地限制' }
}

/** 从响应头识别防守强度 */
export function detectDefense(headersText) {
  const s = String(headersText || '')
  for (const sig of DEFENSE_SIGNATURES) {
    if (sig.re.test(s)) return { level: sig.level, label: sig.label }
  }
  return { level: 1.0, label: '无 WAF 特征' }
}

/** 规模：区分「真站群」与「DNS 别名」 */
export function inferScale({ domainCount = 0, vhostIdentical = false }) {
  if (vhostIdentical) return 0.5
  if (domainCount >= 100) return 3.0
  if (domainCount >= 20) return 2.0
  if (domainCount >= 3) return 1.5
  return 1.0
}

/** 扩散：有 git remote 或家族规模大，一定有横向价值 */
export function inferSpread({ familyKind, familySize = 0 }) {
  if (familyKind === 'git_remote') return 2.5
  if (familySize >= 10) return 2.5
  if (familySize >= 3) return 1.8
  if (familySize >= 2) return 1.3
  return 1.0
}

/**
 * 一站式：给出完整性价比评价
 */
export function evaluate(input) {
  const value = calcValue(input)
  const cost = calcCost(input)
  const cb = cost.score > 0 ? +(value.score / cost.score).toFixed(2) : 0
  let grade = gradeOf(cb)

  /*
   * 落地阻断：磁盘满(20) / 只读文件系统(15) 这两种情况下，
   * 任何需要写文件的利用（RCE 落 shell、上传 webshell、改 nginx 劫持）都必然失败。
   * 此时不管 value 多大，都不能算「该打」——只能当情报沉淀。
   * 这是 154.31.229.136 那轮的教训：源码+凭据全拿到，磁盘满导致一分没得。
   */
  const landing = cost.breakdown.landing
  const landingBlocked = landing >= 15
  const landingSensitive = input.impact === 'rce' || input.impact === 'file-write'
  if (landingBlocked && landingSensitive) grade = 'D'

  return {
    value,
    cost,
    cost_benefit: cb,
    grade,
    action: landingBlocked && landingSensitive
      ? '落地被阻断：仅做情报采集，不投入利用'
      : GRADE_ACTION[grade],
    recommended: !(landingBlocked && landingSensitive) && (grade === 'S' || grade === 'A'),
    landing_blocked: landingBlocked,
  }
}
