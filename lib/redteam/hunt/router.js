/**
 * 攻击面路由（router）——把"测出来的面"翻译成"下一步打什么"
 *
 * 上游 Claude-BugHunter 的核心不是"更狠的 payload"，而是**排序**：
 * 面很多、时间很少，先把（入口 × 漏洞类 × 可落地的技能）排成一张可执行清单。
 * 本仓已经有资产库、入口库、13 个测试维度、评分规则——缺的正是这一步：
 *
 *   entry(url/params) + asset(fingerprints)  →  class  →  hunt-* 技能  →  第一条 curl
 *
 * 三条硬约束（都是踩过坑才写下来的）：
 *   1. 只推**已安装**的技能（catalog.installedSkillNames 的 fail-closed）；
 *   2. 已经 negative / positive 的维度不再推（推了就是让人重复劳动，占额度）；
 *   3. blocked 的维度单独列为「够不着」，不算已覆盖 —— 报告里必须能看到它。
 */

import {
  CLASS_LABEL_ZH,
  CLASS_TO_DIM,
  DIM_TO_CLASS,
  installedSkillNames,
  probeFor,
  skillsFor,
  techSkills,
} from './catalog.js'

/**
 * 参数/路径关键词 → 漏洞类。权重决定排序，不是"命中即断言"。
 * 词表刻意保守：宁可少推一条，也不要把「/search?q=」推成 RCE。
 */
const KEYWORDS = [
  { re: /(^|[_\-.])(id|uid|guid|pid|user_?id|order_?id|account_?id|invoice_?id|no|num)([_\-.]|$)/i, cls: 'idor', weight: 30 },
  { re: /(^|[_\-.])(q|s|query|search|keyword|kw|filter|sort|order_?by|where|name|title)([_\-.]|$)/i, cls: 'sqli', weight: 22 },
  { re: /(^|[_\-.])(url|uri|link|src|dest|destination|target|host|domain|callback|webhook|feed|image|avatar|proxy)([_\-.]|$)/i, cls: 'ssrf', weight: 24 },
  { re: /(^|[_\-.])(redirect|return|next|continue|back|to|goto|r|u)([_\-.]|$)/i, cls: 'open-redirect', weight: 22 },
  { re: /(^|[_\-.])(file|filename|path|dir|folder|include|require|template|view|load|read|doc|download)([_\-.]|$)/i, cls: 'lfi', weight: 20 },
  { re: /(^|[_\-.])(page)([_\-.]|$)/i, cls: 'lfi', weight: 14 },
  { re: /(^|[_\-.])(cmd|exec|command|ping|shell|run|system|code)([_\-.]|$)/i, cls: 'rce', weight: 20 },
  { re: /(^|[_\-.])(xml|soap|wsdl|xsl|dtd|entity)([_\-.]|$)/i, cls: 'xxe', weight: 20 },
  { re: /(^|[_\-.])(tpl|theme|lang|locale|template)([_\-.]|$)/i, cls: 'ssti', weight: 16 },
  { re: /(^|[_\-.])(token|jwt|id_?token|assertion|saml)([_\-.]|$)/i, cls: 'jwt-crypto', weight: 16 },
  { re: /(^|[_\-.])(role|admin|is_?admin|privilege|scope|tenant|org|workspace)([_\-.]|$)/i, cls: 'auth-bypass', weight: 22 },
  { re: /(^|[_\-.])(otp|mfa|2fa|totp|captcha|sms_?code|verify_?code)([_\-.]|$)/i, cls: 'mfa', weight: 20 },
]

const PATH_HINTS = [
  { re: /graphql|gql/i, cls: 'graphql', weight: 30 },
  { re: /\.php(\?|$)/i, cls: 'sqli', weight: 12 },
  { re: /upload|attach|\/files?\//i, cls: 'file-upload', weight: 26 },
  { re: /oauth|openid|\/sso\/|saml|authorize|callback/i, cls: 'oauth', weight: 22 },
  { re: /login|signin|sign-in|\/auth\b/i, cls: 'auth-bypass', weight: 14 },
  { re: /reset|forgot|recover|password/i, cls: 'forgot-password', weight: 22 },
  { re: /\/api\/v\d|\/rest\/|\/rpc\b/i, cls: 'shadow-api', weight: 10 },
  { re: /ws|socket/i, cls: 'websocket', weight: 14 },
  { re: /export|download|report|invoice/i, cls: 'idor', weight: 14 },
  { re: /admin|manage|console|dashboard/i, cls: 'auth-bypass', weight: 16 },
  { re: /static\/|\.js$|\.map$/i, cls: 'source-leak', weight: 8 },
]

/** URL 拆成 host 与 path（容错无 scheme 输入）。 */
export function splitTarget(url) {
  const raw = String(url || '').trim()
  const noScheme = raw.includes('://') ? raw.split('://')[1] : raw.replace(/^\/\//, '')
  const hostEnd = noScheme.search(/[/?#]/)
  const host = (hostEnd === -1 ? noScheme : noScheme.slice(0, hostEnd)).toLowerCase()
  const rest = hostEnd === -1 ? '/' : noScheme.slice(hostEnd)
  return { host, path: rest }
}

/** 去掉 host 后的 host 名（含端口），闭包/去重用。 */
export function hostOf(url) {
  return splitTarget(url).host
}

function paramNames(entry) {
  const out = []
  const push = (v) => { if (typeof v === 'string' && v.trim() !== '' && !out.includes(v.trim())) out.push(v.trim()) }
  if (Array.isArray(entry.params)) for (const p of entry.params) push(typeof p === 'string' ? p : p && p.name)
  else if (typeof entry.params === 'string') {
    for (const chunk of entry.params.split(/[&,;\s]+/)) {
      const name = chunk.split('=')[0]
      if (name) push(name)
    }
  }
  // URL 查询串本身也是参数来源（入口表可能只存 url）
  const q = String(entry.url || '').split('?')[1]
  if (q) for (const chunk of q.split('&')) push(chunk.split('=')[0])
  return out
}

/**
 * 单个入口 → 候选漏洞类（带权重与理由）。
 * 返回按 weight 降序的 [{ cls, weight, why }]，同 cls 合并理由。
 */
export function inferClasses(entry) {
  const hits = new Map()
  const add = (cls, weight, why) => {
    if (!cls) return
    const prev = hits.get(cls)
    if (prev === undefined) hits.set(cls, { cls, weight, why: [why] })
    else {
      prev.weight = Math.max(prev.weight, weight)
      if (!prev.why.includes(why)) prev.why.push(why)
    }
  }

  for (const name of paramNames(entry)) {
    for (const rule of KEYWORDS) {
      if (rule.re.test(name)) add(rule.cls, rule.weight, `参数 ${name}`)
    }
  }
  const { path } = splitTarget(entry.url)
  for (const hint of PATH_HINTS) {
    if (hint.re.test(path)) add(hint.cls, hint.weight, `路径 ${path.slice(0, 60)}`)
  }
  const ct = String(entry.content_type || '').toLowerCase()
  if (ct.includes('xml')) add('xxe', 22, 'Content-Type=XML')
  if (String(entry.method || '').toUpperCase() === 'POST') add('csrf', 10, '状态变更 POST')
  /* JSON 本身不是 GraphQL 的信号（每个 REST 接口都发 JSON）。只有当路径/参数真的带
     graphql|gql 时才算 —— 否则每条 POST 都挂一条 graphql 建议，把该打的类挤下去。 */
  const label = splitTarget(entry.url).host.split('.')[0]
  if (/^(admin|manage|manager|console|dashboard|internal)$/.test(label)) add('auth-bypass', 18, `host ${label}.`)
  if (/\/api(\/|$)/i.test(path) && paramNames(entry).length === 0) add('shadow-api', 8, '裸 /api 根：先枚举接口')

  /* 维度本身就是最硬的信号：入口被登记成"有 13 个维度"，未测的每一条都是一份活。 */
  return [...hits.values()].sort((a, b) => b.weight - a.weight || a.cls.localeCompare(b.cls))
}

/** 维度状态：untested / testing / positive / negative / blocked（缺省 untested）。 */
function dimStatus(entry, dim) {
  const dims = entry && typeof entry.dims === 'object' && entry.dims !== null ? entry.dims : {}
  return dims[dim] || 'untested'
}

const CLOSED = new Set(['positive', 'negative'])

/**
 * 编排整场：返回可直接执行的工作清单。
 *
 * @param {object} input
 * @param {Array} input.entries  入口行（url/method/params/content_type/dims/asset_id）
 * @param {Array} input.assets   资产行（id/ip/primary_name/fingerprints:[{vendor,product,version,category}]）
 * @param {Set|null} input.installed 已安装技能名（null = 不可确认）
 * @param {number} [input.limit]
 * @param {boolean} [input.includeClosed]
 */
export function routeEngagement(input) {
  const entries = Array.isArray(input.entries) ? input.entries : []
  const assets = Array.isArray(input.assets) ? input.assets : []
  const installed = input.installed === undefined ? installedSkillNames() : input.installed
  const limit = Number.isFinite(input.limit) ? Math.max(1, Math.min(200, input.limit)) : 40

  const assetById = new Map(assets.map((a) => [a.id, a]))
  const techOf = (assetId) => {
    const asset = assetById.get(assetId) || {}
    const fps = Array.isArray(asset.fingerprints) ? asset.fingerprints : []
    /* 单个 token 各自返回：拼成一句话会让 techName() 把 "cloudflare cdn" 当成一个名字，
       于是永远匹配不上 TECH_SKILL。 */
    return fps.flatMap((f) => [f.product, f.vendor, f.category]).filter(Boolean)
  }

  const work = []
  const blocked = []
  const skipped = { closed: 0, no_class: 0 }

  for (const entry of entries) {
    const candidates = inferClasses(entry)
    if (candidates.length === 0) { skipped.no_class += 1; continue }
    const tech = techOf(entry.asset_id)
    const techSkillList = techSkills(tech, installed)

    for (const cand of candidates) {
      const dim = CLASS_TO_DIM[cand.cls]
      /* 不是 13 维里的类（graphql / business-logic…）就没有维度可查，
         按「未测」处理：它们只能靠 hunt 技能人工判断覆盖。 */
      const status = dim ? dimStatus(entry, dim) : 'untested'
      if (CLOSED.has(status) && input.includeClosed !== true) { skipped.closed += 1; continue }

      const skills = skillsFor(cand.cls, installed)
      const item = {
        host: hostOf(entry.url),
        url: entry.url,
        method: entry.method || 'GET',
        param: (() => {
          const names = paramNames(entry)
          return names.length > 0 ? names[0] : null
        })(),
        vuln_class: cand.cls,
        class_zh: CLASS_LABEL_ZH[cand.cls] || cand.cls,
        dim: dim || null,
        dim_status: status,
        skill: skills[0] || null,
        skills,
        tech_skills: techSkillList,
        probe: probeFor(cand.cls, entry.url, paramNames(entry)[0]),
        weight: cand.weight,
        why: cand.why.join('；'),
        asset_id: entry.asset_id ?? null,
      }

      if (status === 'blocked') {
        item.state = 'blocked'
        item.note = '够不着（WAF/封禁/登录失败）——**不算已覆盖**，报告里必须列为 caveat'
        blocked.push(item)
      } else {
        item.state = status === 'testing' ? 'in_progress' : 'never_tested'
        work.push(item)
      }
    }
  }

  work.sort((a, b) => b.weight - a.weight
    || String(a.host).localeCompare(String(b.host))
    || String(a.vuln_class).localeCompare(String(b.vuln_class)))

  return {
    generated_at: new Date().toISOString(),
    installed_skills: installed === null ? null : installed.size,
    counts: {
      entries: entries.length,
      assets: assets.length,
      work: work.length,
      blocked: blocked.length,
      skipped_closed: skipped.closed,
      skipped_no_class: skipped.no_class,
      returned: Math.min(limit, work.length),
    },
    work: work.slice(0, limit),
    blocked: blocked.slice(0, limit),
    note: installed === null
      ? '技能目录不可读：本次没有推荐任何技能（只给类与探针）。先跑一次 dsh 同步技能，或看 redteam_hunt_skills 报的路径。'
      : '按「未测」优先排序；positive/negative 的维度已跳过（include_closed=true 可取回）。',
  }
}

export { DIM_TO_CLASS, CLASS_LABEL_ZH }
