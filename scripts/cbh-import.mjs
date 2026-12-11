#!/usr/bin/env node
/**
 * cbh-import.mjs —— 把 Claude-BugHunter 的 hunt-* 技能语料转成 dsh-purge 的红队技能。
 *
 * 来源：github.com/elementalsouls/Claude-BugHunter（内容 CC BY 4.0，代码 MIT）。
 * 转换不是"复制粘贴"：上游是 Claude Code 的 <dir>/SKILL.md + 两条 Claude-only 通道
 * （slash 命令、/hunt 引擎）。dsh 的技能是**扁平的 `<name>.md`**，加载器只认
 * frontmatter 的 name/description，超长 description 会挤爆目录。所以这里做三件事：
 *
 *   1. 扁平化：skills/<name>/SKILL.md → skills/redteam/<name>.md
 *   2. 收口 metadata：frontmatter 只留 name + description（截断到 300 字符，按词边界），
 *      其余字段（sources / report_count）落到正文，避免被加载器丢弃后又悄悄消失；
 *   3. 加适配层：正文前插入本仓的落地约定（工具名、证据分级、覆盖维度），
 *      让上游"方法论"直接对准 redteam_* 工具，而不是让模型自己猜该写哪个库。
 *
 * 幂等：重跑只覆盖由本脚本生成的文件（manifest 里登记的），用户手改的同名技能不动。
 *
 * 用法：
 *   node scripts/cbh-import.mjs [--source <cbh 克隆目录>] [--out <技能目录>] [--force]
 */

import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
const PKG = resolve(HERE, '..')

const MANIFEST = '.cbh-manifest.json'
const DESCRIPTION_MAX = 300
const NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/

/** 上游技能名 → 中文短标签（用于 description 前缀与标题，中文提问也能命中）。 */
const ZH_LABEL = {
  'apk-redteam-pipeline': '安卓 APK 红队流水线',
  'bb-local-toolkit': '赏金本地工具箱',
  'bb-methodology': '赏金方法论（6 阶段）',
  'bug-bounty': '赏金作业规程',
  'bugcrowd-reporting': 'Bugcrowd 报告与 VRT',
  'cloud-iam-deep': '云 IAM 深度（凭据后升级）',
  'enterprise-vpn-attack': '企业 VPN 设备攻击（Cisco/Fortinet/Citrix/Pulse）',
  'evidence-hygiene': '证据卫生（脱敏/去 PII）',
  'exploit-completion': '利用完成度（打到可证明）',
  'hunt-api-misconfig': 'API 配置错误',
  'hunt-aspnet': 'ASP.NET / NTLM 面',
  'hunt-ato': '账号接管 ATO',
  'hunt-auth-bypass': '认证绕过',
  'hunt-brute-force': '爆破与限速绕过',
  'hunt-business-logic': '业务逻辑漏洞',
  'hunt-cache-poison': 'Web 缓存投毒',
  'hunt-captcha-bypass': '验证码绕过',
  'hunt-cicd': 'CI/CD 与流水线',
  'hunt-clickjacking': '点击劫持',
  'hunt-cloud-misconfig': '云存储/桶配置错误',
  'hunt-cors': 'CORS 配置错误',
  'hunt-csrf': 'CSRF',
  'hunt-deserialization': '反序列化',
  'hunt-dispatch': '技能分派（上游调度器）',
  'hunt-dom': 'DOM XSS / 前端',
  'hunt-exceptional-conditions': '异常条件与报错泄露',
  'hunt-file-upload': '文件上传',
  'hunt-fintech-graphql': '金融 GraphQL',
  'hunt-forgot-password': '找回密码链路',
  'hunt-graphql': 'GraphQL',
  'hunt-grpc': 'gRPC',
  'hunt-host-header': 'Host 头攻击',
  'hunt-html-injection': 'HTML 注入',
  'hunt-http-smuggling': 'HTTP 请求走私',
  'hunt-idor': '越权 IDOR/BOLA',
  'hunt-jwt-crypto': 'JWT 与密钥混淆',
  'hunt-k8s': 'Kubernetes / 容器面',
  'hunt-laravel': 'Laravel',
  'hunt-ldap': 'LDAP 注入',
  'hunt-lfi': '文件包含/读取 LFI',
  'hunt-llm-ai': 'LLM/AI 应用攻击',
  'hunt-mfa-bypass': 'MFA 绕过',
  'hunt-misc': '杂项兜底',
  'hunt-nextjs': 'Next.js',
  'hunt-nodejs': 'Node.js',
  'hunt-nosqli': 'NoSQL 注入',
  'hunt-ntlm-info': 'NTLM 信息泄露',
  'hunt-oauth': 'OAuth / OIDC',
  'hunt-open-redirect': '开放重定向',
  'hunt-race-condition': '条件竞争',
  'hunt-rag-vector': 'RAG / 向量库',
  'hunt-rce': '命令注入与 RCE',
  'hunt-saml': 'SAML / SSO',
  'hunt-session': '会话与令牌生命周期',
  'hunt-shadow-api': '影子 API / 老版本接口',
  'hunt-sharepoint': 'SharePoint',
  'hunt-source-leak': '源码与密钥泄露',
  'hunt-spa-api': 'SPA 前端接口面',
  'hunt-springboot': 'Spring Boot / Actuator',
  'hunt-sqli': 'SQL 注入',
  'hunt-ssrf': 'SSRF',
  'hunt-ssti': '模板注入 SSTI',
  'hunt-subdomain': '子域接管',
  'hunt-tls-network': 'TLS / DNS / 邮件认证',
  'hunt-websocket': 'WebSocket',
  'hunt-xss': 'XSS',
  'hunt-xxe': 'XXE',
  'ios-redteam-pipeline': 'iOS 红队流水线',
  'm365-entra-attack': 'M365 / Entra ID 攻击链',
  'meme-coin-audit': 'Meme 币合约审计',
  'mid-engagement-ir-detection': '演练中被蓝队发现的迹象',
  'offensive-osint': '攻击性 OSINT',
  'okta-attack': 'Okta 攻击链',
  'osint-methodology': 'OSINT 方法论',
  'recon-scope-triage': '侦察范围与分级',
  'redteam-mindset': '红队心态与纪律',
  'redteam-report-template': '红队交付物模板',
  'regression-hunting': '回归面狩猎（新上线差异）',
  'report-writing': '报告写作',
  'security-arsenal': '工具与命令弹药库',
  'supply-chain-attack-recon': '供应链侦察',
  'triage-validation': '三分类与 7 问闸门',
  'vmware-vcenter-attack': 'vCenter / Workspace ONE',
  'web2-recon': 'Web 侦察',
  'web3-audit': 'Web3 审计',
}

/** 正文前插入的适配层：把上游方法论钉到本仓工具与证据模型上。 */
const ADAPT = [
  '> **dsh-purge 适配层（Claude-BugHunter 移植）**',
  '> - 取活：`redteam_entry_untested`（还有哪些入口/维度没测）、`redteam_asset_query`（面在哪）、`redteam_vuln_intel_list`（组件版本 → Nday）。',
  '> - 落账：结论必须落 `redteam_evidence_record`（observed 才算证据，derived/inferred 要标），再 `redteam_vuln_update`；只在聊天里说"验证过"不算。',
  '> - 覆盖：测完一个维度就 `redteam_entry_mark`（positive/negative/blocked），blocked 不等于已覆盖。',
  '> - 复用：同栈历史用 `redteam_memory_recall`，命中率排序用 `redteam_metrics`，别再从头试错。',
  '> - 流程：`redteam_hunt_route` 给出「入口 → 漏洞类 → 该加载哪个技能 → 第一条 curl」。',
  '> - 原文署名：Sachin Sharma / Claude-BugHunter（内容 CC BY 4.0，代码 MIT）。仅用于自有资产或书面授权目标。',
  '',
  '---',
  '',
].join('\n')

function parseFrontmatter(text) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(text)
  if (!m) return { data: {}, body: text }
  const data = {}
  for (const line of m[1].split(/\r?\n/)) {
    const hit = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(line)
    if (!hit) continue
    let value = hit[2].trim()
    if (/^['"].*['"]$/.test(value)) value = value.slice(1, -1)
    data[hit[1]] = value
  }
  return { data, body: text.slice(m[0].length) }
}

/** 按词边界截断，保留可读的收尾（不截半个单词/半个引号）。 */
export function clampDescription(text, max = DESCRIPTION_MAX) {
  const flat = String(text || '').replace(/\s+/g, ' ').trim()
  if (flat.length <= max) return flat
  let cut = flat.slice(0, max)
  const at = cut.lastIndexOf(' ')
  if (at > max * 0.6) cut = cut.slice(0, at)
  return cut.replace(/[,;:.\-–—(\s]+$/, '') + ' …'
}

function readManifest(outDir) {
  try {
    const raw = JSON.parse(readFileSync(join(outDir, MANIFEST), 'utf8'))
    return Array.isArray(raw?.generated) ? raw : { generated: [] }
  } catch {
    return { generated: [] }
  }
}

export function convertSkill(name, text) {
  const { data, body } = parseFrontmatter(text)
  const upstreamName = (data.name || name).trim()
  if (!NAME_RE.test(upstreamName)) {
    throw new Error(`非法技能名（非 kebab-case）：${upstreamName}（来自 ${name}）`)
  }
  const label = ZH_LABEL[upstreamName] || ''
  const upstreamDesc = data.description || ''
  const description = clampDescription(
    (label ? `CBH·${label}｜` : 'CBH 移植｜') + upstreamDesc,
  )
  const meta = []
  if (data.sources) meta.push(`- 上游 sources：${data.sources}`)
  if (data.report_count) meta.push(`- 上游统计报告数：${data.report_count}`)
  const head = [
    '---',
    `name: ${upstreamName}`,
    `description: ${JSON.stringify(description)}`,
    '---',
    '',
    `# ${label || upstreamName}（${upstreamName}）`,
    '',
    ADAPT.trimEnd(),
    '',
    meta.length > 0 ? meta.join('\n') + '\n\n---\n' : '',
    body.replace(/^\s+/, ''),
  ].join('\n')
  return { name: upstreamName, label, description, content: head }
}

function main(argv) {
  const args = { source: join(PKG, 'vendor', 'cbh'), out: join(PKG, 'skills', 'redteam'), force: false }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--source') args.source = resolve(argv[++i] || '')
    else if (a === '--out') args.out = resolve(argv[++i] || '')
    else if (a === '--force') args.force = true
    else if (a === '--help' || a === '-h') {
      process.stdout.write('用法：node scripts/cbh-import.mjs [--source DIR] [--out DIR] [--force]\n')
      return 0
    }
  }
  const sourceSkills = join(args.source, 'skills')
  if (!existsSync(sourceSkills)) {
    process.stderr.write(`找不到上游技能目录：${sourceSkills}\n先把 Claude-BugHunter 克隆到 vendor/cbh，或用 --source 指过去。\n`)
    return 2
  }
  mkdirSync(args.out, { recursive: true })
  const manifest = readManifest(args.out)
  const owned = new Set(manifest.generated.map((x) => x.name))

  const converted = []
  const errors = []
  for (const entry of readdirSync(sourceSkills).sort()) {
    const dir = join(sourceSkills, entry)
    try { if (!statSync(dir).isDirectory()) continue } catch { continue }
    const file = join(dir, 'SKILL.md')
    if (!existsSync(file)) continue
    try {
      const out = convertSkill(entry, readFileSync(file, 'utf8'))
      const dest = join(args.out, out.name + '.md')
      if (existsSync(dest) && !owned.has(out.name) && !args.force) {
        errors.push(`${out.name}: 目标文件已存在且不是本脚本生成的，跳过（--force 覆盖）`)
        continue
      }
      writeFileSync(dest, out.content)
      converted.push({ name: out.name, label: out.label, bytes: Buffer.byteLength(out.content) })
    } catch (e) {
      errors.push(`${entry}: ${e.message}`)
    }
  }

  writeFileSync(join(args.out, MANIFEST), JSON.stringify({
    schema: 1,
    upstream: 'https://github.com/elementalsouls/Claude-BugHunter',
    license: 'content CC BY 4.0 / code MIT',
    generated_at: new Date().toISOString(),
    generated: converted.map((c) => ({ name: c.name, label: c.label })),
  }, null, 2) + '\n')

  const total = converted.reduce((n, c) => n + c.bytes, 0)
  process.stdout.write(`cbh-import: ${converted.length} 个技能 → ${args.out}（${(total / 1024).toFixed(0)} KB）\n`)
  for (const err of errors) process.stdout.write(`  ! ${err}\n`)
  return errors.length > 0 ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2))
}
