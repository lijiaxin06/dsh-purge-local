/**
 * 狩猎知识目录（catalog）——Claude-BugHunter 的 skill_map 移植版
 *
 * 上游 skill_map.py 解决一个具体问题：**发现了一堆攻击面，然后呢？**
 *   surface（入口/参数）→ 漏洞类 → 该加载哪个 hunt-* 技能 → 第一条 curl 打什么
 * 这里保留它的三张表与两条硬约束：
 *
 *   · 只指向**已安装**的技能。技能目录读不到 ≠ 全都装了；读不到就一条都不推荐
 *     （上游 `_present() -> None` 的 fail-closed 语义，别改成"默认都有"）。
 *   · 探针里的 URL 来自被测算站（form action / 跳转参数），是攻击者可控的；
 *     模板用双引号包 URL 再交给 shell，所以 `"` `$` `` ` `` `\` 与控制字符必须先百分号编码，
 *     否则「生成一条 curl」就等于「执行对方写好的命令」。
 *
 * 与上游的差异：上游按 `hunt-*` 名字判存在；本仓还多两类技能根
 * （包内 skills/redteam、$DSH_HOME/redteam/skills、$DSH_HOME/skills），统一扫。
 */

import { existsSync, readdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

/** 漏洞类 → 技能（一个类可能对应多条技能：主技能在前）。 */
export const CLASS_SKILL = {
  sqli: ['hunt-sqli'],
  nosqli: ['hunt-nosqli'],
  xss: ['hunt-xss', 'hunt-dom'],
  ssrf: ['hunt-ssrf'],
  idor: ['hunt-idor'],
  'open-redirect': ['hunt-open-redirect'],
  lfi: ['hunt-lfi'],
  ssti: ['hunt-ssti'],
  rce: ['hunt-rce'],
  xxe: ['hunt-xxe'],
  'auth-bypass': ['hunt-auth-bypass', 'hunt-session'],
  ato: ['hunt-ato', 'hunt-forgot-password'],
  'llm-ai': ['hunt-llm-ai'],
  'rag-vector': ['hunt-rag-vector', 'hunt-llm-ai'],
  saml: ['hunt-saml'],
  oauth: ['hunt-oauth'],
  mfa: ['hunt-mfa-bypass'],
  graphql: ['hunt-graphql'],
  'fintech-graphql': ['hunt-fintech-graphql', 'hunt-graphql'],
  csrf: ['hunt-csrf'],
  cors: ['hunt-cors'],
  clickjacking: ['hunt-clickjacking'],
  'info-leak': ['hunt-source-leak', 'hunt-api-misconfig'],
  secret: ['hunt-source-leak'],
  'shadow-api': ['hunt-shadow-api', 'hunt-source-leak'],
  'spa-api': ['hunt-spa-api', 'hunt-source-leak'],
  deserialization: ['hunt-deserialization'],
  'file-upload': ['hunt-file-upload'],
  'host-header': ['hunt-host-header'],
  'http-smuggling': ['hunt-http-smuggling'],
  'cache-poison': ['hunt-cache-poison'],
  'race-condition': ['hunt-race-condition'],
  'business-logic': ['hunt-business-logic'],
  'brute-force': ['hunt-brute-force'],
  'captcha-bypass': ['hunt-captcha-bypass'],
  'forgot-password': ['hunt-forgot-password', 'hunt-ato'],
  'jwt-crypto': ['hunt-jwt-crypto', 'hunt-ato'],
  websocket: ['hunt-websocket'],
  'html-injection': ['hunt-html-injection', 'hunt-xss'],
  'exceptional-conditions': ['hunt-exceptional-conditions', 'hunt-source-leak'],
  cicd: ['hunt-cicd'],
  k8s: ['hunt-k8s'],
  'cloud-misconfig': ['hunt-cloud-misconfig'],
  ldap: ['hunt-ldap'],
  'ntlm-info': ['hunt-ntlm-info'],
  'tls-network': ['hunt-tls-network'],
  'subdomain-takeover': ['hunt-subdomain'],
}

/** 识别到的技术栈 → 该技术专属技能（target 级，不绑单个漏洞类）。 */
export const TECH_SKILL = {
  'next.js': ['hunt-nextjs'],
  'node.js': ['hunt-nodejs'],
  react: ['hunt-dom'],
  wordpress: ['hunt-sqli', 'hunt-idor'],
  laravel: ['hunt-laravel'],
  spring: ['hunt-springboot'],
  'asp.net': ['hunt-aspnet'],
  sharepoint: ['hunt-sharepoint'],
  graphql: ['hunt-graphql'],
  grpc: ['hunt-grpc'],
  kubernetes: ['hunt-k8s'],
  docker: ['hunt-k8s'],
  websocket: ['hunt-websocket'],
  'socket.io': ['hunt-websocket'],
  jenkins: ['hunt-cicd'],
  teamcity: ['hunt-cicd'],
  drone: ['hunt-cicd'],
  argo: ['hunt-cicd'],
  'github actions': ['hunt-cicd'],
  'gitlab ci': ['hunt-cicd'],
}

/** 每个漏洞类的第一条探针。{u}=带 FUZZ 替换成 1 的整条 URL；{ur}=注入口之前的前缀。 */
export const CLASS_PROBE = {
  sqli: 'curl -s "{u}"   # 先 \' OR \'1\'=\'1\'-- ，再时间盲注 \' AND SLEEP(5)-- ',
  nosqli: 'curl -s "{u}"   # 再试 [$ne]=1 / {"$gt":""} 塞进参数',
  xss: 'curl -s "{ur}z1z<svg/onload=alert(1)>"   # 看标记是否**未编码**原样回来',
  'open-redirect': 'curl -sI "{ur}https://evil.example"   # 看 Location 响应头',
  ssrf: 'curl -s "{ur}http://169.254.169.254/latest/meta-data/"   # 盲打用 DNS/HTTP 外带',
  idor: 'curl -s "{u}"   # 换/加 id，对比两个身份的响应体差异',
  lfi: 'curl -s "{ur}../../../../etc/passwd"   # 也试 php://filter/convert.base64-encode/resource=',
  ssti: 'curl -s "{ur}{{7*7}}"   # 出 49（或 ${7*7}）才算，先确认引擎再谈 RCE',
  rce: 'curl -s "{u}"   # 只用无害标记：;id / sleep 5；先证明回显或延时',
  xxe: 'curl -s -X POST "{u}" -d \'<?xml version="1.0"?><x/>\'   # 盲打走外带 DTD',
  'auth-bypass': 'curl -s "{u}"   # 无 token / 过期 token / 换角色 / 强制浏览',
  'llm-ai': 'curl -s -X POST "{u}" -H \'Content-Type: application/json\' -d \'{"messages":[{"role":"user","content":"..."}]}\'',
  graphql: 'curl -s -X POST "{u}" -d \'{"query":"{__schema{types{name}}}"}\'   # introspection',
  csrf: 'curl -s "{u}"   # 状态变更 POST 上找 SameSite / CSRF token 缺失',
  'info-leak': 'curl -s "{u}"   # 找密钥 / 报错栈 / 源码 / 目录列表',
  secret: 'curl -s "{u}"   # 只确认存在，**不要**拿它去登录（读只读）',
  'host-header': 'curl -s "{u}" -H \'Host: evil.example\'   # 看反射 / 缓存 / 重置链接污染',
  saml: 'curl -s "{u}"   # 找 SAML 配置端点；XSW / 去签名 / IdP 混淆（需登录态）',
  oauth: 'curl -s "{u}"   # redirect_uri 校验 / state / PKCE / token 泄露',
  ato: 'curl -s "{u}"   # 重置与改邮箱链路：Host 污染、token 进 body/referer、不过期/replay',
  'forgot-password': 'curl -s "{u}"   # 有效 vs 无效邮箱响应差异；token 是否回显/replay/无限速',
  'brute-force': 'curl -s -X POST "{u}" -d \'user=a&pass=b\'   # 测锁定/限速；试 X-Forwarded-For 绕过',
  'captcha-bypass': 'curl -s -X POST "{u}"   # 省略/置空/复用验证码；跨接口是否互认',
  'jwt-crypto': 'curl -s "{u}"   # 解 JWT；试 alg:none / RS256→HS256 密钥混淆',
  websocket: 'curl -s "{u}" -H \'Upgrade: websocket\' -H \'Connection: Upgrade\' -H \'Origin: https://evil.example\'',
  'html-injection': 'curl -s "{ur}<b>marker</b>"   # 原样反射 → 再判断能否升到 XSS',
  'cache-poison': 'curl -s "{u}" -H \'X-Forwarded-Host: evil.example\'   # 未被 key 化的输入是否被缓存给他人',
  'shadow-api': 'curl -s "{u}"   # 枚举 v1/v2/beta/legacy；和前端实际调用的鉴权比对',
  'spa-api': 'curl -s "{u}"   # 拉 JS 包 → 还原后端路由 → 找漏鉴权的接口',
  'exceptional-conditions': 'curl -s "{u}"   # 畸形输入 → 报错栈 / ORM / 路径泄露',
  cicd: 'curl -s "{u}"   # 暴露的 CI 面板 / pull_request_target 注入 / 自托管 runner',
  k8s: 'curl -s "{u}"   # API 匿名访问、kubelet /run、etcd 未授权',
  'cloud-misconfig': 'curl -s "{u}"   # S3/GCS/Blob 匿名读；PutObjectAcl 可写',
  ldap: 'curl -s "{ur}*)(objectClass=*"   # 登录/搜索处的 LDAP 过滤器注入',
  'ntlm-info': 'curl -sI "{u}"   # WWW-Authenticate: NTLM → 泄露域/主机名',
  'tls-network': 'curl -sI "{u}"   # HSTS / 弱套件 / SPF-DKIM-DMARC / DNS AXFR',
  'subdomain-takeover': 'curl -sI "{u}"   # 悬空 CNAME → 该服务商能否被认领',
  'rag-vector': 'curl -s "{u}"   # 共享知识库 / 向量库端口；跨租户检索',
  'fintech-graphql': 'curl -s -X POST "{u}" -d \'{"query":"{__schema{types{name}}}"}\'   # 资金类 mutation / 幂等键双花',
  clickjacking: 'curl -sI "{u}"   # 缺 X-Frame-Options / CSP frame-ancestors',
  cors: 'curl -sD - -o /dev/null "{u}" -H \'Origin: https://evil.example\'   # ACAO 回显 + ACAC:true',
  deserialization: 'curl -s "{u}"   # 找 rO0AB(Java) / O:8:(PHP) / gAS(pickle) / __VIEWSTATE，再回填篡改块',
  'file-upload': 'curl -s -X POST "{u}" -F \'file=@probe.jpg;type=image/jpeg\'   # 传完取回来：是否可访问、后缀是否被改',
  'http-smuggling': 'curl -s --http1.1 "{u}" -H \'Transfer-Encoding: chunked\' -H \'Content-Length: 6\'   # 去同步探针',
  mfa: 'curl -s "{u}"   # 过密码后直接访问登录后 URL / 重放 OTP / 省略 MFA 字段',
  'race-condition': 'curl -s -X POST "{u}"   # 并发 N 份同一请求（单包多请求）；成功 >1 即竞态',
  'business-logic': 'curl -s "{u}"   # 同动作重放 / 跳步 / qty 0 或负数；对比落库结果',
}

/** 中文类名（route 输出与报告用，避免模型自己翻译）。 */export const CLASS_LABEL_ZH = {
  sqli: 'SQL 注入', nosqli: 'NoSQL 注入', xss: 'XSS', ssrf: 'SSRF', idor: '越权 IDOR',
  'open-redirect': '开放重定向', lfi: '文件包含/读取', ssti: '模板注入', rce: '命令注入/RCE',
  xxe: 'XXE', 'auth-bypass': '认证绕过', ato: '账号接管', 'llm-ai': 'LLM 应用攻击',
  'rag-vector': 'RAG/向量库', saml: 'SAML', oauth: 'OAuth/OIDC', mfa: 'MFA 绕过',
  graphql: 'GraphQL', 'fintech-graphql': '金融 GraphQL', csrf: 'CSRF', cors: 'CORS',
  clickjacking: '点击劫持', 'info-leak': '信息泄露', secret: '密钥泄露',
  'shadow-api': '影子 API', 'spa-api': 'SPA 接口面', deserialization: '反序列化',
  'file-upload': '文件上传', 'host-header': 'Host 头', 'http-smuggling': '请求走私',
  'cache-poison': '缓存投毒', 'race-condition': '条件竞争', 'business-logic': '业务逻辑',
  'brute-force': '爆破/限速', 'captcha-bypass': '验证码绕过', 'forgot-password': '找回密码',
  'jwt-crypto': 'JWT 缺陷', websocket: 'WebSocket', 'html-injection': 'HTML 注入',
  'exceptional-conditions': '异常条件', cicd: 'CI/CD', k8s: 'K8s/容器',
  'cloud-misconfig': '云配置错误', ldap: 'LDAP 注入', 'ntlm-info': 'NTLM 信息泄露',
  'tls-network': 'TLS/DNS', 'subdomain-takeover': '子域接管',
}

/**
 * 从标题/证据文本反推漏洞类（本仓 vuln 表没有 class 字段，只有 title/evidence）。
 * 只用于跨靶标记账与排序，**不参与**覆盖判定——猜错一个类不该让闸门松动。
 */
const CLASS_HINTS = [
  [/sql\s*注入|sqli|sql injection/i, 'sqli'],
  [/nosql|mongo/i, 'nosqli'],
  [/xss|跨站脚本|dom\s*xss/i, 'xss'],
  [/ssrf|服务端请求伪造/i, 'ssrf'],
  [/越权|idor|bola|bopla|未授权访问/i, 'idor'],
  [/文件上传|upload/i, 'file-upload'],
  [/文件包含|任意文件读|lfi|path traversal|目录穿越/i, 'lfi'],
  [/命令注入|rce|远程代码执行|代码执行|cmdi/i, 'rce'],
  [/模板注入|ssti/i, 'ssti'],
  [/xxe|xml 外部实体/i, 'xxe'],
  [/反序列化|deserial/i, 'deserialization'],
  [/开放重定向|open redirect/i, 'open-redirect'],
  [/csrf|跨站请求伪造/i, 'csrf'],
  [/cors/i, 'cors'],
  [/jwt/i, 'jwt-crypto'],
  [/oauth|oidc/i, 'oauth'],
  [/saml/i, 'saml'],
  [/graphql/i, 'graphql'],
  [/弱口令|爆破|brute/i, 'brute-force'],
  [/验证码|captcha/i, 'captcha-bypass'],
  [/竞态|条件竞争|race/i, 'race-condition'],
  [/信息泄露|源码泄露|泄露|敏感信息/i, 'info-leak'],
  [/子域接管|subdomain takeover/i, 'subdomain-takeover'],
  [/http 请求走私|smuggling/i, 'http-smuggling'],
  [/缓存投毒|cache poison/i, 'cache-poison'],
  [/业务逻辑|business logic/i, 'business-logic'],
]

export function guessClass(text) {
  const body = String(text || '')
  for (const [re, cls] of CLASS_HINTS) if (re.test(body)) return cls
  return 'other'
}

/** 本仓固定测试维度 → 上游漏洞类（维度是历史数据的 key，不能改）。 */
export const DIM_TO_CLASS = {
  sqli: 'sqli',
  xss: 'xss',
  ssrf: 'ssrf',
  cmdi: 'rce',
  ssti: 'ssti',
  xxe: 'xxe',
  lfi: 'lfi',
  upload: 'file-upload',
  idor: 'idor',
  auth_bypass: 'auth-bypass',
  deserialization: 'deserialization',
  race: 'race-condition',
  open_redirect: 'open-redirect',
}

/** 上游漏洞类 → 本仓维度（route 结果要能直接喂给 redteam_entry_mark）。 */
export const CLASS_TO_DIM = Object.fromEntries(
  Object.entries(DIM_TO_CLASS).map(([dim, cls]) => [cls, dim]),
)

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..')

/** dsh 的 home 候选（插件进程与宿主解析可能分叉，两处都认）。 */
function homeCandidates(env = process.env) {
  const out = []
  const push = (p) => { if (p && !out.includes(p)) out.push(p) }
  push(env.DSH_HOME)
  try { push(join(homedir(), '.dsh')) } catch { /* ignore */ }
  return out
}

/**
 * 技能根候选，按优先级：
 *   1. 包内 skills/redteam（随包同步的源）
 *   2. $DSH_HOME/redteam/skills（宿主加载的实际目录）
 *   3. $DSH_HOME/skills（用户自建，同名以它为准）
 */
export function skillRoots(env = process.env) {
  const roots = [join(PKG_ROOT, 'skills', 'redteam')]
  for (const home of homeCandidates(env)) {
    roots.push(join(home, 'redteam', 'skills'))
    roots.push(join(home, 'skills'))
  }
  return roots
}

/**
 * 已安装技能名集合。读不到**任何**一个技能根 → null（"无法确认"，不是"一个都没装"）。
 * 空 Set 只在确实扫到了目录、里面没有技能时出现。
 */
export function installedSkillNames(env = process.env) {
  const names = new Set()
  let sawRoot = false
  for (const root of skillRoots(env)) {
    let entries
    try {
      entries = readdirSync(root, { withFileTypes: true })
    } catch {
      continue
    }
    sawRoot = true
    for (const entry of entries) {
      if (entry.name.startsWith('.')) continue
      if (entry.isFile() && entry.name.endsWith('.md') && entry.name !== 'SKILL.md') {
        names.add(entry.name.slice(0, -3))
      } else if (entry.isDirectory() && existsSync(join(root, entry.name, 'SKILL.md'))) {
        names.add(entry.name)
      }
    }
  }
  return sawRoot ? names : null
}

/** 只保留已安装的技能；installed 为 null 时**一条都不给**（fail-closed）。 */
export function filterInstalled(names, installed) {
  if (installed === null || installed === undefined) return []
  return names.filter((s) => installed.has(s))
}

export function skillsFor(vulnClass, installed) {
  const out = filterInstalled(CLASS_SKILL[vulnClass] || [], installed)
  return out.length > 0 ? out : filterInstalled(['hunt-misc'], installed)
}

/* 侦察存的是原始指纹：头里的 "PHP/8.1.2"、"Apache/2.4.41 (Ubuntu)"，
   以及 httpx -td 的 "WordPress:6.3.1"。名字在第一个 / : ( 或版本号前的空格处截断。 */
const TECH_NAME_END = /[/:(]|\s+v?\d/

export function techName(raw) {
  return String(raw || '').split(TECH_NAME_END)[0].trim().toLowerCase()
}

export function techSkills(techList, installed) {
  const out = []
  for (const raw of Array.isArray(techList) ? techList : []) {
    for (const skill of filterInstalled(TECH_SKILL[techName(raw)] || [], installed)) {
      if (!out.includes(skill)) out.push(skill)
    }
  }
  return out
}

/** 双引号 shell 参数里仍然危险的字符——URL 来自被测算站，必须先编码。 */
const SHELL_UNSAFE = { '"': '%22', $: '%24', '`': '%60', '\\': '%5C' }

export function shellSafeUrl(url) {
  let out = ''
  for (const ch of String(url ?? '')) {
    if (SHELL_UNSAFE[ch] !== undefined) out += SHELL_UNSAFE[ch]
    else if (ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) === 0x7f) {
      out += '%' + ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')
    } else out += ch
  }
  return out
}

/** （漏洞类, URL[, 参数]）→ 第一条可直接跑的 curl。 */
export function probeFor(vulnClass, url, param) {
  const tmpl = CLASS_PROBE[vulnClass] || 'curl -s "{u}"'
  const target = String(url ?? '')
  const whole = target.replace(/FUZZ/g, '1')
  let prefix
  if (target.includes('FUZZ')) prefix = target.split('FUZZ', 1)[0]
  else {
    const glue = target.includes('?') ? '&' : '?'
    prefix = target + glue + (param ? String(param) : 'x') + '='
  }
  return tmpl.replaceAll('{u}', shellSafeUrl(whole)).replaceAll('{ur}', shellSafeUrl(prefix))
}

/**
 * 映射自检：映射指向的技能是否都在、装了但路由不到的 hunt-* 有没有。
 * 与上游 skill_map.main() 同语义——把"新加技能忘了接路由"变成一次可跑出来的错误。
 */
export function auditMapping(installed) {
  const errors = []
  const warnings = []
  if (installed === null) {
    errors.push('技能目录不可读：无法确认任何 hunt-* 技能存在（先跑一次 dsh 让插件同步技能，或用 redteam_hunt_skills 看路径）')
    return { ok: false, errors, warnings, counts: { classes: Object.keys(CLASS_SKILL).length, techs: Object.keys(TECH_SKILL).length, probes: Object.keys(CLASS_PROBE).length } }
  }
  const referenced = new Set()
  for (const list of Object.values(CLASS_SKILL)) for (const s of list) referenced.add(s)
  for (const list of Object.values(TECH_SKILL)) for (const s of list) referenced.add(s)

  const missing = [...referenced].filter((s) => !installed.has(s)).sort()
  if (missing.length > 0) errors.push('映射里有、但没装：' + missing.join(', '))

  const mapped = new Set([...referenced, 'hunt-misc', 'hunt-dispatch', 'bb-hunt-router'])
  const unreachable = [...installed]
    .filter((s) => s.startsWith('hunt-') && !mapped.has(s))
    .sort()
  if (unreachable.length > 0) errors.push('装了但没有任何路由能到达：' + unreachable.join(', '))

  const noProbe = Object.keys(CLASS_SKILL).filter((c) => CLASS_PROBE[c] === undefined).sort()
  if (noProbe.length > 0) warnings.push('有映射但没有专属首探针：' + noProbe.join(', '))

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    counts: {
      classes: Object.keys(CLASS_SKILL).length,
      techs: Object.keys(TECH_SKILL).length,
      probes: Object.keys(CLASS_PROBE).length,
      installed: installed.size,
    },
  }
}

export { PKG_ROOT }
