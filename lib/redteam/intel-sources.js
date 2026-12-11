/**
 * 外部情报源抓取
 *
 * nuclei 模板覆盖的是「通用组件 + 有公开 PoC 的洞」；
 * 黑灰产大量使用国产 CMS（PHPCMS / 苹果CMS / 海洋CMS / DedeCMS）和旧版中间件，
 * 这些的 Nday 很多**根本没进 NVD**，只存在于 Exploit-DB 和中文社区。
 *
 * 三个源：
 *   CISA KEV     在野利用（最优先，说明真实环境能打）       —— 一个 JSON
 *   Exploit-DB   4.5 万条历史 EXP（含国产组件）            —— 一个 CSV
 *   NVD 2.0      全量 CVE（含版本区间，最权威）            —— 分页 API，慢
 *
 * 抓下来的行直接喂给 VulnIntel.upsert()。
 */


/* ─────────────── CSV 解析（Exploit-DB 的字段含逗号与引号） ─────────────── */

function parseCsv(text) {
  const rows = []
  let row = [], field = '', inQ = false
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (inQ) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++ }
        else inQ = false
      } else field += c
    } else {
      if (c === '"') inQ = true
      else if (c === ',') { row.push(field); field = '' }
      else if (c === '\n') { row.push(field); rows.push(row); row = []; field = '' }
      else if (c === '\r') { /* skip */ }
      else field += c
    }
  }
  if (field || row.length) { row.push(field); rows.push(row) }
  return rows
}

/* ─────────────── 组件 / 影响 推断 ─────────────── */

const COMPONENT_HINTS = [
  // 国产 CMS（优先级最高：黑灰产主力，NVD 常常没有）
  ['phpcms', /\bphpcms\b/i], ['dedecms', /\bdedecms|织梦\b/i], ['discuz', /\bdiscuz\b/i],
  ['maccms', /\bmaccms|苹果\s*cms|mac\s*cms/i], ['seacms', /\bseacms|海洋\s*cms/i],
  ['empirecms', /\bempire\s*cms|帝国\s*cms/i], ['ecshop', /\becshop\b/i],
  ['mipcms', /\bmipcms\b/i], ['zblog', /\bz-?blog\b/i], ['typecho', /\btypecho\b/i],
  ['thinkphp', /\bthinkphp\b/i], ['laravel', /\blaravel\b/i], ['ruoyi', /\bruoyi|若依\b/i],
  ['jeecg', /\bjeecg/i], ['weaver', /\bweaver|泛微|ecology\b/i], ['seeyon', /\bseeyon|致远/i],
  ['landray', /\blandray|蓝凌/i], ['tongda', /\btongda|通达/i], ['zentao', /\bzentao|禅道/i],
  // 中间件 / 服务
  ['nginx', /\bnginx|openresty\b/i], ['apache', /\bapache\b|\bhttpd\b/i], ['iis', /\biis\b|internet information/i],
  ['tomcat', /\btomcat\b/i], ['weblogic', /\bweblogic\b/i], ['jboss', /\bjboss|wildfly\b/i],
  ['spring', /\bspring\b/i], ['struts2', /\bstruts\b/i], ['shiro', /\bshiro\b/i],
  ['fastjson', /\bfastjson\b/i], ['log4j', /\blog4j\b/i],
  ['redis', /\bredis\b/i], ['mysql', /\bmysql\b/i], ['mariadb', /\bmariadb\b/i],
  ['postgresql', /\bpostgres(ql)?\b/i], ['mongodb', /\bmongo(db)?\b/i],
  ['mssql', /\bmssql|sql server\b/i], ['oracle', /\boracle\b/i],
  ['elasticsearch', /\belasticsearch\b/i], ['memcached', /\bmemcached\b/i],
  ['rabbitmq', /\brabbitmq\b/i], ['kafka', /\bkafka\b/i],
  ['jenkins', /\bjenkins\b/i], ['gitlab', /\bgitlab\b/i], ['gitea', /\bgitea\b/i],
  ['confluence', /\bconfluence\b/i], ['jira', /\bjira\b/i], ['sonarqube', /\bsonar/i],
  ['zabbix', /\bzabbix\b/i], ['grafana', /\bgrafana\b/i], ['nacos', /\bnacos\b/i],
  ['apollo', /\bapollo\b/i], ['superset', /\bsuperset\b/i], ['harbor', /\bharbor\b/i],
  ['docker', /\bdocker\b/i], ['kubernetes', /\bkubernetes|k8s\b/i],
  ['php', /\bphp\b/i], ['wordpress', /\bwordpress\b/i], ['drupal', /\bdrupal\b/i],
  ['joomla', /\bjoomla\b/i], ['baota', /\bbaota|bt-?panel|宝塔/i], ['phpstudy', /\bphpstudy\b/i],
]

function guessComponent(text) {
  for (const [name, re] of COMPONENT_HINTS) if (re.test(text)) return name
  return ''
}

const IMPACT_RULES = [
  ['rce', /remote code execution|command execution|code execution|arbitrary command|rce\b|getshell|代码执行|命令执行/i],
  ['file-write', /arbitrary file upload|file upload|unrestricted upload|write (arbitrary )?file|任意文件上传|文件上传/i],
  ['deserialization-rce', /deserial|反序列化/i],
  ['sqli', /sql injection|sqli\b|blind sql|sql 注入/i],
  ['file-read', /directory traversal|path traversal|lfi\b|local file inclusion|remote file inclusion|\brfi\b|arbitrary file read|file disclosure|任意文件读取|目录遍历/i],
  ['ssrf', /\bssrf\b|server-side request forgery/i],
  ['xxe', /\bxxe\b|xml external entity/i],
  ['ssti', /\bssti\b|template injection|模板注入/i],
  ['unauth', /authentication bypass|auth bypass|unauthorized|privilege escalation|default (password|credential)|weak password|未授权|越权|默认口令/i],
  ['xss', /cross[- ]site scripting|xss\b/i],
  ['dos', /denial of service|\bdos\b/i],
]

function guessImpact(text) {
  for (const [impact, re] of IMPACT_RULES) {
    if (re.test(text)) return impact === 'deserialization-rce' ? 'rce' : impact
  }
  return 'info-leak'
}

function importanceOf(text) {
  if (/remote|unauth/i.test(text)) return 'unauth'
  if (/local|authenticated|admin/i.test(text)) return 'auth-admin'
  return 'unauth'
}

function extractCves(text) {
  const out = new Set()
  const re = /CVE-\d{4}-\d{4,7}/gi
  let m
  while ((m = re.exec(text))) out.add(m[0].toUpperCase())
  return [...out]
}

/* ─────────────── 抓取 ─────────────── */

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0'

async function getText(url, { timeout = 120000, headers = {} } = {}) {
  const ctl = new AbortController()
  const timer = setTimeout(() => ctl.abort(), timeout)
  try {
    const r = await fetch(url, { headers: { 'User-Agent': UA, ...headers }, signal: ctl.signal, redirect: 'follow' })
    if (!r.ok) throw new Error(`HTTP ${r.status} ${url}`)
    return await r.text()
  } finally {
    clearTimeout(timer)
  }
}

/** CISA KEV：在野利用清单，JSON，约 1.9MB */
export async function fetchKev() {
  const text = await getText('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')
  const json = JSON.parse(text)
  const rows = []
  for (const v of json.vulnerabilities || []) {
    const cve = (v.cveID || '').toUpperCase()
    if (!cve) continue
    const text2 = `${v.vendorProject || ''} ${v.product || ''} ${v.vulnerabilityName || ''} ${v.shortDescription || ''}`
    const comp = guessComponent(text2)
    rows.push({
      source: 'kev',
      cve,
      title: v.vulnerabilityName || v.shortDescription?.slice(0, 120) || cve,
      component: comp,
      impact: guessImpact(text2),
      reachability: 'unauth',
      kev: 1,
      exploit_public: 1,
      severity: 'high',
      published_at: v.dateAdded || null,
      preconditions: v.requiredAction ? String(v.requiredAction).slice(0, 200) : null,
    })
  }
  return rows
}

/** Exploit-DB：4.5 万条历史 EXP，CSV，约 10MB */
export async function fetchEdb() {
  const text = await getText('https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv')
  const rows = parseCsv(text)
  const header = rows.shift()?.map(h => h.trim()) || []
  const idx = (name) => header.indexOf(name)
  const iId = idx('id'), iDesc = idx('description'), iType = idx('type'), iPlat = idx('platform')
  const iDate = idx('date_published'), iCodes = idx('codes'), iVer = idx('verified')

  const out = []
  for (const r of rows) {
    if (!r || r.length < 4) continue
    const desc = r[iDesc] || ''
    const codes = (r[iCodes] || '') + ' ' + (r[iVer] === '1' ? '' : '')
    const cves = extractCves(codes)
    const comp = guessComponent(desc)
    if (!comp) continue                       // 认不出组件的不入库，避免噪声
    const impact = guessImpact(desc)
    const type = (r[iType] || '').toLowerCase()
    const base = {
      source: 'edb',
      title: desc.slice(0, 200),
      component: comp,
      impact,
      reachability: importanceOf(type + ' ' + desc),
      exploit_public: 1,
      severity: impact === 'rce' ? 'critical' : impact === 'sqli' || impact === 'file-write' ? 'high' : 'medium',
      published_at: r[iDate] || null,
      poc_lang: 'edb',
      poc_ref: `https://www.exploit-db.com/exploits/${r[iId]}`,
    }
    if (cves.length) for (const cve of cves.slice(0, 3)) out.push({ ...base, cve })
    else out.push({ ...base, cve: '' })
  }
  return out
}

/**
 * NVD 2.0：分页拉增量。
 * 注意 NVD 的版本区间在 configurations[].nodes[].cpeMatch[] 里：
 *   versionStartIncluding / versionEndExcluding / versionEndIncluding / criteria
 */
export async function fetchNvd({ days = 30, maxPages = 20, resultsPerPage = 2000, apiKey = null } = {}) {
  const end = new Date()
  const start = new Date(end.getTime() - days * 86400000)
  const fmt = (d) => d.toISOString().replace(/\.\d{3}Z$/, '.000Z')
  const out = []
  for (let page = 0; page < maxPages; page++) {
    const qs = new URLSearchParams({
      lastModStartDate: fmt(start),
      lastModEndDate: fmt(end),
      resultsPerPage: String(resultsPerPage),
      startIndex: String(page * resultsPerPage),
    })
    const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?${qs}`
    let json
    try {
      json = JSON.parse(await getText(url, { timeout: 120000, headers: apiKey ? { apiKey } : {} }))
    } catch (e) {
      if (page === 0) throw e
      break
    }
    const vulns = json.vulnerabilities || []
    for (const item of vulns) {
      const c = item.cve || {}
      const desc = (c.descriptions || []).find(d => d.lang === 'en')?.value || ''
      const comp = guessComponent(desc + ' ' + (c.cveId || ''))
      if (!comp) continue
      const metrics = c.metrics?.cvssMetricV31?.[0] || c.metrics?.cvssMetricV30?.[0] || c.metrics?.cvssMetricV2?.[0]
      const cvss = metrics?.cvssData?.baseScore ?? null
      const sev = metrics?.cvssData?.baseSeverity?.toLowerCase() || null

      /* 版本区间：取第一个能解析的 cpeMatch */
      let ranges = []
      for (const cfg of c.configurations || []) {
        for (const node of cfg.nodes || []) {
          for (const m of node.cpeMatch || []) {
            if (m.vulnerable === false) continue
            if (m.versionStartIncluding || m.versionEndExcluding || m.versionEndIncluding) {
              ranges.push({
                min: m.versionStartIncluding || m.versionStartExcluding || undefined,
                max: m.versionEndExcluding || m.versionEndIncluding || undefined,
                min_incl: !m.versionStartExcluding,
                max_incl: !!m.versionEndIncluding,
              })
            }
          }
        }
        if (ranges.length) break
      }

      const expr = ranges.map(r => {
        const lo = r.min ? `${r.min_incl === false ? '>' : '>='}${r.min}` : ''
        const hi = r.max ? `${r.max_incl ? '<=' : '<'}${r.max}` : ''
        return [lo, hi].filter(Boolean).join(',')
      }).filter(Boolean).join(' || ')

      out.push({
        source: 'nvd',
        cve: c.cveId,
        title: desc.slice(0, 200) || c.cveId,
        component: comp,
        version_expr: expr,
        impact: guessImpact(desc),
        reachability: 'unauth',
        exploit_public: 0,
        kev: 0,
        cvss,
        severity: sev,
        published_at: c.published || null,
      })
    }
    if (vulns.length < resultsPerPage) break
    /* NVD 无 key 时限速 5 次/30 秒 */
    await new Promise(r => setTimeout(r, apiKey ? 700 : 6500))
  }
  return out
}

export const SOURCES = {
  kev: fetchKev,
  edb: fetchEdb,
  nvd: fetchNvd,
}
