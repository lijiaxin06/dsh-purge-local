/**
 * 纪律层（discipline）
 *
 * 借鉴 pentest-agents 的 7-Question Gate / chain-table / brain / never-submit，
 * 和 agent-smith 的 depth enforcement / trust-skip / 幻觉防护。
 *
 * 这里不放"怎么打"，只放"什么时候必须停 / 什么时候不许交 / 打完能接什么"。
 * 目标只有一个：把命中率从"靠运气"变成"靠纪律"。
 */

/* ══════════════════════════════════════════════════════════════════
 * 一、能力链（A→B）：拿到 X 之后，下一步最该试什么
 * ══════════════════════════════════════════════════════════════════ */

export const NEXT_HOP = {
  rce: [
    { next: 'id / whoami', goal: '确认权限基数', weight: 10 },
    { next: 'read_config', goal: '读 config.php / .env / application.yml', weight: 10 },
    { next: 'db_connect', goal: '用配置里的凭据直连数据库', weight: 10 },
    { next: 'find_sites', goal: 'ls /www/wwwroot/* 看同机还有多少站', weight: 9 },
    { next: 'ssh_key', goal: '写 ~/.ssh/authorized_keys', weight: 7 },
    { next: 'persist', goal: '计划任务 / 服务 / 启动项', weight: 6 },
    { next: 'internal_scan', goal: '内网可达网段', weight: 8 },
  ],
  'file-write': [
    { next: 'webshell', goal: '落可执行脚本 → 执行命令', weight: 10 },
    { next: 'read_config', goal: '读配置拿数据库凭据', weight: 9 },
    { next: 'overwrite_page', goal: '改首页/JS = 流量劫持', weight: 6 },
    { next: 'db_connect', goal: '连库取数据', weight: 8 },
  ],
  sqli: [
    { next: 'dump_schema', goal: '列表名（先看有没有 user/member/order）', weight: 10 },
    { next: 'dump_users', goal: '导用户表（写清行数）', weight: 10 },
    { next: 'dump_admin', goal: '导管理员表 → 后台登录', weight: 9 },
    { next: 'into_outfile', goal: '写 webshell（需 FILE 权限 + secure_file_priv 允许）', weight: 8 },
    { next: 'file_read', goal: 'LOAD_FILE 读配置', weight: 6 },
  ],
  unauth: [
    { next: 'enumerate', goal: '枚举接口/导出功能', weight: 10 },
    { next: 'diff_two_roles', goal: '两个身份对照，确认越权', weight: 9 },
    { next: 'data_export', goal: '走导出功能批量取数（记行数）', weight: 10 },
    { next: 'admin_action', goal: '未授权执行管理操作（建号/改配置）', weight: 8 },
  ],
  ssrf: [
    { next: 'metadata', goal: '169.254.169.254 云元数据', weight: 9 },
    { next: 'internal_scan', goal: '内网存活与端口', weight: 9 },
    { next: 'redis_gopher', goal: 'gopher 打 Redis 写 key', weight: 8 },
    { next: 'file_read', goal: 'file:///etc/passwd 或应用配置', weight: 7 },
    { next: 'bypass', goal: 'DNS 重绑定 / 302 / 十进制 IP', weight: 8 },
  ],
  'file-read': [
    { next: 'config_secrets', goal: 'dbconfig / .env / auth_key', weight: 10 },
    { next: 'ssh_key', goal: '读 ~/.ssh/id_rsa', weight: 8 },
    { next: 'source_code', goal: '读源码找下一处漏洞', weight: 9 },
    { next: 'credential_reuse', goal: '拿到的凭据去别的机器试', weight: 8 },
  ],
  credential: [
    { next: 'reuse_ssh', goal: '同一口令试 SSH', weight: 10 },
    { next: 'reuse_db', goal: '同一口令试 MySQL/Redis', weight: 9 },
    { next: 'reuse_panel', goal: '同一口令试宝塔/cPanel/后台', weight: 10 },
    { next: 'lateral', goal: '同网段其他主机', weight: 8 },
  ],
  'info-leak': [
    { next: 'version_pin', goal: '精确版本 → 查 Nday', weight: 10 },
    { next: 'path_disclosure', goal: '绝对路径 → 推断部署结构', weight: 7 },
    { next: 'credential', goal: '配置/日志里的凭据', weight: 9 },
  ],
}

/* ══════════════════════════════════════════════════════════════════
 * 二、永不提交清单（never-submit）
 * ══════════════════════════════════════════════════════════════════ */

export const NEVER_SUBMIT = [
  { re: /phpinfo|test\.php.*info|info\.php/i, why: 'phpinfo 本身只是信息泄露，除非能证明被用于下一步' },
  { re: /version disclosure|版本泄露|banner/i, why: '版本号不是漏洞，是情报' },
  { re: /directory listing|目录列表/i, why: '目录列表需证明含敏感文件' },
  { re: /missing (security )?header|缺少.*头|X-Frame-Options/i, why: '缺响应头不是可交付漏洞' },
  { re: /cookies? without (secure|httponly)/i, why: '同上' },
  { re: /ssl|tls.*(weak|rc4|sweet32)/i, why: '除非能实际中间人，否则不交' },
  { re: /robots\.txt|sitemap/i, why: 'robots 泄露路径不算漏洞' },
  { re: /clickjacking/i, why: '无实际业务影响' },
  { re: /self-xss/i, why: '自 XSS 不成立' },
  { re: /open redirect/i, why: '除非能接 OAuth token 窃取，否则降级' },
]

/* ══════════════════════════════════════════════════════════════════
 * 三、7 问闸门（借 pentest-agents，第一个 NO 即 KILL/DOWNGRADE）
 * ══════════════════════════════════════════════════════════════════ */

export const SEVEN_Q = [
  { q: 'Q1_可复现', ask: '有原始请求/响应或可执行命令吗？不是"理论上可以"', no: 'KILL' },
  { q: 'Q2_真实影响', ask: '影响是业务后果（数据/权限/资金），不是"技术上存在"?', no: 'DOWNGRADE' },
  { q: 'Q3_无需交互', ask: '不需要受害者点击/登录吗？（需要则降级）', no: 'DOWNGRADE' },
  { q: 'Q4_默认配置', ask: '默认安装/常规配置下就成立吗？（需要特殊配置则降级）', no: 'DOWNGRADE' },
  { q: 'Q5_有实证', ask: '有 L3+ 证据吗？（命令回显 / 数据行数 / 登录成功）', no: 'DOWNGRADE' },
  { q: 'Q6_非无效类型', ask: '不在 never-submit 清单里吗？', no: 'KILL' },
  { q: 'Q7_可否加深', ask: '能链到更高影响吗？（能则优先做链而不是交当前）', no: 'CHAIN_REQUIRED' },
]

/* ══════════════════════════════════════════════════════════════════
 * 四、十条错误（每轮开工前必读，来自这一轮的真实教训）
 * ══════════════════════════════════════════════════════════════════ */

export const MISTAKES = [
  { id: 'M1', title: '单点押注超过 3 轮', detail: 'PHP2Shell 花了 30 轮。一个洞 3 轮内判断不出可行性就换。' },
  { id: 'M2', title: '批量扫描不限速', detail: '25 并发拉 689 文件把 154.31.229.136 打到 503 永久失去。单目标 3-5 并发，≤20 req/min。' },
  { id: 'M3', title: '只测一个维度就放弃入口', detail: '/apiv6/videoAnalysisLink 测了 SSRF 就丢，12 个维度没碰。用 entry 记下来。' },
  { id: 'M4', title: '指纹只记 header', detail: '51 台资产 50 台只有 PHP 指纹，CMS 全没记 → 情报库再全也匹配不到。' },
  { id: 'M5', title: '把 DNS 别名当站群', detail: '70 个 lumingtec 子域同 IP 同页面，不是 70 个目标，是 1 个。' },
  { id: 'M6', title: '忽略落地限制', detail: '拿到源码+凭据但磁盘满，一分没得。先看能不能落地再决定打不打。' },
  { id: 'M7', title: '看到关键词就定性', detail: 'CloudLinux 拦截页里有 "panel" 就判成宝塔。指纹要读完整页面。' },
  { id: 'M8', title: '盲信版本区间', detail: 'PHP2Shell 版本命中 50 台，但前置条件全不满足。必须 probe_first。' },
  { id: 'M9', title: '负结果不记录', detail: 'SSRF 试了 7 种绕过全失败，没记下来，下次还会再试。' },
  { id: 'M10', title: '打崩了才想起换目标', detail: '同一目标连续 5xx 应立即熔断，换同族其他机器（family 表）。' },
]

/* ══════════════════════════════════════════════════════════════════
 * 五、熔断器
 * ══════════════════════════════════════════════════════════════════ */

/**
 * 根据资产测试记录判断是否该熔断。
 * 触发条件（任一）：
 *   · 连续 3 次失败（5xx / 超时 / 连接重置）
 *   · 已被标记 blocked 且 blocked_count >= 2
 *   · 单资产请求数在 10 分钟内超过 300
 */
export function circuitState(asset) {
  const notes = String(asset?.test_notes || '')
  const blocked = Number(asset?.blocked_count || 0)

  // 从 test_notes 里数最近连续的 5xx / timeout 记录
  const lines = notes.split('\n').filter(Boolean).slice(-8)
  let consecutiveFail = 0
  for (let i = lines.length - 1; i >= 0; i--) {
    if (/\b(5\d\d|timeout|超时|reset|refused|503|502|504|000)\b/i.test(lines[i])) consecutiveFail++
    else break
  }

  const tripped = consecutiveFail >= 3 || blocked >= 2
  return {
    tripped,
    consecutive_fail: consecutiveFail,
    blocked_count: blocked,
    reason: tripped
      ? (consecutiveFail >= 3 ? `连续 ${consecutiveFail} 次失败` : `累计被封 ${blocked} 次`)
      : null,
    advice: tripped
      ? '立即停手：① 换出口（VPS / 代理池）② 或转同族其他资产（redteam_family_expand）③ 24h 后再试'
      : null,
  }
}

/* ══════════════════════════════════════════════════════════════════
 * 六、报告闸门（anti-shallow）
 * ══════════════════════════════════════════════════════════════════ */

/**
 * 生成报告前的强制检查。
 * @param {{entries:number, coverage_pct:number, vulns:number, highUnverified:number}} stat
 */
export function reportGate(stat) {
  const blockers = []
  const warnings = []

  if (stat.entries > 0 && stat.coverage_pct < 40) {
    blockers.push({
      code: 'LOW_ENTRY_COVERAGE',
      msg: `入口覆盖仅 ${stat.coverage_pct}%（${stat.entries} 个入口），未测维度太多`,
      fix: '先跑 redteam_entry_untested，把未测维度测掉或明确标 negative',
    })
  }
  if (stat.highUnverified > 0) {
    blockers.push({
      code: 'UNVERIFIED_HIGH',
      msg: `有 ${stat.highUnverified} 条 high/critical 未达 L3 证据`,
      fix: '用 redteam_vuln_validate 过 7 问闸门，不达标的降级或置 false-positive',
    })
  }
  if (stat.assets === 0) {
    blockers.push({ code: 'NO_ASSET', msg: '没有任何资产入库', fix: '先跑信息收集' })
  }
  if (stat.entries === 0 && stat.assets > 0) {
    warnings.push('一个入口都没登记 —— 报告只能写"资产清单"，不能写"漏洞成果"')
  }

  return {
    can_report: blockers.length === 0,
    blockers,
    warnings,
    note: blockers.length
      ? '报告可以生成，但会被标注「未完成」，且不含"已打完"结论。'
      : '通过闸门，可以出正式报告。',
  }
}

/* ══════════════════════════════════════════════════════════════════
 * 七、路径幻觉防护
 * ══════════════════════════════════════════════════════════════════ */

/**
 * 路径可疑度判定（幻觉防护）。
 *
 * 目标在远端，本机不可能存在这些文件 —— 所以不能靠"本机是否存在"判断。
 * 改用启发式：占位符、模板残留、过度笼统的路径最可能是编造的；
 * 像真实部署路径的，标成"需实测确认"而不是直接判假。
 *
 * @param {string} text
 * @param {string[]} [knownFingerprints] 目标已知组件（phpcms/thinkphp…），用于判断路径是否匹配
 */
export function pathGuard(text, knownFingerprints = []) {
  const re = /(?:\/[\w.-]+){2,}|\b[A-Za-z]:\\(?:[\w.-]+\\)*[\w.-]+|\b(?:[\w.-]+\/){2,}[\w.-]+\.\w{2,4}\b/g
  const hits = [...new Set(String(text || '').match(re) || [])]
  const urlPrefix = /^\/(api|v\d|static|assets|js|css|img|font|login|logout|home|index|admin|user|search|upload|apiv\d|home|favicon|robots|sitemap)/i

  const checked = []
  for (const p of hits) {
    if (p.length < 8) continue
    if (urlPrefix.test(p)) continue                       // URL 路径，不是文件路径
    const segs = p.split(/[\\/]/).filter(Boolean)

    if (/\$\{|<[^>]+>|\{[a-z_]+\}|xxx+|path\/to|example\.com|\.\.\./i.test(p)) {
      checked.push({ path: p, verdict: 'fabricated', why: '含占位符或示例片段' })
      continue
    }
    if (segs.length >= 3 && /^(web|www|data|home|var|usr|opt|tmp|srv|root)$/.test(segs[0])) {
      const last = segs[segs.length - 1].toLowerCase()
      const matched = knownFingerprints.some(f => p.toLowerCase().includes(String(f).toLowerCase()))
      checked.push({
        path: p,
        verdict: matched ? 'needs_verify' : 'suspect',
        why: matched
          ? '像真实部署路径且与已知组件匹配，但仍需在目标上实测确认'
          : '像部署路径但与已知组件不匹配，可能是套模板编造的',
      })
      continue
    }
    if (segs.length >= 4) {
      checked.push({ path: p, verdict: 'needs_verify', why: '深层路径，需实测确认' })
    }
  }

  const fabricated = checked.filter(c => c.verdict === 'fabricated').map(c => c.path)
  const suspect = checked.filter(c => c.verdict === 'suspect').map(c => c.path)

  return {
    paths: checked,
    fabricated, suspect,
    ok: fabricated.length === 0,
    note: fabricated.length
      ? `${fabricated.length} 个路径含占位符，几乎肯定是编造的 —— 写进报告前必须删掉或换成实测值`
      : suspect.length
        ? `${suspect.length} 个路径需在目标上实测确认（读得到才算）`
        : null,
  }
}

/* ══════════════════════════════════════════════════════════════════
 * 八、7 问评估
 * ══════════════════════════════════════════════════════════════════ */

/**
 * @param {object} v 漏洞对象（title/severity/evidence/evidence_level/status/http_evidence…）
 * @returns {{verdict:'PASS'|'DOWNGRADE'|'KILL'|'CHAIN_REQUIRED', answers:object[], severity_out:string, reason:string}}
 */
export function vulate7Q(v) {
  const text = `${v.title || ''} ${v.evidence || ''}`
  const level = Number(v.evidence_level || 0)
  const answers = []

  // Q1 可复现
  const q1 = !!(v.http_evidence_id || /curl|GET |POST |请求|回显|payload|\.http/i.test(String(v.evidence || '')))
  answers.push({ q: 'Q1_可复现', pass: q1, no_action: q1 ? null : 'KILL' })

  // Q2 真实影响
  const impact = String(v.gained || v.impact || '')
  const q2 = /服务器|权限|数据|账号|凭据|shell|数据库|导出|行/.test(impact) || level >= 3
  answers.push({ q: 'Q2_真实影响', pass: q2, no_action: q2 ? null : 'DOWNGRADE' })

  // Q3 无需交互
  const q3 = !/需要.*点击|受害者|用户访问|社工/i.test(text)
  answers.push({ q: 'Q3_无需交互', pass: q3, no_action: q3 ? null : 'DOWNGRADE' })

  // Q4 默认配置
  const q4 = !/需要.*(开启|启用|特定配置|默认关闭)|only if|requires? .*enabled/i.test(text)
  answers.push({ q: 'Q4_默认配置', pass: q4, no_action: q4 ? null : 'DOWNGRADE' })

  // Q5 有实证（L3+）
  const q5 = level >= 3
  answers.push({ q: 'Q5_有实证', pass: q5, no_action: q5 ? null : 'DOWNGRADE' })

  // Q6 非无效类型
  const q6 = !NEVER_SUBMIT.some(r => r.re.test(text))
  answers.push({ q: 'Q6_非无效类型', pass: q6, no_action: q6 ? null : 'KILL' })

  // Q7 能否加深
  const hops = NEXT_HOP[v.impact] || []
  const q7 = hops.length === 0
  answers.push({ q: 'Q7_可否加深', pass: q7, no_action: q7 ? null : 'CHAIN_REQUIRED' })

  // 判定：第一个 KILL 优先，然后 CHAIN，然后 DOWNGRADE
  let verdict = 'PASS'
  let reason = '七问全过'
  for (const a of answers) {
    if (!a.pass && a.no_action === 'KILL') { verdict = 'KILL'; reason = `${a.q} 不通过：${NEVER_SUBMIT.find(r => r.re.test(text))?.why || '不可复现或属无效类型'}`; break }
  }
  if (verdict === 'PASS') {
    for (const a of answers) {
      if (!a.pass && a.no_action === 'CHAIN_REQUIRED') { verdict = 'CHAIN_REQUIRED'; reason = `${a.q}：还能往下一跳（见 next_steps）`; break }
    }
  }
  if (verdict === 'PASS') {
    const down = answers.filter(a => !a.pass)
    if (down.length) { verdict = 'DOWNGRADE'; reason = `${down.map(d => d.q).join(' / ')} 未过，降级` }
  }

  let severity_out = v.severity || 'medium'
  if (verdict === 'DOWNGRADE') {
    severity_out = severity_out === 'critical' ? 'high' : severity_out === 'high' ? 'medium' : severity_out
  }
  if (verdict === 'KILL') severity_out = 'info'

  return { verdict, answers, severity_out, reason, next_steps: hops.slice(0, 5) }
}

/* ══════════════════════════════════════════════════════════════════
 * 九、目标分类（决定先打哪条）
 * ══════════════════════════════════════════════════════════════════ */

/**
 * 从资产指纹/端口判断它是哪一类，给出"先打哪里"的建议。
 */
export function classifyTarget(asset, fingerprints = [], ports = []) {
  const prods = fingerprints.map(f => String(f.product || '').toLowerCase())
  const has = (p) => prods.some(x => x.includes(p))
  const portSet = new Set(ports.map(p => Number(p.port)))

  const classes = []
  if (has('baota') || portSet.has(8888)) classes.push({ kind: 'panel', name: '运维面板', priority: 100, first: '弱口令 → 面板 = 全机通吃' })
  if (has('redis') || portSet.has(6379)) classes.push({ kind: 'redis', name: 'Redis 未授权', priority: 98, first: 'PING → CONFIG SET dir → 写 SSH key' })
  if (has('docker') || portSet.has(2375)) classes.push({ kind: 'docker', name: 'Docker API', priority: 97, first: '/containers/json → 挂载宿主机' })
  if (has('mysql') || has('mariadb') || portSet.has(3306)) classes.push({ kind: 'db', name: '数据库暴露', priority: 90, first: '弱口令 → dump；Host not allowed 则需先拿 shell' })
  if (has('phpcms')) classes.push({ kind: 'cms', name: 'PHPCMS', priority: 88, first: '前台文件上传（未授权）' })
  if (has('thinkphp')) classes.push({ kind: 'cms', name: 'ThinkPHP', priority: 88, first: 'invokefunction RCE / 多语言 LFI' })
  if (has('maccms') || has('seacms')) classes.push({ kind: 'cms', name: '影视CMS', priority: 82, first: '采集接口 / 播放器 SSRF' })
  if (has('phpmyadmin')) classes.push({ kind: 'panel', name: 'phpMyAdmin', priority: 95, first: '弱口令 → 直接 dump；4.4.x 及以下有多个未授权 CVE' })
  if (has('jenkins')) classes.push({ kind: 'panel', name: 'Jenkins', priority: 85, first: 'CVE-2024-23897 文件读取' })
  if (has('confluence')) classes.push({ kind: 'panel', name: 'Confluence', priority: 85, first: 'CVE-2023-22515 未授权建管理员' })
  if (has('domain-admin')) classes.push({ kind: 'panel', name: 'Domain Admin', priority: 70, first: 'CVE 需认证，先找弱口令' })

  /* 静态站判定只看「应用层有没有动态框架」——
     数据库/缓存暴露是服务层的事，不影响"这个站本身有没有业务入口"这个判断。
     （88.218.29.91 就是典型：443 纯静态 SPA + 3306 MariaDB，应用层没入口但内核有暴露） */
  const appDynamic = classes.some(c => ['cms', 'panel'].includes(c.kind))
  const serviceExposure = classes.some(c => ['db', 'redis', 'docker'].includes(c.kind))
  const is_static = !appDynamic

  classes.sort((a, b) => b.priority - a.priority)
  return {
    classes,
    is_static,
    service_exposure: serviceExposure,
    verdict: classes.length
      ? `先打：${classes[0].name} —— ${classes[0].first}`
      : (is_static ? '疑似纯静态站，攻击面只有协议层（无应用层入口）' : '未识别出明确的高价值组件，需继续指纹'),
  }
}

/* ══════════════════════════════════════════════════════════════════
 * 十、resume 视图（trust-skip）
 * ══════════════════════════════════════════════════════════════════ */

/**
 * 生成"接着打"的视图：已测的不再重复，未测的排前面。
 * @param {{assets:Array, entries:Array, vulns:Array, creds:Array, tunnels:Array}} snap
 */
export function resumeView(snap) {
  const { assets = [], entries = [], vulns = [], creds = [], tunnels = [] } = snap

  const testedDims = new Set()
  for (const e of entries) {
    for (const [k, v] of Object.entries(e.dims || {})) {
      if (v !== 'untested') testedDims.add(`${e.asset_id}:${k}`)
    }
  }

  const pending = []
  for (const e of entries) {
    const left = Object.entries(e.dims || {}).filter(([, v]) => v === 'untested').map(([k]) => k)
    if (left.length) {
      pending.push({
        entry_id: e.id, asset_id: e.asset_id, url: e.url, method: e.method,
        untested: left, untested_count: left.length,
      })
    }
  }
  pending.sort((a, b) => b.untested_count - a.untested_count)

  const untestedAssets = assets.filter(a => (a.test_status || 'untested') === 'untested')
  const blockedAssets = assets.filter(a => a.test_status === 'blocked')

  return {
    summary: {
      assets: assets.length,
      tested_assets: assets.length - untestedAssets.length,
      untested_assets: untestedAssets.length,
      blocked_assets: blockedAssets.length,
      entries: entries.length,
      pending_entry_dims: pending.reduce((s, p) => s + p.untested_count, 0),
      vulns: vulns.length,
      creds: creds.length,
      active_tunnels: tunnels.filter(t => t.status === 'active').length,
    },
    /* trust-skip：这些已测过，不重复 */
    already_tested: [...testedDims].slice(0, 200),
    /* 该接着打的 */
    next_actions: [
      ...pending.slice(0, 10).map(p => ({
        kind: 'entry_dim',
        what: `${p.method} ${p.url} 未测 ${p.untested.join('/')}`,
        how: `redteam_entry_mark { entry_id: ${p.entry_id}, dim: "${p.untested[0]}", status: "..." }`,
      })),
      ...untestedAssets.slice(0, 10).map(a => ({
        kind: 'asset',
        what: `${a.ip} 还没开始测`,
        how: `redteam_asset_test { asset_id: ${a.id}, status: "testing" }`,
      })),
    ],
    warnings: [
      blockedAssets.length ? `${blockedAssets.length} 台已熔断（${blockedAssets.map(a => a.ip).slice(0, 5).join(', ')}），换出口或换同族资产` : null,
      creds.length ? `手上有 ${creds.length} 条凭据，先试复用再打新洞` : null,
      tunnels.length ? `有 ${tunnels.length} 条隧道，内网资产可能还没收` : null,
    ].filter(Boolean),
  }
}
