/**
 * 漏洞情报库（Nday 反向匹配 + 性价比）
 *
 * 设计要点：
 *   1. **资产驱动为主**：给定资产/组件版本 → 反查该版本所有已知 Nday（覆盖历史全量，不限"最近披露"）
 *   2. **时间驱动为辅**：新 CVE 入库 → 回扫已有资产（sync 后调 lookup 即可）
 *   3. **排序不按 CVSS**：按 cost_benefit（能不能变成 shell / 要不要认证 / 落地得了吗）
 *   4. **解析不出区间 → unknown，绝不当成 out**：防漏
 *
 * 数据放在 knowledge.db（跨靶标共享），与主资产库（每靶标一个 assets.db）分离。
 */

import { DatabaseSync } from 'node:sqlite'
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { canon, aliasesOf, HIGH_VALUE_COMPONENTS } from './component-alias.js'
import { inRange, parseRangeExpr, versionQuality } from './version-cmp.js'
import { evaluate, IMPACT_RANK, BUSINESS_VALUE } from './cost-benefit.js'

const DDL = `
CREATE TABLE IF NOT EXISTS vuln_intel (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  source         TEXT NOT NULL,
  cve            TEXT,
  title          TEXT NOT NULL,
  component      TEXT NOT NULL,
  cpe            TEXT,
  version_expr   TEXT,
  ranges_json    TEXT,
  impact         TEXT,
  impact_rank    INTEGER DEFAULT 0,
  reachability   TEXT DEFAULT 'unauth',
  preconditions  TEXT,
  probe_hint     TEXT,
  exploit_public INTEGER DEFAULT 0,
  poc_ref        TEXT,
  poc_lang       TEXT,
  kev            INTEGER DEFAULT 0,
  cvss           REAL,
  severity       TEXT,
  published_at   TEXT,
  synced_at      TEXT,
  UNIQUE(source, cve, component, title)
);
CREATE INDEX IF NOT EXISTS ix_intel_comp   ON vuln_intel(component);
CREATE INDEX IF NOT EXISTS ix_intel_impact ON vuln_intel(impact_rank DESC, reachability);
CREATE INDEX IF NOT EXISTS ix_intel_pub    ON vuln_intel(published_at DESC);

CREATE TABLE IF NOT EXISTS business_profile (
  business     TEXT PRIMARY KEY,
  must_check   TEXT,
  common_flaws TEXT,
  high_value   TEXT,
  keywords     TEXT,
  notes        TEXT
);

CREATE TABLE IF NOT EXISTS calibration (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asset_id INTEGER, vuln_id INTEGER,
  predicted_grade TEXT, predicted_cb REAL,
  actual_outcome TEXT, actual_points INTEGER, actual_hours REAL,
  deviation_note TEXT, recorded_at TEXT
);
`

/* ───────────────────────── 内置种子（这一轮实战验证过的） ───────────────────────── */

const SEED = [
  // ===== PHP 引擎层 =====
  { source: 'manual', cve: 'CVE-2026-109618', title: 'PHP2Shell OOM + session upload-progress UAF（未认证 RCE）',
    component: 'php', version_expr: '>=5.4.0,<8.2.35 || >=8.3.0,<8.3.36 || >=8.4.0,<8.4.27 || >=8.5.0,<8.5.12',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    preconditions: '需要触发 OOM（memory_limit 可被打爆）+ 同 worker 连接复用；前置层不得限制 body 大小',
    probe_hint: '先探测再投入：① POST 32MB multipart 看是否 500/OOM ② 看前置层是否 413 限制 body ③ 同连接二次请求看是否复用 worker。三项任一不满足即放弃',
    exploit_public: 1, cvss: 9.2, severity: 'critical', published_at: '2026-10-21',
    note: '实测：47.111.135.49（7.4.34-dev）32MB 不 OOM + nginx 64MB 限制 → 不可行' },
  { source: 'manual', cve: 'CVE-2019-11043', title: 'PHP-FPM underflow RCE（nginx fastcgi_split_path_info）',
    component: 'php', version_expr: '>=7.1.0,<7.3.11',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    preconditions: 'nginx + PHP-FPM + 特定 location 配置（fastcgi_split_path_info 正则）',
    probe_hint: '先确认 SAPI 是 php-fpm（非 mod_php）且 location 正则含 fastcgi_split_path_info',
    exploit_public: 1, cvss: 9.8, severity: 'critical', published_at: '2019-10-28',
    poc_ref: 'cves/2019/CVE-2019-11043.yaml', poc_lang: 'nuclei' },
  { source: 'manual', cve: 'CVE-2012-1823', title: 'PHP-CGI 参数注入 RCE（-d auto_prepend_file）',
    component: 'php', version_expr: '<5.4.0',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    preconditions: '必须是 php-cgi / mod_fcgid，mod_php 无效',
    exploit_public: 1, cvss: 7.5, severity: 'high', published_at: '2012-05-03',
    note: '实测：185.43.223.202（5.4.16 CentOS mod_fcgid）为候选；台湾 125 台 5.1.6/5.3.3 是 mod_php，不适用' },

  // ===== 框架 =====
  { source: 'manual', cve: 'CVE-2018-20062', title: 'ThinkPHP 5.x 远程命令执行（s=index/\\think\\app/invokefunction）',
    component: 'thinkphp', version_expr: '>=5.0.0,<5.0.23 || >=5.1.0,<5.1.31',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    preconditions: '未开启强制路由；debug 可开更好',
    exploit_public: 1, cvss: 9.8, severity: 'critical', published_at: '2018-12-10',
    poc_ref: 'cves/2018/CVE-2018-20062.yaml', poc_lang: 'nuclei' },
  { source: 'manual', cve: 'CVE-2022-47945', title: 'ThinkPHP 6.x 多语言本地文件包含 → RCE',
    component: 'thinkphp', version_expr: '>=6.0.0,<6.0.14',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    preconditions: '开启多语言功能（lang_switch_on）',
    exploit_public: 1, cvss: 9.8, severity: 'critical', published_at: '2023-01-03' },
  { source: 'manual', cve: 'CVE-2024-36401', title: 'GeoServer 未认证 RCE（XPath 注入）',
    component: 'geoserver', version_expr: '>=2.0.0,<2.25.2',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    exploit_public: 1, cvss: 9.8, severity: 'critical', kev: 1, published_at: '2024-07-01' },

  // ===== CMS =====
  { source: 'manual', cve: null, title: 'PHPCMS v9 前台任意文件上传（attachment swfupload_json）',
    component: 'phpcms', version_expr: '>=9.0.0,<9.7.0',
    impact: 'file-write', reachability: 'unauth', impact_rank: 90,
    preconditions: 'attachment 模块存在（默认开启）；上传目录可写',
    exploit_public: 1, severity: 'critical', published_at: '2017-06-01',
    note: '落地后可读 caches/configs/dbconfig.php 拿数据库凭据' },
  { source: 'manual', cve: null, title: 'PHPCMS v9 member/index/register siteid SQL 注入',
    component: 'phpcms', version_expr: '>=9.0.0,<9.7.0',
    impact: 'sqli', reachability: 'unauth', impact_rank: 80,
    exploit_public: 1, severity: 'high', published_at: '2017-05-01' },
  { source: 'manual', cve: null, title: 'PHPCMS v9 源码/配置目录未解析（caches/configs/*.php 明文可读）',
    component: 'phpcms', version_expr: '*',
    impact: 'file-read', reachability: 'unauth', impact_rank: 60,
    preconditions: 'PHP 未解析该目录（静态直出）',
    exploit_public: 0, severity: 'critical', published_at: '2020-01-01',
    note: '实测：154.31.229.136 直接读到 dbconfig.php 明文凭据' },
  { source: 'manual', cve: null, title: 'PHPCMS v9 .git 目录暴露 → 全量源码',
    component: 'phpcms', version_expr: '*',
    impact: 'file-read', reachability: 'unauth', impact_rank: 60,
    exploit_public: 0, severity: 'high', published_at: '2020-01-01' },
  { source: 'manual', cve: 'CVE-2018-18374', title: 'DedeCMS 后台任意文件上传',
    component: 'dedecms', version_expr: '>=5.7.0,<5.7.80',
    impact: 'file-write', reachability: 'auth-admin', impact_rank: 90,
    exploit_public: 1, severity: 'high', published_at: '2018-10-16' },
  { source: 'manual', cve: null, title: '苹果CMS v10 命令执行（后台模板 / 采集参数）',
    component: 'maccms', version_expr: '>=10.0.0,<10.0.99',
    impact: 'rce', reachability: 'auth-admin', impact_rank: 100,
    exploit_public: 1, severity: 'high', published_at: '2020-06-01' },
  { source: 'manual', cve: null, title: '海洋CMS search.php searchtype 命令注入',
    component: 'seacms', version_expr: '>=6.0.0,<12.9.0',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    exploit_public: 1, severity: 'critical', published_at: '2021-01-01' },

  // ===== 运维面板（黑灰产最常翻车的地方）=====
  { source: 'manual', cve: null, title: '宝塔面板 8888 端口暴露 + 弱口令',
    component: 'baota', version_expr: '*',
    impact: 'rce', reachability: 'weak-cred', impact_rank: 100,
    preconditions: '8888/888 端口可达；未开「面板 SSL + 授权 IP」',
    exploit_public: 1, severity: 'critical', published_at: '2020-01-01',
    note: '进面板 = 直接拿全机站点 + 数据库 + 计划任务' },
  { source: 'manual', cve: null, title: 'phpStudy 默认后台 / 后门账户（2016/2018 版）',
    component: 'phpstudy', version_expr: '*',
    impact: 'rce', reachability: 'weak-cred', impact_rank: 100,
    exploit_public: 1, severity: 'critical', published_at: '2019-09-20' },
  { source: 'manual', cve: 'CVE-2024-23897', title: 'Jenkins 任意文件读取（CLI args4j）',
    component: 'jenkins', version_expr: '>=2.0,<2.441 || >=2.426.0,<2.426.3',
    impact: 'file-read', reachability: 'unauth', impact_rank: 60,
    exploit_public: 1, cvss: 9.8, severity: 'critical', kev: 1, published_at: '2024-01-24' },
  { source: 'manual', cve: 'CVE-2023-22515', title: 'Confluence 未授权创建管理员',
    component: 'confluence', version_expr: '>=8.0.0,<8.5.2',
    impact: 'unauth', reachability: 'unauth', impact_rank: 70,
    exploit_public: 1, cvss: 10.0, severity: 'critical', kev: 1, published_at: '2023-10-04' },
  { source: 'manual', cve: 'CVE-2023-27524', title: 'Apache Superset 默认 SECRET_KEY → 会话伪造',
    component: 'superset', version_expr: '<=2.0.1',
    impact: 'unauth', reachability: 'unauth', impact_rank: 70,
    exploit_public: 1, cvss: 8.9, severity: 'high', published_at: '2023-04-24' },

  // ===== 数据库 / 中间件未授权 =====
  { source: 'manual', cve: null, title: 'Redis 未授权访问 → 写 SSH key / 计划任务',
    component: 'redis', version_expr: '*',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    preconditions: '6379 对外 + 无 requirepass + 非 protected-mode',
    exploit_public: 1, severity: 'critical', published_at: '2015-01-01',
    note: 'CONFIG SET dir /root/.ssh → SET 公钥 → BGSAVE' },
  { source: 'manual', cve: null, title: 'MySQL 弱口令 / root 空密码',
    component: 'mysql', version_expr: '*',
    impact: 'sqli', reachability: 'unauth', impact_rank: 80,
    preconditions: '3306 对外 + 允许远程 root',
    exploit_public: 1, severity: 'critical', published_at: '2010-01-01',
    note: 'INTO OUTFILE 可写 webshell（需 FILE 权限 + secure_file_priv 允许）' },
  { source: 'manual', cve: null, title: 'MongoDB 未授权访问',
    component: 'mongodb', version_expr: '*',
    impact: 'sqli', reachability: 'unauth', impact_rank: 80,
    exploit_public: 1, severity: 'critical', published_at: '2015-01-01' },
  { source: 'manual', cve: null, title: 'Docker API 2375 未授权 → 容器逃逸 / 挂载宿主机',
    component: 'docker', version_expr: '*',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    exploit_public: 1, severity: 'critical', published_at: '2016-01-01' },
  { source: 'manual', cve: null, title: 'Elasticsearch 未授权访问',
    component: 'elasticsearch', version_expr: '*',
    impact: 'sqli', reachability: 'unauth', impact_rank: 80,
    exploit_public: 1, severity: 'high', published_at: '2015-01-01' },
  { source: 'manual', cve: null, title: 'Nacos 未授权（默认 token）→ 配置泄露 / RCE',
    component: 'nacos', version_expr: '<2.2.1',
    impact: 'unauth', reachability: 'unauth', impact_rank: 70,
    exploit_public: 1, severity: 'critical', published_at: '2021-01-01' },

  // ===== Java 生态 =====
  { source: 'manual', cve: 'CVE-2023-21839', title: 'Weblogic T3/IIOP 反序列化 RCE',
    component: 'weblogic', version_expr: '>=12.2.1.3,<12.2.1.4',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    exploit_public: 1, cvss: 9.8, severity: 'critical', kev: 1, published_at: '2023-01-18' },
  { source: 'manual', cve: 'CVE-2016-4437', title: 'Shiro rememberMe 反序列化（默认 AES key）',
    component: 'shiro', version_expr: '<1.2.5',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    exploit_public: 1, cvss: 9.8, severity: 'critical', published_at: '2016-06-07' },
  { source: 'manual', cve: null, title: 'Fastjson 1.2.x autoType 反序列化',
    component: 'fastjson', version_expr: '>=1.2.0,<1.2.83',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    exploit_public: 1, severity: 'critical', published_at: '2022-05-23' },
  { source: 'manual', cve: 'CVE-2021-44228', title: 'Log4j2 JNDI 注入（Log4Shell）',
    component: 'log4j', version_expr: '>=2.0.0,<2.15.0',
    impact: 'rce', reachability: 'unauth', impact_rank: 100,
    exploit_public: 1, cvss: 10.0, severity: 'critical', kev: 1, published_at: '2021-12-10' },
  { source: 'manual', cve: null, title: '若依 RuoYi 定时任务 / 代码生成 RCE',
    component: 'ruoyi', version_expr: '<4.7.6',
    impact: 'rce', reachability: 'auth-admin', impact_rank: 100,
    exploit_public: 1, severity: 'high', published_at: '2023-01-01' },
  { source: 'manual', cve: null, title: 'JeecgBoot 未授权 SQL 注入（jmreport/queryFieldBySql）',
    component: 'jeecg', version_expr: '<3.5.3',
    impact: 'sqli', reachability: 'unauth', impact_rank: 80,
    exploit_public: 1, severity: 'critical', published_at: '2023-06-01' },

  // ===== 国产 OA / 通用 =====
  { source: 'manual', cve: null, title: '泛微 e-cology 未授权 SQL 注入 / 文件上传',
    component: 'weaver', version_expr: '*',
    impact: 'sqli', reachability: 'unauth', impact_rank: 80,
    exploit_public: 1, severity: 'critical', published_at: '2022-01-01' },
  { source: 'manual', cve: null, title: '致远 OA 未授权文件上传',
    component: 'seeyon', version_expr: '*',
    impact: 'file-write', reachability: 'unauth', impact_rank: 90,
    exploit_public: 1, severity: 'critical', published_at: '2022-01-01' },
  { source: 'manual', cve: null, title: 'Domain Admin 1.6.64 /api/getGroupUserList 越权（CVE-2026-121552）',
    component: 'domain-admin', version_expr: '<1.6.79',
    impact: 'unauth', reachability: 'auth-user', impact_rank: 70,
    exploit_public: 1, severity: 'medium', published_at: '2026-11-02',
    note: '实测：47.243.61.140 版本 1.6.64 命中，但认证机制完好，需有效账号' },
]

const BUSINESS_SEED = [
  { business: '博彩', must_check: ['thinkphp', 'baota', 'openresty', 'redis', 'php', 'mipcms', 'phpcms'],
    common_flaws: ['ThinkPHP 多版本 RCE', '后台弱口令', '支付回调未验签', 'Redis 未授权', '宝塔 8888 暴露'],
    high_value: ['v9_member 用户表', 'v9_admin 管理员', '订单/充值流水', '代理层级表'],
    keywords: ['体育', '真人', '棋牌', '电子', '首存', '返水'] },
  { business: '钱包', must_check: ['php', 'openresty', 'baota', 'redis', 'nginx', 'mysql'],
    common_flaws: ['助记词/私钥硬编码', 'KMS 凭据泄露', '后台弱口令', 'API 未授权', '提现逻辑缺陷'],
    high_value: ['用户钱包地址表', '提现记录', 'KYC 证件', '私钥/助记词'],
    keywords: ['USDT', '钱包', 'TRC20', 'ERC20', '助记词'] },
  { business: '影视盗版', must_check: ['maccms', 'seacms', 'php', 'nginx', 'baota'],
    common_flaws: ['苹果CMS 命令执行', '海洋CMS SQLi', '播放器 SSRF', '采集接口未授权'],
    high_value: ['会员表', '卡密表', '采集源配置'],
    keywords: ['影视', '磁力', 'BT', 'VIP解析'] },
  { business: '成人', must_check: ['php', 'nginx', 'baota', 'redis', 'maccms'],
    common_flaws: ['后台弱口令', '支付接口未验签', '上传点未鉴权', '会员表可枚举'],
    high_value: ['会员表', '充值记录', '主播分成表'],
    keywords: ['直播', '写真', '会员'] },
  { business: '电商', must_check: ['php', 'nginx', 'mysql', 'ecshop', 'shopex'],
    common_flaws: ['SQL 注入', '订单越权', '支付回调', '后台弱口令'],
    high_value: ['订单表', '用户表', '收货地址'],
    keywords: ['商城', '购物'] },
  { business: '通用', must_check: ['php', 'nginx', 'apache', 'thinkphp', 'spring', 'baota', 'redis', 'mysql'],
    common_flaws: ['版本过旧', '默认口令', '配置错误', '目录遍历', '备份文件'],
    high_value: ['数据库配置', '后台账号', '上传目录'],
    keywords: [] },
]

/* ───────────────────────── 解析 nuclei 模板 ───────────────────────── */

function parseNucleiYaml(text, filePath) {
  const pick = (re) => { const m = text.match(re); return m ? m[1].trim() : '' }
  const name = pick(/^\s*name:\s*(.+)$/m)
  if (!name) return null
  const severity = pick(/^\s*severity:\s*(\S+)/m) || 'info'
  const cveRaw = pick(/cve-id:\s*\[?\s*([A-Za-z0-9-]+)/) || pick(/^\s*cve:\s*([A-Za-z0-9-]+)/m)
  const cvssRaw = pick(/cvss-score:\s*([\d.]+)/)
  const tags = pick(/^\s*tags:\s*(.+)$/m)
  const cpe = pick(/cpe:\s*(cpe:[^\s]+)/)
  const metaProduct = pick(/^\s*product:\s*(\S+)/m)
  /* 组件判定优先级：metadata.product > cpe 的 product 段 > tags
     —— 之前只看 tags，导致 CVE-2023-36844（Juniper，tags 里带 php）被错认成 PHP 组件 */
  let comp = (metaProduct && metaProduct !== '*' && metaProduct !== '-') ? metaProduct : ''
  if (!comp && cpe) {
    const seg = cpe.split(':')
    const cand = seg[4] || seg[3] || ''
    if (cand && cand !== '*' && cand !== '-') comp = cand
  }
  if (!comp) {
    comp = tags.split(',').map(s => s.trim()).find(t =>
      /^(php|nginx|apache|httpd|iis|redis|mysql|mariadb|postgresql|mongodb|mssql|oracle|elasticsearch|jenkins|gitlab|gitea|weblogic|jboss|shiro|tomcat|struts2|fastjson|log4j|wordpress|drupal|joomla|typo3|confluence|jira|nacos|apollo|superset|weaver|seeyon|landray|tongda|ruoyi|jeecg|baota|phpcms|dedecms|discuz|ecshop|maccms|seacms|thinkphp|laravel|symfony|druid|harbor|zabbix|grafana|sonarqube|docker|kubernetes)$/i.test(t))
      || ''
  }
  // 影响推断
  const low = (name + ' ' + tags).toLowerCase()
  let impact = 'info-leak'
  if (/rce|command execution|code execution|远程命令|命令执行/.test(low)) impact = 'rce'
  else if (/upload|file write|任意文件写入/.test(low)) impact = 'file-write'
  else if (/sql injection|sqli/.test(low)) impact = 'sqli'
  else if (/ssrf/.test(low)) impact = 'ssrf'
  else if (/lfi|path traversal|file read|任意文件读取|目录遍历/.test(low)) impact = 'file-read'
  else if (/auth bypass|unauth|未授权|默认口令|default login/.test(low)) impact = 'unauth'
  else if (/deserial|反序列化/.test(low)) impact = 'rce'
  else if (/xss/.test(low)) impact = 'xss'
  // 可达性
  let reachability = 'unauth'
  if (/authenticated|需要登录|admin|后台/.test(low)) reachability = 'auth-admin'

  return {
    source: 'nuclei',
    cve: cveRaw || null,
    title: name,
    component: comp ? canon(comp) : '',
    cpe: cpe || null,
    version_expr: '',
    impact, reachability,
    impact_rank: IMPACT_RANK[impact] ?? 25,
    exploit_public: 1,
    poc_ref: filePath, poc_lang: 'nuclei',
    cvss: cvssRaw ? Number(cvssRaw) : null,
    severity,
    published_at: null,
  }
}

function walkYaml(dir, out, limit = 30000) {
  if (out.length >= limit) return
  let entries
  try { entries = readdirSync(dir, { withFileTypes: true }) } catch { return }
  for (const e of entries) {
    if (out.length >= limit) return
    const p = join(dir, e.name)
    if (e.isDirectory()) walkYaml(p, out, limit)
    else if (/\.ya?ml$/i.test(e.name)) out.push(p)
  }
}

/* ───────────────────────── 主类 ───────────────────────── */

export class VulnIntel {
  constructor(store) { this.store = store; this._db = null }

  dbPath() {
    try {
      const p = this.store.knowledgePath()
      mkdirSync(dirname(p), { recursive: true })
      return p
    } catch {
      return null
    }
  }

  db() {
    if (this._db) return this._db
    const p = this.dbPath()
    if (!p) throw new Error('knowledge.db 路径不可用')
    const h = new DatabaseSync(p)
    h.exec('PRAGMA journal_mode=WAL')
    h.exec(DDL)
    this._db = h
    return h
  }

  close() {
    try { this._db?.close?.() } catch { /* ignore */ }
    this._db = null
  }

  /* ── 写入 ── */

  upsert(rows) {
    const db = this.db()
    const stmt = db.prepare(`INSERT INTO vuln_intel
      (source,cve,title,component,cpe,version_expr,ranges_json,impact,impact_rank,reachability,
       preconditions,probe_hint,exploit_public,poc_ref,poc_lang,kev,cvss,severity,published_at,synced_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(source,cve,component,title) DO UPDATE SET
        version_expr=excluded.version_expr, ranges_json=excluded.ranges_json,
        impact=excluded.impact, impact_rank=excluded.impact_rank,
        reachability=excluded.reachability, preconditions=excluded.preconditions,
        exploit_public=excluded.exploit_public, poc_ref=excluded.poc_ref,
        kev=excluded.kev, cvss=excluded.cvss, severity=excluded.severity,
        synced_at=excluded.synced_at`)
    let n = 0
    for (const r of rows) {
      const ranges = parseRangeExpr(r.version_expr || '')
      /* cve 用空串而非 NULL：SQLite 的 UNIQUE 认为 NULL != NULL，会让无 CVE 的条目每次 sync 都新增 */
      stmt.run(
        r.source || 'manual', r.cve || '', r.title, canon(r.component || ''),
        r.cpe || null, r.version_expr || null,
        ranges.length ? JSON.stringify(ranges) : null,
        r.impact || 'info-leak', r.impact_rank ?? IMPACT_RANK[r.impact] ?? 25,
        r.reachability || 'unauth', r.preconditions || null, r.probe_hint || null,
        r.exploit_public ? 1 : 0, r.poc_ref || null, r.poc_lang || null,
        r.kev ? 1 : 0, r.cvss ?? null, r.severity || null,
        r.published_at || null, new Date().toISOString(),
      )
      n++
    }
    return n
  }

  seed() {
    const n = this.upsert(SEED)
    const db = this.db()
    const stmt = db.prepare(`INSERT INTO business_profile
      (business,must_check,common_flaws,high_value,keywords)
      VALUES (?,?,?,?,?)
      ON CONFLICT(business) DO UPDATE SET
        must_check=excluded.must_check, common_flaws=excluded.common_flaws,
        high_value=excluded.high_value, keywords=excluded.keywords`)
    for (const b of BUSINESS_SEED) {
      stmt.run(b.business, JSON.stringify(b.must_check), JSON.stringify(b.common_flaws),
        JSON.stringify(b.high_value), JSON.stringify(b.keywords))
    }
    return { intel: n, business: BUSINESS_SEED.length }
  }

  syncNuclei(dir) {
    if (!dir || !existsSync(dir)) throw new Error('nuclei 模板目录不存在：' + dir)
    const files = []
    walkYaml(dir, files)
    const rows = []
    for (const f of files) {
      try {
        const text = readFileSync(f, 'utf8')
        if (text.length > 200000) continue
        const r = parseNucleiYaml(text, f)
        if (r && r.component) rows.push(r)
        else if (r) rows.push(r)
      } catch { /* 单个模板坏了不影响整体 */ }
    }
    const n = this.upsert(rows)
    return { scanned: files.length, imported: n }
  }

  /* ── 查询 ── */

  stats() {
    const db = this.db()
    const one = (sql) => { try { return db.prepare(sql).get() } catch { return null } }
    return {
      total: one('SELECT COUNT(*) c FROM vuln_intel')?.c ?? 0,
      byImpact: db.prepare('SELECT impact, COUNT(*) c FROM vuln_intel GROUP BY impact ORDER BY c DESC').all(),
      bySource: db.prepare('SELECT source, COUNT(*) c FROM vuln_intel GROUP BY source ORDER BY c DESC').all(),
      kev: one('SELECT COUNT(*) c FROM vuln_intel WHERE kev=1')?.c ?? 0,
      withPoc: one('SELECT COUNT(*) c FROM vuln_intel WHERE poc_ref IS NOT NULL')?.c ?? 0,
      business: db.prepare('SELECT business FROM business_profile').all().map(r => r.business),
    }
  }

  profileOf(business) {
    const db = this.db()
    try {
      const row = db.prepare('SELECT * FROM business_profile WHERE business=?').get(business)
      if (!row) return null
      return {
        business: row.business,
        must_check: JSON.parse(row.must_check || '[]'),
        common_flaws: JSON.parse(row.common_flaws || '[]'),
        high_value: JSON.parse(row.high_value || '[]'),
        keywords: JSON.parse(row.keywords || '[]'),
      }
    } catch { return null }
  }

  /** 读某靶标的资产与指纹 */
  readAssets(engagementId, assetId) {
    const db = this.store.db(engagementId)
    const assets = assetId
      ? db.prepare('SELECT id, ip, primary_name, state, test_status FROM asset WHERE id=?').all(assetId)
      : db.prepare('SELECT id, ip, primary_name, state, test_status FROM asset').all()
    const out = []
    for (const a of assets) {
      const fps = db.prepare(
        'SELECT product, version, category, evidence FROM fingerprint WHERE asset_id=?'
      ).all(a.id)
      /* port 表只有端口/URL/标题；服务名与版本在 service 表（按 port_id 关联） */
      const ports = db.prepare(
        `SELECT p.port, p.proto, p.url, p.title, p.banner,
                s.name AS service, s.product, s.version
           FROM port p LEFT JOIN service s ON s.port_id = p.id
          WHERE p.asset_id=?`
      ).all(a.id)
      const domainCount = (() => {
        try { return db.prepare('SELECT COUNT(*) c FROM asset_name WHERE asset_id=?').get(a.id)?.c ?? 0 } catch { return 0 }
      })()
      out.push({ ...a, fingerprints: fps, ports, domain_count: domainCount })
    }
    return out
  }

  /**
   * 核心：资产 → Nday 匹配 + 性价比排序
   */
  lookup({ engagementId, assetId, components, business, minImpact = 'sqli', onlyPoc = false, includeUnknown = true, limit = 60 }) {
    const db = this.db()

    // 1) 收集待匹配的 (asset, component, version)
    const targets = []
    if (Array.isArray(components) && components.length) {
      for (const c of components) {
        targets.push({ asset_id: assetId ?? null, ip: null, component: canon(c.name || c.component || ''), version: c.version || '', evidence: 'manual' })
      }
    } else if (engagementId) {
      for (const a of this.readAssets(engagementId, assetId)) {
        const seen = new Set()
        for (const f of a.fingerprints) {
          const c = canon(f.product || '')
          if (!c) continue
          const k = c + '@' + (f.version || '')
          if (seen.has(k)) continue
          seen.add(k)
          targets.push({ asset_id: a.id, ip: a.ip, name: a.primary_name, component: c, version: f.version || '', evidence: f.evidence })
        }
        for (const p of a.ports) {
          const c = canon(p.product || p.service || '')
          if (!c) continue
          const k = c + '@' + (p.version || '')
          if (seen.has(k)) continue
          seen.add(k)
          targets.push({ asset_id: a.id, ip: a.ip, name: a.primary_name, component: c, version: p.version || '', evidence: 'port ' + p.port })
        }
      }
    }

    if (!targets.length) return { ok: true, matched: [], unknown: [], summary: { assets_affected: 0, cves: 0 }, hint: '没有可匹配的组件指纹，先用 redteam_asset_add 记录组件+版本' }

    // 2) 逐个组件查 intel
    const minRank = IMPACT_RANK[minImpact] ?? 0
    const assetMeta = new Map()
    if (engagementId) {
      for (const a of this.readAssets(engagementId, assetId)) assetMeta.set(a.id, a)
    }

    const matched = [], candidates = [], unknown = []
    for (const t of targets) {
      if (!t.component) continue
      const aliases = aliasesOf(t.component)
      const ph = aliases.map(() => '?').join(',')
      let rows = []
      try {
        rows = db.prepare(
          `SELECT * FROM vuln_intel WHERE component IN (${ph}) AND impact_rank >= ?` +
          (onlyPoc ? ' AND poc_ref IS NOT NULL' : '')
        ).all(...aliases, minRank)
      } catch { rows = [] }

      for (const r of rows) {
        const ranges = (() => { try { return JSON.parse(r.ranges_json || '[]') } catch { return [] } })()
        const verdict = ranges.length ? inRange(t.version, ranges) : 'unknown'

        if (verdict === 'out') continue
        if (verdict === 'unknown' && !includeUnknown) continue

        const q = versionQuality(t.version)
        const meta = t.asset_id ? assetMeta.get(t.asset_id) : null

        // 性价比
        const businessKey = business || '通用'
        const fam = this._familyOf(t.asset_id)
        const ev = evaluate({
          impact: r.impact,
          business: businessKey,
          scale: (meta && meta.domain_count >= 20) ? 2.0 : (meta && meta.domain_count >= 3) ? 1.5 : 1.0,
          spread: fam ? Math.min(1 + fam.size * 0.15, 2.5) : 1.0,
          controlChain: 1.2,
          baseCost: r.impact === 'rce' ? 2 : r.impact === 'file-write' ? 3 : r.impact === 'sqli' ? 3.5 : 4,
          precondition: preconditionFactor(r),
          defense: 1.2,
          landing: (q.level <= 1 ? 1.6 : 1.0) * (verdict === 'unknown' ? 1.4 : 1.0),
          timing: 1.0,
        })

        const item = {
          asset_id: t.asset_id, ip: t.ip, name: t.name,
          component: t.component,
          version: t.version || null,
          version_quality: q.label,
          cve: r.cve, title: r.title,
          impact: r.impact, impact_rank: r.impact_rank,
          reachability: r.reachability,
          severity: r.severity, cvss: r.cvss, kev: !!r.kev,
          poc: r.poc_ref ? { kind: r.poc_lang || 'manual', ref: r.poc_ref } : null,
          preconditions: r.preconditions,
          probe_first: !!r.probe_hint,
          probe_hint: r.probe_hint || null,
          version_in_range: verdict,
          why: whyOf(r),
          ...ev,
        }
        const hasRange = ranges.length > 0
        /* version_expr='*' 表示「任何版本都适用」（宝塔/Redis/MySQL 这类全家桶漏洞），
           这和「模板没写版本信息」是两回事：前者确定可用，后者只是组件名对上。
           不区分的话，宝塔会沉到几千条 PHP 候选后面，永远看不见。 */
        const universal = String(r.version_expr || '').trim() === '*'
        if (verdict === 'in' || universal) {
          if (universal) item.version_in_range = 'universal'
          matched.push(item)
        } else if (!hasRange) {
          candidates.push({ ...item, reason: '模板本身无版本区间，组件匹配但需实测确认' })
        } else {
          unknown.push({ ...item, reason: t.version ? `版本「${t.version}」(${q.label}) 无法对齐已知区间，需人工判定` : '资产未记录精确版本' })
        }
      }
    }

    matched.sort((a, b) => b.cost_benefit - a.cost_benefit)
    candidates.sort((a, b) => b.cost_benefit - a.cost_benefit)
    unknown.sort((a, b) => b.cost_benefit - a.cost_benefit)

    /* candidates 去重：一个组件在 EDB/nuclei 里可能有上百条同 CVE 的变体，
       只留 cost_benefit 最高的一条，否则一页全是同一个洞的不同写法 */
    const dedupeBy = (list) => {
      const seen = new Set()
      return list.filter(x => {
        const k = (x.cve || '') + '|' + (x.title || '').slice(0, 60)
        if (seen.has(k)) return false
        seen.add(k)
        return true
      })
    }
    const candRaw = candidates.length
    const candDedup = dedupeBy(candidates)
    candidates.length = 0
    candidates.push(...candDedup)

    // 3) 业务遗漏提示
    let businessHint = null
    if (business) {
      const prof = this.profileOf(business)
      if (prof) {
        const have = new Set(targets.map(t => t.component))
        const missing = prof.must_check.filter(c => !have.has(canon(c)))
        businessHint = { business, must_check: prof.must_check, missing, high_value: prof.high_value, common_flaws: prof.common_flaws }
      }
    }

    return {
      ok: true,
      matched: matched.slice(0, limit),
      candidates: candidates.slice(0, limit),
      unknown: unknown.slice(0, limit),
      business_checklist: businessHint,
      summary: {
        assets_affected: new Set(matched.map(m => m.asset_id).filter(Boolean)).size,
        findings: matched.length,
        candidates: candidates.length,
        candidates_raw: candRaw,
        unknown: unknown.length,
        kev_hits: matched.filter(m => m.kev).length,
        with_poc: matched.filter(m => m.poc).length,
        top_grade: matched[0]?.grade ?? null,
        top_cb: matched[0]?.cost_benefit ?? null,
      },
      hint: '按 cost_benefit 从高到低打；grade S/A 立刻动手，C/D 放弃。unknown 组必须人工确认版本后重跑。',
    }
  }

  /** 资产所属家族的规模（用于 spread 系数）。用 family_feature 的共享特征数估算。 */
  _familyOf(assetId) {
    if (!assetId) return null
    try {
      const db = this.db()
      const mine = db.prepare('SELECT kind, value FROM family_feature WHERE asset_id=?').all(assetId)
      if (!mine.length) return null
      let maxSiblings = 0, bestKind = null
      for (const f of mine) {
        const c = db.prepare(
          'SELECT COUNT(DISTINCT asset_id) c FROM family_feature WHERE kind=? AND value=? AND asset_id<>?'
        ).get(f.kind, f.value, assetId)
        const n = c?.c ?? 0
        if (n > maxSiblings) { maxSiblings = n; bestKind = f.kind }
      }
      return { size: maxSiblings + 1, kind: bestKind }
    } catch { return null }
  }
}

/**
 * 前置条件系数：把 preconditions 文本翻译成成本乘数。
 *
 * 这一轮的教训：PHP2Shell 在版本区间上「命中」了 50 台，但它要求
 * 「打爆 memory_limit + 同 worker 连接复用 + 前置层不限 body」——
 * 实测全部不满足。不把这条文本计入成本，就会把打不动的洞排到 S 级。
 */
function preconditionFactor(r) {
  let f = r.reachability === 'unauth' ? 1.0
    : r.reachability === 'weak-cred' ? 1.6
    : r.reachability === 'auth-user' ? 2.2 : 3.0
  const pre = String(r.preconditions || '')
  if (/特定配置|specific config|location|fastcgi_split|路由|rewrite/i.test(pre)) f *= 1.8
  if (/OOM|打爆|内存|memory_limit|连接复用|worker/i.test(pre)) f *= 2.4
  if (/写权限|可写|writable/i.test(pre)) f *= 1.4
  if (/端口.*(可达|对外)|对外开放|需.*对外/i.test(pre)) f *= 1.3
  if (/未开启|默认开启|默认即可|无需额外/i.test(pre)) f *= 0.85
  return +f.toFixed(2)
}

function whyOf(r) {
  const parts = []
  const reach = r.reachability === 'unauth' ? '未授权' : r.reachability === 'auth-user' ? '需登录' : '需管理员'
  parts.push(`${reach} + ${r.impact}`)
  if (r.impact === 'rce' || r.impact === 'file-write') {
    parts.push('拿到即 shell → 可读配置 → 连数据库 → 同时满足数据/权限/劫持三个目标')
  } else if (r.impact === 'sqli') {
    parts.push('可直接 dump 用户表；有 FILE 权限时可写 shell')
  } else if (r.impact === 'unauth') {
    parts.push('无凭证直接进后台/接口，配合导出功能取数')
  } else if (r.impact === 'file-read') {
    parts.push('读配置/源码 → 拿数据库凭据或 auth_key')
  } else {
    parts.push('作为情报线索，配合其他漏洞')
  }
  if (r.preconditions) parts.push('前置：' + r.preconditions)
  return parts.join('；')
}
