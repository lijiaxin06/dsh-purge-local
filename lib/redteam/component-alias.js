/**
 * 组件名归一化
 *
 * `fingerprint.product` 来自各家指纹库（nmap / fscan / httpx / whatweb / 人工），
 * 同一个东西有十几种写法：PHP / php / PHP-FPM / php-fpm / PHP CGI …
 * `vuln_intel.component` 来自 CPE / nuclei 模板 / 人工录入，写法又是一套。
 *
 * 不归一化，匹配率接近 0 —— 这是「资产 × Nday」反向匹配的第一个坑。
 */

/** canonical → 所有可能的写法（小写） */
export const ALIAS = {
  php: ['php', 'php-fpm', 'phpfpm', 'php-fpm/nginx', 'php cgi', 'php-cgi', 'php74', 'php73', 'php72', 'php81', 'php82', 'php83'],
  thinkphp: ['thinkphp', 'think php', 'topthink', 'thinkphp5', 'thinkphp6'],
  laravel: ['laravel'],
  nginx: ['nginx', 'openresty', 'tengine', 'nginx/1', 'openresty/1'],
  apache: ['apache', 'apache http server', 'httpd', 'apache/2', 'apache tomcat', 'tomcat', 'coyote'],
  iis: ['iis', 'microsoft-iis', 'internet information services'],
  lighttpd: ['lighttpd'],
  caddy: ['caddy'],
  baota: ['宝塔', '宝塔面板', 'bt-panel', 'baota', 'bt panel', '宝塔linux面板'],
  phpstudy: ['phpstudy', 'phpstudy for windows', 'phpstudy2016', 'phpstudy2018'],
  xampp: ['xampp'],
  phpcms: ['phpcms', 'phpcms v9', 'phpcmsv9', 'phpcms2008'],
  dedecms: ['dedecms', '织梦', 'dede'],
  discuz: ['discuz', 'discuz!', 'discuzx'],
  empirecms: ['empirecms', '帝国cms', 'ecms'],
  phpcmsv9: ['phpcmsv9'],
  mipcms: ['mipcms'],
  macCMS: ['maccms', '苹果cms', '苹果cms v10', 'mac cms'],
  seacms: ['seacms', '海洋cms', '海洋影视管理系统'],
  wordpress: ['wordpress', 'wp'],
  joomla: ['joomla'],
  drupal: ['drupal'],
  typecho: ['typecho'],
  zblog: ['zblog', 'z-blog'],
  ecshop: ['ecshop'],
  shopex: ['shopex'],
  ruoyi: ['ruoyi', '若依'],
  jeecg: ['jeecg', 'jeecgboot', 'jeecg-boot'],
  spring: ['spring', 'spring framework', 'spring boot', 'springboot'],
  struts2: ['struts2', 'struts', 'struts 2'],
  weblogic: ['weblogic', 'oracle weblogic'],
  jboss: ['jboss', 'wildfly'],
  shiro: ['shiro', 'apache shiro'],
  fastjson: ['fastjson', 'alibaba fastjson'],
  log4j: ['log4j', 'log4j2', 'apache log4j'],
  jenkins: ['jenkins'],
  gitlab: ['gitlab'],
  gitea: ['gitea'],
  sonar: ['sonarqube', 'sonar'],
  confluence: ['confluence', 'atlassian confluence'],
  jira: ['jira', 'atlassian jira'],
  zabbix: ['zabbix'],
  grafana: ['grafana'],
  redis: ['redis', 'redis server', 'redis-server'],
  mysql: ['mysql', 'mariadb', 'mysql server'],
  postgresql: ['postgresql', 'postgres', 'pgsql'],
  mongodb: ['mongodb', 'mongo'],
  mssql: ['mssql', 'sql server', 'microsoft sql server'],
  oracle: ['oracle', 'oracle database'],
  elasticsearch: ['elasticsearch', 'es'],
  rabbitmq: ['rabbitmq'],
  kafka: ['kafka', 'apache kafka'],
  memcached: ['memcached'],
  docker: ['docker', 'docker api', 'dockerd'],
  kubernetes: ['kubernetes', 'k8s', 'kube-apiserver'],
  superset: ['superset', 'apache superset'],
  'domain-admin': ['domain-admin', 'domain admin'],
  nps: ['nps', 'nps-server'],
  frp: ['frp', 'frps', 'frpc'],
  harbor: ['harbor'],
  activemq: ['activemq'],
  solr: ['solr', 'apache solr'],
  nacos: ['nacos', 'alibaba nacos'],
  apollo: ['apollo', 'ctrip apollo'],
  dubbo: ['dubbo'],
  xxljob: ['xxl-job', 'xxljob'],
  weaver: ['weaver', '泛微', 'ecology'],
  seeyon: ['seeyon', '致远', 'seeyon oa'],
  landray: ['landray', '蓝凌'],
  tongda: ['tongda', '通达'],
  fanwei: ['fanwei', '泛微'],
  yonyou: ['yonyou', '用友', 'nc', 'u8'],
  kingdee: ['kingdee', '金蝶'],
  zentao: ['zentao', '禅道'],
}

/** 反查表：任意写法 → canonical（惰性构建一次） */
let REVERSE = null
function reverseMap() {
  if (REVERSE) return REVERSE
  REVERSE = new Map()
  for (const [canonical, list] of Object.entries(ALIAS)) {
    REVERSE.set(canonical.toLowerCase(), canonical)
    for (const v of list) REVERSE.set(String(v).toLowerCase(), canonical)
  }
  return REVERSE
}

/** 去掉常见装饰：版本号、括号、厂商标识、平台后缀 */
function normalize(raw) {
  let s = String(raw || '').trim().toLowerCase()
  if (!s) return ''
  s = s.replace(/\(.*?\)/g, ' ')          // "Apache (Unix)" → "apache"
  s = s.replace(/[/_]+/g, ' ')
  s = s.replace(/\s+/g, ' ').trim()
  return s
}

/**
 * 任意写法 → canonical；认不出就返回小写原名（保证不会因为归一化失败而丢数据）。
 * @returns {string}
 */
export function canon(raw) {
  const n = normalize(raw)
  if (!n) return ''
  const map = reverseMap()
  if (map.has(n)) return map.get(n)

  // 含版本号时剥掉尾部的版本串再试一次："nginx 1.22.1" → "nginx"
  const stripped = n.replace(/\s+v?\d[\d.]*.*$/, '').trim()
  if (stripped && stripped !== n && map.has(stripped)) return map.get(stripped)

  // 前缀匹配："php 7 4 34" → "php"
  for (const [alias, c] of map) {
    if (alias.length >= 3 && n.startsWith(alias + ' ')) return c
  }
  return n.replace(/\s+/g, '-')
}

/** canonical → 该组件的所有已知写法（供 SQL 做 IN 查询） */
export function aliasesOf(canonical) {
  const c = canon(canonical)
  const list = ALIAS[c]
  if (!list) return [c]
  return Array.from(new Set([c, ...list]))
}

/** 该组件是否属于「高价值组件」（用于发现遗漏） */
export const HIGH_VALUE_COMPONENTS = new Set([
  'baota', 'phpstudy', 'redis', 'mysql', 'docker', 'kubernetes', 'jenkins', 'gitlab',
  'confluence', 'weblogic', 'shiro', 'fastjson', 'nacos', 'apollo', 'superset', 'domain-admin',
])
