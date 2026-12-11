/**
 * 配置错误攻击面目录 + 主动探测
 * ---------------------------------------------------------------
 * 设计原则：配置错误优先于 Nday。
 *   · Nday 是公开的，防守方已打补丁、WAF 有规则、存量站多被打穿
 *   · 配置错误不在代码里，WAF 管不到，直接给数据库/服务器权限
 *
 * 每项统一字段：
 *   id / category / name / ports / protocol / impact / score_code
 *   severity / difficulty(1-5 越低越易) / value(1-10 越高越肥)
 *   detect(探测标识) / probe(探测步骤) / exploit(利用) / data(能拿到什么)
 *
 * 性价比 cb = value / difficulty；grade S/A/B/C/D 同漏洞模块口径
 */

// ── 探测标识（实际发包时会用）──────────────────────────────────
export const DETECTORS = ['redis_info', 'mongo_hello', 'es_root', 'memcached_stats',
  'docker_version', 'etcd_version', 'consul_self', 'nacos_health', 'prom_targets',
  'grafana_health', 'kibana_status', 'jenkins_json', 'actuator_env', 'k8s_ns',
  'kubelet_pods', 'rabbit_overview', 'minio_health', 'sonar_status', 'couch_dbs',
  'zk_srvr', 'ldap_anon', 'docker_registry_v2', 's3_list', 'ftp_anon']

// ── 目录 ───────────────────────────────────────────────────────
export const MISCONFIG_CATALOG = [
  // ═══ 1. 中间件/数据库未授权 ═══
  { id: 'redis-unauth', category: 'middleware', name: 'Redis 未授权访问',
    ports: [6379], detect: 'redis_info', impact: 'db-credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 1, value: 10,
    probe: 'PING → +PONG 即未授权；INFO 看 version/os/config',
    exploit: 'CONFIG SET dir /var/spool/cron → SET 写 crontab 反弹 shell；或写 authorized_keys / webshell',
    data: '全量键值（可能含 session / token / 队列 / 配置）' },

  { id: 'mongo-unauth', category: 'middleware', name: 'MongoDB 未授权访问',
    ports: [27017], detect: 'mongo_hello', impact: 'db-credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 2, value: 10,
    probe: 'OP_QUERY isMaster / {listDatabases:1}',
    exploit: '直接 listDatabases → find 全量集合',
    data: '全部数据库（用户表 / 订单 / 配置）' },

  { id: 'es-unauth', category: 'logging', name: 'Elasticsearch 未授权访问',
    ports: [9200], detect: 'es_root', impact: 'db-credential', score_code: 'bigdata-system',
    severity: 'critical', difficulty: 1, value: 10,
    probe: 'GET / → {"version":{"number":...},"tagline":"You Know, for Search"}',
    exploit: 'GET /_cat/indices?v → GET /INDEX/_search?size=1000',
    data: '全部索引（日志 / 订单 / 用户行为 / 业务数据）' },

  { id: 'memcached-unauth', category: 'middleware', name: 'Memcached 未授权',
    ports: [11211], detect: 'memcached_stats', impact: 'db-credential', score_code: 'db-credential',
    severity: 'high', difficulty: 1, value: 5,
    probe: 'stats\\r\\n',
    exploit: 'stats items → stats cachedump 读键值',
    data: '缓存数据（session / 临时 token）' },

  { id: 'couch-unauth', category: 'middleware', name: 'CouchDB 未授权',
    ports: [5984], detect: 'couch_dbs', impact: 'db-credential', score_code: 'db-credential',
    severity: 'high', difficulty: 1, value: 6,
    probe: 'GET /_all_dbs',
    exploit: 'GET /DB/_all_docs → 读文档',
    data: '全部数据库文档' },

  { id: 'rabbit-unauth', category: 'middleware', name: 'RabbitMQ 管理台默认口令',
    ports: [15672], detect: 'rabbit_overview', impact: 'db-credential', score_code: 'db-credential',
    severity: 'high', difficulty: 1, value: 6,
    probe: 'GET /api/overview（guest/guest 或未授权）',
    exploit: '读队列消息（可能含订单/通知/凭据）',
    data: '消息队列全量消息' },

  { id: 'zk-unauth', category: 'middleware', name: 'Zookeeper 未授权',
    ports: [2181], detect: 'zk_srvr', impact: 'info-leak', score_code: 'db-credential',
    severity: 'high', difficulty: 1, value: 6,
    probe: 'srvr\\n / mntr\\n / cons\\n',
    exploit: 'cons 列连接；ls / 遍历配置树',
    data: '集群配置 / Kafka 元数据 / 注册信息' },

  { id: 'ldap-anon', category: 'middleware', name: 'LDAP 匿名绑定',
    ports: [389, 636], detect: 'ldap_anon', impact: 'info-leak', score_code: 'central-system',
    severity: 'high', difficulty: 3, value: 8,
    probe: '匿名 bind + search base',
    exploit: '读全组织架构（用户 / 组 / 计算机 / SPN）',
    data: 'AD 全量对象（横向移动地图）' },

  // ═══ 2. 日志/监控 ═══
  { id: 'grafana-unauth', category: 'logging', name: 'Grafana 未授权 / 默认口令',
    ports: [3000], detect: 'grafana_health', impact: 'credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 2, value: 10,
    probe: 'GET /api/health → {"database":"ok"}；admin/admin 试登录',
    exploit: 'GET /api/datasources → 数据源明文连接串（MySQL/PG/ES 账号密码）→ 直连数据库',
    data: '全部数据源凭据 + 面板（业务指标 / 内网拓扑）' },

  { id: 'prom-unauth', category: 'logging', name: 'Prometheus 未授权',
    ports: [9090], detect: 'prom_probe', impact: 'info-leak', score_code: 'boundary-logical',
    severity: 'high', difficulty: 1, value: 9,
    probe: 'GET /api/v1/targets → 全部抓取目标',
    exploit: 'targets 列表 = 内网 IP:PORT 全集（横向移动地图）；/api/v1/query 查指标',
    data: '内网资产清单 + 服务拓扑 + 业务指标' },

  { id: 'kibana-unauth', category: 'logging', name: 'Kibana 未授权',
    ports: [5601], detect: 'kibana_status', impact: 'db-credential', score_code: 'bigdata-system',
    severity: 'critical', difficulty: 1, value: 9,
    probe: 'GET /api/status → {"status":{"overall":{"level":"available"}}}',
    exploit: '图形化查 ES 全索引',
    data: '日志数据（含请求体 / 报错堆栈 / 凭据）' },

  { id: 'loki-unauth', category: 'logging', name: 'Loki 未授权',
    ports: [3100], detect: 'loki_probe', impact: 'info-leak', score_code: 'bigdata-system',
    severity: 'high', difficulty: 1, value: 7,
    probe: 'GET /ready → ready',
    exploit: 'GET /loki/api/v1/labels → 查询日志流',
    data: '全量应用日志' },

  // ═══ 3. CI/CD ═══
  { id: 'jenkins-unauth', category: 'cicd', name: 'Jenkins 未授权脚本执行',
    ports: [8080, 8081, 80, 443], detect: 'jenkins_json', impact: 'rce', score_code: 'server-host',
    severity: 'critical', difficulty: 1, value: 10,
    probe: 'GET /api/json → {"jobs":[...]}（未登录可读）；GET /script 是否可访问',
    exploit: 'POST /script {script: "println \\"id\\".execute().text"} → RCE',
    data: '服务器权限 + 全部构建凭据（Git/Registry/云 AK）' },

  { id: 'sonar-unauth', category: 'cicd', name: 'SonarQube 默认口令 / 未授权',
    ports: [9000], detect: 'sonar_status', impact: 'credential', score_code: 'server-host',
    severity: 'high', difficulty: 2, value: 8,
    probe: 'GET /api/system/status → {"status":"UP"}；admin/admin',
    exploit: '读项目源码 / 硬编码凭据 / 漏洞清单',
    data: '全部项目源码 + 扫描出的凭据' },

  // ═══ 4. 容器/编排 ═══
  { id: 'docker-api-unauth', category: 'container', name: 'Docker API 未授权',
    ports: [2375, 2376], detect: 'docker_version', impact: 'rce', score_code: 'server-host',
    severity: 'critical', difficulty: 2, value: 10,
    probe: 'GET /version → {"Version":"...","Os":"linux"}',
    exploit: 'POST /containers/create {Image, Cmd, Binds:["/:/host"]} → 挂载宿主机 → 读 /host/etc/shadow',
    data: '宿主机 root + 全部容器' },

  { id: 'k8s-api-unauth', category: 'container', name: 'K8s API Server 未授权',
    ports: [6443, 8080], detect: 'k8s_ns', impact: 'rce', score_code: 'cloud-platform',
    severity: 'critical', difficulty: 3, value: 10,
    probe: 'GET /api/v1/namespaces（8080 明文端口常见未授权）',
    exploit: '创建 privileged Pod 挂载宿主机 → 逃逸；读全部 Secret',
    data: '集群全量（Secret / SA Token / 全部 Pod）' },

  { id: 'kubelet-unauth', category: 'container', name: 'Kubelet 未授权',
    ports: [10250], detect: 'kubelet_pods', impact: 'rce', score_code: 'server-host',
    severity: 'critical', difficulty: 3, value: 9,
    probe: 'GET /pods → 全部 Pod 列表',
    exploit: 'GET /exec/NAMESPACE/POD/CONTAINER?command=id → 容器内命令执行',
    data: '节点上全部容器的代码执行' },

  { id: 'etcd-unauth', category: 'container', name: 'etcd 未授权',
    ports: [2379], detect: 'etcd_version', impact: 'credential', score_code: 'central-system',
    severity: 'critical', difficulty: 2, value: 10,
    probe: 'GET /version → {"etcdserver":"..."}',
    exploit: 'GET /v3/kv/range（key=\\0 前缀）→ 读全量 key（K8s Secret / 配置 / 证书）',
    data: 'K8s 全量状态（Secret 明文 / 证书私钥）' },

  { id: 'portainer-unauth', category: 'container', name: 'Portainer 未授权',
    ports: [9000], detect: 'portainer_probe', impact: 'rce', score_code: 'cloud-platform',
    severity: 'critical', difficulty: 2, value: 9,
    probe: 'GET /api/system/status',
    exploit: '初始化管理员 → 接管全部 Docker 端点',
    data: '全部 Docker 主机' },

  // ═══ 5. 配置中心 ═══
  { id: 'nacos-unauth', category: 'configcenter', name: 'Nacos 未授权',
    ports: [8848], detect: 'nacos_health', impact: 'credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 1, value: 10,
    probe: 'GET /nacos/v1/console/health/readiness → OK；GET /nacos/v1/auth/users?pageNo=1 看是否要鉴权',
    exploit: 'GET /nacos/v1/cs/configs?search=accurate&dataId=&group=&pageNo=1&pageSize=100 → 全量配置（DB 密码 / AK / 密钥）；默认 nacos/nacos',
    data: '全站配置（数据库密码 / 云 AK / 第三方密钥）' },

  { id: 'consul-unauth', category: 'configcenter', name: 'Consul 未授权',
    ports: [8500], detect: 'consul_self', impact: 'credential', score_code: 'central-system',
    severity: 'critical', difficulty: 1, value: 9,
    probe: 'GET /v1/agent/self → {"Config":{...}}',
    exploit: 'GET /v1/kv/?recurse → 全 KV（配置 / 凭据）；/v1/catalog/services 服务清单',
    data: '全量 KV + 服务注册表' },

  { id: 'eureka-unauth', category: 'configcenter', name: 'Eureka 未授权',
    ports: [8761], detect: 'eureka_probe', impact: 'info-leak', score_code: 'boundary-logical',
    severity: 'medium', difficulty: 1, value: 6,
    probe: 'GET /eureka/apps → 全部注册实例',
    exploit: 'apps 列表 = 内网服务清单（IP:PORT 全集）',
    data: '内网微服务拓扑' },

  // ═══ 6. Spring Boot Actuator ═══
  { id: 'actuator-env', category: 'actuator', name: 'Actuator /env 环境变量泄露',
    ports: [8080, 8081, 8082, 8000, 8888], detect: 'actuator_env', impact: 'credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 1, value: 10,
    probe: 'GET /actuator → 端点列表；GET /actuator/env → 环境变量',
    exploit: 'env 里直接有 spring.datasource.password / AK / SK / redis 密码',
    data: '全部环境变量（数据库密码 / 云凭据 / 第三方 token）' },

  { id: 'actuator-heapdump', category: 'actuator', name: 'Actuator /heapdump 堆转储',
    ports: [8080, 8081, 8082, 8000, 8888], detect: 'actuator_heapdump', impact: 'credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 2, value: 10,
    probe: 'GET /actuator/heapdump → 下载 hprof',
    exploit: '用 jvisualvm / MAT 打开，搜 password / token / session → 明文凭据',
    data: '内存中全部凭据（含运行期生成的 token）' },

  { id: 'actuator-jolokia', category: 'actuator', name: 'Actuator /jolokia JMX RCE',
    ports: [8080, 8081, 8082], detect: 'actuator_jolokia', impact: 'rce', score_code: 'server-host',
    severity: 'critical', difficulty: 3, value: 10,
    probe: 'GET /actuator/jolokia/list → MBean 列表',
    exploit: 'logback JNDI / reloadByURL → RCE',
    data: '服务器权限' },

  // ═══ 7. 存储 ═══
  { id: 's3-list', category: 'storage', name: 'S3/OSS 桶可列目录',
    ports: [80, 443], detect: 's3_list', impact: 'info-leak', score_code: 'file-storage',
    severity: 'high', difficulty: 1, value: 8,
    probe: 'GET /?list-type=2 → ListBucketResult；或 GET /?prefix=',
    exploit: '列全桶 → 下载备份 / 数据库导出 / 源码包 / 客户端',
    data: '全桶文件（可能含 .sql 备份 / .env / 源码）' },

  { id: 's3-write', category: 'storage', name: 'S3/OSS 桶可写',
    ports: [80, 443], detect: 's3_write', impact: 'file-write', score_code: 'file-storage',
    severity: 'critical', difficulty: 2, value: 10,
    probe: 'PUT /test.txt body=hello → 200',
    exploit: '覆盖客户端安装包（投毒）/ 上传钓鱼页 / 挂 webshell（若桶有静态托管）',
    data: '写入权限 → 供应链投毒' },

  { id: 'minio-default', category: 'storage', name: 'MinIO 默认口令',
    ports: [9000, 9001], detect: 'minio_health', impact: 'rce', score_code: 'file-storage',
    severity: 'critical', difficulty: 1, value: 9,
    probe: 'GET /minio/health/live → 200；minioadmin/minioadmin 登录',
    exploit: '全桶读写 + 若开 console 可改配置',
    data: '全部对象存储' },

  { id: 'docker-registry', category: 'storage', name: 'Docker Registry 未授权',
    ports: [5000, 443], detect: 'docker_registry_v2', impact: 'info-leak', score_code: 'file-storage',
    severity: 'high', difficulty: 2, value: 8,
    probe: 'GET /v2/_catalog → {"repositories":[...]}',
    exploit: 'pull 全部镜像 → 解包读源码 / .env / 密钥 / 历史层',
    data: '全部镜像（源码 + 构建期凭据）' },

  { id: 'ftp-anon', category: 'storage', name: 'FTP 匿名登录',
    ports: [21], detect: 'ftp_anon', impact: 'file-write', score_code: 'file-storage',
    severity: 'high', difficulty: 1, value: 7,
    probe: 'USER anonymous / PASS anonymous@',
    exploit: '列目录 / 下载备份 / 上传 webshell',
    data: '站点文件（可能含备份 / 配置）' },

  // ═══ 8. 管理后台/文档 ═══
  { id: 'swagger-unauth', category: 'adminpanel', name: 'Swagger/OpenAPI 文档暴露',
    ports: [80, 443, 8080], detect: 'swagger_probe', impact: 'info-leak', score_code: 'uncategorized',
    severity: 'medium', difficulty: 1, value: 8,
    probe: 'GET /v3/api-docs /swagger-ui.html /swagger-resources /api-docs',
    exploit: '全部 API 清单 → 挑未授权接口（含内部管理接口）',
    data: '完整 API 地图（攻击面翻倍）' },

  { id: 'druid-unauth', category: 'adminpanel', name: 'Druid 监控台未授权',
    ports: [80, 443, 8080], detect: 'druid_probe', impact: 'sql', score_code: 'db-credential',
    severity: 'critical', difficulty: 1, value: 9,
    probe: 'GET /druid/index.html → 200；/druid/websession.html',
    exploit: 'SQL 监控看全量语句（含明文参数）→ 若开 /druid/sql.html 可执行',
    data: 'SQL 全量日志 + session' },

  { id: 'git-leak', category: 'adminpanel', name: '.git / .svn 源码泄露',
    ports: [80, 443], detect: 'git_probe', impact: 'info-leak', score_code: 'uncategorized',
    severity: 'high', difficulty: 1, value: 8,
    probe: 'GET /.git/config → [core]；/.svn/entries',
    exploit: 'git-dumper 拉全仓库 → 找 .env / 密钥 / 硬编码凭据 / 未公开接口',
    data: '全部源码 + git 历史（含删除的密钥）' },

  { id: 'env-leak', category: 'adminpanel', name: '.env / 配置文件泄露',
    ports: [80, 443], detect: 'env_probe', impact: 'credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 1, value: 10,
    probe: 'GET /.env /config.php.bak /.env.bak /application.yml',
    exploit: '直接读 DB_PASSWORD / APP_KEY / AWS_ACCESS_KEY',
    data: '全部凭据' },

  { id: 'backup-leak', category: 'adminpanel', name: '备份文件泄露',
    ports: [80, 443], detect: 'backup_probe', impact: 'db-credential', score_code: 'db-credential',
    severity: 'critical', difficulty: 1, value: 10,
    probe: 'HEAD /www.zip /wwwroot.zip /backup.sql /db.sql.gz /site.tar.gz /1.zip',
    exploit: '下载解压 → 源码 + 数据库导出',
    data: '源码 + 整库' },

  // ═══ 9. 云原生 ═══
  { id: 'cf-origin', category: 'cloud', name: 'CDN 回源未加白（直连源站）',
    ports: [80, 443], detect: 'cf_origin', impact: 'info-leak', score_code: 'boundary-logical',
    severity: 'high', difficulty: 2, value: 8,
    probe: '历史 DNS / 证书透明 / 子域枚举找源站 IP；直连 Host 头测试',
    exploit: '绕过 CDN/WAF 直打源站 → 原 WAF 规则失效',
    data: '源站真实 IP（WAF 失效）' },

  { id: 'lambda-env', category: 'cloud', name: '云函数环境变量泄露',
    ports: [443], detect: 'manual', impact: 'credential', score_code: 'cloud-platform',
    severity: 'high', difficulty: 3, value: 8,
    probe: '未授权函数调用 / 报错堆栈',
    exploit: '读环境变量（AK/SK）',
    data: '云凭据' },

  // ═══ 10. 网络/协议 ═══
  { id: 'dns-axfr', category: 'network', name: 'DNS 区域传送',
    ports: [53], detect: 'manual', impact: 'info-leak', score_code: 'uncategorized',
    severity: 'medium', difficulty: 1, value: 7,
    probe: 'dig AXFR @NS DOMAIN',
    exploit: '全部子域 + 内网记录',
    data: '完整子域清单（含内部域名）' },

  { id: 'snmp-default', category: 'network', name: 'SNMP 默认 community',
    ports: [161], detect: 'manual', impact: 'info-leak', score_code: 'netdev',
    severity: 'high', difficulty: 1, value: 8,
    probe: 'snmpwalk -v2c -c public',
    exploit: '读设备配置 / 路由表 / ARP 表（内网拓扑）',
    data: '网络设备信息 + 内网拓扑' },

  { id: 'webdav-put', category: 'network', name: 'WebDAV 未授权 PUT',
    ports: [80, 443], detect: 'webdav_probe', impact: 'file-write', score_code: 'server-host',
    severity: 'high', difficulty: 2, value: 8,
    probe: 'OPTIONS / → Allow: PUT；PUT /test.txt',
    exploit: '上传 webshell → RCE',
    data: '服务器权限' },
]

// ── 索引 ───────────────────────────────────────────────────────
export const MISCONFIG_BY_ID = Object.fromEntries(MISCONFIG_CATALOG.map(x => [x.id, x]))

export const CATEGORY_LABELS = {
  middleware: '中间件/数据库未授权',
  logging: '日志/监控系统',
  cicd: 'CI/CD',
  container: '容器/编排',
  configcenter: '配置中心/注册中心',
  actuator: 'Spring Boot Actuator',
  storage: '存储（对象存储/FTP/镜像）',
  adminpanel: '管理后台/源码/备份',
  cloud: '云原生',
  network: '网络/协议',
}

// ── 端口 → 候选条目 ────────────────────────────────────────────
export const PORT_INDEX = (() => {
  const m = new Map()
  for (const it of MISCONFIG_CATALOG) {
    for (const p of it.ports) {
      if (!m.has(p)) m.set(p, [])
      m.get(p).push(it.id)
    }
  }
  return m
})()

/** 全部待探测端口（去重升序） */
export function allProbePorts() {
  return [...PORT_INDEX.keys()].sort((a, b) => a - b)
}

/** 某端口可能对应哪些条目 */
export function itemsForPort(port) {
  return (PORT_INDEX.get(port) || []).map(id => MISCONFIG_BY_ID[id])
}

// ── 性价比 ─────────────────────────────────────────────────────
export function cb(item) {
  const d = Math.max(1, item.difficulty || 3)
  return +((item.value || 5) / d).toFixed(2)
}

export function gradeOf(score) {
  if (score >= 3.3) return 'S'   // 立刻打
  if (score >= 2.5) return 'A'   // 优先
  if (score >= 1.6) return 'B'   // 排队
  if (score >= 1.0) return 'C'   // 有空
  return 'D'                     // 放弃
}

/** 全量按性价比排序 */
export function ranked() {
  return MISCONFIG_CATALOG
    .map(it => ({ ...it, cb: cb(it), grade: gradeOf(cb(it)) }))
    .sort((a, b) => b.cb - a.cb)
}

/** 按类别分组 */
export function byCategory() {
  const out = {}
  for (const it of ranked()) {
    const k = it.category
    if (!out[k]) out[k] = { label: CATEGORY_LABELS[k] || k, items: [] }
    out[k].items.push(it)
  }
  return out
}

// ── 探测结果 → 得分建议 ────────────────────────────────────────
/**
 * 把一次命中翻译成"能得什么分"
 * @param {string} itemId
 * @param {{unauth:boolean, detail?:string}} obs
 */
export function scoreHint(itemId, obs = {}) {
  const it = MISCONFIG_BY_ID[itemId]
  if (!it) return null
  const unauth = obs.unauth !== false
  if (!unauth) {
    return {
      item_id: itemId,
      score_code: it.score_code,
      claimable: false,
      why: '需要认证才能访问，不构成未授权利用',
    }
  }
  return {
    item_id: itemId,
    score_code: it.score_code,
    impact: it.impact,
    claimable: true,
    points_hint: it.score_code === 'cloud-platform' ? 500
      : it.score_code === 'central-system' ? 500
      : it.score_code === 'server-host' ? 50
      : it.score_code === 'db-credential' ? (it.impact === 'rce' ? 50 : 10)
      : it.score_code === 'bigdata-system' ? 100
      : it.score_code === 'file-storage' ? (it.impact === 'file-write' ? 50 : 10)
      : 0,
    why: it.data,
    next: it.exploit,
    evidence_required: [
      '未授权访问的原始请求（curl -i 完整头与体）',
      '返回内容截图或片段（证明真的读到了数据）',
      '若为 default 口令：登录成功后的 cookie / token',
    ],
  }
}

export default {
  MISCONFIG_CATALOG, MISCONFIG_BY_ID, CATEGORY_LABELS, PORT_INDEX,
  DETECTORS, allProbePorts, itemsForPort, cb, gradeOf, ranked, byCategory, scoreHint,
}
