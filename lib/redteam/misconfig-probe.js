/**
 * 配置错误主动探测（实际发包）
 * ---------------------------------------------------------------
 * 只做"探测 + 观察"，不做破坏性利用。
 * 每个探测器返回 { hit: bool, unauth: bool, detail: string, evidence: {} }
 */
import net from 'node:net'
import { itemsForPort } from './misconfig.js'

const DEFAULT_TIMEOUT = 4000

// ── 反假阳性：这些响应体说明"框架把未知路径当 200 返回"，不能算命中 ──
export const FALSE_POSITIVE_MARKERS = [
  // ThinkPHP / Laravel 路由兜底
  '控制器不存在', '方法不存在', 'controller not found', 'controller does not exist',
  'action not found', 'method not allowed',
  // 站点/面板兜底
  '站点配置错误', '访问站点错误', '站点不存在', 'site not found', 'no site found',
  'Unauthorized Access', 'FASTPANEL', '宝塔', 'BT-Panel', 'cPanel', 'Plesk',
  'default web page', 'Welcome to nginx', 'Apache2 Ubuntu Default Page',
  'IIS Windows Server', 'Test Page for the Apache',
  // 网关/框架兜底
  '404 Not Found', 'Page Not Found', 'Not Found', 'The requested URL was not found',
  'nginx/1.', 'openresty', 'cloudflare',
]

/** 响应体是否是"框架兜底页"（不能当作命中） */
export function isFallbackPage(text, headers = {}) {
  const t = (text || '').slice(0, 2000).toLowerCase()
  if (!t) return true

  // 先排除"确定是真载荷"的强特征（避免被短长度规则误杀）
  const ct = String(headers['content-type'] || headers['Content-Type'] || '').toLowerCase()
  if (/^java profile/.test(t)) return false                    // HPROF
  if (/^<listbucketresult/.test(t)) return false               // S3 列表
  if (/^pk\x03\x04/.test(text || '')) return false             // ZIP
  if (ct.includes('application/zip') || ct.includes('application/octet-stream')) return false

  for (const m of FALSE_POSITIVE_MARKERS) {
    if (t.includes(m.toLowerCase())) return true
  }
  // 响应极短（<30B）且不像有效载荷 → 兜底（JSON/XML/HPROF 已在上面放行）
  if (t.length < 30 && !/^\{|^\[/.test(t)) return true
  return false
}

/** HTTP 200 且内容不是兜底页 */
function validBody(r) {
  if (!r.ok || r.status !== 200) return false
  if (isFallbackPage(r.text, r.headers)) return false
  return true
}

// ── 蜜罐/诱饵识别（FOFA 结果里大量存在，必须过滤）────────────
export const HONEYPOT_MARKERS = [
  'this is a trap', 'this-is-a-trap', 'honeypot', 'honey-pot', 'decoy',
  'not a real', 'you are being watched', 'scanner detected', 'i see you',
  'glastopf', 'dionaea', 'cowrie', 'snare', 'tanner', 'mnemosyne',
]

/** 响应体/JSON 是否像蜜罐 */
export function looksLikeHoneypot(text, json) {
  const t = (text || '').slice(0, 3000).toLowerCase()
  for (const m of HONEYPOT_MARKERS) if (t.includes(m)) return true
  const s = JSON.stringify(json || '').toLowerCase()
  for (const m of HONEYPOT_MARKERS) if (s.includes(m)) return true
  return false
}

/**
 * 顺序 hex 假 ID 识别：a1b2c3d4e5f6 / f6e5d4c3b2a1 / 0123456789ab / abcdef123456
 * 真 Docker 容器 ID 是 sha256 前 12 位，随机分布
 */
export function looksLikeFakeId(id) {
  const s = String(id || '').toLowerCase()
  if (!/^[0-9a-f]{12,}$/.test(s)) return false
  // 连续递增/递减
  const pairs = s.match(/.{2}/g) || []
  if (pairs.length < 4) return false
  const nums = pairs.map(p => parseInt(p, 16))
  let asc = 0, desc = 0
  for (let i = 1; i < nums.length; i++) {
    if (nums[i] === (nums[i - 1] + 1) % 256) asc++
    if (nums[i] === (nums[i - 1] + 255) % 256) desc++
  }
  if (asc >= pairs.length - 2 || desc >= pairs.length - 2) return true
  // 经典假 ID 字面量
  if (/^(a1b2c3d4e5f6|f6e5d4c3b2a1|0123456789ab|abcdef123456|deadbeef)/.test(s)) return true
  return false
}

// ── TCP 连接 ───────────────────────────────────────────────────
function tcpConnect(host, port, timeout = DEFAULT_TIMEOUT) {
  return new Promise(resolve => {
    const s = new net.Socket()
    let done = false
    const finish = (ok) => {
      if (done) return
      done = true
      try { s.destroy() } catch { /* ignore */ }
      resolve(ok)
    }
    s.setTimeout(timeout)
    s.once('connect', () => finish(true))
    s.once('timeout', () => finish(false))
    s.once('error', () => finish(false))
    try { s.connect(port, host) } catch { finish(false) }
  })
}

// ── TCP 发收 ───────────────────────────────────────────────────
function tcpSend(host, port, payload, timeout = DEFAULT_TIMEOUT, readBytes = 2048) {
  return new Promise(resolve => {
    const s = new net.Socket()
    const chunks = []
    let done = false
    const finish = (ok, err) => {
      if (done) return
      done = true
      try { s.destroy() } catch { /* ignore */ }
      resolve({ ok, data: Buffer.concat(chunks), err })
    }
    s.setTimeout(timeout)
    s.once('connect', () => {
      try { s.write(payload) } catch (e) { finish(false, String(e)) }
    })
    s.on('data', d => {
      chunks.push(d)
      if (Buffer.concat(chunks).length >= readBytes) finish(true)
    })
    s.once('timeout', () => finish(chunks.length > 0, 'timeout'))
    s.once('error', e => finish(chunks.length > 0, String(e)))
    s.once('close', () => finish(chunks.length > 0, 'closed'))
    try { s.connect(port, host) } catch (e) { finish(false, String(e)) }
  })
}

// ── HTTP 请求 ──────────────────────────────────────────────────
async function httpReq(url, { method = 'GET', body = null, headers = {}, timeout = DEFAULT_TIMEOUT } = {}) {
  const ac = new AbortController()
  const t = setTimeout(() => ac.abort(), timeout)
  try {
    const r = await fetch(url, {
      method,
      body,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; misconfig-probe)', ...headers },
      signal: ac.signal,
      redirect: 'manual',
    })
    const text = await r.text().catch(() => '')
    return { ok: true, status: r.status, headers: Object.fromEntries(r.headers), text: text.slice(0, 4096) }
  } catch (e) {
    return { ok: false, status: 0, headers: {}, text: '', err: String(e).slice(0, 200) }
  } finally {
    clearTimeout(t)
  }
}

// ── 各协议探测器 ───────────────────────────────────────────────
const PROBES = {
  // Redis：PING 应返回 +PONG
  async redis_info(host, port) {
    const r = await tcpSend(host, port, Buffer.from('PING\r\nINFO server\r\n'))
    const s = r.data.toString('utf8')
    if (/\+PONG/.test(s)) {
      const v = /redis_version:([\d.]+)/.exec(s)?.[1] || ''
      return { hit: true, unauth: true, detail: `Redis ${v} 未授权（+PONG）`, evidence: { sample: s.slice(0, 300), version: v } }
    }
    if (/-NOAUTH|NOAUTH/.test(s)) return { hit: true, unauth: false, detail: 'Redis 需要认证', evidence: { sample: s.slice(0, 200) } }
    return { hit: false, detail: '非 Redis 或已关闭' }
  },

  // MongoDB：只说"端口开了且握手像 Mongo"
  async mongo_hello(host, port) {
    // OP_QUERY isMaster 的最小报文
    const payload = Buffer.from(
      '3a0000000000000000000000ffffffff1a000000' +
      '0169734d617374657200000000000000000000000000000000',
      'hex')
    try {
      const r = await tcpSend(host, port, payload, DEFAULT_TIMEOUT, 512)
      if (r.ok && r.data.length > 16) {
        return { hit: true, unauth: null, detail: `MongoDB 响应 ${r.data.length}B（需客户端验证 isMaster.ok=1）`, evidence: { bytes: r.data.length } }
      }
    } catch { /* ignore */ }
    return { hit: false, detail: '非 MongoDB 或已关闭' }
  },

  async es_root(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      const r = await httpReq(`${base}/`)
      if (!r.ok) continue
      if (r.status === 401) return { hit: true, unauth: false, detail: 'ES 需要认证', evidence: {} }
      if (r.status !== 200) continue
      if (looksLikeHoneypot(r.text)) return { hit: false, detail: '蜜罐：ES 根路径含 trap 标识' }
      if (!/You Know, for Search|"cluster_name"|"version"/.test(r.text)) continue
      let j = null
      try { j = JSON.parse(r.text) } catch { /* ignore */ }
      // 结构验证：真 ES 必须有 name / cluster_name / version.number / tagline
      if (!j || !j.version || !j.version.number || !j.tagline) {
        return { hit: false, detail: `假服务：/ 缺 version.number/tagline（${r.text.slice(0, 60)}）` }
      }
      const ver = j.version.number
      const cluster = j.cluster_name || ''
      const node = j.name || ''
      // 二次验证：/_cat/indices 必须返回真实索引行（空集群也可以，但不能 404/HTML）
      const idx = await httpReq(`${base}/_cat/indices?format=json&h=index,docs.count,store.size`, { timeout: 6000 })
      let indices = []
      if (idx.ok && idx.status === 200) {
        try { indices = JSON.parse(idx.text) } catch { indices = [] }
      } else if (idx.ok && idx.status === 401) {
        return { hit: false, detail: '假服务：/ 像 ES 但 /_cat 要认证（可能是反向代理伪装）' }
      }
      // 三次验证：/_nodes 必须返回真实节点
      const nd = await httpReq(`${base}/_nodes/stats/jvm?filter_path=nodes.*.name,nodes.*.jvm.mem.heap_used_in_bytes`, { timeout: 6000 })
      let nodesOk = false
      if (nd.ok && nd.status === 200 && /"nodes"\s*:\s*\{/.test(nd.text)) nodesOk = true
      if (!nodesOk && indices.length === 0) {
        return { hit: false, detail: `假服务：/_nodes 与 /_cat/indices 都不通（version=${ver}）` }
      }
      return {
        hit: true, unauth: true,
        detail: `Elasticsearch ${ver} 真未授权（cluster=${cluster}，node=${node}，索引 ${indices.length} 个）`,
        evidence: {
          version: ver, cluster, node,
          indices: indices.slice(0, 10).map(x => x.index),
          nodes_ok: nodesOk,
          sample: r.text.slice(0, 400),
        },
      }
    }
    return { hit: false, detail: '非 ES' }
  },

  async memcached_stats(host, port) {
    const r = await tcpSend(host, port, Buffer.from('stats\r\n'))
    const s = r.data.toString('utf8')
    if (/STAT version/.test(s)) {
      const v = /STAT version (\S+)/.exec(s)?.[1] || ''
      return { hit: true, unauth: true, detail: `Memcached ${v} 未授权`, evidence: { sample: s.slice(0, 300) } }
    }
    return { hit: false, detail: '非 Memcached' }
  },

  async docker_version(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      const r = await httpReq(`${base}/version`)
      if (!r.ok || r.status !== 200) continue
      if (looksLikeHoneypot(r.text)) {
        return { hit: false, detail: '蜜罐：/version 自认 trap' }
      }
      if (!/"ApiVersion"|"Version"/.test(r.text)) {
        if (r.status === 403) return { hit: true, unauth: false, detail: 'Docker API 有 TLS/ACL', evidence: {} }
        continue
      }
      const ver = /"Version"\s*:\s*"([^"]+)"/.exec(r.text)?.[1] || ''
      // 二次验证：/containers/json 必须返回真 list，且第一个容器 ID 不能是假 ID
      const c = await httpReq(`${base}/containers/json?all=1`, { timeout: 6000 })
      if (!c.ok || c.status !== 200) {
        return { hit: false, detail: `蜜罐/假服务：/version 像 Docker，但 /containers 返回 ${c.status}` }
      }
      if (looksLikeHoneypot(c.text)) {
        return { hit: false, detail: '蜜罐：/containers 含 trap 标识' }
      }
      let arr = null
      try { arr = JSON.parse(c.text) } catch { /* ignore */ }
      if (!Array.isArray(arr)) {
        return { hit: false, detail: `蜜罐/假服务：/containers 非 list（返回 ${c.text.slice(0, 60)}）` }
      }
      // 空容器列表也可能是真（刚装好），但要 /info 佐证
      if (arr.length > 0) {
        const fakeIds = arr.map(x => x && x.Id).filter(Boolean).filter(looksLikeFakeId)
        if (fakeIds.length >= Math.min(2, arr.length)) {
          return { hit: false, detail: `蜜罐：容器 ID 是顺序 hex（${fakeIds.slice(0, 2).join(',')}）` }
        }
        // 真实容器 ID 必须能被 /containers/{id}/json 单独查到且返回单对象
        const realId = (arr.find(x => x && x.Id && !looksLikeFakeId(x.Id)) || {}).Id
        if (realId) {
          const det = await httpReq(`${base}/containers/${realId}/json`, { timeout: 6000 })
          let dj = null
          try { dj = JSON.parse(det.text) } catch { /* ignore */ }
          if (!dj || Array.isArray(dj) || !dj.Config) {
            return { hit: false, detail: '蜜罐：/containers/{id}/json 未返回单容器详情' }
          }
        }
      }
      // /info 必须有 Name 或 KernelVersion
      const i = await httpReq(`${base}/info`, { timeout: 6000 })
      let ij = null
      try { ij = JSON.parse(i.text) } catch { /* ignore */ }
      if (!ij || (!ij.Name && !ij.KernelVersion && !ij.ServerVersion)) {
        return { hit: false, detail: '蜜罐：/info 缺 Name/KernelVersion/ServerVersion' }
      }
      const names = arr.slice(0, 5).map(x => ((x.Names || []).join(',').replace(/^\//, '')) || (x.Image || '')).filter(Boolean)
      return {
        hit: true, unauth: true,
        detail: `Docker API ${ver} 真未授权（${arr.length} 个容器）`,
        evidence: { version: ver, host: ij.Name, kernel: ij.KernelVersion, containers: arr.length, sample: names },
      }
    }
    return { hit: false, detail: '非 Docker API' }
  },

  async etcd_version(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/version`)
      if (r.ok && r.status === 200 && /"etcdserver"/.test(r.text)) {
        const v = /"etcdserver"\s*:\s*"([^"]+)"/.exec(r.text)?.[1] || ''
        return { hit: true, unauth: true, detail: `etcd ${v} 未授权`, evidence: { sample: r.text.slice(0, 300) } }
      }
    }
    return { hit: false, detail: '非 etcd' }
  },

  async consul_self(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/v1/agent/self`)
      if (r.ok && r.status === 200 && /"Config"|"Member"/.test(r.text)) {
        return { hit: true, unauth: true, detail: 'Consul 未授权（agent/self 可读）', evidence: { sample: r.text.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '非 Consul' }
  },

  async nacos_health(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      const r = await httpReq(`${base}/nacos/v1/console/health/readiness`)
      if (!r.ok || r.status !== 200) continue
      if (looksLikeHoneypot(r.text)) return { hit: false, detail: '蜜罐：Nacos health 含 trap 标识' }
      if (!/^UP$|"status"\s*:\s*"UP"|UP/i.test(r.text.trim())) continue

      // 二次验证：配置接口必须返回真 Nacos 结构
      const c = await httpReq(`${base}/nacos/v1/cs/configs?search=accurate&dataId=&group=&pageNo=1&pageSize=5`, { timeout: 6000 })
      if (!c.ok) return { hit: false, detail: `假服务：health=UP 但 configs 返回 ${c.status}` }
      if (c.status === 403 || /"status":\s*403|authorization/i.test(c.text)) {
        return { hit: true, unauth: false, detail: 'Nacos 已开鉴权', evidence: {} }
      }
      if (looksLikeHoneypot(c.text)) return { hit: false, detail: '蜜罐：configs 含 trap 标识' }
      let j = null
      try { j = JSON.parse(c.text) } catch { /* ignore */ }
      if (!j || !Array.isArray(j.pageItems) || typeof j.totalCount !== 'number') {
        return { hit: false, detail: `假服务：configs 非 Nacos 结构（${c.text.slice(0, 80)}）` }
      }

      // 三次验证：服务列表
      const s = await httpReq(`${base}/nacos/v1/ns/service/list?pageNo=1&pageSize=5`, { timeout: 6000 })
      let services = []
      if (s.ok && s.status === 200) {
        try { const sj = JSON.parse(s.text); services = sj.doms || [] } catch { /* ignore */ }
      }
      const items = j.pageItems.slice(0, 8).map(x => `${x.group || 'DEFAULT_GROUP'}/${x.dataId}`)
      return {
        hit: true, unauth: true,
        detail: `Nacos 真未授权（配置 ${j.totalCount} 条，服务 ${services.length} 个）`,
        evidence: {
          total_configs: j.totalCount,
          configs_sample: items,
          services_sample: services.slice(0, 8),
          raw_config_count: j.pageItems.length,
        },
      }
    }
    return { hit: false, detail: '非 Nacos' }
  },

  async prom_targets(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/api/v1/targets`)
      if (r.ok && r.status === 200 && /"activeTargets"|"targets"/.test(r.text)) {
        const n = (r.text.match(/"scrapeUrl"/g) || []).length
        return { hit: true, unauth: true, detail: `Prometheus 未授权，泄露 ${n} 个 target`, evidence: { count: n, sample: r.text.slice(0, 500) } }
      }
    }
    // Loki
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/ready`)
      if (r.ok && r.status === 200 && /ready/i.test(r.text)) {
        return { hit: true, unauth: true, detail: 'Loki 未授权（ready）', evidence: { sample: r.text.slice(0, 100) } }
      }
    }
    // Eureka
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/eureka/apps`)
      if (r.ok && r.status === 200 && /<applications>|"applications"/.test(r.text)) {
        return { hit: true, unauth: true, detail: 'Eureka 未授权（apps 可读）', evidence: { sample: r.text.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '非 Prometheus/Loki/Eureka' }
  },

  async grafana_health(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/api/health`)
      if (r.ok && r.status === 200 && /"database"/.test(r.text)) {
        // 试数据源
        const ds = await httpReq(`${scheme}://${host}:${port}/api/datasources`)
        const unauth = ds.ok && ds.status === 200 && /"type"|"database"/.test(ds.text)
        return { hit: true, unauth, detail: `Grafana health=ok；数据源接口${unauth ? '未授权（含连接串）' : '需登录'}`, evidence: { health: r.text.slice(0, 200), datasources: ds.text.slice(0, 600) } }
      }
    }
    return { hit: false, detail: '非 Grafana' }
  },

  async kibana_status(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/api/status`)
      if (r.ok && r.status === 200 && /"status"|"overall"/.test(r.text)) {
        const lvl = /"level"\s*:\s*"([^"]+)"/.exec(r.text)?.[1] || ''
        return { hit: true, unauth: true, detail: `Kibana 未授权（${lvl || 'available'}）`, evidence: { sample: r.text.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '非 Kibana' }
  },

  async jenkins_json(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      const r = await httpReq(`${base}/api/json?tree=jobs[name]`)
      if (r.ok && /"jobs"|"nodeName"|"_class"/.test(r.text)) {
        // 检查 /script 是否可访问
        const sc = await httpReq(`${base}/script`)
        const scriptOpen = sc.ok && sc.status === 200 && !/login|Authentication/i.test(sc.text)
        return { hit: true, unauth: true, detail: `Jenkins 未授权（api/json 可读）；/script ${scriptOpen ? '可访问 → RCE' : '需登录'}`, evidence: { api: r.text.slice(0, 500), script_open: scriptOpen } }
      }
    }
    return { hit: false, detail: '非 Jenkins' }
  },

  async actuator_env(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      const r = await httpReq(`${base}/actuator/env`)
      if (r.ok && r.status === 200 && /"propertySources"|"activeProfiles"/.test(r.text)) {
        const keys = [...r.text.matchAll(/"(spring\.datasource[^"]*|.*password[^"]*|.*secret[^"]*|.*key[^"]*)"/gi)].map(m => m[1]).slice(0, 12)
        return { hit: true, unauth: true, detail: `Actuator /env 未授权；可疑键 ${keys.length} 个`, evidence: { keys, sample: r.text.slice(0, 600) } }
      }
    }
    return { hit: false, detail: '未命中 /actuator/env' }
  },

  async actuator_heapdump(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/actuator/heapdump`, { method: 'GET', timeout: 8000 })
      if (!r.ok || r.status !== 200) continue
      // 必须看到 HPROF magic 才算真 heapdump
      const magic = r.text.slice(0, 32)
      const isHprof = /^JAVA PROFILE/.test(magic) || magic.startsWith('JAVA')
      const isBinaryHprof = /^[\x00-\x08]/.test(magic) && (r.headers['content-type'] || '').includes('octet-stream')
      if (isHprof || isBinaryHprof) {
        const len = r.headers['content-length'] || ''
        return { hit: true, unauth: true, detail: `Actuator /heapdump 真可下载（HPROF ${len}）`, evidence: { magic: magic.slice(0, 40), size: len } }
      }
      // 落到这里：200 但不是 HPROF → 不算命中
      if (isFallbackPage(r.text, r.headers)) return { hit: false, detail: '200 但为框架兜底页（非 HPROF）' }
      return { hit: false, detail: `200 但非 HPROF（magic=${magic.slice(0, 24)}）` }
    }
    return { hit: false, detail: '未命中 /actuator/heapdump' }
  },

  async actuator_jolokia(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/actuator/jolokia/list`)
      if (validBody(r) && /"value"\s*:\s*\{.*"mbean"|"mbean"\s*:/i.test(r.text)) {
        return { hit: true, unauth: true, detail: 'Actuator /jolokia 未授权（可 MBean 调用）', evidence: { sample: r.text.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '未命中 /jolokia' }
  },

  // ── 管理后台/源码/备份（各自独立探测，不共用）──────────────
  async swagger_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      for (const p of ['/v3/api-docs', '/swagger-ui.html', '/swagger-resources', '/api-docs', '/v2/api-docs']) {
        const r = await httpReq(`${base}${p}`, { timeout: 2500 })
        if (!validBody(r)) continue
        // 必须是真 Swagger 文档：JSON 里有 openapi/swagger/paths，或 HTML 里引 swagger-ui
        const isJsonDoc = /"(openapi|swagger)"\s*:\s*"|"paths"\s*:\s*\{/.test(r.text)
        const isUiHtml = /swagger-ui|Swagger UI/i.test(r.text) && /<html|<div|<script/i.test(r.text)
        if (isJsonDoc || isUiHtml) {
          return { hit: true, unauth: true, detail: `${p} 暴露（Swagger 文档）`, evidence: { path: p, sample: r.text.slice(0, 500) } }
        }
      }
    }
    return { hit: false, detail: '未命中 Swagger' }
  },

  async druid_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      for (const p of ['/druid/index.html', '/druid/websession.html', '/druid/sql.html', '/druid/login.html']) {
        const r = await httpReq(`${base}${p}`, { timeout: 2500 })
        if (!validBody(r)) continue
        // 必须同时出现 Druid 标识 + StatView/监控结构
        if (/druid/i.test(r.text) && /(StatView|DataSource|SQL监控|druid\.stat|weburi)/i.test(r.text)) {
          return { hit: true, unauth: true, detail: `${p} 暴露（Druid 监控台）`, evidence: { path: p, sample: r.text.slice(0, 400) } }
        }
      }
    }
    return { hit: false, detail: '未命中 Druid' }
  },

  async git_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      // .git/config 必须包含 [core] 段
      const g = await httpReq(`${base}/.git/config`, { timeout: 2500 })
      if (validBody(g) && /\[core\]/i.test(g.text) && /repositoryformatversion/i.test(g.text)) {
        return { hit: true, unauth: true, detail: '.git/config 泄露（真 GIT 仓库）', evidence: { path: '/.git/config', sample: g.text.slice(0, 500) } }
      }
      // .svn/entries：老格式是纯数字，新格式是 XML 含 svn
      const s = await httpReq(`${base}/.svn/entries`, { timeout: 2500 })
      if (validBody(s)) {
        const t = s.text.trim()
        if (/^\d+\s*$/m.test(t.slice(0, 20)) || /<entry[^>]*revision=|svn:\/\/|wc-ng/i.test(t)) {
          return { hit: true, unauth: true, detail: '.svn/entries 泄露（真 SVN）', evidence: { path: '/.svn/entries', sample: t.slice(0, 400) } }
        }
      }
      // .hg/requires
      const h = await httpReq(`${base}/.hg/requires`, { timeout: 2500 })
      if (validBody(h) && /^(revlog|store|dotencode|fncache|generaldelta|sparserevlog)/m.test(h.text)) {
        return { hit: true, unauth: true, detail: '.hg 泄露', evidence: { path: '/.hg/requires', sample: h.text.slice(0, 300) } }
      }
    }
    return { hit: false, detail: '未命中 .git/.svn/.hg' }
  },

  async env_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      for (const p of ['/.env', '/.env.local', '/.env.production', '/config.php.bak', '/application.yml', '/application.properties', '/config/config.php']) {
        const r = await httpReq(`${base}${p}`, { timeout: 2500 })
        if (!validBody(r)) continue
        if (r.text.length < 20) continue
        const hasCredKey = /(APP_KEY|DB_PASSWORD|DB_HOST|AWS_ACCESS_KEY|AWS_SECRET|SECRET_KEY|MYSQL_|REDIS_|SMTP_PASS)/i.test(r.text)
        const hasKvFormat = /^[A-Z_][A-Z0-9_]{3,40}\s*=\s*\S/m.test(r.text) || /^\s*\$\w+\s*=\s*['"]/m.test(r.text)
        if (hasCredKey && hasKvFormat) {
          const keys = [...r.text.matchAll(/^([A-Z_]{4,40})\s*=/gm)].map(m => m[1]).slice(0, 12)
          return { hit: true, unauth: true, detail: `${p} 泄露（含凭据键 ${keys.length} 个）`, evidence: { path: p, keys, sample: r.text.slice(0, 600) } }
        }
      }
    }
    return { hit: false, detail: '未命中 .env/配置文件' }
  },

  async backup_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      for (const p of ['/www.zip', '/wwwroot.zip', '/backup.zip', '/www.tar.gz', '/backup.sql', '/db.sql', '/database.sql', '/dump.sql', '/1.zip', '/site.zip']) {
        const r = await httpReq(`${base}${p}`, { method: 'GET', timeout: 3000 })
        if (!r.ok || r.status !== 200) continue
        if (isFallbackPage(r.text, r.headers)) continue
        const ct = (r.headers['content-type'] || '').toLowerCase()
        const cl = Number(r.headers['content-length'] || 0)
        // zip 必须是 PK\x03\x04；gzip 是 \x1f\x8b；sql 是文本且有 INSERT/CREATE
        const magic = r.text.slice(0, 4)
        const isZip = magic === 'PK\x03\x04' || ct.includes('zip')
        const isGz = ct.includes('gzip') || ct.includes('x-tar')
        const isSql = /CREATE TABLE|INSERT INTO|-- MySQL dump/i.test(r.text.slice(0, 4000))
        if ((isZip && cl > 1024) || (isGz && cl > 1024) || isSql) {
          return { hit: true, unauth: true, detail: `${p} 可下载（${cl ? (cl / 1024).toFixed(0) + 'KB' : '未知大小'}，${isSql ? 'SQL' : isZip ? 'ZIP' : 'GZ'}）`, evidence: { path: p, size: cl, content_type: ct, magic: magic } }
        }
      }
    }
    return { hit: false, detail: '未命中备份文件' }
  },

  async webdav_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      const opt = await httpReq(`${base}/`, { method: 'OPTIONS', timeout: 2500 })
      // 必须 200/204 且 Allow 里真的含 PUT/PROPFIND（405 不算）
      if (!opt.ok) continue
      const allow = (opt.headers['allow'] || opt.headers['Allow'] || '').toUpperCase()
      const dav = (opt.headers['dav'] || opt.headers['DAV'] || '')
      if (opt.status !== 200 && opt.status !== 204) continue
      if (!/PUT|PROPFIND|MKCOL/.test(allow) && !/^\s*[123]/i.test(dav)) continue
      // 二次确认：写一个文件再读回
      const key = `_dav_${Date.now()}.txt`
      const proof = `WEBDAV-PROOF-${Math.floor(Math.random() * 9000 + 1000)}`
      const w = await httpReq(`${base}/${key}`, { method: 'PUT', body: proof, headers: { 'Content-Type': 'text/plain' }, timeout: 4000 })
      if (w.ok && [200, 201, 204].includes(w.status)) {
        const rd = await httpReq(`${base}/${key}`, { timeout: 4000 })
        if (rd.ok && rd.text.includes(proof)) {
          await httpReq(`${base}/${key}`, { method: 'DELETE', timeout: 3000 }).catch(() => {})
          return { hit: true, unauth: true, detail: `WebDAV 真可写（PUT+GET 回声验证通过）`, evidence: { allow, dav, key, proof } }
        }
      }
      return { hit: true, unauth: false, detail: `WebDAV 头存在（Allow: ${allow}）但 PUT 未验证通过`, evidence: { allow, dav } }
    }
    return { hit: false, detail: '未命中 WebDAV' }
  },

  async cf_origin(host, port) {
    // 该项只作线索，永不单独计分（unauth=null）
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/`, { timeout: 2500 })
      if (!r.ok) continue
      const via = r.headers['via'] || ''
      const srv = r.headers['server'] || ''
      const cf = r.headers['cf-ray'] || r.headers['x-amz-cf-id'] || ''
      if (!via && !cf && srv) {
        return { hit: true, unauth: null, detail: `直连得到 Server=${srv}（无 Via/CF 头，疑似源站）`, evidence: { server: srv, via, cf, status: r.status } }
      }
    }
    return { hit: false, detail: '未见源站特征' }
  },

  async k8s_ns(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/api/v1/namespaces`)
      if (r.ok && r.status === 200 && /"kind"\s*:\s*"NamespaceList"|"items"/.test(r.text)) {
        const n = (r.text.match(/"name"\s*:/g) || []).length
        return { hit: true, unauth: true, detail: `K8s API 未授权，读到 ${n} 个 namespace`, evidence: { count: n, sample: r.text.slice(0, 500) } }
      }
      if (r.ok && (r.status === 401 || r.status === 403)) return { hit: true, unauth: false, detail: 'K8s API 需认证', evidence: {} }
    }
    return { hit: false, detail: '非 K8s API' }
  },

  async kubelet_pods(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/pods`)
      if (r.ok && r.status === 200 && /"kind"\s*:\s*"PodList"|"items"/.test(r.text)) {
        const n = (r.text.match(/"name"\s*:/g) || []).length
        return { hit: true, unauth: true, detail: `Kubelet 未授权，读到 ${n} 个 Pod`, evidence: { count: n, sample: r.text.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '非 Kubelet' }
  },

  async rabbit_overview(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/api/overview`)
      if (r.ok && r.status === 200 && /"rabbitmq_version"|"queue_totals"/.test(r.text)) {
        return { hit: true, unauth: true, detail: 'RabbitMQ 管理台未授权', evidence: { sample: r.text.slice(0, 400) } }
      }
      if (r.ok && r.status === 401) {
        // 试 guest/guest
        const auth = Buffer.from('guest:guest').toString('base64')
        const r2 = await httpReq(`${scheme}://${host}:${port}/api/overview`, { headers: { Authorization: `Basic ${auth}` } })
        if (r2.ok && r2.status === 200) return { hit: true, unauth: true, detail: 'RabbitMQ guest/guest 可登录', evidence: { sample: r2.text.slice(0, 300) } }
      }
    }
    return { hit: false, detail: '非 RabbitMQ' }
  },

  async minio_health(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/minio/health/live`)
      if (r.ok && r.status === 200) {
        return { hit: true, unauth: true, detail: 'MinIO health 可访问（试 minioadmin/minioadmin）', evidence: { headers: r.headers } }
      }
    }
    return { hit: false, detail: '非 MinIO' }
  },

  async sonar_status(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      const r = await httpReq(`${base}/api/system/status`)
      if (r.ok && /"status"\s*:\s*"UP"/.test(r.text)) {
        return { hit: true, unauth: true, detail: 'SonarQube 未授权（system/status=UP）', evidence: { sample: r.text.slice(0, 200) } }
      }
      const p = await httpReq(`${base}/api/system/status`)
      if (p.ok && r.status === 200 && /portainer/i.test(r.text)) {
        return { hit: true, unauth: true, detail: 'Portainer 可访问', evidence: {} }
      }
    }
    return { hit: false, detail: '非 SonarQube/Portainer' }
  },

  async couch_dbs(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/_all_dbs`)
      if (r.ok && r.status === 200 && /^\[/.test(r.text.trim())) {
        let n = 0
        try { n = JSON.parse(r.text).length } catch { /* ignore */ }
        return { hit: true, unauth: true, detail: `CouchDB 未授权，${n} 个库`, evidence: { sample: r.text.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '非 CouchDB' }
  },

  async zk_srvr(host, port) {
    for (const cmd of ['srvr', 'mntr', 'cons']) {
      const r = await tcpSend(host, port, Buffer.from(cmd + '\r\n'))
      const s = r.data.toString('utf8')
      if (/Zookeeper version|zk_version|Zxid|Latency/.test(s)) {
        const v = /Zookeeper version:\s*(\S+)/.exec(s)?.[1] || /zk_version\s+(\S+)/.exec(s)?.[1] || ''
        return { hit: true, unauth: true, detail: `Zookeeper ${v} 未授权（${cmd}）`, evidence: { sample: s.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '非 Zookeeper' }
  },

  async loki_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/ready`)
      if (r.ok && r.status === 200 && /^ready/i.test(r.text.trim())) {
        const l = await httpReq(`${scheme}://${host}:${port}/loki/api/v1/labels`)
        const unauth = l.ok && l.status === 200 && /"data"|"success"/.test(l.text)
        return { hit: true, unauth, detail: `Loki ready；labels 接口${unauth ? '未授权' : '需鉴权'}`, evidence: { labels: l.text.slice(0, 400) } }
      }
    }
    return { hit: false, detail: '非 Loki' }
  },

  async eureka_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/eureka/apps`)
      if (r.ok && r.status === 200 && /<applications|"applications"/.test(r.text)) {
        const n = (r.text.match(/<instance>|<name>/g) || []).length
        return { hit: true, unauth: true, detail: `Eureka 未授权（约 ${n} 条实例记录）`, evidence: { sample: r.text.slice(0, 500) } }
      }
    }
    return { hit: false, detail: '非 Eureka' }
  },

  async prom_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/api/v1/targets`)
      if (r.ok && r.status === 200 && /"activeTargets"|"targets"/.test(r.text)) {
        const n = (r.text.match(/"scrapeUrl"/g) || []).length
        return { hit: true, unauth: true, detail: `Prometheus 未授权，泄露 ${n} 个 target`, evidence: { count: n, sample: r.text.slice(0, 600) } }
      }
    }
    return { hit: false, detail: '非 Prometheus' }
  },

  async portainer_probe(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/api/system/status`)
      if (r.ok && r.status === 200 && /"Version"|"InstanceID"/.test(r.text)) {
        const n = await httpReq(`${scheme}://${host}:${port}/api/users/admin/check`)
        const init = n.ok && /"ID"|"Username"/.test(n.text)
        return { hit: true, unauth: true, detail: `Portainer 可访问；admin 初始化状态=${init ? '已初始化' : '未初始化（可直接接管）'}`, evidence: { status: r.text.slice(0, 300), admin_check: n.text.slice(0, 200) } }
      }
    }
    return { hit: false, detail: '非 Portainer' }
  },

  async s3_write(host, port) {
    for (const scheme of ['http', 'https']) {
      const base = `${scheme}://${host}:${port}`
      // 先确认这是对象存储（有 S3 特征头或错误 XML），不是普通 web app
      const probeRoot = await httpReq(`${base}/`, { timeout: 3000 })
      const s3Hint = /x-amz-|x-oss-|x-goog-/i.test(JSON.stringify(probeRoot.headers))
        || /<Error>.*<Code>|ListBucketResult/i.test(probeRoot.text)
      // 无论有没有 hint，都做"写-读-删"三步验证；只有读回内容一致才算真可写
      const key = `_mp_${Date.now()}_${Math.floor(Math.random() * 9000 + 1000)}.txt`
      const proof = `MISCONFIG-ECHO-${Math.floor(Math.random() * 900000 + 100000)}`
      const w = await httpReq(`${base}/${key}`, {
        method: 'PUT', body: proof,
        headers: { 'Content-Type': 'text/plain' }, timeout: 5000,
      })
      if (!w.ok || ![200, 201, 204].includes(w.status)) continue
      // 关键：回读
      const rd = await httpReq(`${base}/${key}`, { timeout: 5000 })
      const echoed = rd.ok && rd.status === 200 && rd.text.includes(proof)
      if (echoed) {
        await httpReq(`${base}/${key}`, { method: 'DELETE', timeout: 4000 }).catch(() => {})
        return {
          hit: true, unauth: true,
          detail: `对象存储真可写（PUT→GET 回声验证通过；s3Hint=${!!s3Hint}）`,
          evidence: { key, proof, s3_hint: s3Hint, put_status: w.status, get_status: rd.status },
        }
      }
      // PUT 200 但读不回 → 明确判为假阳性
      return {
        hit: false,
        detail: `PUT ${w.status} 但 GET 读不回（应用层吞掉，非对象存储）`,
        evidence: { key, put_status: w.status, get_status: rd.status, get_body: rd.text.slice(0, 120), s3_hint: s3Hint },
      }
    }
    return { hit: false, detail: '桶不可写（PUT 被拒）' }
  },

  async snmp_probe(host, port) {
    // 极简 SNMPv2c get-request（community=public, OID=1.3.6.1.2.1.1.1.0）
    const pkt = Buffer.from(
      '302602010104067075626c6963a019020401000000020100020100300b300906052b06010201010500',
      'hex')
    const udp = await new Promise(resolve => {
      const dgram = require('node:dgram')
      const s = dgram.createSocket('udp4')
      let done = false
      const fin = v => { if (done) return; done = true; try { s.close() } catch {} ; resolve(v) }
      s.on('message', m => fin(m))
      s.on('error', () => fin(null))
      s.setTimeout(3000, () => fin(null))
      try { s.send(pkt, port, host) } catch { fin(null) }
    }).catch(() => null)
    if (udp && udp.length > 10) {
      return { hit: true, unauth: true, detail: `SNMP community=public 可读（响应 ${udp.length}B）`, evidence: { hex: udp.slice(0, 60).toString('hex') } }
    }
    return { hit: false, detail: 'SNMP public 无响应' }
  },

  async ldap_anon(host, port) {
    // 极简 LDAP bind（anonymous simple bind = 空凭据）
    const bind = Buffer.from('300c020100600702010304000a00', 'hex')
    const r = await tcpSend(host, port, bind, DEFAULT_TIMEOUT, 512)
    if (r.ok && r.data.length > 8) {
      return { hit: true, unauth: null, detail: `LDAP 响应 ${r.data.length}B（需确认 resultCode=0 才算匿名可读）`, evidence: { hex: r.data.slice(0, 40).toString('hex') } }
    }
    return { hit: false, detail: '非 LDAP' }
  },

  async docker_registry_v2(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/v2/_catalog`)
      if (r.ok && r.status === 200 && /"repositories"/.test(r.text)) {
        let n = 0
        try { n = JSON.parse(r.text).repositories.length } catch { /* ignore */ }
        return { hit: true, unauth: true, detail: `Docker Registry 未授权，${n} 个仓库`, evidence: { sample: r.text.slice(0, 400) } }
      }
      if (r.ok && r.status === 401 && r.headers['www-authenticate']) {
        return { hit: true, unauth: false, detail: 'Registry 需认证', evidence: { www: r.headers['www-authenticate'] } }
      }
    }
    return { hit: false, detail: '非 Registry' }
  },

  async s3_list(host, port) {
    for (const scheme of ['http', 'https']) {
      const r = await httpReq(`${scheme}://${host}:${port}/?list-type=2&max-keys=5`)
      if (!r.ok) continue
      // 必须真是 S3 XML（含 ListBucketResult 根元素），不是任意 HTML
      if (/<ListBucketResult[\s>]/i.test(r.text) && /<Name>|<KeyCount>|<MaxKeys>/i.test(r.text)) {
        const n = (r.text.match(/<Key>/g) || []).length
        const bucket = /<Name>([^<]*)<\/Name>/.exec(r.text)?.[1] || ''
        return { hit: true, unauth: true, detail: `S3 桶可列目录（bucket=${bucket}，${n} 个键）`, evidence: { bucket, sample: r.text.slice(0, 600) } }
      }
      if (/<Error>[\s\S]*<Code>AccessDenied<\/Code>/i.test(r.text)) {
        return { hit: true, unauth: false, detail: 'S3 桶存在但 ListBucket 被拒', evidence: { sample: r.text.slice(0, 300) } }
      }
      if (/<Error>[\s\S]*<Code>NoSuchBucket<\/Code>/i.test(r.text)) {
        return { hit: false, detail: 'NoSuchBucket' }
      }
    }
    return { hit: false, detail: '非 S3/OSS' }
  },

  async ftp_anon(host, port) {
    const r1 = await tcpSend(host, port, Buffer.from('USER anonymous\r\n'))
    if (!/220|331/.test(r1.data.toString('utf8'))) return { hit: false, detail: '非 FTP' }
    const r2 = await tcpSend(host, port, Buffer.from('USER anonymous\r\nPASS anonymous@\r\n'))
    const s = r2.data.toString('utf8')
    if (/230/.test(s)) return { hit: true, unauth: true, detail: 'FTP 匿名登录成功', evidence: { sample: s.slice(0, 300) } }
    return { hit: true, unauth: false, detail: 'FTP 存在，匿名被拒', evidence: { sample: s.slice(0, 200) } }
  },
}

// ── 对外：探测一个 IP 的一批端口 ───────────────────────────────
/**
 * @param {string} host
 * @param {number[]} ports
 * @param {{concurrency?: number, timeout?: number}} opts
 */
export async function scanHost(host, ports, opts = {}) {
  const { concurrency = 12, timeout = DEFAULT_TIMEOUT } = opts
  const results = []
  const queue = [...ports]
  const workers = []

  async function worker() {
    while (queue.length) {
      const port = queue.shift()
      if (port === undefined) break
      const open = await tcpConnect(host, port, timeout)
      if (!open) continue
      const items = itemsForPort(port)
      for (const it of items) {
        const fn = PROBES[it.detect]
        if (!fn) {
          results.push({ host, port, item_id: it.id, hit: true, unauth: null, detail: '端口开放（无探测器）' })
          continue
        }
        try {
          const r = await fn(host, port)
          if (r.hit) {
            results.push({ host, port, item_id: it.id, item_name: it.name, ...r })
          }
        } catch (e) {
          results.push({ host, port, item_id: it.id, hit: true, unauth: null, detail: `探测异常 ${String(e).slice(0, 80)}` })
        }
      }
    }
  }

  for (let i = 0; i < concurrency; i++) workers.push(worker())
  await Promise.all(workers)
  return results
}

export { PROBES }
export default { scanHost, PROBES }
