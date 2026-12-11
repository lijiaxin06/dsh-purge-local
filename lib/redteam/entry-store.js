/**
 * 入口点存储（entry）
 *
 * 为什么需要这张表：
 *   `vuln` 记录的是「打成了的结果」，而实战里大量时间是「发现了入口但只测了一个维度」。
 *   实例：/apiv6/videoAnalysisLink 测完 SSRF（且是负结果）就放下了，
 *         SQLi / 命令注入 / XXE / 模板注入 从来没测，也没记下来 —— 换一轮就忘了。
 *
 *   entry 把「可交互点」独立建模，13 个测试维度各有状态，未测的会一直挂着；
 *   `asset.test_surface` 也从这里自动生成，不再靠人写文案。
 *
 * 归属：存在每个靶标的 assets.db（入口属于资产，不跨靶标共享）。
 */

import { DatabaseSync } from 'node:sqlite'

/** 固定的测试维度（不要随意增删，历史数据的 dims 里会有这些 key） */
export const DIMS = [
  'sqli', 'xss', 'ssrf', 'cmdi', 'ssti', 'xxe', 'lfi',
  'upload', 'idor', 'auth_bypass', 'deserialization', 'race', 'open_redirect',
]

export const DIM_LABEL = {
  sqli: 'SQL注入', xss: 'XSS', ssrf: 'SSRF', cmdi: '命令注入', ssti: '模板注入',
  xxe: 'XXE', lfi: '文件包含/读取', upload: '文件上传', idor: '越权',
  auth_bypass: '认证绕过', deserialization: '反序列化', race: '条件竞争', open_redirect: '开放重定向',
}

export const STATUSES = ['untested', 'testing', 'positive', 'negative', 'blocked']

function emptyDims() {
  const d = {}
  for (const k of DIMS) d[k] = 'untested'
  return d
}

function parseDims(text) {
  try {
    const o = JSON.parse(text || '{}')
    const out = emptyDims()
    for (const k of DIMS) if (o[k]) out[k] = o[k]
    return out
  } catch {
    return emptyDims()
  }
}

export class EntryStore {
  constructor(store) { this.store = store }

  db(engagementId) {
    const h = this.store.db(engagementId)
    /* 兜底建表：老靶标库没跑过 migrate 也能用 */
    try {
      h.exec(`CREATE TABLE IF NOT EXISTS entry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_id INTEGER NOT NULL, port_id INTEGER,
        url TEXT NOT NULL, method TEXT DEFAULT 'GET',
        params TEXT, content_type TEXT,
        auth_required INTEGER DEFAULT 0, auth_role TEXT,
        source TEXT, evidence TEXT,
        dims TEXT DEFAULT '{}', attempts TEXT, note TEXT,
        first_seen TEXT, last_tested_at TEXT,
        UNIQUE(asset_id, url, method))`)
    } catch { /* 已存在或并发，忽略 */ }
    /* 老库补列：attempts 记录试过哪些绕过手法 */
    try { h.exec('ALTER TABLE entry ADD COLUMN attempts TEXT') } catch { /* 已有 */ }
    return h
  }

  /* ---------- 写 ---------- */

  add(engagementId, e) {
    const db = this.db(engagementId)
    const now = new Date().toISOString()
    const dims = e.dims ? { ...emptyDims(), ...e.dims } : emptyDims()
    const stmt = db.prepare(`
      INSERT INTO entry (asset_id, port_id, url, method, params, content_type,
                         auth_required, auth_role, source, evidence, dims, note, first_seen)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(asset_id, url, method) DO UPDATE SET
        port_id=excluded.port_id, params=excluded.params, content_type=excluded.content_type,
        auth_required=excluded.auth_required, auth_role=excluded.auth_role,
        source=excluded.source, evidence=excluded.evidence,
        dims=excluded.dims, note=excluded.note`)
    stmt.run(
      e.asset_id, e.port_id ?? null, e.url, (e.method || 'GET').toUpperCase(),
      e.params ? JSON.stringify(Array.isArray(e.params) ? e.params : [e.params]) : null,
      e.content_type ?? null, e.auth_required ? 1 : 0, e.auth_role ?? null,
      e.source ?? null, e.evidence ?? null, JSON.stringify(dims), e.note ?? null, now,
    )
    return this.get(engagementId, e.asset_id, e.url, e.method || 'GET')
  }

  /**
   * 标记维度状态。
   * @param {string[]} [attempts] 本次试过的具体手法/载荷。**negative 必须带** ——
   *   只记「测过了」不记「试过什么」，下一轮换人或换模型还会重复试同样的 7 种绕过（M9）。
   */
  mark(engagementId, entryId, dim, status, note, attempts) {
    if (!DIMS.includes(dim)) throw new Error(`非法维度：${dim}（合法值：${DIMS.join('|')}）`)
    if (!STATUSES.includes(status)) throw new Error(`非法状态：${status}（合法值：${STATUSES.join('|')}）`)
    const db = this.db(engagementId)
    const row = db.prepare('SELECT dims, attempts, note FROM entry WHERE id=?').get(entryId)
    if (!row) throw new Error(`entry ${entryId} 不存在`)
    const dims = parseDims(row.dims)
    dims[dim] = status

    /* 手法累积：同一维度多次测试的载荷合并去重，最多留 50 条 */
    let att = {}
    try { att = JSON.parse(row.attempts || '{}') } catch { att = {} }
    if (Array.isArray(attempts) && attempts.length) {
      const prev = Array.isArray(att[dim]) ? att[dim] : []
      att[dim] = Array.from(new Set([...prev, ...attempts])).slice(-50)
    }

    const now = new Date().toISOString()
    db.prepare('UPDATE entry SET dims=?, attempts=?, note=?, last_tested_at=? WHERE id=?')
      .run(JSON.stringify(dims), JSON.stringify(att),
        note ? (row.note ? row.note + '\n' + note : note) : row.note, now, entryId)
    return this._shape(db.prepare('SELECT * FROM entry WHERE id=?').get(entryId))
  }

  /* ---------- 读 ---------- */

  get(engagementId, assetId, url, method) {
    const db = this.db(engagementId)
    return db.prepare('SELECT * FROM entry WHERE asset_id=? AND url=? AND method=?')
      .get(assetId, url, (method || 'GET').toUpperCase())
  }

  list(engagementId, { assetId, dim, status, limit = 100 } = {}) {
    const db = this.db(engagementId)
    let rows
    if (assetId) {
      rows = db.prepare('SELECT * FROM entry WHERE asset_id=? ORDER BY id DESC LIMIT ?').all(assetId, limit)
    } else {
      rows = db.prepare('SELECT * FROM entry ORDER BY id DESC LIMIT ?').all(limit)
    }
    return rows.map(r => this._shape(r)).filter(r => {
      if (dim && status) return r.dims[dim] === status
      if (dim) return r.dims[dim] !== 'untested'
      if (status) return Object.values(r.dims).includes(status)
      return true
    })
  }

  /** 还有未测维度的入口 —— 这就是「别把入口丢了」的执行入口 */
  untested(engagementId, { assetId, dim, limit = 100 } = {}) {
    const db = this.db(engagementId)
    const rows = assetId
      ? db.prepare('SELECT * FROM entry WHERE asset_id=? LIMIT ?').all(assetId, limit * 5)
      : db.prepare('SELECT * FROM entry LIMIT ?').all(limit * 5)
    const out = []
    for (const r of rows) {
      const shaped = this._shape(r)
      const pending = DIMS.filter(d => shaped.dims[d] === 'untested')
      const target = dim ? pending.filter(d => d === dim) : pending
      if (target.length) out.push({ ...shaped, untested_dims: target, untested_count: target.length })
      if (out.length >= limit) break
    }
    return out
  }

  /** 给 asset.test_surface 用：自动生成「还剩什么没测」的文案 */
  surfaceOf(engagementId, assetId, maxLen = 300) {
    const db = this.db(engagementId)
    let rows
    try {
      rows = db.prepare('SELECT * FROM entry WHERE asset_id=?').all(assetId)
    } catch { return '' }
    if (!rows.length) return ''
    const parts = []
    for (const r of rows) {
      const d = parseDims(r.dims)
      const pending = DIMS.filter(k => d[k] === 'untested')
      if (!pending.length) continue
      let path = r.url
      try { path = new URL(r.url).pathname || '/' } catch { /* 保持原样 */ }
      parts.push(`${r.method} ${path} 未测: ${pending.map(k => DIM_LABEL[k] || k).join('/')}`)
    }
    let text = parts.join('；')
    if (text.length > maxLen) text = text.slice(0, maxLen - 1) + '…'
    return text
  }

  /** 覆盖矩阵：每个资产的入口数 / 有缺口的入口数 / 已完成维度数 */
  coverage(engagementId) {
    const db = this.db(engagementId)
    const rows = db.prepare('SELECT asset_id, dims FROM entry').all()
    const byAsset = new Map()
    let totalEntries = 0, totalCells = 0, doneCells = 0
    for (const r of rows) {
      const d = parseDims(r.dims)
      const done = DIMS.filter(k => d[k] !== 'untested').length
      totalEntries++
      totalCells += DIMS.length
      doneCells += done
      const cur = byAsset.get(r.asset_id) || { entries: 0, gaps: 0, done: 0 }
      cur.entries++
      if (done < DIMS.length) cur.gaps++
      cur.done += done
      byAsset.set(r.asset_id, cur)
    }
    return {
      entries: totalEntries,
      assets: byAsset.size,
      dimension_cells: totalCells,
      dimension_done: doneCells,
      coverage_pct: totalCells ? +((doneCells / totalCells) * 100).toFixed(1) : 0,
      by_asset: Object.fromEntries([...byAsset].map(([k, v]) => [k, v])),
    }
  }

  _shape(r) {
    return {
      id: r.id, asset_id: r.asset_id, port_id: r.port_id,
      url: r.url, method: r.method,
      params: (() => { try { return JSON.parse(r.params || '[]') } catch { return [] } })(),
      auth_required: !!r.auth_required, auth_role: r.auth_role,
      source: r.source, evidence: r.evidence,
      dims: parseDims(r.dims),
      attempts: (() => { try { return JSON.parse(r.attempts || '{}') } catch { return {} } })(),
      note: r.note,
      first_seen: r.first_seen, last_tested_at: r.last_tested_at,
    }
  }
}
