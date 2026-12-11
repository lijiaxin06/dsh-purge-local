/**
 * 同源家族聚类（family）
 *
 * 黑灰产的技术特征是「一套代码部署到 N 个域名 / M 台机器」——
 * 打穿一台 = 通一片。这是这条线唯一的高效打法。
 *
 * 三条现成的家族线索（这一轮已经拿到但没建表）：
 *   git@47.243.61.140:web/wnnl_372625.git    yzdjk 36 域名的源码仓库
 *   dists/pc/js/base.js                      ub2b 系模板
 *   hm.js?ac05abc80a6b0e8a773922074d8e1c7f   同一运营方的百度统计 ID
 *
 * 聚类算法：对每个 (kind, value) 特征，把共享它的资产 union 起来，
 *          最终得到若干个连通分量 = 家族。
 */

import { DatabaseSync } from 'node:sqlite'

const DDL = `
CREATE TABLE IF NOT EXISTS family_feature (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  asset_id      INTEGER NOT NULL,
  kind          TEXT NOT NULL,
  value         TEXT NOT NULL,
  label         TEXT,
  evidence      TEXT,
  first_seen    TEXT,
  UNIQUE(engagement_id, kind, value, asset_id)
);
CREATE INDEX IF NOT EXISTS ix_ff_eg    ON family_feature(engagement_id, kind, value);
CREATE INDEX IF NOT EXISTS ix_ff_asset ON family_feature(engagement_id, asset_id);
`

export const FAMILY_KINDS = [
  'icon_hash',    // favicon mmh3
  'git_remote',   // .git/config 里的 remote url
  'js_sig',       // 前端特征串：/dists/pc/js/base.js
  'error_page',   // 错误页特征：global.func.php 第 536 行
  'analytics',    // 百度统计 / GA ID
  'cookie',       // Cookie 名组合
  'cert_sn',      // 证书序列号（同一运营方）
  'title_fp',     // 标题指纹（去掉业务词的模板）
]

const KIND_WEIGHT = {
  git_remote: 3.0,   // 最硬的证据：同一个源码仓库
  cert_sn: 2.5,
  icon_hash: 2.0,    // 极稳：同一套图标
  js_sig: 1.8,
  error_page: 1.8,
  analytics: 1.5,
  cookie: 1.3,
  title_fp: 1.0,
}

export class FamilyStore {
  constructor(store) { this.store = store }

  db() {
    const p = this.store.knowledgePath()
    const h = new DatabaseSync(p)
    h.exec('PRAGMA journal_mode=WAL')
    try { h.exec(DDL) } catch { /* 已存在 */ }
    return h
  }

  /* ---------- 写 ---------- */

  observe(engagementId, f) {
    if (!FAMILY_KINDS.includes(f.kind)) {
      throw new Error(`非法 kind：${f.kind}（合法值：${FAMILY_KINDS.join('|')}）`)
    }
    const db = this.db()
    const now = new Date().toISOString()
    db.prepare(`
      INSERT INTO family_feature (engagement_id, asset_id, kind, value, label, evidence, first_seen)
      VALUES (?,?,?,?,?,?,?)
      ON CONFLICT(engagement_id, kind, value, asset_id) DO UPDATE SET
        label=excluded.label, evidence=excluded.evidence`)
      .run(engagementId, f.asset_id, f.kind, String(f.value), f.label || null, f.evidence || null, now)
    return db.prepare(
      'SELECT * FROM family_feature WHERE engagement_id=? AND asset_id=? AND kind=? AND value=?'
    ).get(engagementId, f.asset_id, f.kind, String(f.value))
  }

  /* ---------- 读 ---------- */

  /** 某资产身上的所有特征 */
  featuresOf(engagementId, assetId) {
    const db = this.db()
    return db.prepare(
      'SELECT kind, value, label, evidence, first_seen FROM family_feature WHERE engagement_id=? AND asset_id=? ORDER BY kind'
    ).all(engagementId, assetId)
  }

  /** 并查集聚类 */
  cluster(engagementId, { minMembers = 2, limit = 200 } = {}) {
    const db = this.db()
    const rows = db.prepare(
      'SELECT asset_id, kind, value, label FROM family_feature WHERE engagement_id=?'
    ).all(engagementId)

    if (!rows.length) {
      return { families: [], summary: { assets: 0, features: 0, families: 0 }, hint: '还没有家族特征，先用 redteam_family_observe 记录（favicon hash / git remote / JS 特征串 / 统计 ID 都行）' }
    }

    /* 并查集 */
    const parent = new Map()
    const find = (x) => {
      if (!parent.has(x)) parent.set(x, x)
      let r = x
      while (parent.get(r) !== r) r = parent.get(r)
      while (parent.get(x) !== r) { const n = parent.get(x); parent.set(x, r); x = n }
      return r
    }
    const union = (a, b) => { const ra = find(a), rb = find(b); if (ra !== rb) parent.set(ra, rb) }

    /* 按 (kind,value) 分组，同组资产 union */
    const groups = new Map()
    for (const r of rows) {
      find(r.asset_id)
      const key = r.kind + '\u0000' + r.value
      if (!groups.has(key)) groups.set(key, { kind: r.kind, value: r.value, label: r.label, assets: new Set() })
      groups.get(key).assets.add(r.asset_id)
    }
    for (const g of groups.values()) {
      const arr = [...g.assets]
      for (let i = 1; i < arr.length; i++) union(arr[0], arr[i])
    }

    /* 汇总连通分量 */
    const buckets = new Map()
    for (const r of rows) {
      const root = find(r.asset_id)
      if (!buckets.has(root)) buckets.set(root, { assets: new Set(), features: [] })
      const b = buckets.get(root)
      b.assets.add(r.asset_id)
    }
    for (const g of groups.values()) {
      const root = find([...g.assets][0])
      const b = buckets.get(root)
      if (b) b.features.push({ kind: g.kind, value: g.value, label: g.label, asset_count: g.assets.size })
    }

    const families = []
    let idx = 0
    for (const [root, b] of buckets) {
      if (b.assets.size < minMembers) continue
      idx++
      const strength = b.features.reduce((s, f) => s + (KIND_WEIGHT[f.kind] || 1) * Math.log2(1 + f.asset_count), 0)
      families.push({
        family_id: `F${String(idx).padStart(2, '0')}`,
        size: b.assets.size,
        asset_ids: [...b.assets].sort((x, y) => x - y),
        strength: +strength.toFixed(2),
        dominant_kind: b.features.slice().sort((a, c) =>
          (KIND_WEIGHT[c.kind] || 1) * c.asset_count - (KIND_WEIGHT[a.kind] || 1) * a.asset_count)[0]?.kind || null,
        features: b.features.sort((a, c) => c.asset_count - a.asset_count).slice(0, 10),
      })
    }
    families.sort((a, b) => b.strength - a.strength || b.size - a.size)

    return {
      families: families.slice(0, limit),
      summary: {
        assets: new Set(rows.map(r => r.asset_id)).size,
        features: groups.size,
        families: families.length,
        largest: families[0] ? families[0].size : 0,
      },
      hint: 'strength 越高越可靠：git_remote > cert_sn > icon_hash > js_sig。打代表机，其余套同一套路径。',
    }
  }

  /** 某个资产属于哪一族，以及同族的其他资产 */
  expand(engagementId, assetId) {
    const db = this.db()
    const mine = db.prepare(
      'SELECT kind, value FROM family_feature WHERE engagement_id=? AND asset_id=?'
    ).all(engagementId, assetId)
    if (!mine.length) return { asset_id: assetId, siblings: [], features: [], hint: '该资产没有家族特征' }

    const siblings = new Map()
    for (const f of mine) {
      const rows = db.prepare(
        'SELECT asset_id, kind, value FROM family_feature WHERE engagement_id=? AND kind=? AND value=? AND asset_id<>?'
      ).all(engagementId, f.kind, f.value, assetId)
      for (const r of rows) {
        if (!siblings.has(r.asset_id)) siblings.set(r.asset_id, new Set())
        siblings.get(r.asset_id).add(r.kind)
      }
    }
    return {
      asset_id: assetId,
      features: mine,
      siblings: [...siblings].map(([id, kinds]) => ({
        asset_id: id,
        shared_kinds: [...kinds],
        confidence: +([...kinds].reduce((s, k) => s + (KIND_WEIGHT[k] || 1), 0) / mine.length).toFixed(2),
      })).sort((a, b) => b.confidence - a.confidence),
      hint: 'confidence 越高，越可能是同一套代码；拿到其中一台的 shell 后去这些机器上套同一组路径。',
    }
  }

  /** 从未聚类的资产里找「可能同源」的候选（按已有特征的 kind 提示该去采什么） */
  coverage(engagementId) {
    const db = this.db()
    const withF = db.prepare(
      'SELECT COUNT(DISTINCT asset_id) c FROM family_feature WHERE engagement_id=?'
    ).get(engagementId)?.c || 0
    let total = 0
    try {
      const h = this.store.db(engagementId)
      total = h.prepare('SELECT COUNT(*) c FROM asset').get()?.c || 0
    } catch { /* 打不开资产库 */ }
    const byKind = db.prepare(
      'SELECT kind, COUNT(*) c, COUNT(DISTINCT asset_id) a FROM family_feature WHERE engagement_id=? GROUP BY kind ORDER BY a DESC'
    ).all(engagementId)
    return {
      assets_total: total,
      assets_with_features: withF,
      assets_without: Math.max(total - withF, 0),
      by_kind: byKind,
      hint: 'assets_without 越多，说明同源识别覆盖越差。favicon hash 最容易批量补：对每台资产取 /favicon.ico 算 mmh3。',
    }
  }
}
