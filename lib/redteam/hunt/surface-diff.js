/**
 * 面差异（surface diff）——Claude-BugHunter diff.py 的移植 + 本仓快照源
 *
 * 场景很具体：靶标上线/改版/加子域/换栈，重跑一遍侦察之后，**只有变化的部分值得先打**。
 * 从零重读一遍面，等于把上次已经清过的活再干一遍。
 *
 * 上游是"两个 manifest.json 比一比"；本仓没有 manifest 文件，面在资产库里，
 * 所以这里做两件事：
 *   snapshot(db)  从 assets.db 抽一份稳定、可 diff 的快照（JSON 可存盘）
 *   diff(old,new) 纯函数比较，标出 新资产 / 消失资产 / 栈变化 / 状态变化 / 新入口 / 新端口
 *
 * 归一化只做到"同一台机器/同一个入口不该因为大小写或 scheme 写法不同而误判为新"，
 * 不做"猜测两条 URL 等价"（那会把真实变化抹掉）。
 */

import { hostOf } from './router.js'

const now = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')

function tryAll(db, sql, params = []) {
  try {
    const stmt = db.prepare(sql)
    return stmt.all ? stmt.all(...params) : []
  } catch {
    return []
  }
}

/** 资产的主键：优先主域名，其次 IP（同 IP 多域名时按域名分行，避免把两台虚拟主机并成一台）。 */
export function assetKey(asset) {
  const name = String(asset.primary_name || '').trim().toLowerCase().replace(/\.$/, '')
  if (name !== '') return name
  return String(asset.ip || '').trim().toLowerCase()
}

/** 入口键：scheme+host 小写，path/query 原样（query 的变化本身就是信号）。 */
export function entryKey(url) {
  const raw = String(url || '').trim()
  if (raw === '') return ''
  const schemeSplit = raw.includes('://') ? raw.split('://') : null
  const scheme = schemeSplit ? schemeSplit[0].toLowerCase() + '://' : ''
  const rest = schemeSplit ? schemeSplit.slice(1).join('://') : raw.replace(/^\/\//, '')
  const at = rest.search(/[/?#]/)
  const host = (at === -1 ? rest : rest.slice(0, at)).toLowerCase()
  const path = at === -1 ? '/' : rest.slice(at)
  return scheme + host + path
}

/**
 * 从靶标库抽快照。db 是 store.db(engagementId) 返回的句柄。
 * 任何一张表缺失/字段不同都不抛错——老库也要能导出（缺的当空）。
 */
export function snapshot(db, meta = {}) {
  const assets = tryAll(db, 'SELECT id, ip, primary_name, test_status, state FROM asset')
  const ports = tryAll(db, 'SELECT asset_id, port, proto, state FROM port')
  const fps = tryAll(db, 'SELECT asset_id, category, vendor, product, version FROM fingerprint')
  const entries = tryAll(db, 'SELECT asset_id, url, method, params, dims FROM entry')

  const portsByAsset = new Map()
  for (const p of ports) {
    if (String(p.state || '') !== 'open') continue
    const list = portsByAsset.get(p.asset_id) || []
    list.push(`${p.port}/${p.proto || 'tcp'}`)
    portsByAsset.set(p.asset_id, list)
  }
  const techByAsset = new Map()
  for (const f of fps) {
    const list = techByAsset.get(f.asset_id) || []
    const token = [f.product, f.vendor, f.category].filter(Boolean).join(' ').trim()
    if (token && !list.includes(token)) list.push(token)
    techByAsset.set(f.asset_id, list)
  }

  const assetRows = assets.map((a) => ({
    key: assetKey(a),
    id: a.id,
    ip: a.ip || '',
    name: a.primary_name || '',
    status: a.test_status || 'untested',
    state: a.state || '',
    tech: (techByAsset.get(a.id) || []).sort(),
    ports: (portsByAsset.get(a.id) || []).sort(),
  })).filter((a) => a.key !== '')

  const entryRows = entries.map((e) => ({
    key: entryKey(e.url),
    url: e.url,
    method: e.method || 'GET',
    asset_id: e.asset_id ?? null,
    host: hostOf(e.url),
    dims: (() => { try { return JSON.parse(e.dims || '{}') } catch { return {} } })(),
  })).filter((e) => e.key !== '')

  return {
    schema: 1,
    generated_at: now(),
    engagement: meta.engagement || '',
    target: meta.target || '',
    counts: { assets: assetRows.length, entries: entryRows.length, ports: ports.length },
    assets: assetRows,
    entries: entryRows,
  }
}

function indexBy(list, keyOf) {
  const map = new Map()
  for (const item of Array.isArray(list) ? list : []) {
    const key = keyOf(item)
    if (key) map.set(key, item)
  }
  return map
}

/**
 * 纯函数 diff：old 为 null/空 → first_run。
 * @returns 结构化差异 + counts（报告与排序都用它）
 */
export function diff(oldSnap, newSnap) {
  const oldOne = oldSnap && typeof oldSnap === 'object' ? oldSnap : {}
  const newOne = newSnap && typeof newSnap === 'object' ? newSnap : {}
  const firstRun = !Array.isArray(oldOne.assets) || oldOne.assets.length === 0

  const oldAssets = indexBy(oldOne.assets, (a) => a.key || assetKey(a))
  const newAssets = indexBy(newOne.assets, (a) => a.key || assetKey(a))
  const oldEntries = indexBy(oldOne.entries, (e) => e.key || entryKey(e.url))
  const newEntries = indexBy(newOne.entries, (e) => e.key || entryKey(e.url))

  const newHosts = [...newAssets.keys()].filter((k) => !oldAssets.has(k)).sort()
  const removedHosts = [...oldAssets.keys()].filter((k) => !newAssets.has(k)).sort()

  const techChanges = []
  const statusChanges = []
  const portChanges = []
  for (const key of [...newAssets.keys()].filter((k) => oldAssets.has(k)).sort()) {
    const o = oldAssets.get(key)
    const n = newAssets.get(key)
    const oTech = [...(o.tech || [])].sort()
    const nTech = [...(n.tech || [])].sort()
    if (oTech.join('|') !== nTech.join('|')) techChanges.push({ host: key, added: nTech.filter((t) => !oTech.includes(t)), removed: oTech.filter((t) => !nTech.includes(t)), old_tech: oTech, new_tech: nTech })
    if (o.status !== n.status) statusChanges.push({ host: key, old_status: o.status, new_status: n.status })
    const oPorts = [...(o.ports || [])].sort()
    const nPorts = [...(n.ports || [])].sort()
    if (oPorts.join('|') !== nPorts.join('|')) portChanges.push({ host: key, added: nPorts.filter((p) => !oPorts.includes(p)), removed: oPorts.filter((p) => !nPorts.includes(p)) })
  }

  const newEntryKeys = [...newEntries.keys()].filter((k) => !oldEntries.has(k)).sort()
  const removedEntryKeys = [...oldEntries.keys()].filter((k) => !newEntries.has(k)).sort()
  const newEntryRows = newEntryKeys.map((k) => newEntries.get(k))

  return {
    first_run: firstRun,
    baseline_generated_at: oldOne.generated_at || null,
    current_generated_at: newOne.generated_at || null,
    new_hosts: newHosts.map((k) => newAssets.get(k)),
    removed_hosts: removedHosts,
    tech_changes: techChanges,
    status_changes: statusChanges,
    port_changes: portChanges,
    new_entries: newEntryRows,
    removed_entries: removedEntryKeys,
    counts: {
      new_hosts: newHosts.length,
      removed_hosts: removedHosts.length,
      tech_changes: techChanges.length,
      status_changes: statusChanges.length,
      port_changes: portChanges.length,
      new_entries: newEntryRows.length,
      removed_entries: removedEntryKeys.length,
    },
  }
}

/** 有值得先打的变化吗？（first_run 不算——那是"第一次"，不是"变化"） */
export function hasSignal(d) {
  if (!d || d.first_run) return false
  const c = d.counts || {}
  return (c.new_hosts || 0) + (c.tech_changes || 0) + (c.new_entries || 0) + (c.port_changes || 0) > 0
}
