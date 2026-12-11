/**
 * 跨靶标记忆（memory）——Claude-BugHunter memory.py 的移植
 *
 * 本仓的资产库是**按靶标隔离**的（assets.db 一个靶标一个库），这是对的：
 * 报告不能串数据。但它带来一个副作用——同一套 CMS 上第 5 次重测同一个不中的类，
 * 之前 4 次的"没中"经验一次也用不上。上游把这个补成跨靶标账本：
 *
 *   findings.jsonl       每条已确认成果（(host,url,param,cls) 去重，可跨靶标复用）
 *   negatives.jsonl      (host, stack_sig, cls) 测过但没确认
 *   targets/<host>.json  单 host 汇总（/pickup 用：接着打，不从零开始）
 *
 * 两个跳过判定（都只影响"要不要再排这条活"，不影响能不能出报告）：
 *   known-confirmed  这个 (host,url,param,cls) 已经确认过 → 直接带结论，不再派活
 *   dead-class       同一 stack_sig + cls 累计 ≥5 个不同靶标的负面，且从未确认 → 排后面/跳过
 *
 * 隐私边界：这里**只存已有资产的 host 与 URL**（本来就在靶标库里），不存 payload、
 * 不存响应体。stack_sig 去版本号——否则差一个补丁版本就永远凑不齐 5 个负面。
 *
 * 并发：插件是单进程，用进程内串行队列 + O_APPEND 单次写；不做跨进程 flock。
 * 跨进程并发写同一账本（两个 dsh 实例）会退化成"可能丢一行"，不会写坏文件。
 */

import { existsSync, mkdirSync, openSync, closeSync, readFileSync, renameSync, statSync, unlinkSync, writeSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { hostOf } from './router.js'

export const SCHEMA_VERSION = 1
export const MAX_BYTES = 10 * 1024 * 1024
export const KEEP = 3
export const DEAD_CLASS_THRESHOLD = 5

export function memoryRoot(env = process.env) {
  const explicit = env.REDTEAM_MEMORY_DIR
  if (explicit && String(explicit).trim() !== '') return String(explicit)
  const home = env.DSH_HOME && String(env.DSH_HOME).trim() !== '' ? env.DSH_HOME : join(homedir(), '.dsh')
  return join(home, 'redteam', 'memory')
}

function ensure(root) {
  const targets = join(root, 'targets')
  mkdirSync(targets, { recursive: true })
  return { root, targets }
}

const now = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')

/** 进程内串行化：所有写操作排一条链，避免两个工具调用交错写同一行。 */
let chain = Promise.resolve()
function serialized(fn) {
  const next = chain.then(fn, fn)
  chain = next.then(() => undefined, () => undefined)
  return next
}

/* 侦察存的是带版本号的原始指纹（"nginx/1.18.0"、"Next.js:13.4.12"）。 */
const TECH_NAME_END = /[/:(]|\s+v?\d/

export function techName(raw) {
  /* 与 metrics.techToken 保持同一归一化（空格→连字符），否则同一台机器在记忆库与
     度量库里会得到两个不同的栈签名，dead-class 与命中率永远对不上。 */
  return String(raw || '').split(TECH_NAME_END)[0].trim().toLowerCase().replace(/\s+/g, '-')
}

/** 去版本号的栈签名：["Nginx:1.18.0","Next.js:13.4.12"] → "next.js|nginx"。 */
export function stackSigOf(techList) {
  const names = new Set()
  for (const raw of Array.isArray(techList) ? techList : []) {
    const n = techName(raw)
    if (n) names.add(n)
  }
  return [...names].sort().join('|')
}

/** 读回旧账本时把历史签名归一化（老行可能带版本号）。 */
function normalizeSig(sig) {
  if (typeof sig !== 'string' || sig === '') return ''
  return stackSigOf(sig.split('|'))
}

function rotateIfNeeded(path, maxBytes = MAX_BYTES, keep = KEEP) {
  let size
  try { size = statSync(path).size } catch { return }
  if (size < maxBytes) return
  try { if (existsSync(`${path}.${keep}`)) renameSync(`${path}.${keep}`, `${path}.${keep}.old`) } catch { /* ignore */ }
  for (let i = keep - 1; i >= 1; i -= 1) {
    if (existsSync(`${path}.${i}`)) {
      try { renameSync(`${path}.${i}`, `${path}.${i + 1}`) } catch { /* ignore */ }
    }
  }
  try { renameSync(path, `${path}.1`) } catch { /* ignore */ }
}

function append(line, path) {
  const fd = openSync(path, 'a')
  try {
    writeSync(fd, line.endsWith('\n') ? line : line + '\n')
  } finally {
    closeSync(fd)
  }
}

function readJsonl(path) {
  if (!existsSync(path)) return []
  const out = []
  let text = ''
  try { text = readFileSync(path, 'utf8') } catch { return [] }
  for (const line of text.split('\n')) {
    const t = line.trim()
    if (t === '') continue
    try {
      const obj = JSON.parse(t)
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) out.push(obj)
    } catch { /* 坏行跳过，不让一行的历史错误拖死整个账本 */ }
  }
  return out
}

function rollupPath(root, host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
  if (h === '') return null
  // Windows 文件名不能含 : * ? " < > | 与 ..，IPv6 字面量必须编码后再落盘
  const safe = encodeURIComponent(h).replace(/\*/g, '%2A')
  return join(root, 'targets', safe + '.json')
}

/**
 * 记录一条已确认成果。返回 { ok, duplicate }。
 * @param {object} f { engagement, host?, url, param, vuln_class, technique?, severity?, verdict_reason?, tech_stack?, evidence_ref? }
 */
export function recordFinding(f, env = process.env) {
  if (!f || !f.url || !f.vuln_class) return Promise.resolve({ ok: false, reason: 'url/vuln_class 必填' })
  const root = memoryRoot(env)
  return serialized(() => {
    ensure(root)
    const path = join(root, 'findings.jsonl')
    const host = f.host || hostOf(f.url)
    const key = [host, f.url, f.param || '', f.vuln_class]
    const exists = readJsonl(path).some((e) => [e.host, e.url, e.param || '', e.vuln_class].join('\u0000') === key.join('\u0000'))
    if (exists) return { ok: true, duplicate: true, path }
    rotateIfNeeded(path)
    const row = {
      schema_version: SCHEMA_VERSION,
      ts: now(),
      engagement: f.engagement || '',
      host,
      url: f.url,
      param: f.param || '',
      vuln_class: f.vuln_class,
      technique: f.technique || '',
      severity: f.severity || '',
      verdict_reason: f.verdict_reason || '',
      tech_stack: Array.isArray(f.tech_stack) ? f.tech_stack : [],
      evidence_ref: f.evidence_ref || '',
    }
    append(JSON.stringify(row), path)
    return { ok: true, duplicate: false, path }
  })
}

/**
 * 记录一批"测过但没确认"的负面 + 更新 host 汇总。
 * @param {object} input { engagement, techStack, tested:[{host,url,param,vuln_class}], confirmed:[{host,url,param,vuln_class}] }
 */
export function recordRun(input, env = process.env) {
  const root = memoryRoot(env)
  const engagement = input.engagement || ''
  const techStack = Array.isArray(input.techStack) ? input.techStack : []
  const sig = stackSigOf(techStack)
  const tested = Array.isArray(input.tested) ? input.tested : []
  const confirmed = Array.isArray(input.confirmed) ? input.confirmed : []
  const confirmedKeys = new Set(confirmed.map((c) => [c.host || hostOf(c.url), c.vuln_class].join('\u0000')))

  return serialized(() => {
    ensure(root)
    const negativePath = join(root, 'negatives.jsonl')
    let written = 0
    const seen = new Set()
    for (const item of tested) {
      const host = item.host || hostOf(item.url)
      const cls = item.vuln_class
      if (!host || !cls) continue
      const key = [host, cls].join('\u0000')
      if (confirmedKeys.has(key) || seen.has(key)) continue
      seen.add(key)
      rotateIfNeeded(negativePath)
      append(JSON.stringify({
        schema_version: SCHEMA_VERSION, ts: now(), host, stack_sig: sig, vuln_class: cls, engagement,
      }), negativePath)
      written += 1
    }

    const hosts = new Set([...tested, ...confirmed].map((x) => x.host || hostOf(x.url)).filter(Boolean))
    for (const host of hosts) {
      const path = rollupPath(root, host)
      if (path === null) continue
      let prev = {}
      try { prev = JSON.parse(readFileSync(path, 'utf8')) } catch { prev = {} }
      const doc = {
        schema_version: SCHEMA_VERSION,
        host,
        first_seen: prev.first_seen || now(),
        last_seen: now(),
        sessions: (Number(prev.sessions) || 0) + 1,
        tech_stack: techStack,
        tested: tested.filter((t) => (t.host || hostOf(t.url)) === host)
          .map((t) => `${t.url || ''}|${t.param || ''}|${t.vuln_class || ''}`),
        confirmed: confirmed.filter((c) => (c.host || hostOf(c.url)) === host)
          .map((c) => ({ url: c.url, param: c.param || '', vuln_class: c.vuln_class, severity: c.severity || '' })),
      }
      const tmp = path + '.tmp'
      writeFileSync(tmp, JSON.stringify(doc, null, 2))
      renameSync(tmp, path)
    }
    return { ok: true, negatives_written: written, hosts_touched: hosts.size, stack_sig: sig }
  })
}

/** dead-class 统计：同一栈 + 同类，不同(engament,host) 的负面条数，以及是否有过确认。 */
export function deadClasses(techStack, env = process.env) {
  const root = memoryRoot(env)
  const sig = stackSigOf(techStack)
  const negatives = readJsonl(join(root, 'negatives.jsonl'))
  const findings = readJsonl(join(root, 'findings.jsonl'))
  const byClass = new Map()
  for (const entry of negatives) {
    if (normalizeSig(entry.stack_sig) !== sig) continue
    const cls = entry.vuln_class
    if (!cls) continue
    const cell = byClass.get(cls) || { vuln_class: cls, negatives: 0, engagements: new Set(), hosts: new Set() }
    cell.negatives += 1
    cell.engagements.add(entry.engagement || entry.host || String(cell.negatives))
    cell.hosts.add(entry.host || '')
    byClass.set(cls, cell)
  }
  const out = []
  for (const cell of byClass.values()) {
    const distinct = Math.max(cell.engagements.size, cell.hosts.size)
    const confirmedHere = findings.some((f) => normalizeSig(stackSigOf(f.tech_stack || [])) === sig && f.vuln_class === cell.vuln_class)
    out.push({
      vuln_class: cell.vuln_class,
      distinct_negatives: distinct,
      confirmed_on_stack: confirmedHere,
      dead: distinct >= DEAD_CLASS_THRESHOLD && !confirmedHere,
    })
  }
  return out.sort((a, b) => b.distinct_negatives - a.distinct_negatives)
}

/**
 * 这条活要不要跳过？
 * @returns {{skip:boolean, reason:string, carry?:object}}
 */
export function skipDecision({ host, techStack, url, param, vulnClass }, env = process.env) {
  const root = memoryRoot(env)
  if (!host || !vulnClass) return { skip: false, reason: '' }
  const hit = readJsonl(join(root, 'findings.jsonl')).find((e) => e.host === host
    && e.url === url && (e.param || '') === (param || '') && e.vuln_class === vulnClass)
  if (hit) {
    return {
      skip: true,
      reason: 'known-confirmed',
      carry: {
        url, param, vuln_class: vulnClass, severity: hit.severity || '',
        verdict_reason: hit.verdict_reason || '', evidence_ref: hit.evidence_ref || '',
        from_memory: true, first_seen: hit.ts,
      },
    }
  }
  const sig = stackSigOf(techStack)
  const cell = deadClasses(techStack, env).find((c) => c.vuln_class === vulnClass)
  if (cell && cell.dead) {
    return { skip: true, reason: `dead-class（${cell.distinct_negatives} 个负面、该栈 0 确认）`, stack_sig: sig }
  }
  return { skip: false, reason: '', stack_sig: sig }
}

/** 单 host 汇总（接着打用）。 */
export function rollup(host, env = process.env) {
  const path = rollupPath(memoryRoot(env), host)
  if (path === null || !existsSync(path)) return null
  try { return JSON.parse(readFileSync(path, 'utf8')) } catch { return null }
}

/** 账本体检：行数、字节、备份数（不做删除，除非 action=rotate/purge-backups）。 */
export function gc(action = 'report', env = process.env) {
  const root = memoryRoot(env)
  ensure(root)
  const rows = []
  for (const name of ['findings.jsonl', 'negatives.jsonl']) {
    const live = join(root, name)
    const backups = [1, 2, 3].map((i) => `${live}.${i}`).filter((p) => existsSync(p))
    const liveBytes = existsSync(live) ? statSync(live).size : 0
    const totalBytes = liveBytes + backups.reduce((n, p) => n + statSync(p).size, 0)
    if (action === 'rotate') rotateIfNeeded(live)
    if (action === 'purge-backups') {
      for (const p of backups) {
        try { unlinkSync(p) } catch { /* 删不动就留着，下次再删 */ }
      }
    }
    rows.push({ file: name, live_bytes: liveBytes, total_bytes: totalBytes, backups: backups.length, lines: readJsonl(live).length })
  }
  return { root, rows }
}
