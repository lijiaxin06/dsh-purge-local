/**
 * 攻击度量（metrics）——Claude-BugHunter attack_metrics.py 的移植
 *
 * 目的只有一个：**别让"这个栈上什么招好使"只活在人脑里。**
 * 记的是 (stack_sig, vuln_class, technique) → 尝试数/成功数/成本，
 * rank() 按命中率给假设排序；它只给建议，不发请求、不改闸门。
 *
 * 设计上比上游更保守的一条：**库里的 key 必须是通用 token**。
 * host / URL / 路径 / 参数值 / IP 一律拒收（fail-closed）——因为这个库是跨靶标共享的，
 * 一旦混进目标标识，它就变成了"跨项目泄露客户资产清单"的载体。
 * 拒绝时返回原因，让调用方知道是自己传错了，而不是"静默没记上"。
 */

import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

export const SCHEMA = 1
export const SEP = '\u001f'

const BAD_CHARS = new Set(['/', ':', '@', '?', '#', '&', '=', '%', '<', '>', ' ', '\t', '\n', '\r', '"', "'", '\\'])
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/
const CLASS_RE = /^[a-z0-9][a-z0-9-]{0,39}$/
const TECHNIQUE_RE = /^[a-z0-9][a-z0-9 _-]{0,59}$/
const STACK_TOKEN_RE = /^[a-z0-9][a-z0-9.+_-]{0,39}$/

export function metricsRoot(env = process.env) {
  const explicit = env.REDTEAM_METRICS_DIR
  if (explicit && String(explicit).trim() !== '') return String(explicit)
  const home = env.DSH_HOME && String(env.DSH_HOME).trim() !== '' ? env.DSH_HOME : join(homedir(), '.dsh')
  return join(home, 'redteam', 'metrics')
}

function pathOf(env) {
  const root = metricsRoot(env)
  mkdirSync(root, { recursive: true })
  return join(root, 'metrics.json')
}

const now = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')

/** 通用 token 判定（fail-closed：拿不准就拒）。 */
export function isGeneric(token, kind) {
  const tok = String(token ?? '')
  if (tok === '' || tok.length > 60) return false
  for (const ch of tok) if (BAD_CHARS.has(ch)) return false
  if (IPV4.test(tok)) return false
  if (kind === 'class') return CLASS_RE.test(tok)
  if (kind === 'technique') return TECHNIQUE_RE.test(tok)
  if (kind === 'stack') {
    // 管道拼接的技术名：每个都不能像主机（多标签域名有 ≥2 个点 → 拒；asp.net / node.js 一个点 → 放行）
    for (const part of tok.split('|')) {
      if (!STACK_TOKEN_RE.test(part) || (part.match(/\./g) || []).length >= 2 || IPV4.test(part)) return false
    }
    return true
  }
  return false
}

const TECH_NAME_END = /[/:(]|\s+v?\d/

export function techToken(raw) {
  const name = TECH_NAME_END.split(String(raw || ''), 1)[0].trim().toLowerCase().replace(/\s+/g, '-')
  return isGeneric(name, 'stack') ? name : ''
}

/** 技术栈 → 通用栈签名（"django|nginx"），非通用 token 直接丢弃。 */
export function stackSig(techList) {
  return [...new Set((Array.isArray(techList) ? techList : []).map(techToken).filter(Boolean))].sort().join('|')
}

function load(path) {
  if (!existsSync(path)) return {}
  try {
    const data = JSON.parse(readFileSync(path, 'utf8'))
    return data && typeof data === 'object' && !Array.isArray(data) ? data : {}
  } catch {
    return {}
  }
}

function save(path, data) {
  const tmp = path + '.tmp'
  writeFileSync(tmp, JSON.stringify({ schema: SCHEMA, ...data }, null, 1))
  renameSync(tmp, path)
}

/**
 * 累计一格计数。返回 {ok, reason?}。
 * @param {object} cell { stack, cls, technique?, attempts?, successes?, cost? }
 */
export function record(cell, env = process.env) {
  const stack = String(cell.stack ?? '')
  const cls = String(cell.cls ?? '')
  const technique = cell.technique === undefined || cell.technique === '' ? 'none' : String(cell.technique)
  if (!isGeneric(stack, 'stack') || !isGeneric(cls, 'class') || !isGeneric(technique, 'technique')) {
    return {
      ok: false,
      reason: '拒绝非通用 key（stack/cls/technique 里出现了主机、路径或 payload 片段）——本次什么都没写',
      rejected: { stack, cls, technique },
    }
  }
  const path = pathOf(env)
  const data = load(path)
  const key = [stack, cls, technique].join(SEP)
  const prev = data[key] && typeof data[key] === 'object' ? data[key] : {}
  const next = {
    attempts: (Number(prev.attempts) || 0) + (Number(cell.attempts) || 0),
    successes: (Number(prev.successes) || 0) + (Number(cell.successes) || 0),
    cost_total: Math.round(((Number(prev.cost_total) || 0) + (Number(cell.cost) || 0)) * 1e6) / 1e6,
    exec_count: (Number(prev.exec_count) || 0) + 1,
    updated: now(),
  }
  data[key] = next
  save(path, data)
  return { ok: true, key: key.split(SEP), cell: next, bytes: existsSync(path) ? statSync(path).size : 0 }
}

/** 按命中率排序（只读，不发请求）。 */
export function rank(stack, minAttempts = 1, env = process.env) {
  const data = load(pathOf(env))
  const rows = []
  for (const [key, cell] of Object.entries(data)) {
    if (key === 'schema' || !cell || typeof cell !== 'object') continue
    const parts = key.split(SEP)
    if (parts.length !== 3 || parts[0] !== stack) continue
    const attempts = Number(cell.attempts) || 0
    if (attempts < minAttempts) continue
    rows.push({
      vuln_class: parts[1],
      technique: parts[2],
      attempts,
      successes: Number(cell.successes) || 0,
      hit_rate: attempts > 0 ? Math.round(((Number(cell.successes) || 0) / attempts) * 1e4) / 1e4 : 0,
      cost_total: Number(cell.cost_total) || 0,
      updated: cell.updated || '',
    })
  }
  rows.sort((a, b) => b.hit_rate - a.hit_rate || b.attempts - a.attempts || a.vuln_class.localeCompare(b.vuln_class))
  return rows
}

/** 全库概览（面板/自检用），不回传任何 key 之外的东西。 */
export function summary(env = process.env) {
  const data = load(pathOf(env))
  const rows = Object.entries(data).filter(([k, v]) => k !== 'schema' && v && typeof v === 'object')
  const stacks = new Set(rows.map(([k]) => k.split(SEP)[0]))
  return {
    root: metricsRoot(env),
    cells: rows.length,
    stacks: stacks.size,
    attempts: rows.reduce((n, [, v]) => n + (Number(v.attempts) || 0), 0),
    successes: rows.reduce((n, [, v]) => n + (Number(v.successes) || 0), 0),
  }
}
