/**
 * 版本比较与区间判定
 *
 * 三个必须解决的问题：
 *   1. PHP 的 `7.4.34-dev` / `8.2.35RC1` 这类后缀 —— 语义上低于正式版
 *   2. 区间可能有跳跃（如「5.4–8.2.34，8.3.0–8.3.35，8.4.0–8.4.26」）
 *   3. **解析不出来时必须返回 `unknown`，绝不能当成 `out`** —— 这是防漏的关键
 */

const PRE_RELEASE = /(dev|rc|alpha|beta|snapshot|preview|nightly)/i

/** 拆成可比较的数字数组；预发布后缀记为 -1 使其低于同号正式版 */
export function parts(v) {
  const raw = String(v == null ? '' : v).trim()
  if (!raw) return null
  const isPre = PRE_RELEASE.test(raw)
  const nums = raw
    .replace(PRE_RELEASE, '')
    .split(/[.\-_+ ]/)
    .map(x => x.replace(/[^\d]/g, ''))
    .filter(x => x !== '')
    .map(Number)
  if (!nums.length) return null
  if (isPre) nums.push(-1)          // 7.4.34-dev < 7.4.34
  return nums
}

/** a<b → -1；a=b → 0；a>b → 1；无法比较 → null */
export function cmpVersion(a, b) {
  const A = parts(a), B = parts(b)
  if (!A || !B) return null
  const n = Math.max(A.length, B.length)
  for (let i = 0; i < n; i++) {
    const x = A[i] === undefined ? 0 : A[i]
    const y = B[i] === undefined ? 0 : B[i]
    if (x !== y) return x < y ? -1 : 1
  }
  return 0
}

/**
 * 解析区间表达式 → 结构化区间数组。
 * 支持：
 *   ">=5.4,<8.2.35"        → [{min:5.4,max:8.2.35}]
 *   "5.4.0 - 8.2.34"       → [{min:5.4.0,max:8.2.34}]
 *   "<8.2.35"              → [{max:8.2.35}]
 *   "<=7.3"                → [{max:7.3,max_incl:true}]
 *   "5.4.0-8.2.34,8.3.0-8.3.35" → 两段
 *   空/无法解析            → []
 */
export function parseRangeExpr(expr) {
  const s = String(expr || '').trim()
  if (!s) return []

  const out = []
  // 先按逗号/分号切；但 ">=5.4,<8.2.35" 是一个区间的两个端点，需要合并
  const chunks = s.split(/[;；]/).map(x => x.trim()).filter(Boolean)

  for (const chunk of chunks) {
    // 形如 "5.4.0 - 8.2.34" 或 "5.4.0~8.2.34"
    const dash = chunk.match(/^v?([\w.\-]+)\s*[-~至到]\s*v?([\w.\-]+)$/)
    if (dash && !/^(>=|<=|>|<|=)/.test(chunk)) {
      out.push({ min: dash[1], max: dash[2] })
      continue
    }

    // 形如 ">=5.4,<8.2.35"（整体作为一个区间）
    const partsOfChunk = chunk.split(',').map(x => x.trim()).filter(Boolean)
    let cur = {}
    let any = false
    for (const p of partsOfChunk) {
      let m
      if ((m = p.match(/^>=\s*v?([\w.\-]+)/))) { cur.min = m[1]; cur.min_incl = true; any = true }
      else if ((m = p.match(/^>\s*v?([\w.\-]+)/))) { cur.min = m[1]; cur.min_incl = false; any = true }
      else if ((m = p.match(/^<=\s*v?([\w.\-]+)/))) { cur.max = m[1]; cur.max_incl = true; any = true }
      else if ((m = p.match(/^<\s*v?([\w.\-]+)/))) { cur.max = m[1]; cur.max_incl = false; any = true }
      else if ((m = p.match(/^=\s*v?([\w.\-]+)/))) { cur.min = m[1]; cur.max = m[1]; cur.min_incl = true; cur.max_incl = true; any = true }
      else {
        // 单独的版本号，当作"最低版本"（NVD 常见写法 "before 8.2.35" 已被上游转成 <）
        const single = p.match(/^v?([\w.\-]+)$/)
        if (single) { cur.min = cur.min || single[1]; any = true }
      }
    }
    if (any) out.push(cur)
  }

  return out.filter(r => r.min || r.max)
}

/**
 * 判定版本是否落在任一区间内。
 * @returns {'in'|'out'|'unknown'}  —— unknown 绝不能当 out，必须进人工确认队列
 */
export function inRange(version, ranges) {
  const list = Array.isArray(ranges) ? ranges : parseRangeExpr(ranges)
  if (!list.length) return 'unknown'
  const v = parts(version)
  if (!v) return 'unknown'

  let comparable = false
  for (const r of list) {
    let okLo = true, okHi = true
    if (r.min) {
      const c = cmpVersion(version, r.min)
      if (c === null) continue
      comparable = true
      okLo = r.min_incl === false ? c > 0 : c >= 0
    }
    if (r.max) {
      const c = cmpVersion(version, r.max)
      if (c === null) continue
      comparable = true
      okHi = r.max_incl === true ? c <= 0 : c < 0
    }
    if (okLo && okHi) return 'in'
  }
  return comparable ? 'out' : 'unknown'
}

/** 版本精确度评估：用于判断「能不能拿来做区间匹配」 */
export function versionQuality(v) {
  const s = String(v || '').trim()
  if (!s) return { level: 0, label: 'missing' }
  if (/^[\d.]+$/.test(s) && s.split('.').length >= 3) return { level: 3, label: 'precise' }
  if (/^[\d.]+$/.test(s) && s.split('.').length === 2) return { level: 2, label: 'major-minor' }
  if (/^\d+$/.test(s)) return { level: 1, label: 'major-only' }
  if (/^[\d.]+\s*[-_a-z]/i.test(s)) return { level: 2, label: 'with-suffix' }
  return { level: 1, label: 'loose' }
}
