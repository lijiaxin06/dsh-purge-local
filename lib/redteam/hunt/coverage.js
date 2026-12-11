/**
 * 覆盖闸门（coverage gate）——Claude-BugHunter closure.py 的语义移植
 *
 * 一句话：**报告只列"找到了什么"，就等于宣称"其余都测过且干净"。**
 * 这是渗透交付物里最危险的默认值。上游把这件事做成一个硬闸门：
 *
 *   CLOSE CLEAN  仅当每个发现过的 (host, 漏洞类) 都拿到结论
 *   否则         MARKED，且缺口作为 caveat 随报告一起出
 *
 * blocked 永远**不算**覆盖（这是本文件唯一真正重要的判定）。够不着 ≠ 没问题。
 * 本仓的判定基于入口表里 13 个维度的状态，而不是上游的 state dict：
 *   negative → clean · positive → finding · blocked → blocked
 *   untested / testing → never_tested
 *
 * 额外加一条本仓特有的自洽检查：维度标了 positive、但 vuln 表里没有对应记录，
 * 说明"结论没落账"，这种条目按 evidence_gap 单列——它不是覆盖缺口，是账目缺口。
 */

import { CLASS_LABEL_ZH, CLASS_TO_DIM, DIM_TO_CLASS } from './catalog.js'
import { hostOf } from './router.js'

/** 本仓维度顺序固定：报告里的行序不能随对象键序漂移。 */
const DIMS = ['sqli', 'xss', 'ssrf', 'cmdi', 'ssti', 'xxe', 'lfi', 'upload', 'idor', 'auth_bypass', 'deserialization', 'race', 'open_redirect']

const COVERED_STATUS = new Set(['positive', 'negative'])

function statusOf(dims, dim) {
  const d = dims && typeof dims === 'object' ? dims : {}
  return d[dim] || 'untested'
}

/**
 * 计算缺口。
 * @param {object} input
 * @param {Array} input.entries  [{id,url,dims,asset_id,params}]
 * @param {Array} input.vulns    [{id,title,status,target,asset_id}]
 * @param {Array} [input.dims]   只检查这些维度（默认全部 13 个）
 */
export function coverageGaps(input) {
  const entries = Array.isArray(input.entries) ? input.entries : []
  const vulns = Array.isArray(input.vulns) ? input.vulns : []
  const dims = Array.isArray(input.dims) && input.dims.length > 0 ? input.dims : DIMS

  const vulnIndex = new Set()
  for (const v of vulns) {
    const target = String(v.target || '')
    vulnIndex.add(`${v.asset_id ?? ''}|${target}`)
    vulnIndex.add(`${v.asset_id ?? ''}|${hostOf(target)}`)
  }

  const gaps = []
  const evidenceGaps = []
  const covered = []

  for (const entry of entries) {
    const host = hostOf(entry.url)
    for (const dim of dims) {
      const status = statusOf(entry.dims, dim)
      const cls = DIM_TO_CLASS[dim] || dim
      const base = {
        entry_id: entry.id ?? null,
        asset_id: entry.asset_id ?? null,
        host,
        url: entry.url,
        method: entry.method || 'GET',
        dim,
        vuln_class: cls,
        class_zh: CLASS_LABEL_ZH[cls] || cls,
      }
      if (status === 'negative' || status === 'positive') {
        covered.push({ ...base, status })
        if (status === 'positive') {
          const has = vulnIndex.has(`${entry.asset_id ?? ''}|${entry.url}`)
            || vulnIndex.has(`${entry.asset_id ?? ''}|${host}`)
          if (!has) evidenceGaps.push({ ...base, why: '维度标了 positive，但 vuln 表里没有对应记录：结论没落账' })
        }
        continue
      }
      gaps.push({
        ...base,
        status,
        state: status === 'blocked' ? 'blocked' : 'never_tested',
        note: status === 'testing' ? '标了 testing 但没结论（会话中断？）' : '',
        skill_dim: CLASS_TO_DIM[cls] || null,
      })
    }
  }

  return { gaps, covered, evidenceGaps }
}

/**
 * 闸门判定。
 * @returns {{clean:boolean, marked:boolean, reason:string, counts:object}}
 */
export function evaluate(input) {
  const { gaps, covered, evidenceGaps } = coverageGaps(input)
  const blocked = gaps.filter((g) => g.state === 'blocked')
  const never = gaps.filter((g) => g.state === 'never_tested')
  const counts = {
    checked: covered.length + gaps.length,
    covered: covered.length,
    gaps: gaps.length,
    blocked: blocked.length,
    never_tested: never.length,
    evidence_gaps: evidenceGaps.length,
  }
  if (gaps.length === 0 && evidenceGaps.length === 0) {
    return {
      clean: true,
      marked: false,
      counts,
      reason: '每个发现过的入口维度都拿到了结论',
    }
  }
  const bits = []
  if (blocked.length > 0) bits.push(`${blocked.length} 条够不着(blocked)`)
  if (never.length > 0) bits.push(`${never.length} 条从未测`)
  if (evidenceGaps.length > 0) bits.push(`${evidenceGaps.length} 条结论没落账`)
  return {
    clean: false,
    marked: true,
    counts,
    reason: `${gaps.length + evidenceGaps.length} 处未收口：` + bits.join('，'),
  }
}

function describe(gap) {
  const param = gap.param ? `（参数 \`${gap.param}\`）` : ''
  return `- \`${gap.host}\` · ${gap.class_zh}（\`${gap.dim}\`）· \`${gap.url}\`${param}`
}

/**
 * 生成「未测清单」章节——从账上生成，不是手写散文。
 * 报告里带上它，"没找到"才不会被读成"没有"。
 */
export function renderCaveats(input, decision) {
  const d = decision || evaluate(input)
  if (d.clean) {
    return '## 覆盖情况\n\n每个发现过的入口维度都拿到了结论，无覆盖 caveat。\n'
  }
  const { gaps, evidenceGaps } = coverageGaps(input)
  const blocked = gaps.filter((g) => g.state === 'blocked')
  const never = gaps.filter((g) => g.state === 'never_tested')

  const out = [
    '## 未测清单 —— 不要读成"已通过"',
    '',
    '**本次未达到全覆盖。** 下列攻击面被发现过，但没有拿到结论。',
    '',
  ]
  if (blocked.length > 0) {
    out.push('**够不着（blocked）—— 看得见但没能评估：**', '')
    for (const g of blocked) out.push(describe(g) + (g.note ? ` —— ${g.note}` : ''))
    out.push('')
  }
  if (never.length > 0) {
    out.push('**从未测（never tested）—— 发现了但没打：**', '')
    for (const g of never) out.push(describe(g))
    out.push('')
  }
  if (evidenceGaps.length > 0) {
    out.push('**结论没落账（evidence gap）—— 维度标了 positive 但库里没有漏洞记录：**', '')
    for (const g of evidenceGaps) out.push(describe(g))
    out.push('')
  }
  out.push('以上缺口之外的空白，不构成"不存在漏洞"的证据。')
  out.push('')
  return out.join('\n')
}

export { DIMS }
