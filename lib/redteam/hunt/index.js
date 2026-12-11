/**
 * hunt 融合层出口。
 *
 * 分五块，各自单一职责：
 *   catalog       知识目录（类→技能→探针）+ 安装态自检
 *   router        面 → 类 → 技能 → 首探针的排序
 *   coverage      覆盖硬闸门 + 「未测清单」生成
 *   memory        跨靶标成果/负面/dead-class
 *   metrics       通用 token 的攻击度量（命中率排序）
 *   surface-diff  面快照与回归差异
 */

export {
  CLASS_PROBE,
  CLASS_SKILL,
  CLASS_LABEL_ZH,
  CLASS_TO_DIM,
  DIM_TO_CLASS,
  TECH_SKILL,
  auditMapping,
  guessClass,
  installedSkillNames,
  probeFor,
  shellSafeUrl,
  skillRoots,
  skillsFor,
  techName,
  techSkills,
} from './catalog.js'

export { hostOf, inferClasses, routeEngagement, splitTarget } from './router.js'

export { DIMS, coverageGaps, evaluate, renderCaveats } from './coverage.js'

export {
  DEAD_CLASS_THRESHOLD,
  deadClasses,
  gc as memoryGc,
  memoryRoot,
  recordFinding,
  recordRun,
  rollup,
  skipDecision,
  stackSigOf,
} from './memory.js'

export { isGeneric, metricsRoot, rank, record, stackSig, summary, techToken } from './metrics.js'

export { assetKey, diff, entryKey, hasSignal, snapshot } from './surface-diff.js'
