/**
 * hunt 融合层测试（node --test）。
 *
 * 只测"错了会静默出错"的部分：
 *   · 探针的 shell 转义（错了就是 RCE 自己）
 *   · 路由不推已测维度、blocked 不混进 work
 *   · 覆盖闸门：blocked 永远不算覆盖
 *   · 度量 key 的白名单（错了就是跨靶标泄露客户资产）
 *   · 记忆库的去重 / dead-class / known-confirmed
 *   · 85 条移植技能能过 dsh 加载器的 frontmatter 要求
 */

import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  CLASS_SKILL,
  TECH_SKILL,
  auditMapping,
  guessClass,
  installedSkillNames,
  probeFor,
  shellSafeUrl,
  skillsFor,
  techSkills,
} from '../lib/redteam/hunt/catalog.js'
import { inferClasses, routeEngagement } from '../lib/redteam/hunt/router.js'
import { DIMS, coverageGaps, evaluate, renderCaveats } from '../lib/redteam/hunt/coverage.js'
import * as memory from '../lib/redteam/hunt/memory.js'
import * as metrics from '../lib/redteam/hunt/metrics.js'
import { diff, hasSignal, snapshot } from '../lib/redteam/hunt/surface-diff.js'

const SKILLS_DIR = join(fileURLToPath(new URL('..', import.meta.url)), 'skills', 'redteam')

/** 全部映射目标的假"已安装"集合（不依赖本机真的同步过技能）。 */
function allMapped() {
  const names = new Set(['hunt-misc', 'hunt-dispatch'])
  for (const list of Object.values(CLASS_SKILL)) for (const s of list) names.add(s)
  for (const list of Object.values(TECH_SKILL)) for (const s of list) names.add(s)
  return names
}

test('探针：URL 里的 shell 元字符必须被编码', () => {
  assert.equal(shellSafeUrl('http://a/x"$(id)`'), 'http://a/x%22%24(id)%60')
  const cmd = probeFor('sqli', 'http://a/item?id=FUZZ"$(touch /tmp/pwn)')
  assert.ok(!cmd.includes('"$(touch'), '不能把原始 $( 留在双引号里')
  assert.ok(cmd.includes('FUZZ') === false, 'FUZZ 必须被替换')
  assert.ok(cmd.includes('%24'), '应做百分号编码')
  assert.equal(probeFor('xss', 'http://a/?q=FUZZ').includes('{ur}'), false, '占位符必须展开')
})

test('路由映射：指向的技能必须存在，装了但路由不到的要报错', () => {
  const ok = auditMapping(allMapped())
  assert.equal(ok.ok, true, ok.errors.join(';'))
  const broken = auditMapping(new Set(['hunt-sqli']))
  assert.equal(broken.ok, false)
  assert.ok(broken.errors.some((e) => e.includes('映射里有、但没装')))
  const failClosed = auditMapping(null)
  assert.equal(failClosed.ok, false)
  assert.ok(failClosed.errors[0].includes('不可读'))
})

test('路由映射：fail-closed —— 技能不可确认时一个都不推荐', () => {
  assert.deepEqual(skillsFor('sqli', null), [])
  assert.deepEqual(skillsFor('sqli', new Set(['hunt-sqli'])), ['hunt-sqli'])
  assert.deepEqual(skillsFor('sqli', new Set(['hunt-xss'])), [])
  assert.deepEqual(techSkills(['WordPress:6.3.1'], new Set(['hunt-sqli', 'hunt-idor'])), ['hunt-sqli', 'hunt-idor'])
  assert.deepEqual(techSkills(['Next.js 13'], new Set(['hunt-nextjs'])), ['hunt-nextjs'])
})

test('分类：参数/路径/方法都能推类，且不把搜索页推成 RCE', () => {
  const idor = inferClasses({ url: 'http://a/api/order?id=1', params: ['id'], method: 'GET' })
  assert.equal(idor[0].cls, 'idor')
  const gql = inferClasses({ url: 'http://a/graphql', params: [], method: 'POST', content_type: 'application/json' })
  assert.ok(gql.some((c) => c.cls === 'graphql'))
  const sqli = inferClasses({ url: 'http://a/search?q=1', params: ['q'], method: 'GET' })
  assert.equal(sqli[0].cls, 'sqli')
  assert.ok(!sqli.some((c) => c.cls === 'rce'))
  const upload = inferClasses({ url: 'http://a/upload.php', params: [], method: 'POST' })
  assert.ok(upload.some((c) => c.cls === 'file-upload'))
  /* 标题反推（vuln 表没有 class 字段，跨靶标记账靠它） */
  assert.equal(guessClass('某系统 SQL 注入（boolean blind）'), 'sqli')
  assert.equal(guessClass('存储型 XSS in profile'), 'xss')
  assert.equal(guessClass('完全无关的标题'), 'other')
})

test('路由编排：已测维度跳过、blocked 单列、探针带 URL', () => {
  const entries = [
    { id: 1, asset_id: 10, url: 'http://a.test/item?id=1', method: 'GET', params: ['id'], dims: { idor: 'negative', sqli: 'untested' } },
    { id: 2, asset_id: 10, url: 'http://a.test/api/user/2', method: 'GET', params: [], dims: {} },
  ]
  const assets = [{ id: 10, ip: '1.1.1.1', primary_name: 'a.test', fingerprints: [{ product: 'nginx', vendor: '', category: 'server' }] }]
  const r = routeEngagement({ entries, assets, installed: new Set(['hunt-idor', 'hunt-sqli', 'hunt-misc']), limit: 50 })
  assert.equal(r.counts.entries, 2)
  assert.ok(r.work.every((w) => w.skill !== null))
  assert.ok(!r.work.some((w) => w.vuln_class === 'idor' && w.url.includes('/item')), 'negative 的 idor 不该再推')
  assert.ok(r.work.every((w) => typeof w.probe === 'string' && w.probe.startsWith('curl')))
  assert.equal(r.skipped_closed ?? r.counts.skipped_closed, 1)

  const blockedRun = routeEngagement({
    entries: [{ id: 3, asset_id: 10, url: 'http://a.test/x?id=1', method: 'GET', params: ['id'], dims: { idor: 'blocked' } }],
    assets,
    installed: new Set(['hunt-idor', 'hunt-misc']),
  })
  assert.equal(blockedRun.work.length, 0)
  assert.equal(blockedRun.blocked.length, 1)
  assert.equal(blockedRun.blocked[0].state, 'blocked')
})

test('覆盖闸门：blocked 不算覆盖，positive 没落账要单列', () => {
  const entries = [
    { id: 1, asset_id: 1, url: 'http://a.test/x?id=1', dims: { idor: 'negative', sqli: 'blocked' } },
    { id: 2, asset_id: 1, url: 'http://a.test/y', dims: { xss: 'positive' } },
  ]
  const vulns = []
  const d = evaluate({ entries, vulns })
  assert.equal(d.clean, false)
  assert.equal(d.marked, true)
  assert.equal(d.counts.blocked, 1)
  assert.equal(d.counts.evidence_gaps, 1)
  const md = renderCaveats({ entries, vulns })
  assert.ok(md.includes('不要读成"已通过"'))
  assert.ok(md.includes('够不着'))
  assert.ok(md.includes('结论没落账'))

  /* 真·全覆盖：13 个维度全部有结论（硬闸门就是这个意思，缺一个就不 clean） */
  const allNegative = Object.fromEntries(DIMS.map((d) => [d, 'negative']))
  const clean = evaluate({ entries: [{ id: 1, asset_id: 1, url: 'http://a.test/x', dims: allNegative }], vulns: [] })
  assert.equal(clean.clean, true)
  const oneUntested = { ...allNegative, idor: 'untested' }
  assert.equal(evaluate({ entries: [{ id: 1, asset_id: 1, url: 'http://a.test/x', dims: oneUntested }], vulns: [] }).clean, false)
  const gaps = coverageGaps({ entries: [{ id: 1, asset_id: 1, url: 'http://a.test/x', dims: {} }], vulns: [], dims: ['idor'] })
  assert.equal(gaps.gaps.length, 1)
})

test('度量：主机/路径/IP 一律拒收，命中率排序正确', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hunt-metrics-'))
  const env = { ...process.env, REDTEAM_METRICS_DIR: dir }
  try {
    assert.equal(metrics.record({ stack: 'victim.example.com', cls: 'idor', attempts: 1 }, env).ok, false)
    assert.equal(metrics.record({ stack: 'django', cls: 'GET /x', attempts: 1 }, env).ok, false)
    assert.equal(metrics.record({ stack: '10.0.0.1', cls: 'idor', attempts: 1 }, env).ok, false)
    assert.equal(metrics.record({ stack: 'django|nginx', cls: 'idor', attempts: 4, successes: 2 }, env).ok, true)
    assert.equal(metrics.record({ stack: 'django|nginx', cls: 'idor', attempts: 4, successes: 2 }, env).ok, true)
    const rows = metrics.rank('django|nginx', 1, env)
    assert.equal(rows[0].hit_rate, 0.5)
    assert.equal(rows[0].attempts, 8)
    const blob = readFileSync(join(dir, 'metrics.json'), 'utf8')
    assert.ok(!blob.includes('victim') && !blob.includes('http'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('记忆：成果去重 / 负面 / dead-class / known-confirmed', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'hunt-memory-'))
  const env = { ...process.env, REDTEAM_MEMORY_DIR: dir }
  try {
    const f = { engagement: 'e1', host: 'a.test', url: 'http://a.test/x', param: 'id', vuln_class: 'idor', severity: 'high', tech_stack: ['Next.js:13.4.12'] }
    assert.equal((await memory.recordFinding(f, env)).duplicate, false)
    assert.equal((await memory.recordFinding(f, env)).duplicate, true, '(host,url,param,类) 必须去重')

    const skip = memory.skipDecision({ host: 'a.test', techStack: ['Next.js:13.4.12'], url: 'http://a.test/x', param: 'id', vulnClass: 'idor' }, env)
    assert.equal(skip.skip, true)
    assert.equal(skip.reason, 'known-confirmed')
    assert.equal(skip.carry.from_memory, true)

    assert.equal(memory.skipDecision({ host: 'a.test', techStack: ['Next.js:13.4.12'], url: 'http://a.test/x', param: 'id', vulnClass: 'rce' }, env).skip, false)

    for (let i = 0; i < memory.DEAD_CLASS_THRESHOLD; i += 1) {
      await memory.recordRun({
        engagement: `e-${i}`,
        techStack: ['Django:4.2'],
        tested: [{ host: `b${i}.test`, url: `http://b${i}.test/z`, param: 'q', vuln_class: 'csrf' }],
        confirmed: [],
      }, env)
    }
    const dead = memory.deadClasses(['Django:4.2'], env).find((c) => c.vuln_class === 'csrf')
    assert.equal(dead.dead, true)
    assert.equal(memory.skipDecision({ host: 'b9.test', techStack: ['Django:4.2'], url: 'http://b9.test/z', param: 'q', vulnClass: 'csrf' }, env).reason.startsWith('dead-class'), true)

    const roll = memory.rollup('a.test', env)
    assert.ok(roll === null || typeof roll === 'object')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('面差异：新资产/换栈/新入口都要标出来', () => {
  const oldSnap = { generated_at: 't0', assets: [{ key: 'a.test', ip: '1.1.1.1', name: 'a.test', status: 'tested', tech: ['nginx'], ports: ['80/tcp'] }], entries: [{ key: 'http://a.test/', url: 'http://a.test/', method: 'GET' }] }
  const newSnap = { generated_at: 't1', assets: [
    { key: 'a.test', ip: '1.1.1.1', name: 'a.test', status: 'testing', tech: ['nginx', 'Next.js'], ports: ['80/tcp', '3000/tcp'] },
    { key: 'b.test', ip: '2.2.2.2', name: 'b.test', status: 'untested', tech: [], ports: ['443/tcp'] },
  ], entries: [
    { key: 'http://a.test/', url: 'http://a.test/', method: 'GET' },
    { key: 'http://a.test/api/v1/users', url: 'http://a.test/api/v1/users', method: 'GET' },
  ] }
  const d = diff(oldSnap, newSnap)
  assert.deepEqual(d.counts, { new_hosts: 1, removed_hosts: 0, tech_changes: 1, status_changes: 1, port_changes: 1, new_entries: 1, removed_entries: 0 })
  assert.equal(d.tech_changes[0].added[0], 'Next.js')
  assert.equal(hasSignal(d), true)
  assert.equal(diff(null, newSnap).first_run, true)
  assert.equal(hasSignal({ ...d, first_run: true }), false)

  const fakeDb = {
    prepare: (sql) => ({
      all: () => {
        if (sql.includes('FROM asset')) return [{ id: 1, ip: '1.1.1.1', primary_name: 'a.test', test_status: 'testing', state: 'up' }]
        if (sql.includes('FROM port')) return [{ asset_id: 1, port: 80, proto: 'tcp', state: 'open' }, { asset_id: 1, port: 81, proto: 'tcp', state: 'closed' }]
        if (sql.includes('FROM fingerprint')) return [{ asset_id: 1, category: 'server', vendor: '', product: 'nginx', version: '1.25' }]
        if (sql.includes('FROM entry')) return [{ asset_id: 1, url: 'HTTP://A.test/x?id=1', method: 'GET', params: '[]', dims: '{"idor":"untested"}' }]
        return []
      },
    }),
  }
  const snap = snapshot(fakeDb, { engagement: 'e' })
  assert.equal(snap.assets[0].ports.length, 1, '只收 open 端口')
  assert.equal(snap.entries[0].key, 'http://a.test/x?id=1', 'scheme/host 归一化，path/query 保留')
  assert.equal(snap.entries[0].dims.idor, 'untested')
})

test('移植技能：全部 SKILL 文件都能过 dsh 加载器的 frontmatter 要求', () => {
  const files = readdirSync(SKILLS_DIR).filter((f) => f.endsWith('.md'))
  /* 86 = Claude-BugHunter 移植（含 bb-hunt-router）；23 = 上游 dsh-purge 自带红队技能。
     两批都要能加载，但只有 CBH 那批带"适配层"抬头。 */
  assert.ok(files.length >= 109, `技能数量异常：${files.length}`)
  const manifest = JSON.parse(readFileSync(join(SKILLS_DIR, '.cbh-manifest.json'), 'utf8'))
  const cbh = new Set((manifest.generated || []).map((g) => g.name))
  assert.ok(cbh.size >= 80, `CBH manifest 条目异常：${cbh.size}`)
  const nameRe = /^[a-z0-9]+(?:-[a-z0-9]+)*$/
  for (const file of files) {
    const text = readFileSync(join(SKILLS_DIR, file), 'utf8')
    const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(text)
    assert.ok(m, `${file}: 缺 frontmatter`)
    const name = /^name:\s*(.+)$/m.exec(m[1])
    const desc = /^description:\s*(.+)$/m.exec(m[1])
    assert.ok(name, `${file}: 缺 name`)
    assert.ok(desc, `${file}: 缺 description`)
    const n = name[1].trim().replace(/^["']|["']$/g, '')
    assert.ok(nameRe.test(n), `${file}: 非法 kebab-case 名 ${n}`)
    assert.equal(file, n + '.md', `${file}: 文件名必须与 name 一致（宿主按文件名建索引）`)
    assert.ok(desc[1].length > 10 && desc[1].length < 500, `${file}: description 长度 ${desc[1].length} 越界`)
    /* CBH 移植那批要有适配层；总控技能是自写，上游原生技能不需要 */
    if (cbh.has(n)) assert.ok(text.includes('dsh-purge 适配层'), `${file}: 缺适配层`)
  }
})

test('本机技能目录可读时，映射自检不应有"装了但路由不到"', () => {
  const installed = installedSkillNames()
  if (installed === null) return
  const audit = auditMapping(installed)
  const unreachable = audit.errors.filter((e) => e.includes('装了但没有任何路由能到达'))
  assert.deepEqual(unreachable, [])
})
