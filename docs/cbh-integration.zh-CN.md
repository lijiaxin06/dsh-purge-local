# Claude-BugHunter × dsh-purge 融合说明（取长补短）

> 上游：[elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
> 作者 Sachin Sharma · 内容 **CC BY 4.0**、代码 MIT · 本仓只做**形态适配 + 状态接线**，不改变其方法论。
> 适用范围：自有资产 / 书面授权演练 / 靶场。上游与本仓都不针对未授权目标。

---

## 1. 为什么要融

两边解决的是不同的问题，重叠很少：

| 维度 | Claude-BugHunter | dsh-purge 红队模式 | 结论 |
|---|---|---|---|
| 知识层 | **85 条 `hunt-*` / 方法论技能**，按漏洞类组织，含公开报告提炼的 payload、绕过表、链式模板 | 原来**一条都没有**（`skills/redteam` 目录为空，只有 `$DSH_HOME/skills` 的通用技能） | **补**：整库移植（86 条） |
| 排序 | `skill_map.py`：面 → 类 → 技能 → 第一条 curl | 有资产/入口/指纹，但**没有"下一步打哪个类"的推荐** | **补**：`redteam_hunt_route` |
| 状态 | 无库，靠 `state.json` | **每靶标 sqlite**：资产/端口/指纹/入口/13 维度/漏洞/证据/评分/隧道/凭据 | **保留本仓**，不引入第二套状态 |
| 覆盖 | `closure.py`：blocked ≠ 覆盖，未测清单进报告 | 有 `entry_coverage` 百分比 + 报告闸门，但**没有"未测 ≠ 通过"的清单** | **补语义**：`redteam_coverage_gate` |
| 记忆 | `memory.py`：跨靶标成果/负面/dead-class | 库**按靶标隔离**（防串数据），跨靶标经验为零 | **补**：`redteam_memory_*` |
| 度量 | `attack_metrics.py`：通用 token + 命中率排序 | 有评分封顶（成果分），**没有"这栈上哪招好使"** | **补**：`redteam_metrics` |
| 回归 | `diff.py`：两次侦察 manifest 比差异 | 有资产时间线，**没有"只打变化面"** | **补**：`redteam_surface_diff` |
| 范围 | `scope.py`：fail-closed 匹配器 | 有 `net-scope.js`（授权/区域门）+ 靶标 scope CIDR | **不搬**：重复且本仓更贴合国内场景 |
| 证据 | `verifier.py`：证据+脱敏 | `evidence-ledger.mjs`：claimed/observed/derived/inferred 分级 + 升级链 | **不搬**：本仓更严 |
| 调度 | 16 个 slash 命令 + `cbh` CLI + Burp MCP | 宿主 `skill` 工具 + `/skill` + 原生 subagent + MCP 客户端 | **不搬**：形态不同，硬搬会多一套并行入口 |

一句话：**上游给"知识与排序"，本仓给"状态与账"。** 融合只做这两者的接口，不合并存储、不复制命令体系。

---

## 2. 落地清单（改了什么）

### 2.1 技能（`skills/redteam/`，86 条）

| 文件 | 来源 | 处理 |
|---|---|---|
| `hunt-*.md`（58） | 上游 `skills/hunt-*/SKILL.md` | 扁平化；frontmatter 只留 `name`/`description`（≤300 字符，按词边界截断）；正文前插「dsh-purge 适配层」；上游 `sources`/`report_count` 移入正文 |
| `bb-*.md` `web2-recon.md` `offensive-osint.md` …（27） | 上游方法论 / 侦察 / 报告 / 红队心态 / 企业平台 | 同上 |
| `bb-hunt-router.md` | **本仓新写** | 6 阶段闭环 + 类→技能索引 + 技术栈索引 + 停手条件；取代上游的 `/hunt` 调度器 |

为什么扁平化：dsh 的技能加载器认两种形态（`<name>/SKILL.md` 或 `<name>.md`），而本仓的随包同步逻辑只搬 `*.md` 平铺文件（`installBundledSkills`）。选平铺是为了让"装、列、同步、自检"只有一条路径。

### 2.2 引擎（`lib/redteam/hunt/`）

| 模块 | 来源 | 关键语义（踩过坑的那几条） |
|---|---|---|
| `catalog.js` | `skill_map.py` | 类/技术栈→技能表 + 首探针表；**只指向已安装技能**，目录不可读时一条都不推荐（fail-closed）；探针 URL 先编码 `" $ \` \` 与 `\` 和控制字符（URL 来自被测算站，等于外部输入） |
| `router.js` | 上游 recon 的排序思路 + 本仓维度 | 参数名/路径/Content-Type/方法 → 候选类（带权重与理由）；**已 positive/negative 的维度不推**；blocked 单列且标注"不算覆盖" |
| `coverage.js` | `closure.py` | 13 维度 × 入口 → 缺口；`blocked`/`untested`/`testing` 都**不算覆盖**；另查"维度 positive 但库里没漏洞记录"的**落账缺口**；「未测清单」由账生成 |
| `memory.js` | `memory.py` | `findings`/`negatives`/`targets/<host>`；stack 签名**去版本号**（否则差一个补丁版本永远凑不齐阈值）；dead-class = 同栈同类 ≥5 个不同靶标负面且 0 确认；known-confirmed 直接带结论；JSONL 10MB 轮转保留 3 份 |
| `metrics.js` | `attack_metrics.py` | 只存 `(stack_sig, cls, technique)` 计数；**key 白名单**：host/URL/路径/IP 一律拒收（这个库跨靶标共享，混进目标标识就是泄露）；`rank()` 只排序不发请求 |
| `surface-diff.js` | `diff.py` + 本仓快照 | `snapshot(db)` 从 `assets.db` 抽可存盘快照；`diff()` 纯函数标出 新资产/消失/换栈/端口变化/状态变化/新入口；`first_run` 不算变化 |
| `index.js` | — | 出口（避免 `export *` 的重复导出） |

### 2.3 工具（`lib/redteam/tools.js`，新增 7 个）

| 工具 | 什么时候用 | 返回要点 |
|---|---|---|
| `redteam_hunt_skills` | 开工前 3 秒 | 扫了哪些技能根、装了多少、映射断没断、哪些类缺首探针 |
| `redteam_hunt_route` | 派 `vuln-scan`/`exploit` 之前 | 排序清单：host/url/类/维度状态/技能/首条 curl；blocked 单列 |
| `redteam_coverage_gate` | 出报告前 | `clean/marked` + 缺口 + 可选「未测清单」Markdown |
| `redteam_memory_recall` | 换靶标 / 接着打 | 该 host 汇总、dead-class、这条活要不要跳过 |
| `redteam_memory_harvest` | 收工前 | 把已落账结论写进跨靶标记忆（去重） |
| `redteam_metrics` | 排优先级 / 复盘 | `record` 记账、`rank` 命中率、`summary` 概览 |
| `redteam_surface_diff` | 重跑侦察后 | 变化面（新资产/新端口/换栈/新入口）+ 更新基线 |

### 2.4 预设提示（`presets/redteam/agent.cordis.yml` + 自愈）

新增 `## 狩猎知识层` 一段，把上面 7 个工具塞进"开工流程"里。
**老用户预设是复制出来的**，所以 `index.js` 里加了 `ensureHuntLayer()`：缺失才插、已存在不动（`repaired: hunt-layer`），不覆盖用户改过的提示词。

### 2.5 导入脚本（`scripts/cbh-import.mjs`）

```bash
# 已内置 vendor/cbh（本机克隆副本）；升级上游后重跑即可
node scripts/cbh-import.mjs
# 或指到你自己的克隆
node scripts/cbh-import.mjs --source D:\path\to\Claude-BugHunter --force
```

幂等：只覆盖 `.cbh-manifest.json` 里登记过的文件；同名但非本脚本生成的技能跳过（防覆盖手写技能）。

### 2.6 测试（`test/hunt.test.js`，11 项）

覆盖"错了会静默出错"的地方：探针转义、fail-closed 推荐、已测维度不重推、blocked 不算覆盖、落账缺口、度量 key 拒收、记忆去重/dead-class、面差异计数、86 条技能过 frontmatter 校验。

```bash
node --test test/hunt.test.js
```

---

## 3. 一起用是什么样（五步）

```text
① redteam_preflight            资源/技能能不能跑（已有）
② redteam_hunt_skills          技能与映射自检（新增）
③ redteam_hunt_route           入口 → 类 → 技能 → 第一条 curl（新增）
④ skill(hunt-sqli) ...         按技能里的优先级打；结论落 evidence/vuln/entry
⑤ redteam_coverage_gate        未测清单进报告；再 redteam_score_report
```

跨靶标那半条线：

```text
换靶标前  redteam_memory_recall   → 这栈什么类已经打不出来、这 host 打到哪
收工后    redteam_memory_harvest  → 成果与负面进跨靶标账
复盘      redteam_metrics rank    → 哪类招在这个栈上命中率高
改版后    redteam_surface_diff    → 只打变化面
```

---

## 4. 数据落点

| 路径 | 内容 | 是否跨靶标 |
|---|---|---|
| `$DSH_HOME/redteam/engagements/<id>/assets.db` | 本仓原有全部状态 | 否（按靶标隔离） |
| `$DSH_HOME/redteam/engagements/<id>/surface-baseline.json` | 面上次快照（diff 基线） | 否 |
| `$DSH_HOME/redteam/skills/*.md` | 86 条技能（插件启动时从包内同步） | 全局 |
| `$DSH_HOME/redteam/memory/{findings,negatives}.jsonl` + `targets/` | 跨靶标成果/负面/汇总 | **是**（只有 host/url/类，不含 payload/响应体） |
| `$DSH_HOME/redteam/metrics/metrics.json` | 通用 token 计数 | **是**（不含任何目标标识，写入即校验） |

可用 `REDTEAM_MEMORY_DIR` / `REDTEAM_METRICS_DIR` 改落点（测试就是这么隔离的）。

---

## 5. 生效与回滚

**生效**：技能文件已同步到 `$DSH_HOME/redteam/skills`；工具随插件加载。**重启一次 `dsh web` / 桌面端**后：

1. `<available_skills>` 里出现 `bb-hunt-router` 与 `hunt-*`；
2. 工具列表出现 7 个 `redteam_hunt_*` / `redteam_memory_*` / `redteam_metrics` / `redteam_surface_diff`；
3. 预设里出现 `## 狩猎知识层`（已有该段的不会被改）。

**回滚**（三种粒度，任选）：

1. 只回滚提示：删掉预设里的 `## 狩猎知识层` 那一段（工具仍在，不影响加载）。
2. 回滚技能：`rm -rf $DSH_HOME/redteam/skills` 再重启（宿主会重新同步包内副本；要彻底不留就把包内 `skills/redteam` 也删掉）。
3. 回滚代码：删 `lib/redteam/hunt/`、`scripts/cbh-import.mjs`、`test/hunt.test.js`、`vendor/cbh/`，并从 `lib/redteam/tools.js` 去掉「Claude-BugHunter 融合层」那一块与对应 import；`index.js` 去掉 `ensureHuntLayer` 三处引用。

> 本仓的既有约定是改动前留 `.bak`（例如 `*.dshpurge.bak`）。这次改动只**新增**文件 + 两处插入式编辑（tools.js 的 import 与工具块、index.js 的自愈函数），没有改写原有函数体。

---

## 6. 已知边界（为什么有些东西没搬）

| 上游能力 | 处理 | 理由 |
|---|---|---|
| 16 个 slash 命令（`/hunt` `/recon` …） | 不搬 | dsh 用宿主 `skill` 工具 + `/skill`；再造一套命令入口会分裂工作流 |
| `cbh` CLI / `engine.py` 编排器 | 不搬 | 本仓的编排是 subagent + 工具闸门；CLI 会绕开靶标绑定与并发上限 |
| Burp MCP | 不搬 | 宿主已有 MCP 客户端，按需接即可；硬编码会绑死工具链 |
| `scope.py` | 不搬 | 本仓 `net-scope.js`（授权/区域门）+ 靶标 scope CIDR 已覆盖，且更贴国内资产 |
| `verifier.py` | 不搬 | 本仓 `evidence-ledger` 的 claimed→observed 升级链更严 |
| `recon.py` 主动侦察 | 不搬 | 侦察在本仓是 `recon` 角色的活 + fofa/subfinder/gogo/fscan 工具链 |
| 上游 24 类"公开报告模式"引用 | 随技能正文保留 | 只作为"别人怎么打通"的参考，不当作因果结论 |

**仍然存在的风险**：技能是**方法论**，不是"照抄就能打穿"。命中率低时先看 `redteam_metrics` 与 `redteam_memory_recall` 的 dead-class，而不是加大并发——本仓的并发上限（3 个）和评分封顶本来就是为了防这个。

---

## 7. 署名与许可

- 上游内容：**CC BY 4.0**，署名 **Sachin Sharma / Claude-BugHunter**，链接到上游仓库；本仓在每条技能的正文首段保留署名与许可说明。
- 上游代码：MIT；本仓 `lib/redteam/hunt/*` 是**重写**（Node ESM、无第三方依赖、语义对齐），非逐行翻译。
- 上游原始许可证与 NOTICE 副本：`vendor/cbh/LICENSE`、`vendor/cbh/LICENSE-CONTENT`、`vendor/cbh/NOTICE`。
- 本文件与新增代码随 dsh-purge 本体许可（Apache-2.0）分发，但**第 2.1 节的技能正文仍属 CC BY 4.0**，二次分发请保留署名。
