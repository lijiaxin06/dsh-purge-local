# 上游 1.7.26 × 本地 1.1.84 定制版：取长补短记录

> 上游：`github.com/kingcharleslzy-ai/dsh-purge`（community 分支，1.7.26，适配 DSH 0.2.2-rc.3）
> 本地：`dsh-purge` 1.1.84 + 长期定制（85 条宿主补丁、红队资产库/评分/情报、CBH 狩猎层）
> 本机宿主：DSH **0.2.1-rc.3**
>
> **原则：只做增量与定点修复，不用上游文件覆盖本地。** 本地每个被改过的文件都保留原逻辑，
> 上游拿来的东西要么是**新文件**，要么是**单函数级别的补丁**。

---

## 1. 两边各自强在哪（先认清，再决定拿什么）

| 维度 | 上游 1.7.26 | 本地 1.1.84+定制 | 结论 |
|---|---|---|---|
| 宿主补丁 | 74 条（1.7.24 **删掉 14 条权限/沙箱补丁**） | **85 条**，含权限/审批/沙箱改写 | 本地是资产，**绝不跟随** |
| 架构 | 拆成 `lib/core` `lib/patches` `lib/redteam` + `packages/purge-panel` | 单文件 `lib/core.js`（365KB）+ `lib/redteam/*` | 本地定制在单文件里，拆分=重写，**不做** |
| 红队工具面 | 64 个 `redteam_*` | **90 个**（本地扩展 + CBH 融合层） | 本地是超集，**无需取** |
| 红队技能 | **23 条原生技能**（fofa/fscan/gogo/suo5/frp/chisel…） | 0 条原生（只有上一轮移植的 CBH 86 条） | **本地缺，优先取** |
| 环境安装脚本 | `scripts/redteam-setup.sh`（25.5KB） | 被代码引用但**文件缺失** | **本地缺，取** |
| 拒答续跑 | 1.7.26 修「仅推理不算完成」(#347) | 有 continue-retry，但无这条闸 | **取修复** |
| 证据账本 | 默认 confidence 改成 `inferred`、加 `evidence_verification` 表 | 默认 `observed`，schema 已被本地上层工具依赖 | **不取**（会静默降级本地语义） |
| 面板 / 市场 / 多语言 | `packages/purge-panel`、`market/`、`locale/` | 走 `client.js` dock 注入 | 形态不同，**不取** |
| CLI | `purge-community` 全家桶 | `dsh-purge` CLI | 两套入口会打架，**不取** |

---

## 2. 本次取用的四件事

### 2.1 补 23 条原生红队技能（最大缺口）

来源：上游 `skills/redteam/*.md` → 本地 `skills/redteam/`

```
active-scan  asset-correlation  browser-automation  chisel-tunnel  cn-proxy-pool
credential-attack  dir-bruteforce  fofa-recon  frp-tunnel  fscan-intranet
gogo-intranet  kimi-webbridge  lateral-movement  nuclei-scan  passive-recon
recon-pipeline  redteam-setup  shell-handler  suo5-tunnel  unauth-exploit
vps-reverse-shell  web-fingerprint  webshell-toolkit
```

为什么它不是"可选装饰"：**本地预设和代码早就在点名这些技能，但它们不存在**——

- `presets/redteam/agent.cordis.yml`：「内网的信息收集必须指定用 `gogo-intranet` 与 `fscan-intranet` 两个技能」；
- `lib/redteam/skill-fixes.js`：`fscan` / `gogo` / `suo5` / `frp` / `chisel` 的修复文案都挂在同名技能上；
- `scan / setup` 首次引导：「按技能 `redteam-setup` 逐项配置」。

所以上一轮之前，本地的红队是"只有工具、没有打法"：预检把技能列出来是空的，子智能体被要求加载一个不存在的技能。

**与 CBH 层的分工（两批技能互补，不重叠）**

| 层 | 条数 | 管什么 |
|---|---|---|
| 原生（本次） | 23 | 资产面与工具链：FOFA/crt.sh 侦察、目录爆破、nuclei、gogo/fscan 内网、suo5/frp/chisel 隧道、冰蝎/哥斯拉、凭据攻击、横向 |
| CBH 移植（上一轮） | 86 | Web 漏洞类与方法论：58 条 `hunt-*` + 侦察/报告/企业平台/纪律 |

入口：`bb-hunt-router` → 按面选类 → 具体 `hunt-*`；进入内网后按预设走 `gogo-intranet` → `fscan-intranet`。

零冲突：23 个名字与 86 个 CBH 名字无一重名（已校验）。

### 2.2 补 `scripts/redteam-setup.sh`

- 本地 `lib/redteam/index.js` 的 `packagePaths().setupScript` 指向它，`skill-fixes.js` 让用户跑 `bash $DSH_HOME/redteam/setup.sh --yes`；
- 文件缺失时 `hasSetupScript=false`，首次引导退化成「到面板手填」，用户拿不到一键脚本；
- 上游这份与本地已落盘的 `$DSH_HOME/redteam/setup.sh` **内容一致**（仅换行符不同），所以补进包内不会改变行为，只补上"随包分发"这一环。

### 2.3 仅推理响应不再算「任务完成」（上游 #347）

`lib/continue-retry.js` 新增：

- `requireResponseOutput(stream, signal)`：流式透传；只有 `finish.kind === "stop"` 且全程**没有任何** text / tool-call / image / file 输出、且未被用户中断时，改写成宿主已有的 `EMPTY_RESPONSE` 错误，交给宿主重试策略；
- `installContinueRetry` 里挂 `llm/stream`（仅限带 `sessionId` 的 agent 主请求，标题/压缩等辅助调用不动），dispose 时解绑。

**没有跟随上游的部分**：上游同时把 `autoContinue` 默认翻成开启。本地保留 opt-in——自动续跑会产生额外回合与费用，属于用户该显式决定的事。

配套测试：`test/continue-retry-empty.test.js`（5 项：仅推理、有正文、纯空白、工具/图片/文件、用户中断与 length 结束）。

### 2.4 `installSetupScript`：换行符归一 + 覆盖前备份 + 锁文件容错

上游仓库是 Linux 检出（LF），本地 Windows 落盘是 CRLF。原实现按原字符串比较，导致「内容相同也每次启动重写」。改为：

1. 比较前统一 `\r\n → \n`；
2. 内容确实不同时，先备份 `setup.sh.bak-<时间戳>` 再覆盖（用户可能改过）；
3. 写盘失败（杀软锁文件/只读盘）返回 `kept` + `error`，不把已存在的脚本报成 `missing`。

实测：连续两次调用均返回 `{"action":"kept"}`，不再写盘。

---

## 3. 明确没取的东西（以及为什么）

| 上游改动 | 为什么不动 |
|---|---|
| 1.7.24 移除 14 条权限/沙箱/审批补丁（88→74） | 本地 85 条补丁是长期成果；跟随等于**主动削弱**本地能力，且本机宿主是 0.2.1-rc.3，不适用 0.2.2 的新边界模型 |
| `lib/core.js` 拆成 `lib/core/*` + `lib/patches/*` | 本地 365KB 的 `core.js` 里是定制补丁与锚点逻辑；拆分是重写，不是优化 |
| `evidence-ledger` 默认 `confidence: observed → inferred` | 会**静默降级**本地所有未显式标注的证据；且新增 `evidence_verification` 表需要迁移与上层工具改造 |
| `redteam/*` 工具收敛 + 改名 | 本地 90 个工具是超集（含 entry/family/misconfig/intel/discipline/CBH 融合），收敛=删本地功能 |
| 面板包 `packages/purge-panel`、`market/`、`locale/` | 与本地 `client.js` dock 注入是两套 UI 形态；并入会同时维护两套 |
| `purge-community` CLI 与命令名 | 与本地 `dsh-purge` CLI 并存会分裂入口；且预设里 `dsh-purge-community/redteam/tools` 包名在本地不存在 |
| `autoContinue` 默认开启 | 见 2.3：行为/费用变更应由用户决定 |
| 上游 `AGENTS.md` 的操作约定（不自动应用/重启等） | 那是 community 分支的维护规范；本地已有自己的边界（不 commit、不改 prompt-inject） |

---

## 4. 验证

```text
技能          109 条（86 CBH + 23 原生），全部 available / broken=0 / unknown=0
frontmatter   109/109 通过（name 与文件名一致、description 10–500 字符）
名字冲突      0（23 原生 vs 86 CBH）
预设引用      gogo-intranet / fscan-intranet / redteam-setup 现在都能解析到真文件
setup 脚本    随包存在；installSetupScript → kept（不重写）；内容与已落盘版本一致
continue-retry 5 项新测试通过（仅推理才改写，其余原样透传）
测试总数      97 pass / 0 fail（原 92 + 新增 5）
```

可用性缺口（预期内，会由 `redteam_preflight` 引导补齐）：`fofa-recon` 缺 `FOFA_KEY`；`vps-reverse-shell` / `fscan-intranet` / `gogo-intranet` 的 VPS 占位符未填；`toolkit/` 下 fscan/gogo/frp/suo5/冰蝎等二进制未安装。

---

## 5. 生效与回滚

**生效**：技能已同步到 `$DSH_HOME/redteam/skills`（109 条）；`llm/stream` 闸随插件重载生效 → **重启一次 `dsh web` / 桌面端**。

**回滚（逐项独立，互不牵连）**

| 改动 | 回滚方式 |
|---|---|
| 23 条原生技能 | 删 `skills/redteam/` 里上述 23 个文件 + `$DSH_HOME/redteam/skills/` 同名文件，重启 |
| `scripts/redteam-setup.sh` | 删该文件（`hasSetupScript` 回到 false，其余不变） |
| 仅推理闸 | 删 `requireResponseOutput` 与 `installContinueRetry` 里的 `offStream` 三行（定义 / 监听 / dispose） |
| `installSetupScript` 加固 | 单函数回退；备份文件 `setup.sh.bak-*` 可留可删 |
| 文档 | 删本文件 |

上一轮的 CBH 融合层（86 技能 / 7 工具 / hunt 引擎）不受本次改动影响，回滚见 `docs/cbh-integration.zh-CN.md`。
