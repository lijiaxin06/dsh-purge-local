# 本仓库是什么（本地定制版 dsh-purge）

在 **dsh-purge 1.1.84** 基础上长期定制的版本，用于多台终端共用同一份能力。
与上游的关系：**同源、非上游分支**。宿主补丁与红队子系统的本地改动都保留；另外从两个上游各取所长：

| 来源 | 取用的部分 |
|---|---|
| [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)（CC BY 4.0） | 86 条狩猎技能（`hunt-*` 等）+ `lib/redteam/hunt/` 引擎（路由/覆盖闸门/跨靶标记忆/度量/面差异）+ 7 个 `redteam_*` 工具 |
| [dsh-purge community 1.7.26](https://github.com/kingcharleslzy-ai/dsh-purge) | 23 条原生红队技能、`scripts/redteam-setup.sh`、仅推理响应不算完成的续跑闸、`installSetupScript` 加固 |

版本号：**1.1.84-custom.1**（比上游 1.1.84 高一个预发布号，便于区分；插件功能以本地定制为准）。

---

## 1. 与上游 1.1.84 的差异（本地定制）

- **宿主补丁 85 条**：含权限/审批/沙箱/提示词注入等定制；社区分支 1.7.24 删掉了 14 条权限补丁，本仓库**不跟随**。
- **红队子系统**：资产库 / 端口 / 指纹 / 入口 × 13 维度 / 漏洞 / 证据分级（claimed→observed）/ 评分封顶 / 情报库（Nday 反查）/ 误配置库 / 同源家族 / 隧道与 Webshell 台账 / 纪律闸门。
- **工具面 90 个** `redteam_*`（上游社区版 64 个）。
- **技能 109 条**：86 条 CBH 移植 + 23 条原生红队工具链。
- **预设自愈**：`lib/redteam/index.js` 会给老预设补「狩猎知识层」说明与派活约束，不覆盖用户改动。
- **证据默认 `observed`**（社区版改成了 `inferred`）：本仓库保留原语义，避免静默降级。

细节见：

- `docs/cbh-integration.zh-CN.md` —— CBH 融合层（技能/引擎/工具/回滚）
- `docs/upstream-1.7-sync.zh-CN.md` —— 与社区 1.7.26 的取长补短记录（含"没取什么、为什么"）

---

## 2. 目录速查

```
lib/                     插件主体（index.js 生命周期、core.js 宿主补丁、skills.js 技能管理…）
lib/redteam/             红队子系统（store/tools/ui/evidence-ledger/discipline/score-rules…）
lib/redteam/hunt/        狩猎融合层（catalog/router/coverage/memory/metrics/surface-diff）
presets/redteam/         红队模式预设（agent.cordis.yml 系统提示词 + anchor-gate）
skills/redteam/          109 条技能（扁平 <name>.md；插件启动同步到 $DSH_HOME/redteam/skills）
scripts/redteam-setup.sh 一键环境脚本（落盘到 $DSH_HOME/redteam/setup.sh）
vendor/cbh/              上游 CBH 技能原文 + 许可证（供 scripts/cbh-import.mjs 重生成）
```

技能重生成（升级 CBH 后）：

```bash
node scripts/cbh-import.mjs                 # 用 vendor/cbh 作源
node scripts/cbh-import.mjs --source <克隆目录> --force
```

---

## 3. 装到另一台终端

前提：该终端已装 DSH，profile 目录形如 `~/.dsh/profiles/<profile>/`（Windows 为 `%USERPROFILE%\.dsh\profiles\<profile>\`）。

### 方式 A：公开仓库（最省事）

把本仓库设为 public，然后在 profile 目录：

```bash
cd ~/.dsh/profiles/<profile>
pnpm add dsh-purge@https://codeload.github.com/<owner>/dsh-purge-local/tar.gz/refs/heads/main
```

### 方式 B：私有仓库 + SSH（推荐）

```bash
git clone git@github.com:<owner>/dsh-purge-local.git ~/src/dsh-purge-local
cd ~/.dsh/profiles/<profile>
pnpm add file:~/src/dsh-purge-local
```

远程更新：`cd ~/src/dsh-purge-local && git pull`，然后重启 DSH。

### 方式 C：没有网络 / 不想用 pnpm

把本仓库内容直接覆盖到：

```
~/.dsh/profiles/<profile>/node_modules/dsh-purge/
```

（保留 `node_modules` 之外的完整目录结构即可；这是目前本机使用的方式。）

### 安装后必做

1. profile 的 `package.json` 里 `dependencies` 要有一条 `dsh-purge`（指向 tarball、`file:` 或版本）；
2. 若 pnpm 报 `ERR_PNPM_IGNORED_BUILDS`：本包的 `postinstall` 会被拦，需要在该 profile 的 `pnpm-workspace.yaml` 里加（本机已加）：

```yaml
dangerouslyAllowAllBuilds: true
```

3. **重启 DSH**（宿主补丁与预设只在启动时加载）；
4. 打开面板点一次「应用」（如果宿主刚更新过），再跑 `selfcheck` / `redteam_preflight`。

---

## 4. 验证（本仓库自检）

```bash
node --test                        # 97 项：红队引擎、狩猎融合层、仅推理续跑闸
node scripts/cbh-import.mjs        # 幂等重生成 CBH 技能
```

技能健康度（在 DSH 里）：`redteam_hunt_skills`（映射与安装态）、`redteam_preflight`（工具/密钥/VPS 缺口）。

---

## 5. 边界与注意

- 仓库里**不要**放 GitHub token、SSH 私钥、`.env`、随访谈导出的日志；`.gitignore` 已排除 `node_modules/`、`*.bak`、`*.tgz`、`*.log`、`*.asar`。
- `vendor/cbh/` 是上游 CC BY 4.0 内容，二次分发请保留其 `LICENSE` / `NOTICE`。
- 本仓库是**定制快照**，不要直接向上游仓库提 PR；上游能力请按 `docs/upstream-1.7-sync.zh-CN.md` 的方式定点取用。
- 升级宿主 DSH 后：重新「应用」补丁 → 重启 → `selfcheck`；红队库/技能在 `$DSH_HOME/redteam/`，升级插件不会清空。
