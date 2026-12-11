---
name: bb-hunt-router
description: CBH 狩猎总控｜拿到一个新入口/一条新线索时先加载它：把攻击面按漏洞类拆开、指向该用的具体 hunt-* 技能、给出第一条 curl 与本仓工具落账动作。含 6 阶段闭环（侦察→映射排序→狩猎→验证→覆盖收口→报告）、类/技术栈路由表、以及"什么时候该停手"的硬规则。
---

# CBH 狩猎总控（bb-hunt-router）

这套技能来自 [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)（85 条 `hunt-*`/方法论技能，内容 CC BY 4.0）。
本文件是**入口**：先用它决定"打哪个类、加载哪条技能、第一条命令发什么"，再进具体技能。

## 0. 三条硬规则（先读这三条，再读技能）

1. **不是"测得多"而是"测得准"。** 每个结论要么有 observed 证据，要么标成 inferred。
   聊天里说"测过了"不算账 —— 必须 `redteam_entry_mark` 落维度。
2. **blocked ≠ 已覆盖。** 被 WAF 拦、被封 IP、登录不上，都是 `blocked`；
   报告里必须出现在「未测清单」，不能悄悄变成"没发现"。
3. **先查"现成的"。** 组件版本 → `redteam_vuln_intel_list`（Nday 反向匹配）；
   同类手法 → `redteam_poc_search`；同栈历史 → `redteam_memory_recall`。
   手搓之前必须先跑这三步。

## 1. 六阶段闭环（非线性，可回跳）

```
侦察 recon → 映射与排序 map&rank → 狩猎 hunt → 验证 validate → 覆盖收口 closure → 报告 report
   ↑______________________ 每次新发现都回跳到 map&rank ______________________|
```

| 阶段 | 你该做的 | 本仓工具 |
|---|---|---|
| 侦察 | 子域/端口/指纹/JS 接口/历史 URL | `redteam_asset_add` · `redteam_asset_link` · `redteam_entry_add` |
| 映射排序 | 入口 × 类 → 技能 → 首探针 | `redteam_hunt_route` · `redteam_hunt_skills` |
| 狩猎 | 按技能里的优先级打，别跳步 | 宿主 `skill` 工具加载对应 `hunt-*` |
| 验证 | 最少请求证明影响；写清"能证明什么" | `redteam_evidence_record` · `redteam_vuln_validate` |
| 收口 | 每维度落 positive/negative/blocked | `redteam_entry_mark` · `redteam_coverage_gate` |
| 报告 | 未测清单从账上生成 | `redteam_score_report`（带 caveat） |

## 2. 类 → 技能 → 第一条探针

> 完整表在插件里（`lib/redteam/hunt/catalog.js`），运行 `redteam_hunt_route` 会按**你当前的入口**给出带 URL 的命令。
> 这里只放"我该想到哪一类"的索引。

| 漏洞类 | 主技能 | 起手式（概念，别照抄 URL） |
|---|---|---|
| SQL 注入 | `hunt-sqli` | 引号看报错 → ORDER BY 列数 → UNION 回显位 → 再谈 blind |
| NoSQL 注入 | `hunt-nosqli` | `[$ne]=1` / `{"$gt":""}` 塞进参数 |
| XSS / DOM | `hunt-xss` · `hunt-dom` | 标记串是否**未编码**回显；再看 sink |
| SSRF | `hunt-ssrf` | 内网/元数据地址 + 外带回连（盲打靠 DNS/HTTP） |
| 越权 IDOR | `hunt-idor` | 两个身份对照同一资源；先找"管理端才该有"的字段 |
| 文件包含 | `hunt-lfi` | 穿越 + `php://filter`；看是否只 allowlist 前缀 |
| 模板注入 | `hunt-ssti` | `{{7*7}}`→49；确认引擎再谈 RCE |
| 命令注入 / RCE | `hunt-rce` | 无害标记 `;id` / `sleep 5`；先证明回显或延时 |
| 反序列化 | `hunt-deserialization` | `rO0AB`(Java) / `O:8:`(PHP) / `gAS`(pickle) / `__VIEWSTATE` |
| 文件上传 | `hunt-file-upload` | 传完**取回来**：可访问？后缀/类型被改？ |
| XXE | `hunt-xxe` | 带外 DTD（盲打靠回连），先确认解析器 |
| GraphQL | `hunt-graphql` | introspection → 找未鉴权 mutation |
| OAuth / OIDC | `hunt-oauth` | redirect_uri 校验、state、PKCE、token 泄露面 |
| SAML | `hunt-saml` | XSW、去签名、IdP 混淆 |
| JWT | `hunt-jwt-crypto` | alg:none、RS256→HS256 密钥混淆、kid 注入 |
| 账号接管 | `hunt-ato` · `hunt-forgot-password` | 重置链路：token 回显/replay/不过期；Host 污染 |
| 认证绕过 | `hunt-auth-bypass` · `hunt-session` | 无 token / 过期 token / 换角色 / 强制浏览 |
| MFA | `hunt-mfa-bypass` | 过密码后直接访问登录后 URL；OTP 重放/省略 |
| CSRF | `hunt-csrf` | 状态变更 POST 上 SameSite/token 缺失 |
| CORS | `hunt-cors` | ACAO 回显 + `Allow-Credentials: true` |
| 缓存投毒 | `hunt-cache-poison` | 未 key 化的头被缓存给他人 |
| 请求走私 | `hunt-http-smuggling` | TE/CL 冲突；用单包多请求确认 |
| Host 头 | `hunt-host-header` | 密码重置链接污染、缓存污染 |
| 开放重定向 | `hunt-open-redirect` | `Location` 是否接受外部域 |
| 条件竞争 | `hunt-race-condition` | 并发同请求；成功 >1 即竞态 |
| 业务逻辑 | `hunt-business-logic` | 重放/跳步/负数/自我审批 |
| 爆破与验证码 | `hunt-brute-force` · `hunt-captcha-bypass` | 锁定阈值、`X-Forwarded-For`、验证码复用 |
| 信息与源码泄露 | `hunt-source-leak` · `hunt-api-misconfig` | `.git`、`.map`、备份、Swagger、调试页 |
| 影子 API / SPA | `hunt-shadow-api` · `hunt-spa-api` | JS 还原路由 → 找漏鉴权的老版本接口 |
| 云配置 | `hunt-cloud-misconfig` | 桶匿名读/写、元数据、STS |
| K8s / CI-CD | `hunt-k8s` · `hunt-cicd` | kubelet/etcd 未授权、runner 劫持 |
| 子域接管 | `hunt-subdomain` | 悬空 CNAME → 服务商可认领 |
| LLM / RAG | `hunt-llm-ai` · `hunt-rag-vector` | 系统提示提取、工具滥用、跨租户检索 |
| WebSocket | `hunt-websocket` | Origin 校验、消息级鉴权 |

## 3. 技术栈 → 专属技能

`Next.js → hunt-nextjs` · `Node.js → hunt-nodejs` · `Laravel → hunt-laravel` · `Spring → hunt-springboot` ·
`ASP.NET → hunt-aspnet` · `SharePoint → hunt-sharepoint` · `gRPC → hunt-grpc` · `K8s/Docker → hunt-k8s` ·
`Jenkins/TeamCity/Argo/GitLab CI → hunt-cicd` · `React → hunt-dom`

技术栈从资产指纹读（`redteam_asset_get`），不要凭 URL 猜。

## 4. 身份 / 企业平台（外网面）

`M365 · Entra ID → m365-entra-attack` · `Okta → okta-attack` · `vCenter/Workspace ONE → vmware-vcenter-attack` ·
`SSL VPN（Cisco/Fortinet/Citrix/Pulse/SonicWall/F5）→ enterprise-vpn-attack` · `云 IAM → cloud-iam-deep` ·
`供应链 → supply-chain-attack-recon` · `安卓 → apk-redteam-pipeline` · `iOS → ios-redteam-pipeline`

## 5. 交付与纪律

`triage-validation`（7 问闸门：真的能复现吗？影响落在哪条资产上？）· `evidence-hygiene`（脱敏截图/cookie/PII）·
`report-writing` · `bugcrowd-reporting`（VRT 降级自救）· `redteam-report-template`（企业交付物）·
`exploit-completion`（打到"可证明"而不是"疑似"）· `regression-hunting`（新上线差异优先打）·
`mid-engagement-ir-detection`（蓝队开始响应时你在哪一步）· `redteam-mindset`（什么时候该继续、什么时候该停）

## 6. 什么时候必须停下来问

- 目标不在授权范围（或用 `redteam_preflight` / scope 判不出）→ 停。
- 需要动生产数据、真实用户、真实支付 → 先问清边界，用只读证明。
- 拿到 shell 之后要不要横向/持久化 → 属于另一个授权层级，先确认再动。
- 同一个类在同一栈上已经 5 次负面（`redteam_memory_recall` 会给 dead-class）→ 先换类，别硬磕。

## 7. 与"取长补短"有关的一句话

上游强在**知识与排序**，本仓强在**状态与账**。
所以：类、优先级、payload、绕过表 —— 用这里的技能；
面、证据、覆盖、评分、报告 —— 用本仓的 `redteam_*` 工具。
两边都别越界，越界就会重新变成"聊天记录里的渗透"。
