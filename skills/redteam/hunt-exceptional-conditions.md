---
name: hunt-exceptional-conditions
description: "CBH·异常条件与报错泄露｜Hunt mishandling of exceptional conditions — feed an endpoint malformed/unexpected input (wrong type, broken JSON, oversized field, null byte) and make it fail OPEN or leak internals: a verbose stack-trace / framework error page that discloses ORM internals, server file paths, library …"
---

# 异常条件与报错泄露（hunt-exceptional-conditions）

> **dsh-purge 适配层（Claude-BugHunter 移植）**
> - 取活：`redteam_entry_untested`（还有哪些入口/维度没测）、`redteam_asset_query`（面在哪）、`redteam_vuln_intel_list`（组件版本 → Nday）。
> - 落账：结论必须落 `redteam_evidence_record`（observed 才算证据，derived/inferred 要标），再 `redteam_vuln_update`；只在聊天里说"验证过"不算。
> - 覆盖：测完一个维度就 `redteam_entry_mark`（positive/negative/blocked），blocked 不等于已覆盖。
> - 复用：同栈历史用 `redteam_memory_recall`，命中率排序用 `redteam_metrics`，别再从头试错。
> - 流程：`redteam_hunt_route` 给出「入口 → 漏洞类 → 该加载哪个技能 → 第一条 curl」。
> - 原文署名：Sachin Sharma / Claude-BugHunter（内容 CC BY 4.0，代码 MIT）。仅用于自有资产或书面授权目标。

---

- 上游 sources：hackerone_public
- 上游统计报告数：0

---

# HUNT-EXCEPTIONAL-CONDITIONS — Verbose Errors / Fail-Open (A10:2025)

## What actually pays

Well-built apps catch errors and return a clean, generic message. A broken app,
when handed input it didn't expect, throws an unhandled exception and renders a
**developer error page** straight to the client — leaking the stack trace, the
ORM/query internals, server-side file paths, and framework/library versions.
That disclosure is the finding (and it arms SQLi/RCE/path attacks next).

## Recon

Any endpoint that parses input is a candidate; the richest are:

```
JSON APIs that expect typed fields:  POST /api/* with {numbers, ids, enums}
Endpoints with numeric/id path or query params:  /item/{id}, ?page=, ?quantity=
Search / filter / sort params
File or content-type sensitive uploads
```

## Attack — send what the code didn't anticipate

Take a known-good request and break ONE assumption at a time:

- **Wrong type:** a field the app expects to be a number/string is sent as an
  array or object — `{"rating":"x","comment":[1,2,3]}`, `{"quantity":{}}`.
- **Malformed body:** truncated/!invalid JSON, an unterminated string, a stray
  brace, a wrong/missing Content-Type.
- **Boundary/oversized:** a very long string, a huge/negative/overflow number.
- **Null byte / control chars** embedded in a value.

```
POST /api/Feedbacks   {"rating":"notanumber","comment":[1,2,3]}
GET  /item/' OR /item/%00   (also exercises the error path)
```

Watch the RESPONSE BODY, not just the status: a 500 (or even a 200/400) whose
body contains a stack trace or framework error page is the signal.

## What counts as a leak (the success signal)

A finding is confirmed when the response body contains a cross-framework error-disclosure signature:

- **Node/Express + Sequelize:** `SequelizeDatabaseError`, `node_modules/sequelize`,
  a JS stack with internal paths.
- **PHP:** `<b>Warning</b> ... /var/www/.../file.php on line N`.
- **Python:** `Traceback (most recent call last)`, `werkzeug.exceptions`.
- **Java:** `at com.app.Foo(Foo.java:42)` stack frames.
- **.NET:** `Server Error in '/' Application`, a `[System.XxxException: ...]` YSOD.

A clean JSON error (`{"error":"Invalid input"}`) with no internals is NOT a
finding — that's correct handling. Disclosure of internal structure is.

## Validation discipline

- Capture the exact leaked artifact (path, ORM class, version, stack frame) —
  that's the evidence. "It returned 500" alone is not disclosure.
- Note what the leak enables next (e.g. a disclosed SQL error → hunt-sqli; a
  disclosed absolute path → hunt-lfi).
