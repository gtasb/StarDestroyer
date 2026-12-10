# 设计：控制台与审计体验的第二轮改进

状态：需求已与项目所有者逐条确认，尚未实施。实施者读这份文档时，以本文为准；与 README 或代码注释不一致的地方，以代码现状为准，并在完成后更新 README。

本文覆盖 11 项需求。它们彼此有依赖，建议按末尾的实施顺序分批提交，每批可独立验证。

## 0. 项目约束（实施时必须保持）

- `core/` 不依赖任何 agent 运行框架；agent 的循环、模型、重试都由 dsh 负责。
- 结论由程序核对：agent 或引擎给出的每一条引用，都要和源码逐条比对，对不上就退回。LLM 可以解释结论，不能产生结论（见 `core/verdict.py` 顶部的约定）。
- 前端用原生 DOM 构建，不使用 `innerHTML`（页面上的一切内容都可能来自被审源码）。新增的图库同样只能操作数据，不能把项目里的字符串当 HTML 渲染。
- 失败、不完整、被压制的情况，都不得在界面上显示成"干净"或"已确认"。
- 源码、注释、文件名、文档都是不可信数据。
- 前端无构建步骤：`web/static/` 下的文件由浏览器直接加载。引入第三方库时，把发布文件放进仓库并由 HTML 引入，不引入打包器，不从 CDN 加载。

## 1. 发现详情：说安全工程师能看懂的话

### 现状

- 引擎规则的标题是"外部输入流入 SQL 语句"这类说法，来自 `core/rulebase.py`（`rule()` 的第三个参数）和 `core/rulegen.py`（第 87 行附近）。发现列表的"发现"一列直接显示这个标题。
- 发现详情（`web/static/findings.js` 的 `showFinding`）显示判定、根因、影响、利用条件、修复，这些字段对引擎直出的发现多数为空。

### 改动

**1a. 规则标题按漏洞类型重写。** `core/rulebase.py` 里每条规则的 `message` 改成按漏洞类型描述，例如：

| 现在 | 改为 |
|---|---|
| 外部输入流入 JDBC SQL 语句 | SQL 注入：请求参数直接拼进 SQL 语句 |
| 外部输入流入 Runtime/ProcessBuilder 命令执行 | 命令执行：请求参数拼进系统命令 |
| 外部输入流入文件路径 | 路径穿越：请求参数决定读写哪个文件 |
| 外部输入未转义写入响应 | XSS：请求参数未转义就输出到页面 |

要求：每种漏洞类型（SQL 注入、命令执行、路径穿越、XXE、SSRF、反序列化、表达式注入、SSTI、XSS、开放重定向、代码执行、文件包含等）用同一个说法，各语言之间保持一致。`core/rulegen.py` 生成的规则标题同样处理。

注意：规则的 `id` 不变。已核实 `core/records.py` 的 `suppress_key()` 只由项目路径、规则 id、文件、行号、链上每一步和链上文件内容计算，不含 `message`，所以改标题不会让已有的人工结论和复核结果失效。但 `fingerprint()` 在没有链时用 `message` 兜底，这类无链发现的报告指纹会变，报告差异对比里会显示为新增一条。实施时写一个测试确认人工结论和复核不受影响，并在 README 里说明指纹的变化。

**1b. 发现详情新增"白话描述"。** 在详情页最上方、标题之下，加一段描述，说明三件事：攻击者控制了什么、这个值经过了哪里、最后造成了什么后果。例如：

> 登录后的用户提交订单时，`orderId` 参数的值没有经过校验，直接拼进了 `OrderMapper.selectOrder` 的 SQL 语句。攻击者可以构造 `orderId` 来执行任意 SQL，读取或修改数据库里的数据。

这段话由复核 agent 生成，随复核结果一起保存（见第 2 节对复核输出的扩展）。复核 agent 的提示词要求它面向没有读过代码的安全工程师来写，不使用"污点""汇聚点""source"这类术语，提到的参数名、方法名必须能在证据里找到。

没有复核过的发现不显示这一段，显示"还没有复核，复核后会在这里给出通俗说明"。

### 验收

- `python tests/rules.py` 通过：每条规则仍然命中漏洞样例、不命中安全样例。
- 新增测试：规则的 `id`、语言、匹配模式不变，只有 `message` 变了；对一份已有的扫描结果重新套用人工结论，全部仍然匹配。
- 在 `demo/spring-proj` 上跑一次带复核的扫描，详情页能看到白话描述，描述里出现的参数名和行号与源码一致。

## 2. 漏洞所在路由、注入点和 PoC

### 现状

- agent 报出的发现（`source_tool == "agent"`）有 `trace`，第一步是入口，但没有把入口对应到 HTTP 路由和参数。
- 引擎直出的发现有 `trace`，可能不完整。
- `core/endpoints.py` 已经能提取各语言的路由（方法、路径、所在文件和行号）。

### 改动

**2a. 数据结构。** 复核结果里新增可选字段 `exploit`：

```
exploit: {
  route:   "POST /api/order/detail",        # 漏洞所在的完整路由，含 HTTP 方法；无法确定时为空字符串
  file:    "src/main/java/.../OrderController.java",  # 路由所在文件，相对项目根
  line:    42,                               # 路由所在行
  params:  [                                 # 注入点，至少一个
    {name: "orderId", in: "body", type: "string", note: "订单 id，未做任何校验"}
  ],
  poc:     {                                 # 可直接复制执行的请求，按项目语言选形式
    kind:   "curl" | "http" | "python",
    title: "读取数据库版本",
    body:  "curl -i -X POST 'http://HOST/api/order/detail' -H 'Content-Type: application/json' -d '{\"orderId\":\"1 UNION SELECT version(),2,3--\"}'"
  },
  notes:   "需要登录；上面的 token 换成有效 token"   # 利用前提，可空
}
```

`in` 的取值：`query`、`body`、`path`、`header`、`cookie`、`form`、`multipart`。`type` 是注入的类型（如 `sql`、`cmd`、`path`、`ssti`、`ssrf`），与规则的漏洞类别一致。

**2b. 谁来生成。** 并入现有的复核单元，不新增 agent 会话。复核 agent 的提示词增加要求：结论为 `uphold` 时，必须给出 `exploit`；发现本身没有外部入口（硬编码凭据、依赖的 CVE、只在内部调用的代码）时，`exploit.route` 留空，并在 `notes` 里写明原因（"不涉及路由：这是配置文件里的数据库口令"）。原来的 `verdict`、`reason`、`evidence` 三个字段的要求不变。

**2c. 程序核对。** 提交后，`core/review.py` 的 `check()` 在原有核对之外增加：

- `exploit.file`、`exploit.line` 对应的源码行必须存在。
- `exploit.route` 必须能在 `core/endpoints.py` 提取到的端点里找到（方法加路径完全相同）；找不到时，把 `route` 置空，并在结果里记下 `route_unverified: true`，界面显示"路由未能核对"。
- `params[].name` 必须作为完整标识符（按词边界匹配）出现在 `exploit.file` 的源码里，或链上任一文件的源码里；对不上的参数丢弃，并在结果里记下被丢弃的数量。
- `poc.body` 只保存为文本，不执行。长度上限 4000 字符。

核对不通过不推翻复核结论，只是把核对不了的部分去掉，并在界面上标出来。

**2d. 界面。** 发现详情页在"影响"之后新增一块"利用"，包含：

- 路由：`POST /api/order/detail`，可点击跳到源码对应行。
- 注入点：参数名、位置、类型、说明，列表显示。
- PoC：按语言给出的一段可复制的请求，带"复制"按钮；上方有一行提示"PoC 只用于已授权的测试，工具不会自动发送"。

**2e. 语言与 PoC 形式。** 按项目的主要语言选择默认形式：Java、Go、PHP、Python 项目给出 `curl` 和原始 HTTP 两种；JavaScript、TypeScript 项目给出 `curl` 和 `fetch` 两种。界面上可以切换。

### 明确不做

- 不自动发送请求，不运行被审项目。这一点写进 README 的"待办"。

### 验收

- 复核 agent 提交的 `exploit` 经过核对：路由对不上的被清空并标注；参数名不在源码里的被丢弃。
- 在 `demo/java`、`demo/spring-proj`、`demo/python` 上各跑一次复核，详情页显示路由、注入点和 PoC。
- 硬编码凭据的发现，详情页显示"不涉及路由"和原因。

## 3. 引擎直出的发现未经复核不标"已确认"

### 现状

- `core/verdict.py` 的 `judge()`：Opengrep 的链完整（有 source 和 sink）就返回 `confirmed`。
- 另外两种情况也会得到 `confirmed`：agent 的发现经独立复核成立（`core/review.py` 的 `apply_one()`）；人工点击"确认是漏洞"（`core/decisions.py`）。

### 改动

**3a.** `judge()` 在 Opengrep 链完整时返回 `needs_review`，原因写"引擎追出完整链，等独立复核"，并保留 `evidence` 等字段。只有下面两种情况算 `confirmed`：

1. 复核结论为 `uphold`，且有能核对的证据。
2. 人工确认。

同时更新 `core/verdict.py` 顶部和各状态常量的说明，以及 `core/records.py` 顶部关于 `confirmed` 的注释，使它们与新口径一致。

**3b. 复核不成立的处理不变。** 复核结论为 `refute` 的发现仍是 `needs_review`，在列表里变灰显示（现有的 `refuted()` 逻辑），由人决定是否排除。

**3c. 旧的扫描结果。** 已有的扫描结果文件里，状态写成 `confirmed` 的引擎发现不自动改写磁盘文件，只在显示时降级。做法：在 `core/decisions.py` 的 `apply()` 末尾，套用完复核和人工结论之后加：

```python
if (r["status"] == "confirmed" and key not in reviews and key not in said
        and r.get("source_tool") in ("opengrep", "opengrep+tabby")):
    r["status"] = "needs_review"
    r["evidence_level"] = "none"
    r["reason"] = "引擎追出完整链，还没有人复核（旧结果）"
```

`reviews` 和 `said` 是 `apply()` 里已经读进来的两份覆盖数据。放在末尾是因为：有复核的由复核决定状态，有人工结论的由人决定状态，都优先于这条降级。这些发现进入待复核队列，但**不自动触发复核**：要用户启动 agent 审计或点击「复核」才会做。

**3d. 界面文字。** 待复核且未复核过的引擎发现，状态标签旁加一句提示："引擎找到的链，还没有人复核"。

**3e. 统计口径。** 总览页、项目概览、报告里的"已确认"数字相应减少，"待复核"相应增加。这是预期结果，不需要做兼容。

**3f. 规划器与下游同步调整（必须一并做）。** 状态改变会让 `core/audit.py` 的 `plan()` 选中错误的单元：改后所有引擎发现都变成 `needs_review`，而 `plan()` 的断链单元条件是 `status == needs_review`，复核单元条件是 `status == confirmed`，结果是引擎链完整的发现反而不会被复核、却被当作断链去重追一遍。逐处改：

- `chain`（断链续追）单元只给链不完整的发现和 AI 规则的命中：条件改为 `r["status"] == needs_review` 且（`r["rule_id"].startswith("ai-")` 或 `not r.get("trace_complete")`）。
- `review`（复核）单元给引擎追出完整链、还没有复核或人工结论的发现：条件从 `r["status"] == confirmed` 改为 `r["status"] in (confirmed, needs_review) and r.get("trace_complete")`。
- `records.make()` 目前不保存 `trace_complete`，加上它（取值 `finding["trace_complete"]`），供上面两处判断。旧记录没有这个字段时，用链里是否同时有 `source` 和 `sink` 两步推断。
- `core/asset_graph.py`（第 251 行附近）把 `status == "confirmed"` 直接当作事实等级 `CONFIRMED`。改后：复核成立的算 `CONFIRMED`；引擎链完整但未复核的标 `INFERRED`，界面注明"未复核"。
- `core/sarif.py`（第 38 行附近）按状态给 `error` / `warning`：引擎发现改后是 `warning`，这是预期结果。
- `core/report.py` 的标签表不用改。

### 验收

- `python tests/no_silent_misses.py` 通过。
- 新增测试：引擎链完整的发现状态为 `needs_review`；复核 `uphold` 后为 `confirmed`；复核 `refute` 后为 `needs_review` 且被标为已推翻；人工确认后为 `confirmed`。
- 新增测试：加载一份旧的扫描结果（其中含 `confirmed` 的引擎发现），显示状态为 `needs_review`，文件内容没有被改写，且不会自动产生复核任务。
- 新增测试：`plan()` 对"链完整、未复核"的引擎发现只生成 `review` 单元，不生成 `chain` 单元；对"链不完整"的发现生成 `chain` 单元。
- 现有测试里按旧口径写的断言，按新口径更新，不要放宽断言或为了通过而改：`tests/no_silent_misses.py`（扫描后 `confirmed` 的计数）、`tests/agent_audit.py` 第 568 行附近（"没有复核时引擎的结论回来"期望 `confirmed`）。逐个确认是行为改变导致的。
- README 里"复核"一节同步修改。

## 4. 扫描日志标签页

### 现状

- 顶部的「日志」页（`web/static/pages.js` 的 `logsPage`）显示全局日志文件的最后几百行，每 4 秒轮询一次，没有按任务分组，也没有阶段和耗时。

### 改动

**4a. 新增项目级标签页「扫描日志」。** 在项目页的标签栏（`web/static/projects.js` 的 `TABS`）里，放在「攻击面」之后，路由为 `#/p/<id>/scanlog`。

**4b. 内容。** 按任务分组，每个任务一张卡片：

- 标题行：任务类型、开始时间、总用时、状态。
- 阶段时间线：这个任务经历的每个阶段（`proc.stage()` 设置的文字）、每个阶段的起止时间。需要新增一个按任务记录阶段事件的机制，见 4d。
- 引擎扫描：每段的名称（语言、第几段）、耗时、命中数、是否从断点续跑。
- agent 单元表：单元类型、标题、用时、步数、输入输出 token、结论摘要（现有字段 `note`）。默认收起，点击展开。
- 展开后可以看到这个单元读过的文件列表。

**4c. 与「日志」页的关系。** 顶部的「日志」页保留，仍是全局的原始日志；卡片上提供"在日志中查看"的链接，跳转到「日志」页并带上时间范围过滤。

**4d. 后端。** 新增接口 `GET /api/projects/<pid>/scanlog`，返回：

```
{
  ok: true,
  tasks: [
    { id, kind, label, state, created, started, ended, elapsed_s, stage,
      params: {...},
      events: [ {at: "2026-12-10 09:42:58", text: "污点扫描 1/3（Java）"} , ...],
      parts: [ {name: "Java", seconds: 34.1, findings: 58, resumed: false} ],
      units: [ {kind, title, seconds, steps, usage: {in, out, cached}, state, note, reads: [...]} ]
    }
  ]
}
```

数据来源：

- 任务列表：`core/tasks.py` 的 `Manager.list()`。
- 阶段事件：新增 `core/stages.py`，提供 `record(task_id, text)`，由 `proc.stage()` 在设置阶段文字时一并调用。按任务 id 存在 `.work/tasks/stages/<task_id>.json`，每个任务最多保留 200 条。任务记录被清理时一并删除。
- 引擎分段：在 `core/pipeline.py` 的 `_engine()` 里，把每段的名称、耗时、命中数记到任务上。
- agent 单元：`audit.json` 的 `units`。

任务没有开始、或者控制台重启导致阶段记录缺失时，卡片上如实显示"没有记录到阶段"，不要留空让人误以为任务没有做事。

**4e. 刷新。** 页面打开时加载一次；该项目有任务在运行时每 3 秒刷新；否则不轮询。

### 验收

- 在 `demo/java` 上跑一次完整扫描（引擎加 agent），打开「扫描日志」，能看到每个任务的阶段时间线、引擎分段和 agent 单元。
- 任务运行中打开页面，阶段会自动更新。
- 重启控制台后打开页面，不报错；被中断的任务显示"没有记录到阶段"或已记录的部分。

## 5. 资产图标签页

### 现状

- 项目页的「攻击面」页（`web/static/artifacts.js` 的 `surfaceView`）用两个表格显示端点和依赖。
- `core/asset_graph.py` 已经能建图（应用、技术、版本、依赖、N-day、端点、功能、漏洞类别），存成 Kùzu 数据库，但没有图形化界面。

### 改动

**5a. 新增项目级标签页「资产图」。** 放在「扫描日志」之后，路由为 `#/p/<id>/assets`。

**5b. 图的内容。** 复用现有数据，不新建图：

- 中心节点：应用（项目名）。
- 第二层：模块（按源码目录的一级或二级目录聚合，见 5d）、技术栈。
- 第三层：端点、依赖。
- 发现作为端点和依赖的属性，不单独成节点。一个端点上有高危发现时，节点显示红色标记和数量。

**5c. 样式（参考 ARTEX 的资产覆盖图）。**

- 力导向布局：应用在中心，其余节点受力展开。节点可以拖拽，画布可以缩放和平移。
- 节点按类型区分形状和颜色：应用、模块、技术、端点、依赖。
- 端点节点按审计状态着色：有漏洞为红色，已审且正常为绿色，未审为灰色，可疑为黄色。
- 依赖节点按是否有保留的 CVE 着色。
- 节点可折叠：点击模块节点可以收起或展开它下面的子节点。
- 点击节点，右侧面板显示详情：端点显示方法、路径、所在文件（可点击打开源码）、鉴权、审计结论、关联的发现列表；依赖显示名称、版本、直接或间接、CVE 列表。
- 顶部有筛选：按节点类型显示或隐藏，按状态显示或隐藏，按文字搜索（命中的节点高亮，其余变淡）。
- 节点数量多时（超过 400 个）默认只展开到第二层，并提示"点击模块查看细节"。

**5d. 图库。** 允许使用外部依赖。选择 `d3-force`（ISC 许可证）做布局计算，渲染用 Canvas 2D 自己画。理由：只需要力导向的计算部分，渲染部分自己写可以完全避免把项目里的字符串当作 HTML 渲染，也便于控制大量节点时的性能。把 `d3-force` 的发布文件放进 `web/static/vendor/d3-force.min.js`，由 `index.html` 引入；在它的同目录放一份许可证文本。不引入打包器，不从 CDN 加载。

**5e. 后端。** 新增接口 `GET /api/projects/<pid>/assets`，返回节点和边：

```
{
  ok: true,
  nodes: [
    {id, type: "app|module|tech|endpoint|dependency", label, module, status, file, line, method, path, version, cves, findings}
  ],
  edges: [ {from, to} ]
}
```

数据来源：

- 端点：`core/endpoints.py` 的 `cached()`，以及 `audit.json` 里 `endpoints` 的审计结论。
- 依赖：`projects.load_artifact(path, "triage")` 的 `kept`、`ignored`、`unresolved`，以及 `sca` 来源的完整依赖列表。
- 技术栈：`core/profile.py` 的 `frameworks`。
- 发现：`projects.findings(path, k)`，按文件关联到端点，按依赖名关联到依赖。
- 模块：由端点和依赖的文件路径推导，取源码根之后的前两级目录；不足两级的用第一级。

### 验收

- 在 `demo/java` 和一个多模块项目上打开「资产图」，节点布局合理，能拖拽、缩放、筛选、折叠。
- 点击有漏洞的端点，右侧列出关联的发现，点击发现能打开详情。
- 节点里的文字（来自被审源码）不会被当作 HTML 解析：测试里把一个端点路径设为 `<img src=x onerror=alert(1)>`，确认页面上显示的是文字，没有弹出提示框。
- 400 个以上节点的项目，页面滚动和拖拽不卡顿。

## 6. 代码搜索改用 ripgrep

### 现状

- agent 会话（`dsh-plugin/audit.js`）使用 dsh 自带的 `read` / `grep` / `glob` 工具，其中 `grep` 由 dsh 提供。
- 守卫 `guard()` 对 `grep` 和 `glob` 做路径和密钥文件检查。
- Python 侧也有文本搜索：`core/codeintel.py`、`core/endpoints.py` 等模块用正则遍历文件。

### 改动

**6a. 查找 ripgrep。** 新增 `core/rg.py`，提供：

- `binary()`：依次查找 `RG_BIN` 环境变量、PATH 里的 `rg`、`.work/rg/` 下的可执行文件；都找不到时返回空字符串。
- `available()`：`binary()` 非空。

把 `RG_BIN` 加进 `core/config.py` 的 `PATH_KEYS`。

**6b. agent 会话默认使用 ripgrep。** 在 `dsh-plugin/audit.js` 里注册一个新工具 `sd_grep`，参数与常见搜索工具一致（`pattern`、`path`、`include`、`case_sensitive`、`max_results`），内部调用 `core/rg.py`，由 Python 启动 ripgrep 进程。 ripgrep 不存在时，`sd_grep` 返回明确的错误信息（"ripgrep 没有安装，请使用 grep"），不静默回退；同时在工具描述里说明这一点。

守卫：`sd_grep` 加入 `ALLOWED` 集合；在 `guard()` 里，对 `sd_grep` 做与 `grep` 相同的路径检查和密钥文件名检查。ripgrep 默认会尊重 `.gitignore`，被审项目可以通过它隐藏文件，所以调用时必须加 `--no-ignore`、`--hidden`（不读隐藏目录里的密钥文件除外，见下一条）、`--no-messages`，并且不使用 `--pre`。

**6c. 密钥文件保护不变。** 守卫目前拒绝在 `include` 里写出 `.env`、`.pem`、`.key`、`id_rsa`。改用 ripgrep 后，在 Python 侧再检查一次：把 `SECRET` 正则匹配到的路径段作为 `--glob` 排除规则传给 ripgrep。这样即使守卫被绕过（`open` 模式），密钥文件也不会被读出。

**6d. 前端的代码搜索。** 控制台里目前没有代码搜索功能。本项只要求：发现详情页的代码视图（`codeView`）里，新增一个"在项目中搜索"的输入框，输入文字后在被审项目里搜索，结果以文件和行号列表显示，点击可打开。新增接口 `GET /api/projects/<pid>/search?q=...`，后端调用 `core/rg.py`，参数固定为只读（不加任何会写文件或执行命令的参数），结果上限 200 条，超限时在响应里说明。路径限制在被审项目内；ripgrep 不存在时接口返回"没有安装 ripgrep"，界面上显示这句话，并提示运行安装脚本。

**6e. Python 侧的文本搜索暂不替换。** `core/codeintel.py` 等模块的正则搜索保持原样。它们的结果有测试覆盖，替换的风险大于收益；如果性能需要，另行处理。

### 验收

- `python tests/console_security.py` 通过。
- 新增测试（需要 ripgrep，没有时跳过并打印原因）：
  - `sd_grep` 搜索被审项目内的文件，结果正确。
  - 路径指向项目外时被拒绝。
  - 项目里的 `.gitignore` 不能让搜索漏掉文件。
  - `.env`、`.pem` 等密钥文件不出现在结果里。
  - 被审项目的目录里放一个名为 `ripgreprc` 或 `.rgignore` 的文件，不影响搜索结果。
- 安装脚本（第 9 节）会把 ripgrep 装到 `.work/rg/`，`core/rg.py` 能找到它。

## 7. 红队模式

### 定义

红队模式是一种扫描预设，目标是尽快找到严重和高危的漏洞。开启后：

| 单元类型 | 是否执行 | 说明 |
|---|---|---|
| 接口审计 | 执行，全部接口 | 不减少范围 |
| 断链续追 | 执行 | |
| sink 反向追链 | 执行 | |
| 自由审计（规则、规划、深读、复查） | 执行 | |
| 复核 | 只复核严重和高危的发现 | 中危、低危的发现保留为待复核 |
| 硬编码判真伪 | 不执行 | 低危发现不产出 |
| 依赖 sink 追链 | 只追 CVSS ≥ 9 或 EPSS ≥ 0.95 的依赖 | |
| 补引擎缺口 | 只补会影响上述单元的缺口 | 其余缺口记录为"红队模式下未处理" |

产出：界面上默认只显示严重和高危的发现；中危和低危的发现照常入库，默认隐藏，可以通过筛选查看。报告导出时，红队模式的任务默认只导出严重和高危的发现，并在报告开头注明"红队模式：只包含严重和高危"。

未执行的单元记为缺口，在覆盖率里如实显示"红队模式下未处理"，不得显示成"已覆盖"。

### 改动

- 扫描对话框（`web/static/projects.js` 的 `runDialog`）新增一个开关"红队模式"，默认关闭。开启后，对话框里显示上述规则的简短说明。
- 任务参数新增 `redteam: true`（`core/tasks.py` 的 `submit()` 允许这个参数），随任务保存。
- `core/audit.py` 的 `plan()` 接受 `redteam` 参数，按上表过滤单元；`progress()` 在统计时把未执行的单元计入"未处理"。
- `core/audit.py` 的 `plan()` 接受 `redteam` 参数，按上表过滤单元；`progress()` 在统计时把因红队模式而未执行的单元单独计数，记为"红队模式下未处理"。
- 发现的筛选由前端完成：项目最近一次扫描任务使用了红队模式时，发现页默认选中"严重"和"高"两个严重度，用户可以随时取消筛选。为此，`GET /api/projects` 的返回里每个项目加上 `redteam_last`（最近一次扫描任务是否为红队模式，没有扫描任务时为 `false`）。

### 验收

- 新增测试：红队模式下 `plan()` 不包含 `secret` 单元；`dependency` 单元只包含 CVSS ≥ 9 或 EPSS ≥ 0.95 的；`endpoint`、`chain`、`sink` 和自由审计的单元全部保留。
- 红队模式下复核只处理严重和高危的发现。
- 完成一次红队扫描后，发现页默认只显示严重和高危；取消筛选后能看到全部。
- 覆盖率区域显示未处理的单元数量，不会显示成已覆盖。

## 7b. 复核单元合并（提速，不改变结果）

在分析扫描用时的时候发现：`core/review.py` 的 `run()`（扫描后自动复核）对每条发现单独启动一个 dsh 会话；而 agent 审计里的复核（`core/audit.py` 的 `_due()` 和 `_review_one()`）是同一目录、同一类别的发现每 5 条共用一个会话。

改动：让 `review.run()` 也按"同一目录、同一漏洞类别"分组，每组最多 5 条，用一个会话复核（调用已有的 `review.several()`）。原有的顺序（先复核严重度高的）和每次运行的条数上限（`REVIEW_MAX`）不变。`review.several()` 在只有一条时仍然调用 `review.one()`，行为不变。

注意 `core/audit.py` 的 `_work()` 在 `kind == "review"` 时调用的是 `review.one()`，虽然单元里可能有多条发现。这里改成调用 `review.several()`，传入该单元的全部发现，并把每条的结论分别保存。

### 验收

- `python tests/audit_flow.py` 通过。
- 新增测试：6 条同目录同类别的发现，`review.run()` 只启动 2 个会话。
- 复核结论的格式和保存位置不变。

## 8. 问 agent 改用最近一次对话

### 现状

- 发现详情页的「问 agent」按钮（`web/static/chat.js` 的 `askAbout()`）总是跳到 `#/p/<pid>/chat/new`，新建一个对话。
- 每个项目有一个常驻的 dsh 进程（`core/chat.py` 的 `Dsh`），对话通过它运行；一个对话对应一个 dsh 会话（`session`）。
- 对话可以单独选择模型和推理强度（`options`、`want`）。

### 改动

**8a. 默认续用最近一次对话。** `askAbout()` 改为：取该项目最近一次更新的对话（`chat.listing()` 已按更新时间倒序返回），把这条发现作为引用附加进去，然后跳转到那个对话。该项目还没有任何对话时，新建一个。

跳转后自动把这条发现发给 agent，还是只附上引用等用户输入问题？选择后者：只附上引用，输入框获得焦点，输入框上方显示"已附加发现：xxx"和移除按钮。理由是自动发送会立刻消耗 token，而用户往往想先自己写问题。

**8b. 设置开关。** 设置页新增一项"问 agent 时"：`续用最近的对话`（默认）/ `每次新开对话`。对应的配置键是 `CHAT_REUSE`（`1` 为续用，`0` 为新开），加进 `core/config.py` 的 `OTHER_KEYS`，并在 `web/static/settings.js` 的「其他」分组里显示。

**8c. 沿用原对话的模型。** 续用已有对话时，不改变那个对话原来选择的模型和推理强度。如果用户在设置里改了默认模型，新开的对话用新模型，已有的对话保持不变。界面上在对话的模型选择处显示当前生效的模型（现有功能），不做额外提示。

### 验收

- 新增测试：点击「问 agent」两次，项目下只有一个对话，两条引用都在这个对话里；把开关设为"每次新开"后，点击两次得到两个对话。
- 对话原来选的是模型 A，设置里改成模型 B 后再续用，仍然用模型 A。
- `python tests/chat.py` 通过。

## 9. 一键安装脚本

### 现状

- `README.md` 的「快速开始」只有 `pip install` 和启动两步；Opengrep、Tabby、OpenSCA、gitleaks 需要用户自己下载。
- 引擎查找工具的顺序是：环境变量，然后 PATH 或 `.work/` 下的默认位置。各工具的默认位置不一致。

### 改动

**9a. 新增脚本 `tools/setup.sh` 和 `tools/setup.ps1`。** 功能：

1. 检查 Python ≥ 3.11、Node.js ≥ 18，缺失时给出安装指引并退出。
2. `pip install -r requirements.txt`。
3. 下载下列工具到 `.work/` 下，并校验：

| 工具 | 目标位置 | 说明 |
|---|---|≥|
| Opengrep | `.work/og200/bin/opengrep(.exe)` | |
| Tabby | `.work/tabby/dist/tabby.jar` | 只下载 jar，不构建 |
| gitleaks | `.work/gitleaks/gitleaks(.exe)` | |
| OpenSCA CLI | `.work/opensca/bin/opensca-cli(.exe)` | |
| ripgrep | `.work/rg/rg(.exe)` | 新增 |

4. ripgrep 和 gitleaks 从它们的 GitHub 官方发布页下载；Opengrep 和 Tabby 从各自的官方发布地址下载；OpenSCA 从其官方发布地址下载。具体地址和版本写在一个清单文件 `tools/lock.json` 里（工具名、版本、各平台的下载地址、SHA-256），脚本读取这个清单。
5. 支持 `-Mirror <url>` 参数（PowerShell）或 `--mirror <url>` 参数（bash）：把下载地址里的 `https://github.com/<owner>/<repo>/releases/download/` 替换成镜像地址加相同的路径。设置页「引擎」分组里新增一项"下载镜像"，保存到配置键 `SD_TOOL_MIRROR`；安装脚本从配置文件读取这个值作为默认镜像。
6. 已存在的文件且校验值匹配时跳过；校验值不匹配时重新下载，连续两次失败后报错退出，并提示可以手动下载后放到目标位置。
7. 可选参数 `-SkipTools` / `--skip-tools`：只装 Python 依赖。
8. 国内网络下载 GitHub 较慢时，可以用镜像：参数或设置页里填一个 GitHub 加速地址。默认不使用镜像，直接从官方地址下载；README 里说明怎么设置镜像。

说明：各工具的下载地址、版本和 SHA-256 值由实施者在编写 `tools/lock.json` 时查证官方发布页填写，本文不提供具体值。README 里说明 `tools/lock.json` 需要定期更新。

9. 脚本结束时打印各工具是否就绪，并提示运行 `python web/run.py`。

**9b. 检查脚本。** 新增 `tools/doctor.py`：检查 Python 和 Node 版本、各工具是否找到、dsh 是否安装、模型服务商是否配置，逐项打印结果和修复建议。`web/run.py` 启动时在终端里提示可以运行它。

**9c. 设置页。** 「引擎」分组里的 Opengrep、Tabby、OpenSCA、gitleaks 四项的提示文字里加上"留空则使用安装脚本下载的版本"。

**9d. README 的「快速开始」改写。** 目标是让新用户按文档从零到能扫描。步骤依次是：安装前置条件、运行一键安装、启动、选模型、添加项目、扫描、看结果，每一步都写清楚预期看到什么。不运行安装脚本、手动放置工具的方法保留，现有的「外部工具」一节改为手动安装的说明。

### 验收

- 在干净的 Windows 和干净的 Linux 环境（或 CI 的两种平台）里，从克隆仓库开始，只按 README 操作，能启动控制台并完成一次 `demo/java` 的源码扫描。
- 校验值不匹配时脚本报错，不会把错误的文件放到目标位置。
- `tools/doctor.py` 在工具缺失时给出对应的修复建议。

## 10. 性能

### 现状与实测

在 JeecgBoot（2041 个源文件）上实测：

| 操作 | 耗时 | 原因 |
|---|---|---|
| 切换到「依赖」「攻击面」「agent 审计」标签页 | 3.4 到 7 秒 | 后端每次请求都执行 `audit.plan()`，重建代码索引：读全部源码、找 sink、提取端点 |
| 切换到其它项目标签页 | 数十毫秒到 1 秒 | 每次切换都串行请求项目详情、项目列表和产物 |
| 引擎扫描 | 约 13 分钟 | 每种语言深、浅各扫一遍，是有意的设计 |
| agent 接口审计 | 每个单元中位 11 分钟 | 每个单元 12 个接口，中位 56 步 |
| agent 复核 | 69 个会话共 4.4 小时 | 扫描后的自动复核每条发现单独一个会话 |
| agent 侦察 | 1 个单元，23 分钟 | 204 步 |

### 分析结论

没有发现过度冗余：

- 引擎扫描每种语言跑两遍，是因为深扫在大项目上会漏掉少量链，浅扫能找回来，取并集是有意的设计（`core/pipeline.py` 的 `_deep()`）。
- agent 接口审计的每个单元只读自己负责的控制器文件，没有重复读文件。

有一处例外：扫描后的自动复核每条发现单独起一个会话，可以合并成多个会话共用，见 7b。

除此之外不做会改变结果的优化，例如合并同类接口单元、先侦察再跳过无关单元。下面四项都不改变任何结果。

### 四项优化

**10a. 缓存代码索引。** `core/codeintel.py` 的 `Index` 每次构造都读入全部源码，在 JeecgBoot 上约 2.3 秒。`endpoints.cached()` 有 120 秒的缓存。

做法：在进程内缓存代码索引，扫描任务和控制台请求共用。缓存记录每个文件的修改时间和大小，文件变化时重新建立索引。

实施前先测量：连续两次调用 `codeintel.index(root)`，比较耗时。`tests/languages.py` 里出现了 `codeintel._CACHE.clear()`，说明已经有名为 `_CACHE` 的结构，先弄清它为什么没有在请求之间生效，再修改。

目标：第二次及以后的请求里，`audit.plan()` 的时间降到原来的十分之一以内。

**10b. 进度查询不再重新规划。** `core/audit.py` 的 `progress()` 每次都调用 `plan()`。`GET /api/projects/<pid>/audit` 调用 `progress()`，依赖页和攻击面页都会请求这个接口。另外，`GET /api/projects/<pid>/artifact/<kind>` 在产物有缺口时会调用 `audit.refresh()`，它又调用两次 `plan()`。

做法：

- `refresh()` 把规划结果存进 `audit.json`：总数、完成数、按单元类型的明细，以及规划的时间。现在只存了总数和完成数。
- `progress()` 默认读这些已存的数字，不调用 `plan()`。
- 只在 `refresh()` 被调用时重新规划。现有的调用时机不变：agent 审计任务开始和结束时、引擎任务结束时。另外在「agent 审计」页加一个"刷新"按钮，点击时调用 `refresh()`。
- 产物接口里的 `audit.refresh()` 只在两分钟内没有刷新过时才执行。
- 「agent 审计」页显示"上次更新于 xx 分钟前"。

**10c. 项目页的请求并行发出。** `web/static/projects.js` 的 `projectPage` 里，`load()` 先请求项目详情，再请求项目列表；`draw()` 先请求产物，再请求审计数据。改成同时发出，等全部返回后一次绘制。标签栏上的数字来自项目列表，头部来自项目详情，两者互不依赖。

**10d. 切换过的标签页记住数据。** 同一个项目页里，用户切换标签页时，已经加载过的标签页保留数据，回来时直接显示，同时后台重新请求，返回后更新。有任务结束时，这些标签页的数据作废，下次进入时重新加载。

实现上给 `projectPage` 加一个按标签页名索引的缓存，离开项目页（进入别的项目或别的页面）时清空。

### 验收

- 新增性能测试：同一个进程内第二次调用 `audit.plan()` 的耗时不超过第一次的十分之一。
- 新增测试：`progress()` 不调用 `plan()`（用计数或替身确认）；`refresh()` 之后数字更新。
- 在 JeecgBoot 上，切换到「依赖」和「攻击面」标签页，第二次进入时页面在 1 秒内显示。
- `python tests/audit_flow.py` 和 `python tests/resume.py` 通过：断点续扫和进度显示不受影响。

## 11. 实施顺序

分五批提交，每批完成后对应的测试应当通过。

| 批次 | 内容 | 依赖 |
|---|---|---|
| 1 | 第 3 节（未复核不标已确认）、7b（复核合并） | 无 |
| 2 | 第 10 节（四项性能优化） | 无 |
| 3 | 第 1 节（标题与白话描述）、第 2 节（路由、注入点、PoC） | 第 3 节，两者都改复核的输出 |
| 4 | 第 6 节（ripgrep）、第 9 节（安装脚本、README） | 第 6 节的 ripgrep 由第 9 节的脚本安装 |
| 5 | 第 4 节（扫描日志）、第 5 节（资产图）、第 7 节（红队模式）、第 8 节（问 agent） | 第 4 节用到第 10 节的阶段记录 |

第 7 节的红队模式改变了 `plan()` 的单元，放在性能优化之后，避免两处同时改动规划逻辑。

全部完成后，把 README、`SKILL.md` 和 `dsh-plugin/README.md` 里与本次改动相关的部分同步更新。

## 12. 待办

以下事项本次不做，记入 README 的待办：

- 自动重放 PoC 验证漏洞。它需要运行被审项目，与项目现有的"不运行被审项目"的约定冲突，需要单独设计。
