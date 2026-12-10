# 到期归档与可复核保留（第 1 版）

调查案件的保存周期可能长于部分采集字节被批准的保留期。到期后，系统在同一案例目录内完成**可复核的到期归档**：原始帧与本地敏感标签被清除，但旧的固定集合（pin）仍可凭标签剥离的保留事实复查，裁决保持一致；清理对象、保留证据、归档事实与迟到补送全部可核对。

所有时间均使用与 CRLY `SYNC` 帧同一坐标的无符号 64 位墙钟纳秒十进制字符串，由操作命令显式给出评估时刻（`at-ns`），工具不读取本机时钟，因此流程可离线、可重放、可测试。

## 目录对象

案例目录下新增四个内容寻址命名空间（对象名均为规范字节的小写 SHA-256，写入采用暂存文件 + fsync + 硬链接一次可见）：

| 命名空间 | 格式 | 内容 | 是否含原始帧/标签 |
| --- | --- | --- | --- |
| `retention/` | `relay-retention-plan/1` | 经批准的保留计划：批准引用、签发时刻、每条捕获的到期时刻 | 否（仅摘要与时间） |
| `retained/` | `relay-retained-evidence/1` | 标签剥离的裁决事实投影：端点坐标、声明的摘要/类别/可见性、工作归属、诊断、时钟摘要，以及受影响 pin 的清理时裁决投影 | 否（无原始帧、无标签文本） |
| `archives/` | `relay-archive/1` | 归档提交记录（归档事实）：计划引用、评估时刻、保留包摘要、被清除对象清单（摘要/流/字节数/到期时刻）、pin 裁决指纹 | 否 |
| `supplements/` | `relay-supplement-receipt/1` | 清理后补送件的元数据回执（`archived-replay` 或 `late-variant`） | 否 |

`captures/`、`pins/`、`capsules/` 与既有语义不变。归档只删除计划到期清单中的 `captures/<digest>` 对象；pin、凭证、计划、保留包、归档记录与补送回执永不被归档流程删除。

## 保留计划文件

`retention-plan <case> <plan-file>` 接受操作者编写的 JSON（键序与空白不限，入库时规范化）：

```json
{
  "approval": "RET-2027-008 / 数据保留委员会批准号",
  "issuedAtNs": "18014398509481997000",
  "items": [
    { "capture": "<64 位小写 SHA-256>", "expiresAtNs": "18100000000000000000" }
  ]
}
```

- `approval` 为 1–200 字符的批准出处文本；`issuedAtNs`、`expiresAtNs` 为 u64 十进制纳秒。
- `items` 为 1–256 条，按 `capture` 字典序排序且唯一；`expiresAtNs` 不得早于 `issuedAtNs`。
- 登记时逐条校验 `captures/<capture>` 存在且摘要匹配；否则返回 `PLAN_CAPTURE_MISSING`。
- 规范信封为 `{"format":"relay-retention-plan/1","approval":...,"issuedAtNs":...,"items":[...]}` + 换行，对象文件名即规范字节的 SHA-256；重复登记相同计划返回 `present`。

## 归档状态机与崩溃安全

`archive <case> <plan-digest> <at-ns>` 对所有满足 `expiresAtNs <= at-ns` 的条目执行：

1. **准备阶段（不删除任何原件）**：读取并校验每个到期捕获；由重建结果生成标签剥离的保留投影；枚举引用本批捕获的全部 pin，用当时的完整证据运行既有裁决引擎，保存每个 pin 的规范裁决投影与裁决指纹；先持久化 `retained/` 保留包（fsync + 目录同步），再持久化 `archives/` 提交清单。归档清单是**提交点**：它一旦可见，本次清理即可恢复。
2. **清除阶段**：对清单中的每个 `captures/<digest>` 执行幂等 `unlink` 并同步目录；`ENOENT` 视为 `absent` 而非错误。

中断与重试的收敛规则：

- 提交点之前中断（含保留包已写、清单未写）：重试时重新生成确定性的保留包（相同输入 → 相同字节 → `present`），再写清单并清除。
- 提交点之后、清除完成前中断：重试按 `(plan, atNs)` 找到同一归档清单，先校验计划与保留包链完整，再幂等补齐删除；回执状态为 `resumed`。
- 所有到期条目均已被更早的归档覆盖：返回 `already-archived` 并确保原件缺失。
- 到期捕获缺失且无任何归档覆盖：抛出 `ARCHIVE_GAP`，不删除其他对象——这把"无保留证据的消失"与"意外损坏"区分为可核对的异常，而不是静默状态。

与调查查询并发时，提交点（清单）的持久化先于任何 `unlink`。`audit-pin` 对每个 pin 成员先探测原件：原件仍在则按既有字节路径裁决；原件已失但有有效归档则从保留包重建等价流；两者皆无则保留基线的 `invalid-evidence`（如 `ENOENT`/`OBJECT_DIGEST`）发现。因此查询不会观察到"原件已去、保留证据不可验证"的中间态。

## 旧固定集合复查

`audit-pin <case> <pin-digest>` 自动具备归档感知：

- pin 成员已归档时，用保留包中的端点/工作/诊断事实构造与 `reconstructStream` 同构的流（u64 时间还原为 BigInt，TAKE 与工作记录的对象引用接线保持一致，因果环图的对象恒等与局部顺序语义不变），仍由同一个 `evaluateCase` 裁决。
- 输出在原有 `relay-audit/1` 报告之外，仅当案例存在归档相关成员时附加 `availability` 数组，逐条给出 `state`（`live` / `archived-raw-removed` / `live` 附带归档指针）、`archive`、`retained`、`stream`、`archivedAtNs`；被归档流的 `streams[].retention` 标注 `{state:"raw-removed", archive, retained, archivedAtNs}`。
- 健康的批准归档不产生 `findings`，CLI 退出码仍为 0；保留包缺失/损坏产生 `retained-evidence-invalid` 发现（退出码 1），与"原件被批准清除"明确区分。
- 裁决投影只含票据、状态、耗时、可见性、摘要/类别出处、工作归属与因果环路径，**不含标签文本与原始帧十六进制**。清理前后同一 pin 的裁决投影（`projectVerdicts`）必须逐字段一致；`archive-verify` 会重放并与归档时冻结的投影及裁决指纹三方核对。

`records <case> <digest> ...` 对已归档摘要返回 `RAW_ARCHIVED`（退出码 1，详情含归档与保留包摘要），明确表示原始字节已不可重新检查，而不是伪装成读取成功或普通缺失。

## 迟到补送与冲突

清理后通过既有 `ingest` 到达的同流补送件分两类处理：

- **与已归档摘要字节相同的重送**：摄入层在写入 `captures/` 前检查归档登记；命中则不复活原件，返回 `status: "archived-replay"`（含 `archivedBy`、`retained`），并在 `supplements/` 写一条仅含元数据的回执。已归档私有字节不会因补送重新出现在旧 pin 集合中。
- **同流的新有效内容（新摘要）**：按基线规则正常存入 `captures/`，同时写 `late-variant` 回执。`retention-status` 将其与归档历史按流标识关联，比较声明绑定（句柄→摘要/类别/可见性）与端点工件绑定，给出 `lateSupplements[]` 与 `contradictions[]`；存在语义矛盾时输出 `late-stream-conflict` 发现（CLI 退出码 1）。它被标记为**归档后的迟到冲突**，不会被当作该流的首次观察；旧 pin 只引用固定摘要列表，永远不会加载新补送件，其历史结果不被改写。

普通 `audit` 仍只枚举当前 `captures/` 对象（基线契约不变）：清理后它如实反映当前活动集合（例如只剩迟到件）；跨归档边界的历史核对走 `audit-pin`、`retention-status` 与 `archive-verify`。

## 核对命令

```sh
# 登记批准的保留计划（计划文件为操作者批准件）
node cli/relay.mjs retention-plan <case> <plan.json>
# 到期归档（at-ns 为评估时刻的 u64 纳秒）；可安全重试
node cli/relay.mjs archive <case> <plan-object-digest> <at-ns>
# 汇总计划、归档阶段、逐对象可用性、迟到补送与异常
node cli/relay.mjs retention-status <case>
# 独立校验一条归档的链完整性、清除状态与受影响 pin 的裁决重放
node cli/relay.mjs archive-verify <case> <archive-object-digest>
```

`retention-status` 与 `archive-verify` 在发现链损坏、清除未完成、归档复活、迟到冲突或裁决漂移时返回 1 并在 JSON `findings` 中给出可核对的代码与指针；参数错误仍为 2。

端到端叙事验收：

```sh
npm run acceptance:retention
```

测试见 `tests/retention.test.mjs`，覆盖计划校验、全量/部分归档、裁决一致性、中断恢复与查询并发、bundle 提交前崩溃、缺口/损坏区分、迟到冲突、重送拦截与因果环保留。
