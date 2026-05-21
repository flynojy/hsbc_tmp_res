# 智能代码评审系统任务书

## 项目目标

建设一个面向 PR/MR 的智能代码评审系统。系统必须先执行合规审计，再构建 Evidence Pack，随后由需求一致性、逻辑功能、编码规范、网络安全四类 Agent 分析，最终由 Synthesis 层统一生成风险评分、门禁结果和 Markdown 报告。

## 王鹏专项职责

王鹏负责合规审计与门禁底座：

- 在所有 Agent 前完成输入脱敏、权限检查、审计编号生成。
- 对所有工具、模型、沙箱、Agent 调用记录输入哈希、输出哈希、版本和证据引用。
- 汇聚并标准化 SARIF 2.1.0。
- 提供高危阻断、低置信度人工复核、普通问题评论的门禁策略。
- 根据 audit_id 支持审计回放。

## Sprint 交付

### Sprint 1：端到端骨架

- `/api/v1/reviews` 可返回 audit_id、risk_score、gate decision、Markdown report。
- 合规模块完成基础脱敏、审计日志和默认门禁策略。
- 四类 Agent 返回统一 `AgentResult`。

### Sprint 2：工具型 MVP

- 接入真实静态工具后统一转成 `Finding`。
- SARIF 汇聚要支持去重、指纹、版本和规则记录。
- 高危安全问题阻断，普通问题生成 PR 评论。

### Sprint 3：上下文增强

- Evidence Pack 包含函数、调用链、测试、Schema 或契约证据。
- 审计 Evidence Pack 的输入输出哈希和充分性等级。
- Agent 输出必须引用 Evidence Pack。

### Sprint 4：LLM 与验证闭环

- 记录模型版本、prompt 版本、输入输出脱敏记录。
- 人工复核轨迹影响最终门禁。
- 支持完整审计回放和合规复盘指标。
