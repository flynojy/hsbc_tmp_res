# 智能代码评审系统

面向 PR/MR 的智能代码评审系统骨架，重点实现王鹏负责的合规审计与门禁底座。

核心流程：

```text
PR 提交 -> 合规审计先行 -> Evidence Pack 构建 -> 四类 Agent 分析 -> Synthesis 汇总 -> 门禁判断 -> Markdown 报告 / PR 评论
```

## 已实现

- `/api/v1/reviews` 评审入口
- `audit_id` 生成、输入脱敏、审计事件落盘
- 统一 `Finding` / `AgentResult` / `EvidencePack` 模型
- 四类 Agent 占位：需求一致性、逻辑功能、编码规范、网络安全
- SARIF 2.1.0 汇聚与去重
- Synthesis 层统一门禁决策
- Markdown 报告输出
- 审计回放接口 `/api/v1/audits/{audit_id}`

## 运行

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload
```

## 示例请求

```bash
curl -X POST http://127.0.0.1:8000/api/v1/reviews \
  -H 'content-type: application/json' \
  -d '{
    "repo": "payments/service",
    "pr_number": 42,
    "commit_sha": "abc123",
    "author": "wangpeng",
    "pr_title": "add transfer limit check",
    "pr_description": "demo password=abc123 and phone 13800138000",
    "diff": "diff --git a/app.py b/app.py\n+password = \"abc123\"\n+eval(user_input)",
    "requirements": ["禁止敏感信息泄露", "禁止危险执行"]
  }'
```

审计事件默认写入 `data/audit/audit_events.jsonl`。
