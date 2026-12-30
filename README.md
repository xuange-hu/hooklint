# hooklint

![tests](https://img.shields.io/badge/tests-13%20passing-brightgreen)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**30-second pitch (copy-paste)**
Review the agent lifecycle hooks before they run, not after they hurt you. hooklint statically audits PreToolUse / PostToolUse / Stop hook configs for dangerous commands, missing exit-code constraints that make failures fail open, rules silently disabled, and over-broad permissions — every finding carries a rule ID and a hook index with line number you can open and check. Zero-dependency Python, one command, exit=1 on critical for CI.

> **静态审查 Agent 生命周期 Hooks 配置，让危险命令、缺失退出码与静默失效无处藏身。**

**解决谁的什么痛点**：hooks 在生命周期边界执行 shell 命令，若缺退出码约束或配了危险命令，会静默放行危险操作；规则失效时无人察觉。

## 为什么需要它

hooks 在生命周期边界执行 shell 命令，若缺退出码约束或配了危险命令，会静默放行危险操作；规则失效时无人察觉。

hooklint 把这些信号变成**可复核的证据**：每条结论带 `file:line` 与规则 ID，
你不必信任工具，可以自己验证。

## 快速开始（中文）

```bash
# 1. 安装（零依赖，Python 3.10+）
pip install -e .

# 2. 跑一次审计（用自带的真实夹具）
hooklint --input config/hooklint.json --fail-on none

# 3. 接入 CI 门禁
hooklint --input config/hooklint.json --fail-on critical
```

输出含 hooks/by_event/findings，每条带 config:line 与规则 ID

## Installation

```bash
pip install -e .
```

Requires Python 3.10+. Zero third-party dependencies.

## Quick Start

```bash
hooklint --input config/hooklint.json --fail-on high
```

## Rules

| 规则 ID | 级别 | 说明 |
|---|---|---|
| `HK001` | critical | hook 调用破坏性 shell 操作 |
| `HK002` | high | hook 缺退出码约束，失败时 fail open |
| `HK003` | high | hook 触及网络或凭据敏感路径 |
| `HK004` | medium | hook 规则被静默禁用或被后续规则遮蔽 |
| `HK005` | medium | hook 权限范围过宽 |
| `HK006` | low | hook 条目缺少事件名或 matcher |

## Design identity

- **Evidence-based output** — every finding carries a `file:line` and rule ID, reproducible not trusted.
- **Silence is failure** — skips and zero-results always emit a visible note.
- **text/json share one Report** — both exits give the same conclusion.
- **Zero dependencies** — standard library only.

## Limitations

- 输入格式为 JSON 台账/清单，不直接解析各 AI CLI 的原生日志格式。
- 阈值（ceiling/tolerance）为默认值，需按实际环境调参。
- 不做运行时拦截，只做离线审计与门禁判定。

## License

MIT
