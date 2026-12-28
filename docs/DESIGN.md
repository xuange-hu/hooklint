# Design — hooklint

## 设计身份

**证据式输出**：每条结论必须带 `file:line`（或 `task:line` / `skill:line` / `ledger:line`）
与规则 ID，让结论可复核而非被信任。

**静默即失败**：跳过、返回零结果、无上限输出，都比显式报错更危险。
所有跳过路径都产出可见提示，输出有上限且写出被抑制数量。

**text/json 双出口共用同一份 Report**：两个出口必须给出同一结论，
避免「同一命令一个退出码一个裸栈」。

**零第三方依赖**：能在标准库内实现的解析不引第三方包。

## 规则表

| 规则 ID | 级别 | 说明 |
|---|---|---|
| `HK001` | critical | hook 调用破坏性 shell 操作 |
| `HK002` | high | hook 缺退出码约束，失败时 fail open |
| `HK003` | high | hook 触及网络或凭据敏感路径 |
| `HK004` | medium | hook 规则被静默禁用或被后续规则遮蔽 |
| `HK005` | medium | hook 权限范围过宽 |
| `HK006` | low | hook 条目缺少事件名或 matcher |

## 数据流

```
config/hooklint.json  →  analyze()  →  Report  →  text / json 渲染  →  --fail-on 门禁
```

`analyze()` 是纯函数，输入 dict 输出 Report，无副作用，便于测试。
