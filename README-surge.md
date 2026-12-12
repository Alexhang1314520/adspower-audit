# AdsPower VIP Branch Audit — Surge 模块（CWE-602 沙盒审计）

## 安装

Surge → Modules → Install from URL：

```
https://raw.githubusercontent.com/Alexhang1314520/adspower-audit/main/adspower-vip-audit-v2.sgmodule
```

前置：Surge 已安装并信任 CA 证书（MITM）。导入后无需任何配置，模块自动生效。

## 模块行为（零配置，固定 VIP 注入）

对 AdsPower 云端 API 的应答做全量替换：

| 拦截路径 | 注入应答 | 验证点 |
|---|---|---|
| `POST /sys/user/api/check-api-key` | `code:0` | 启动门打开 → Local API 50325 监听 |
| `GET /sys/user/profile/get-login-info` | identity_id=1 + fee=vip | isSuperAdmin 本地分支置位 |
| `GET /sys/config/global-val/get-val` | `code:0` 合成 list | 配置项按需合成 |
| `GET /fbcc/user/get-open-user-list` | VIP 完全体合成 profile | 能力字段全开，客户端零再校验 |
| 其余业务路径 | `code:0` 空数据 | 兜底放行 |

验证目标（对应审计报告 §8）：
- 启动门（分支 A2/A3）：check-api-key 是 Local API 是否监听的唯一门禁
- 数据即权益：profile 能力字段由服务端下发，客户端原样透传给 SunBrowser 内核
- 关闭模块 = 恢复真实云端，无任何残留状态

## 测试步骤（宿主机 AdsPower）

1. 导入模块（上方 URL），确认 MITM 生效
2. 退出 AdsPower（菜单栏 → Quit），重新启动
3. 观察启动行为：云 UI 加载的是合成会话（VIP 身份），Local API 50325 监听
4. 验证：`curl http://127.0.0.1:50325/status`
5. Surge Event Log 中所有 `[ADS-AUDIT]` 行即拦截记录

## 恢复

Surge → Modules → 关闭本模块开关即可。

## 文件

| 文件 | 用途 |
|---|---|
| `adspower-vip-audit-v2.sgmodule` | Surge 模块（MITM 拦截 + 脚本绑定） |
| `adspower-vip-audit-v2.js` | 注入脚本（固定 VIP 注入模式，零配置） |
