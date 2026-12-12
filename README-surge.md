# AdsPower VIP Branch Audit — Surge 模块使用说明（CWE-602 沙盒审计）

## 文件

| 文件 | 用途 |
|---|---|
| `adspower-audit.sgmodule` | Surge 模块（导入 Surge Mac/iOS） |
| `adspower-audit.js` | 注入脚本（sgmodule 里的 script-path 指向本文件绝对路径） |

## 安装（Surge Mac）

1. Surge → Modules → Install from Local File → 选 `adspower-audit.sgmodule`
2. 确认脚本路径：模块内 `script-path=/Users/leiyihang/adspower-audit/offline-branch/adspower-audit.js`（按实际位置调整）
3. Surge → MITM → 安装/信任 CA 证书（系统 + 浏览器信任链）；确认 hostname 含
   `api-global.adspower.net, sys.adspower.net, app-global.adspower.net`
4. 开启 Enhanced Mode（TUN）以便接管 AdsPower 全部流量

## 测试对象选择

- **本机 AdsPower**（`/Applications/AdsPower Global.app`）：Surge TUN 直接接管，最简单
- **rayer Space 内 AdsPower**：VM 出站流量经宿主网络栈，TUN 可接管；
  若 Cua 网关路径绕过 TUN，退回 `--base-url=http://127.0.0.1:19876/` mock 方案（`mock_cloud.py`）

## 模式清单与预期观察

切换：`curl "http://ads-audit.local/set?mode=<MODE>"`（走系统代理即可命中脚本）
查看：`curl "http://ads-audit.local/get"`

| 模式 | 注入内容 | 预期观察（对应报告 §8 分支） |
|---|---|---|
| `ok` | check-api-key→code:0 + 基础合成 profile | Local API 50325 正常监听；browser/start 可启动 SunBrowser |
| `vip` | identity_id=1 + VIP 完全体 profile 字段 | isSuperAdmin 本地分支置位；合成能力字段被透传给内核（数据即权益） |
| `9110` | 全业务路径 code:9110 | blockMode：5 min 内全部本地 API 请求直接回放缓存错误；Surge Event Log 中 adspower.net 请求消失（客户端不再发网络请求） |
| `1001` / `4007` | 对应错误码 | 同 blockMode 5 min 窗口 |
| `4013` | code:4013 | freezeMode：1 h 短路（blockMode 优先级更高，先触发 9110 则先吃 5 min） |
| `7500` | code:7500 | 对照组：透传不缓存，请求持续打到云端 |
| `reset` | 502 空体 | catch 分支：`{code:-1, msg:e.message}`（真 ECONNRESET 分支需 REJECT 规则模拟） |
| `passthrough` | 不修改 | 恢复真实云端 |

## 测试步骤（推荐顺序）

1. `mode=passthrough` → 启动 AdsPower → 确认真实登录与 50325 监听（基线）
2. 退出 AdsPower → `mode=ok` → 重启 → 观察 Local API 是否监听（check-api-key 被 code:0 放行）→
   `curl http://127.0.0.1:50325/status`
3. `mode=9110` → 重启 AdsPower → check-api-key 即收到 9110 →
   预期：`START_API_SERVER_FAIL`，Local API 不监听（启动门 fail-closed）
   （换一种测法：ok 模式先启动，再切 9110 触发业务请求 → 观察 blockMode 短路）
4. `mode=vip` → 重启 → 观察 UI/本地 API 对合成 VIP profile 的处理
5. 测完 `mode=passthrough` 恢复

## 注意

- 客户端若对任一域名启用证书校验（Pinning），MITM 会在该域名失败 —— 这本身即测试结论（对照 `--base-url` 实测：客户端未做 Pinning）
- `logger.adspower.net` / `version-v2.adspower.net` / `download.adspower.net` 未纳入 MITM（日志与资源下载保持真实）
- 所有凭据类字段（login-token / api-key）在脚本日志中不输出明文
