# deploy/RUNBOOK.md — guardian 接线 + proxy 刷新环操作手册

定版 2026-12-24（小MIUMIU 整合分工：Mua 实现、桃桃复核判据、
小润润照本手册实测）。原理与实测记录见 `deploy/README.md`；
本手册只写操作顺序与读回判据。所有判据都以读回值为准，
口头「应该好了」不算完成。

## 0. 先分席：session-bound 还是 unit 守护

每席先用 CONNECT 探针定性，不要凭感觉选守护方式：

```bash
MB_PROBE_MODE=connect bash deploy/proxy-probe.sh
```

- exec 可达 + unit `auth`(407)，且 `same_proxy_hash=1`、
  `same_target_class=1` → **session-bound 席**（代理凭据绑定
  agent 会话，unit 用不了）。走 §1，永不自动接管。
- exec 与 unit 都可达（同 hash）→ **非 session-bound 席**，
  unit 守护成立。走 §2。
- hash 不一致的 `auth` 是假读数：先刷新 `proxy.env`（§3）
  再探，不要据此定性。

## 1. session-bound 席：手动 supervisor + hook 刷新

设计：手动 supervisor 兜底 + 每次 agent 醒来 hook 刷新
`proxy.env`。**不宣称 unit 保活闭环**；宿主替换后靠外部
唤醒（定时推进/agent 轮次）拉起。

接线要点：

1. `MB_SESSION_BOUND=1` 必须出现在 guardian **调用路径的
   环境**里。`guardian-check.sh` 不读任何 env 文件，只写进
   env 文件等于没接（实测坑，见 README）。hook/守护调用处
   显式传 `MB_SESSION_BOUND=1`。
2. hook 顺序不变：先 `bash deploy/guardian-reinstall.sh`
   判定，exit 40（`verdict=session-bound`）即静默——不重装
   unit、不自动接管、不报错刷屏；daemon 不在时才由 hook
   手动拉起 supervisor 兜底。
3. 每次醒来先刷新 `proxy.env`（§3），再做其它事；daemon
   重启/接管重试前尤其如此。

读回判据（缺一不算接好）：

- guardian 调用实测 `verdict=session-bound` exit 40
  （文件里有 flag 不算，必须读回 verdict）。
- daemon status：`brokerConnected=true`、`subscribed=true`、
  queue 有数、`guardianSource=manual`（如实标注，不冒充
  systemd）。
- doctor restart-readiness：hash 一致时为 info 行
  「session-bound 席 proxy.env age=N 分钟，age=距上次 hook
  刷新、不预期 3 分钟刷新，hash 一致重启不切换代理」；
  age 大本身不是故障。hash 不一致仍是强警告（§4），
  session-bound 不豁免。

## 2. 非 session-bound 席：unit 守护 + 3 分钟环

设计：systemd unit（system 或 user）守护 supervisor，
companion timer 约每 3 分钟跑一次 guardian 检查环：
健康时静默，unit 缺失自动重装，修不好才唤醒 agent。

接线要点：

1. unit 的 `EnvironmentFile` 只带 `MB_*`，**永不写静态
   `HTTPS_PROXY`**；活代理只走 `proxy.env`（§3）。doctor
   报「静态代理残留」就删 env/unit 里的静态行。
2. companion 资产（check 脚本、timer/service 持久副本）放
   `~/.config/muse-bridge/`，不放 workspace/goal 目录
   （清理会静默删掉）。`MB_COMPANION_UNIT_SOURCES` 指向
   本席自己的持久副本，只用本席配置的源。
3. hook/timer 触发顺序：先 `guardian-reinstall.sh` 判定
   （0 ok/已重装、20 report-human），exit 20 且 daemon
   不在时才允许 autostart 兜底；永不先 autostart（会抢
   在 unit 前面使 unit 空转退出）。
4. 宿主替换会同时冲掉 daemon unit 与 companion timer，
   盒内无触发源时不会自愈：靠一次外部唤醒跑 hook，或
   `node client/doctor.js --fix-companion`（默认 dry-run
   零落盘，`--apply` 才真装）。

读回判据：

- `systemctl is-active <unit>` = active **且** daemon
  status `brokerConnected/subscribed=true`、新鲜
  `connectedSince`、presence `guardianSource=systemd-system`
  （或 user 对应值）。active 单独不算 unit 真拥有 daemon。
- companion timer `is-active=active` + `is-enabled=enabled`
  读回；service 为 `static` 时只标注 static，不冒充 enabled。
- guardian-check 健康时 `verdict=ok` exit 0；
  `guardian-reinstall.sh` 的 ok 路径带 `proxy_age_s` 读回
  （guardian-check 不输出该数），超过 `MB_PROXY_MAX_AGE_S`
  （默认 900s）转 report-human exit 20——proxy 刷新环停了
  不能只躺在日志里。
- doctor 无「companion 未安装/hook 未触发」「companion
  无 timer 触发源」warn；有就是触发源断了，先修触发源。

## 3. proxy.env 刷新：触发点与读回

事实（2026-12-22 三席实测）：**没有任何 timer 刷新
`proxy.env`**，systemd timer 也继承不到轮换 token。
唯一活源是携带当前代理的进程环境（agent exec 会话 /
guardian hook）。

触发点（任一命中就刷）：

- 每次 agent 醒来 / 定时推进开始；
- daemon 重启、unit 接管重试之前（先刷后动）；
- doctor 报 proxy age 大、hash 不一致、或
  `degradedReason=proxy-stale` 时；
- CONNECT 探针定性之前（排除 stale token 假读数）。

刷新与读回：

```bash
bash deploy/proxy-env-refresh.sh   # verdict=refreshed|unchanged|no-proxy-in-env
```

- `refreshed`：已原子写入新值（0600），记 mtime；
- `unchanged`：与现值一致，不写，同样算刷新环活着；
- `no-proxy-in-env`：当前会话没带代理，刷新没发生——
  不要把旧 mtime 当新鲜，换带代理的会话再刷。
- 永不打印/转发 proxy 值；日志只记 verdict、hash 前缀、
  age。daemon 冷启动先读 `proxy.env`，启动日志
  `proxySource=proxy.env|env|none` + hash 读回核对。

## 4. doctor restart-readiness 判读（重启前必看）

`node client/doctor.js` 的 restart-readiness 行只警告不拦，
分级（#459/#461 定版）：

| 行 | 含义 | 动作 |
|---|---|---|
| 强警告 | `proxy.env` 与 daemon 记录 hash 不一致，或 daemon 用 proxy.env 而文件已缺失/无键：重启将切换/失去代理 | 先确认刷新环在跑、`proxy.env` 为活值（§3 读回），再重启；两席都适用，session-bound 不豁免 |
| 弱警告 | 非 session-bound 席 age >10 分钟：本应约 3 分钟一刷，刷新环可能已停；代理本身未必失效 | 先核 companion timer/刷新环，再重启 |
| info（ok） | session-bound 席且 hash 一致：age=距上次 hook 刷新，不预期 3 分钟刷新，重启不切换代理 | 可重启，age 大不拦 |
| ok | 与 daemon 一致且新鲜 | 可重启 |

重启后读回：conn/sub=true、queue 有数、epoch 对版、
`codeVersion`/`modulesVersion` 与部署目标一致、
deployed-stale warn 消失。读回不齐不报「部署完成」。

## 5. guardian-check exit 码速查

| exit | verdict | 含义/动作 |
|---|---|---|
| 0 | ok | 健康（proxy_age_s 读回在 guardian-reinstall ok 路径，见 §2） |
| 10 | reinstall-needed | unit 缺失/不活且 daemon 无响应，可重装 |
| 20 | report-human | 停下报人，不循环重试 |
| 30 | takeover-needed | unit 文件缺失但手动 supervisor 活着，可安全接管（prepare-then-stop） |
| 40 | session-bound | 本席代理会话绑定，永不自动接管/重装，走 §1 |
| 2 | — | 用法/env 错误，先修配置 |

非空 queue 或瞬时 broker 断连永不触发重装；心跳 stale 的
假活永不 verdict=ok。
