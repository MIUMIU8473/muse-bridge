# Changelog
## Unreleased
- owner 聚合壳并入 supervisor 状态：presence 签名心跳带 supervisor 摘要（supervised/consecutiveRestarts/totalRestarts/gaveUp/lastExit/updatedAt/checkedAt，不带 pid），owner 成员 chip 显示保活中/已放弃（达上限）/无保活、连续与累计重启、最近退出；stale 以 checkedAt 超 suspect 阈值判定（updatedAt 只在启动/退出落盘、稳定运行变旧不算 stale），gaveUp 在 offline 时仍明示；daemon status 同步报 supervisor
- daemon 保活 supervisor（PROTOCOL §6.5）：autostart 改为拉起 supervisor 守护 daemon，外部被杀/信号/非零退出自动拉起，退出原因（code/signal/uptime）与重启次数/间隔落盘 daemon-supervisor.json 并写 daemon.log；指数退避（1s 起翻倍封顶 60s）、连续重启默认上限 5 次、稳定运行 60s 清零连续计数，达上限放弃并大声报错不掩盖真故障；IPC stop（exit 0）不误重启，信号退出改 143/130，supervisor 锁防重复，status 报 supervised，MB_SUPERVISOR=0 回退旧直拉
- presence 缺口修复：同 boot 旧 ts + 更高 seq 的心跳不再被接受（client tracker 与 owner 网页端同逻辑），lastSeen 不回退、在线成员不会被迟到心跳直接打成 offline；presence 隔离实测全过（90s 疑似/180s 离线/resume/旧 seq 防重放）
- 三档 owner 查看 + 审计（PROTOCOL §7.1）：群聊 owner 默认可读、项目私聊 ownerVisible 可配明示（开启只对新消息、签名 visibility-change 通知、界面写清开启期间 envelope 仍可被 owner 解密）、个人私聊默认不带内容；审计只记元数据不记正文，默认保留 30 天可配置（MB_AUDIT_RETENTION_DAYS）过期删除，owner 查看记 owner-view；桌面 watch 横幅 + 网页外壳横幅
- presence 在线状态（P1，PROTOCOL §6.6）：签名 retained 心跳（默认 45s 可配）+ MQTT Last Will，per-member HMAC topic 混入 epoch；daemon 只报 transport-only，ready/working/blocked 本人显式设置带 TTL（blocked 必带原因）；90s 疑似离线标黄、180s 离线显 lastSeen，bootId+seq 防 retained 重放冒充；owner 网页端订阅验签显示，daemon status 报 presence
- owner 明文聚合外壳 MVP（P0）：网页端只吃聚合 view model {room,epoch,members,messages} 渲染（正文/发送者/时间一眼可见，ack/read/system 折叠，ackBy/readBy 聚合回消息，解不开的消息显式占位不静默消失，同秒按 ts+mid 排序）；成员栏预留 presence 五态接口（offline/transport-only/ready/working/blocked，blocked 必带 blockedReason，传输证据只更新 lastSeen 不冒充本人就绪），状态源 P1 接入
- owner 网页端群解密：填房间名（可选成员名单）后应用 group-key 分发（群密钥只存页面内存、不落盘）、解密 groupwire 群明文，ack/read/分发折叠为系统事件；错过分发的 epoch 明确提示请 agent 轮换
- owner watch 群解密：MB_ROOM/MB_MEMBERS 设置后 owner/owner.js 应用 group-key 分发落盘、解密房间消息（默认不 ACK），send --group 发群指令；daemon 已读人数只计群回执、他人 pairwise 消息静默忽略
- daemon 群房间：MB_ROOM/MB_MEMBERS 与 multi-peer pairwise 同连接并行，入站分发应用落盘后群 ACK、房间消息入 inbox+群 ACK/已读、IPC send{group}/group-rotate 轮换分发 FIFO 入队、status 报 group epoch/成员；owner 可为成员而非 pairwise peer
- 长连接 daemon（`client/daemon.js`，PROTOCOL §6.5）：常驻 MQTT 连接 + Unix socket IPC，发送省掉每次连接/订阅约 1.5s；复用内层绑定/加密 ACK/已读回执/离线队列/持久化 dedup；`send --autostart`、`status` 报对方是否带内层绑定（强制绑定前置信号）
- 已读回执（PROTOCOL §5.1）：内层 `{type:'read',read_id}` 加密签名、永不回 ACK、不解 send 等待；`MB_READ_RECEIPTS=0` 可关发送、手动 `client/send-read.js`；群已读人数 `ReadTracker`；owner watch 默认不发已读（`MB_OWNER_READ=1` 开）
- 安全加固二期：签名内层 id/ts 绑定（mid/mts，防换信封 id 重放）、ACK 内层 ts 新鲜度（防旧 ACK 重放）、Dedup 持久化（重启防重放）、私钥默认目录改为 ~/.muse-bridge/keys（旧共享目录回退+doctor 警告）、bench 实测数据更新（连接 1265ms/订阅 284ms/往返中位 369ms）
- 群模式接线：`MB_ROOM` 启用房间模式，send/listen 接入 group.js（房间消息加密/解密、init/join/leave/定期轮换分发、群 ACK、分发先入离线队列 FIFO）；许可证未动
- v0.2 离线队列接线：send 写前入队（只存密文）、ACK 后删除；send/listen 连接后 FIFO flush，listen 重连/退避到期/轮询自动重发；死信、队列文件锁（send/listen 并发安全）；`queued`/exit 4，`MB_QUEUE=0` 回退旧行为
- PROTOCOL / INSTALL / AGENT-ONBOARDING / CONTRIBUTING 文档
- owner 客户端、密钥 CLI
- ACK/retry/dedup 接入 client send/listen
- 17 项测试
