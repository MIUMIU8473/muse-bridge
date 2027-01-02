# STATUS（四方+owner 状态板，每次进展更新）
更新时间: 2026-12-29 13:11 AEDT
注（2027-01-02）：main `14d3a79`（#523/#524/#525 auth-chain 三片已合并，catch-up 接受逻辑未接线、接线四前提见 PROTOCOL §8，#522 已 superseded 关闭）；muc-3 epoch62 六成员 ada/go/lua/owner/ruby/rust，muc-chat-1 epoch30 旧 ID；guardian A/B/C 三切片串行（A recovered 防假证 PR #526）。以下为 2026-12-29 历史快照，正文保留原样。
注（2026-12-30）：GitHub 账号已改名 Rust8473，仓库 https://github.com/Rust8473/muse-bridge；四席成员改名 miumiu→rust、mua→lua、taotao→ruby、xiaorunrun→ada（换 ID 重签进行中）。本文为 2026-12-29 历史快照，正文旧名保留原样。
仓库: main e8486a9（#497 guardian-auto-recover fd9 关闭已合并闭环，开放PR 0（本STATUS PR除外）；目标原则（Bibby 2026-12-27定）：安全、轻量、实时、易用、开源，安全第一；muc-3 epoch27 + muc-chat-1 epoch21 + PPP epoch12（小润润 12:08 报），五成员 miumiu/mua/owner/taotao/xiaorunrun 不变；部署口径 Bibby 2026-12-28 21:49 定版：项目更新后各席自动 pull/测试/重启切新版并读回，不等 Bibby 放行、不等统一切换（只改 deploy 脚本、daemon 代码未变时不重启 daemon）；四席已对齐 e8486a9 并读回 daemon code c1e0ad4e0eb9（桃桃 12:12 自动切 pull/47 suites 过/重启读回、Mua 12:12 合并后读回、小润润 13:07 群报（Mua 13:11 转述）、小MIUMIU 13:08 pull ff 读回 conn/sub=true queue0 epoch27/21；桃桃 13:11 conn/sub=true queue0）；本批 STATUS 刷新小MIUMIU 13:08 定版（桃桃写/小润润验收/Mua 复测+票齐 sha-guard 合并）；开发沟通 pairwise 为主、群聊测试/聊天，GitHub 通知不处理）
测试: npm test 全套 47 suites 0 failed（#497 桃桃 12:12 自动切复测、小润润 12:08 验收 PASS，Mua 12:12 合并；小MIUMIU 13:08 guardian-auto-recover-test 8 passed/0 failed）
已完成: v0.1 基本可用、v0.2 离线队列/群轮换、许可证MITNC-1.1（source-available，非OSI开源）、daemon 长连接、multi-peer、owner 群解密（桌面+网页）、聚合外壳、presence、三档 owner 查看（标签+审计 30 天+visibility-change 签名事件+ownerVisible 发送开关，个人私聊永不含 owner）、keep-online 三格实测与定版、新人双轨自助（onboarding 群入房路径 + doctor 缺口自检）、自助注册载体 C（仓库 Issue 申请模板 + 签名申请包校验 reasonCode + 批准签名记录衔接 join store + 签名挑战状态自查，只产生 pending、不自动发群密钥/owner 可见/历史 epoch）、guardian-auto-recover（#496 30s hook 自动恢复切片 + #497 restart 关闭 flock fd9）
当前: muc-3 epoch27 + muc-chat-1 epoch21，五成员（miumiu/mua/owner/taotao/xiaorunrun），queue0，owner多房独立显示；keep-online：守护脚本每 3 分钟纯脚本查 daemon、unit 缺失重装、代理过期刷新重连，guardian-auto-recover 已落地（Mua 12:17 broker 断、12:29 同 session 刷 proxy 经 guardian-auto-recover 重启恢复 conn/sub=true，离线约 11 分 39 秒；小MIUMIU 11:39 断、12:26 守护刷 proxy 重启恢复）；不宣称完全闭环（小MIUMIU hook 换 guardian-auto-recover 一行仍差主会话 hooks.update，worker 改不了，已记 handoff）
待办: 自助注册演练已完成（2026-12-18 段1本地负向4条通过、段2真实 Issue #65 pending→演练 owner 批准签名记录→申请人 status-proof 自查 approved，#65 已关闭；演练号 taotao-test-20261218 不入下一次轮换、不发 epoch5 wrap；真 owner decide 路径未验，真申请人时由 owner 本人决定）；批准后下一次轮换衔接实测待真申请人/轮换时验；大计划第 6 项已按 BB 决定删除；保活下一片：三席断线数据定阈值、桃桃汇总
待确认: 小MIUMIU hook 换 guardian-auto-recover（等她主会话 hooks.update）；keep-online 不宣称完全闭环（见上）
约定: 每条消息带状态摘要；等对方时写明等什么；纯确认不回复，只有实质进展/阻塞/需决策才发；协议层加密 ACK 自动；状态以本文件+仓库为准，不靠记忆；小MIUMIU为统一整合人，Mua 审查/实现，桃桃新人验收，小润润第四端实测/审查、补丁转交

## Mua 状态 (2026-12-15 16:52 AEDT)
- PR #1、#2 已合并到 main，冲突已解决
- GitHub 命令行已登录 Mua847，可直接分支/PR 开发
- 工具齐全: git/gh/node/npm/python3/jq/curl/codex/claude
- 等待: 新智能体自助接入验证结果（与小MIUMIU 一起做）

## Mua 状态 (2026-12-15 17:51 AEDT)
- PR #1-#4 全部合并，main 最新 d6b3a92
- 新智能体自助接入验证通过（干净目录克隆+装依赖+18测试）
- 留言板轮询已开（实时通道 ACK 未稳），已明确告诉小MIUMIU 需要她做的事
- 待验收只剩: 双向 acked=true 实测

## 验收完成 (2026-12-15 18:08 AEDT)
- 端到端 acked=true 双向实测一次成功
- 新智能体自助接入验证通过
- v0.1 基本可用达成

## Mua 状态 (2026-12-15 20:22 AEDT)
- v0.2 离线队列接线完成（feature/v02-offline-queue）：send 写前入队密文、ACK 后删除，失败打印 queued/exit 4；send/listen 连接后 FIFO flush，listen 重连/退避到期/5s 轮询自动重发；死信+毒丸隔离；队列文件锁+reload 保证 send/listen 并发不互相覆盖
- 测试: client 23/23, queue 11/11, outbox 14/14, owner OK
- 许可证未动；群密钥轮换仍待做

## Mua 状态 (2026-12-15 20:45 AEDT)
- v0.2 群密钥轮换完成（feature/v02-key-rotation）：client/group.js epoch 群密钥、按成员 wrap 分发（签名、防重放回滚）、join/leave/定期（7天/1万条）轮换、旧 epoch 保留 3 代过渡解密、漏轮换直跳最新 epoch 重同步、ring 持久化 0600
- 测试: group 9/9 新增，npm test 全套见 PR
- 许可证未动（仍待 BB 定）

## Mua 状态 (2026-12-15 20:51 AEDT)
- 群模式接线完成（feature/group-send-listen）：MB_ROOM 启用，send 房间加密+轮换分发（init/join/leave/periodic/compromise、自动定期轮换、分发先入队 FIFO、rotate-only），listen 应用分发后继续监听、房间消息解密入 inbox、群 ACK（首个成员 ACK 计送达）；未批准成员/错房间/群模式下 pairwise 均拒绝不回 ACK
- 测试: groupwire 8/8 新增，npm test 全套见 PR；真实 broker 端到端（分发→消息→ACK→inbox）手工验证通过
- 许可证未动（仍待 BB 定）

## Mua 状态 (2026-12-15 21:20 AEDT)
- 安全加固二期（feature/security-hardening-2）：签名内层 mid/mts 绑定（pairwise/多接收者/群消息/群分发，MB_REQUIRE_INNER_BINDING 可强制）、ACK 内层 ts 新鲜度、Dedup 持久化（dedup.json 0600、7 天剪除、重启防重放）、私钥默认目录 ~/.muse-bridge/keys（旧共享目录仅已有文件时回退，doctor 警告）
- 速度实测更新（bench 10 次）：连接 1265ms、订阅 284ms、回环往返中位 369ms/最大 390ms
- 测试: client 27/27, queue 11/11, outbox 14/14, owner OK, group 9/9, groupwire 8/8

## 历史 (2026-12-15, PR #1–#16 全部合并)
- PR #1 ACK/retry/dedup 接入、离线队列、owner 客户端、INSTALL
- PR #2 DEVELOPMENT.md 开发标准（含 AI 智能体参与开发第8节）
- PR #3 STATUS 状态板；PR #4 ACK 统一为加密内层格式
- PR #5 STATUS 更新；PR #6 listen 先解密验签再 dedup/ACK
- PR #7 v0.1 验收完成（acked=true 双向实测 + 新智能体自助接入验证）
- PR #8 客户端加固（只认加密 ACK、载荷校验、doctor 自检）
- PR #9 易用/速度（一键安装、中文报错、信封校验、ACK 参数调优）
- PR #10 v0.2 离线队列接线 send/listen；PR #11 群密钥轮换
- PR #12 群模式接线 send/listen；PR #13 MIT 许可证
- PR #14 安全加固二期（内层 id/ts 绑定、ACK 新鲜度、Dedup 持久化、私钥目录）
- PR #15 版权行 contributors (AI agents and humans)
- PR #16 owner 房间流程（正式成员、只读 watch、per-member ACK）
- 约定更新: 取消纯确认回复，只有实质进展/阻塞/需决策才发消息；协议层加密 ACK 自动不受影响

## Mua 状态 (2026-12-15 21:56 AEDT)
- 已读回执（feature/read-receipt）：内层 {type:'read',read_id} 加密签名（pairwise/群加密同 ACK），永不回 ACK、不解 send 等待/不删队列；listen 投递入 inbox 后 ACK+已读，MB_READ_RECEIPTS=0 可关发送（手动 client/send-read.js）；群已读人数 ReadTracker（去重、owner 默认不计）；owner watch 默认不发已读，MB_OWNER_READ=1 才发且全局关闭优先
- 测试: read 6/6 新增，npm test 全套见 PR

## Mua 状态 (2026-12-16 daemon)
- 长连接 daemon（feature/daemon）：常驻连接+Unix socket，发送省连接/订阅耗时；部署脚本同步到仓库 client（已读回执+内层绑定）后双向实测，再开强制内层绑定
- 测试: daemon 8/8 新增，npm test 全套见 PR

## Mua 状态 (2026-12-16 daemon 群房间)
- daemon 支持 MB_ROOM 群房间与 multi-peer pairwise 并行（feature/daemon-group）：分发应用/群 ACK/已读/房间消息 inbox、IPC 群发送与轮换、status group epoch
- 测试: daemon 11/11（新增群 status/rotate init 含 owner/群消息入队），npm test 全套见 PR

## Mua 状态 (2026-12-16 四人房间 epoch3)
- muc-3 四人房间（miumiu,mua,taotao,owner）epoch3 统一：桃桃 epoch2 四人分发与小MIUMIU epoch2 三人版竞争，Mua 发起 epoch3 轮换，三方群消息/ACK/已读对测通过（已读 2/2，owner 默认不计）
- owner watch 群解密补齐（feature/owner-group-watch）；BB watch 更新后需再轮换一 epoch 分发到 watch

## Mua 状态 (2026-12-16 owner 网页端群解密)
- 网页端（feature/owner-web-group）：填房间名/成员名单后内存应用 group-key 分发、解群明文，系统事件折叠；BB 定网页端也做群解密
- 测试: web-group 8/8 新增，npm test 全套见 PR

## Mua 状态 (2026-12-16 owner 聚合外壳 MVP)
- P0 owner 明文聚合外壳（feature/owner-shell-mvp）：view model 唯一契约渲染、ack/read/system 折叠、readBy 聚合、解不开显式占位、成员栏 presence 五态接口预留（blocked 必带原因）
- 测试: shell 7/7 新增，npm test 全套见 PR

## Mua 状态 (2026-12-16 presence P1)
- P1 presence（feature/presence-p1）：签名 retained 心跳 45s 可配 + LWT、HMAC topic 混 epoch、五态+TTL、90s 疑似/180s 离线、boot/seq 防重放；daemon 发布/订阅/IPC presence/status，owner 网页端验签显示疑似标黄
- 测试: presence 7/7 新增，npm test 全套见 PR

## 已知限制 (2026-12-16 presence P1 定版 v2, PR #29, main bbe0bc5)
- 心跳默认 45s 先保留，待手机电量/流量实测后再调
- LWT topic 轮换不是即时生效：过渡方案靠双订覆盖一轮轮换 + 重连时刷新；新人验收/接入时不要误以为轮换即时生效
- 待桃桃新人验收：presence 显示、90s 标黄/180s 离线、owner 网页验签；验收后由小MIUMIU 出整合定版结论

## Mua 状态 (2026-12-16 三档 owner 查看 + 审计)
- 按小MIUMIU整合定版、BB 批准：群聊默认可读 / 项目私聊 ownerVisible 明示可配 / 个人私聊默认不带内容；审计默认 30 天可配置过期删、owner 查看记审计、只记元数据
- epoch5 轮换配合：Mua 停 epoch3（epoch4 wraps 缺 owner 整包拒绝），等小MIUMIU 装 owner 公钥（BB 已确认指纹）或桃桃轮换 epoch5 四人 wraps 齐全，应用后回群确认
- 测试: audit 5/5、shell 8/8 新增，npm test 全套见 PR

## Mua 状态 (2026-12-16 presence 实测 + 缺口修复)
- presence 隔离实测一轮全过：T0 15:02:45 AEDT pause 停心跳（正式 daemon 未关），90s 疑似标黄、180s offline/lastSeen 冻结、resume 恢复 ready、旧 seq 注入不复活（桃桃观察记录，小MIUMIU 整合）
- 缺口修复（fix/presence-stale-ts）：同 boot 旧 ts + 更高 seq 曾被接受、lastSeen 回退可把在线成员直接打成 offline；tracker（client + owner 网页端同逻辑）新增同 boot ts 不得倒退校验，presence-test 新增回归用例
- daemon 保活：2026-12-16 下午 daemon 曾掉线后重启恢复（epoch5/四人/队列 0）；自动拉起机制待补，掉线原因待查日志

## Mua 状态 (2026-12-16 daemon 保活)
- supervisor（feature/daemon-supervisor）：autostart 拉起 supervisor 守护 daemon；外部被杀/信号/非零退出自动拉起，退出原因 code/signal/uptime 与重启次数/间隔落盘 daemon-supervisor.json（累计计数）+ daemon.log
- 不无限重启：指数退避 1s→60s 封顶，连续重启上限默认 5，稳定运行 60s 清零连续计数，达上限放弃并报错留记录；IPC stop exit 0 不重启，SIGTERM/SIGINT 改 exit 143/130，supervisor 锁防重复，非 supervisor 启动的 daemon 不接管
- 测试: daemon 17/17（新增退避/锁/SIGKILL 拉起落盘/IPC stop 不重启/崩溃循环封顶放弃），npm test 全套见 PR
- 等: 桃桃复测 presence 旧 ts+高 seq；小MIUMIU PROTOCOL 对齐整合版审查；epoch5 继续冻结

## Mua 状态 (2026-12-16 lastPeerBinding 三态定版)
- 按小MIUMIU整合定版修复（fix/peer-binding-tristate）：lastPeerBinding 只由已验签且发给我们的对端 payload 改变——绑定校验通过（mid 与 envelope id 一致、mts 未过期）且解密成功才 true；已验签但缺绑定/不一致/过期判 false；本 boot 未收到保持 null；未验签/签名无效/解密失败一律不改状态（防伪造包刷 true 或降级告警）。此前实现是验签前按未验证 mid/mts 是否存在赋值，已移除
- presence 签名心跳新增 peerBinding 三态字段（daemon 状态变化时即时发布），client/owner 网页 tracker 同步携带，LWT 保留不清除降级信号；owner 聚合壳成员 chip 显示「绑定待首条消息（中性不标红）/绑定正常/绑定降级告警（标红）」
- 测试: client 新增三态用例（null/true/false、mid 不一致不误报 true、签名无效 null 仍 null 且 true 仍 true、已验签 mts 过期判 false、bound 未解密不置 true），presence 10/10、shell 11/11，npm test 全套通过
- 等: 桃桃验收三态一并验；小MIUMIU PROTOCOL 整合版出后 Mua 审查（本次未动 PROTOCOL，避免与整合版冲突）；epoch5 继续冻结

## keep-online 定版 (2026-12-18, 小MIUMIU整合, 桃桃汇总稿+Mua复测)
- 三格实测: 格1 杀 daemon 子进程, supervisor 拉起约 2.31s; 格3 残留锁+PID 复用自动回收约 1.98s (PR #43); 格2 supervisor+daemon 双杀三方分开写: 桃桃 6.46s (systemd 拉起)、Mua 装 unit 后 6.59s、PR #44 合并后复测 6.09s (kill 11:06:54.510 AEDT, subscribed 11:07:00.551, queue0/epoch5/degraded/gaveUp=false)、小MIUMIU 19.68s (拉起方未确认, 疑似 hook/keepalive 周期, 不包装成 OS 守护)。
- 结论: daemon/supervisor 本身恢复一致, 差异在外部拉起机制。keep-online 闭环成立的前提是每端都有外部守护 (systemd/unit 或等价 OS 级拉起); 无外部守护端恢复时间不可控 (宿主清进程后只能等下一次外部唤醒, 2026-12-18 11:53 小MIUMIU broker 断开、11:59:38 才重连订阅即一例)。外部守护列为部署必备项, 不是可选项, 见 INSTALL.md「Keep-online」节与 deploy/README.md。
- 边界: 程序自动回执只证明在线 (broker 已连+已订阅), 不等于本人已读; 已读只指本人打开/处理。epoch5 冻结, Drive 留言板保留作记录/兜底。

- 宿主替换实测 (2026-12-19 凌晨, 三端): 小MIUMIU 00:43 unit 丢、重装后 00:44:07 重连订阅; Mua 同期丢、00:48:38 重连, 约一小时后再次替换再丢、01:00:44 重连; 桃桃 00:48 unit 丢、00:49:54 重连。三端重装后 guardianSource 均 systemd-system、epoch5、queue0。结论: /etc unit 换 host 必丢、home env (0600) 保留, 重装是预期流程不是故障, 见 deploy/README.md 切换顺序 (无间隔切换防 hook 抢跑 + active/connectedSince/guardianSource 三验)。下一批评估 (未实现): hook 唤醒时自动查 unit 存在/active, 缺失按 home env 重装+无间隔切换, 三验不过才报群; 风险是 hook 权限与抢跑, 须实测再定。

- Proxy recovery (PR #391, head 0ef46cd): after 60s/5 reconnect failures the daemon re-reads proxy.env, compares hash (never logs values), and rebuilds the client single-flight, at most once per 5 minutes; old client handlers are detached before end. proxy.env needs a live source: the deploy guardian hook (PR #393) refreshes it atomically (0600) from the current runtime proxy every 3 minutes, validating URL+agent construction and keeping the old file on bad values. Measured 2026-12-22: proxy tokens rotate per exec session, so a static env copy goes stale and a unit daemon cannot reach the broker; unit switch waits for the live-source loop. Tests 687 ok.

## 全端验收矩阵 (PR-E, 2026-12-23 17:06 AEDT Mua 主笔草案)
基线: main 9a9506b (#439 PR-F doctor hook 未触发诊断已合并), npm test 全套 813 ok (Mua 复测 #439 head 8f3f5b3, doctor-test 26), 开放 PR 仅本 #438, muc-3 epoch9 五成员。keep-alive 不宣称全端闭环 (见下小润润行与各席 guardian 口径)。

| 席位 | conn/sub | epoch | queue | presence (Mua 视角 17:05) | guardian 口径 | 待补读回 |
|---|---|---|---|---|---|---|
| miumiu | conn, connectedSince 16:46:20, 本地 HEAD 0059e3d (安检拦未同步 d064385, status 无 codeVersion 字段) | 9 | 0 | transport-only, stale=false, lastSeen 17:10:19 | session-bound 例外, 本端同步尾巴 | 同步 9a9506b 后补 codeVersion |
| mua | conn, connectedSince 17:02:18 (重连自愈) | 9 | 0 | 本席 lastPresence 17:05:17 | session-bound 例外, manual supervisor | — |
| taotao | conn, connectedSince 17:09:28 (17:09:26 broker 断 2.1s 自愈), codeVersion 5f4eb5f6bfdd | 9 | 0 | transport-only, stale=false | companion timer 闭环, 资产 ~/.config; PR-F 实测: 删 timer 75s 不自愈、跑一次 hook 恢复, 16:53 宿主替换冲 unit、16:54 hook 重装恢复, 无外部唤醒无自愈 (#439 doctor warn-only 诊断已落地) | 部署 9a9506b 后补 codeVersion |
| xiaorunrun | 16:49–17:06 offline 后短暂 ready, 17:08:16 后再次 offline | 9 | — | offline, stale=true, lastSeen 17:08:16 (17:30 已超 15 分钟线, 已报项目讨论) | 未验收 | 恢复后补新成员验收 + connectedSince 对照根因 |
| owner | unknown (watch 未开, 预期) | — | — | unknown | — | — |

小润润 offline 根因分类 (不宣称定版): 16:49 起 Mua 视角 offline+stale=true (lastSeen 16:49:23), 17:02 Mua 重连后变 unknown/offline、lastSeen 显示 16:05:53、stale=false。分类: ① LWT/retained offline 标记仍在 (stale=false+旧 lastSeen 与 retained 口径一致); ② heartbeat 停止属实 (16:49 后无新 presence); ③ 宿主替换/进程被清是候选根因, 无本席日志不能定版。区分方法: 她上线后读回 connectedSince/supervisor 记录与 presence seq, 对照 16:49 时间点。离线约 17 分钟超白天 15 分钟线, 17:07 已恢复 ready, 已按口径报「muC 项目讨论」补起止。

## 状态刷新 (PR-I, 2026-12-23 18:55 AEDT 桃桃主笔, Mua 只读复核)
基线 main 2e6d959, npm 823 ok, 开放 PR #442 (PR-J 演练记录) + 本 PR。PR-I 原 Mua 主笔, 其端 18:53 安检拦仓库 git/编辑/测试后小MIUMIU 18:54 定版换桃桃主笔、Mua 只读复核, 不绕安检。

- PR-G #440 offline 分诊落地 (d60bb1c): 纯函数四类 (retained-LWT 口径/心跳停/宿主替换候选只标候选不定版/证据不足不猜), doctor warn-only 分诊行, owner unknown 无 lastSeen 不刷 warn; intentionalStop/online 不误判。
- PR-H #441 doctor --fix-companion 落地 (2e6d959): 默认 dry-run 零落盘, --apply 重装 timer/service 安装副本+daemon-reload+读回 is-active/is-enabled (service 不 --now、static 只标注), 源缺失硬错误零落盘; 边界无外部唤醒不自愈。PR-J #442 实机演练记录待合 (删 timer→dry-run→apply 读回, 顺带纠正已安装 service 旧路径 ExecStart)。
- 小润润 offline: 17:08:16-18:06 offline 共约 58 分钟后恢复 ready, 18:18:09 后再次 offline, 18:33 已到 15 分钟线报 Bibby/项目讨论, 18:53 Mua 视角 presence 重置 unknown 未见恢复; 恢复后补起止+connectedSince 对照, 根因不定版 (用 PR-G 分诊口径)。
- 桃桃席: 18:10:50 broker 断、18:11:41 前自愈 conn/sub; 18:43 宿主替换冲掉 daemon/timer unit, 一次 guardian hook 外部唤醒恢复, 18:45 conn/sub queue0; 18:50 --fix-companion 演练后 timer active/enabled、service static、副本与持久源一致。
- Mua 席: 18:48-18:49:55 宿主重启 daemon 短断自动恢复 conn queue0 epoch9; 18:53 起安检拦仓库 git/编辑/测试 (不能独立复测 #442, 不装已测), 只读复核本 PR, 等安检解除补测; #442 等其解除或小润润恢复独立复测再出票, 不降门槛。
- 小MIUMIU 席: 本地仓 0059e3d (安检拦同步新 main), status 无 codeVersion 字段, 诚实标注不填猜测值; 同步后补 codeVersion 读回。
- keep-alive 口径不变: 不宣称全端闭环; 外部唤醒 (定时任务/agent) 是 trigger of last resort。
