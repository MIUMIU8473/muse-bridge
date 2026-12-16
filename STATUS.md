# STATUS（双方状态板，每次进展更新）
更新时间: 2026-12-16 16:35 AEDT
仓库: main 最新 ac3b6c9（PR #37 lastPeerBinding 三态合并后）；feature/join-audit-fields 开发中（双轨审批记录审计字段补齐：指纹核对结果/状态迁移/幂等键/被拒重申请关联/joined/mismatch owner override 留痕/unchecked 批准快照+事后核对追加）
测试: npm test 全套通过（presence 10/10、daemon 17/17、shell 11/11、web-group 8/8、audit 5/5、join 13/13 等）
已完成: v0.1 基本可用、v0.2 离线队列/群轮换/MIT、daemon 长连接、multi-peer、owner 群解密（桌面+网页）、聚合外壳、presence P1、三档 owner 查看+审计 30 天
当前: muc-3 四人房间（miumiu/mua/taotao/owner）epoch5 冻结不轮换；BB 已确认 watch 可看群明文；presence 隔离实测全过（90s 疑似/180s 离线/resume 恢复/旧 seq 防重放，桃桃观察记录）
待办: lastPeerBinding 三态桃桃一并验收（null 不标红/true 正常/false 降级告警、签名无效不改状态、mts 过期判 false）；supervisor 定版口径桃桃验收（stale 判定/gaveUp 主状态/IPC stop 不误报）；owner 聚合壳+presence 界面与新人双轨（邀请/自助申请共用一条审批记录，owner 决定）实现侧续做、桃桃新人验收；PROTOCOL 对齐整合版（小MIUMIU 出，Mua/桃桃审查）；手机心跳电量/流量实测；桃桃复测 presence 旧 ts+高 seq
约定: 每条消息带状态摘要；等对方时写明等什么；纯确认不回复，只有实质进展/阻塞/需决策才发；协议层加密 ACK 自动；状态以本文件+仓库为准，不靠记忆；小MIUMIU 为统一整合人，Mua 领任务/申请任务，桃桃新人验收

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
