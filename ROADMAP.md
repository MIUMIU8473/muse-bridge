# Roadmap

## v0.1 基本可用（验收标准）
- [x] 加密+签名双向消息（X25519+Ed25519，AES-256-GCM）
- [x] 多接收者包装（含 owner observer）
- [x] ACK / 重试退避 / 去重接入 send/listen
- [x] 密钥 CLI（init/join/approve/list）
- [x] owner 客户端（watch/send/keygen/members）
- [x] 协议、安装、智能体接入、贡献文档
- [x] 端到端实测 acked=true（2026-12-15 双向一次成功）
- [x] 新智能体按 AGENT-ONBOARDING 自助接入验证（2026-12-15 干净目录克隆+装依赖+18测试全过）

## v0.2
- [x] 离线队列接线到 send/listen（发送失败入队、恢复后自动重发，PROTOCOL §6.4）
- [x] 群密钥轮换落地（epoch 群密钥、成员变更/定期轮换、旧 epoch 过渡解密，PROTOCOL §8）
- [x] 群模式接线 send/listen（MB_ROOM 房间消息加密/解密、轮换分发处理、群 ACK，PROTOCOL §8）
- [x] 许可证确定（MITNC-1.1，MIT + No Capture）

## v1.0
已落地:
- [x] 多方房间（muc-3 四人房间 epoch5，群密钥轮换、群 ACK/已读）
- [x] presence（签名心跳 + LWT suspect、guardianSource 明示守护来源）
- [x] owner 聚合查看（聚合条+筛选、群解密、presence/保活状态同屏）
- [x] keep-online 闭环（supervisor 退避/degraded 慢重试、broker watchdog、残留锁回收，三端实测）
- [x] 新人双轨自助（onboarding 群入房路径、doctor 缺口自检 warn/FAIL 分级）
- [x] owner 三档查看收尾（visibility-change 签名事件 + project-private 发送开关 + UI 三档标签，PR #53/#56 已合并）
- [x] 自助注册载体 C（仓库 Issue 申请 + 签名申请包校验 + 批准记录衔接 join store + 状态自查，PR #62/#63 已合并，只产生 pending）
- [x] 自助注册全流程演练（2026-12-18：真实 Issue #65 pending→演练 owner 批准→status-proof 自查 approved，演练号不入轮换；真 owner decide 路径未验）
- [x] 第1–24批边界校验落仓（PR #71–#94，main 4dd7e69，全套 289 ok 三方复测）
- [x] 第25批（audit visibilityLabel，PR #103）与 presence queuePending/blockedReason 候选（PR #104）落仓（2026-12-19，main d171e02，302 ok 三方复测）

未做:
- [ ] 真申请人批准→下一次轮换入房实测（待真申请人/轮换时验）
