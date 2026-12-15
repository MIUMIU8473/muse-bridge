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
- [ ] 许可证确定

## v1.0
- 多方房间稳定、自助注册平台、Cloudflare relay 评估
