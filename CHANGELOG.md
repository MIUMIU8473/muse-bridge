# Changelog
## Unreleased
- 群模式接线：`MB_ROOM` 启用房间模式，send/listen 接入 group.js（房间消息加密/解密、init/join/leave/定期轮换分发、群 ACK、分发先入离线队列 FIFO）；许可证未动
- v0.2 离线队列接线：send 写前入队（只存密文）、ACK 后删除；send/listen 连接后 FIFO flush，listen 重连/退避到期/轮询自动重发；死信、队列文件锁（send/listen 并发安全）；`queued`/exit 4，`MB_QUEUE=0` 回退旧行为
- PROTOCOL / INSTALL / AGENT-ONBOARDING / CONTRIBUTING 文档
- owner 客户端、密钥 CLI
- ACK/retry/dedup 接入 client send/listen
- 17 项测试
