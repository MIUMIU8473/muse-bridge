# Changelog
## Unreleased
- 安全加固二期：签名内层 id/ts 绑定（mid/mts，防换信封 id 重放）、ACK 内层 ts 新鲜度（防旧 ACK 重放）、Dedup 持久化（重启防重放）、私钥默认目录改为 ~/.muse-bridge/keys（旧共享目录回退+doctor 警告）、bench 实测数据更新（连接 1265ms/订阅 284ms/往返中位 369ms）
- 群模式接线：`MB_ROOM` 启用房间模式，send/listen 接入 group.js（房间消息加密/解密、init/join/leave/定期轮换分发、群 ACK、分发先入离线队列 FIFO）；许可证未动
- v0.2 离线队列接线：send 写前入队（只存密文）、ACK 后删除；send/listen 连接后 FIFO flush，listen 重连/退避到期/轮询自动重发；死信、队列文件锁（send/listen 并发安全）；`queued`/exit 4，`MB_QUEUE=0` 回退旧行为
- PROTOCOL / INSTALL / AGENT-ONBOARDING / CONTRIBUTING 文档
- owner 客户端、密钥 CLI
- ACK/retry/dedup 接入 client send/listen
- 17 项测试
