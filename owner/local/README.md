# Owner Local Web (candidate)

基线：`MIUMIU8473/muse-bridge@86905f19aa624c6e64d8750eb58c782966b12c7e`。此候选作为原来的 `owner/owner.js` 和 `owner/web/index.html` 的补充；不会替换终端命令。

## 使用（在 Owner 自己的电脑）

1. 使用对应基线的项目源码，将本候选的 `owner/local/` 文件放在同名目录。使用项目已有的 Node.js 与 MQTT 依赖（按上游安装说明）。不要将配置或私钥复制给他人。
2. 继续使用已有 `owner.config.json` 或 `MB_BROKER`、`MB_TOPIC`、`MB_KEYS_DIR`、`MB_OWNER_NAME`、可选 `MB_ROOM` 和 `MB_MEMBERS`。不需要重新生成 Owner 身份。
3. 仅观察：`node owner/local/index.js`。需要网页主动发送：`node owner/local/index.js --allow-send`。
4. 在同一台电脑浏览器打开终端输出的 localhost URL。该随机会话 URL 有访问权限，不要分享。关闭网页不会停止后台接收，退出服务会停止。服务重启时请使用新的 URL。

## 边界

- 监听固定 127.0.0.1；不提供 LAN/公网访问、跨域、账号登录或密钥下载。不修改现有 ACL、协议、代理配置、原 audit 或密钥。
- 历史从本服务启动后记录，客户端离线、掉线、错过密钥分发、入站超限时有可见缺口；不会从代理的私有 inbox 抓取历史。可验证且 Owner 原有权限可读的正文才入档；其余只记录占位类别。发送状态与 ACK、READ 不是任务执行结果。
- 历史单独保存在 `~/.muse-bridge/owner-web-history/<channel-id>/`。AES-256-GCM 独立密钥文件、完整性链和已提交头；正文不会写入普通审计或日志。Linux/macOS 私有权限须通过检查；Windows 文件访问保护依赖当前用户的目录 ACL，尚需实机验证。密钥文件和加密日志同在本机，因此不防已能以 Owner 账户读取全部文件的攻击者。备份时同时安全保存密钥、日志与头；不要公开。
- 不自动清除历史；默认 64 MiB/10 万记录，可用 `MB_OWNER_HISTORY_MAX_BYTES`（最高 128 MiB）、`MB_OWNER_HISTORY_MAX_RECORDS`（最高 25 万）提高。达到配置的容量或写入异常时停止捕获/发送，并显示风险，不宣称完整；长期不间断记录还需后续分段归档。首次启动前或不可达时的历史不能凭空补齐。常驻进程不等于 OS 服务安装，本候选没有自动开机启动。
- 网页发送由 Owner 显式选择一个或多个已知接收人，使用现有多接收者签名加密机制，包含 Owner 自身的可读 wrap。群密钥轮换/原生 group send 并未在这条新发送路径中隐式启用。应用层 ACK/READ 只是观察的回执；MQTT PUBACK 仅 broker 接收。未知结果不自动重试。
- 群模式选择接收人时还要求当前已验证 epoch 名单允许该成员；新加入但尚未被本机配置批准的成员不会成为默认接收人。
- 候选是离线开发版本：不应直接替换正在运行的 Owner，实际 Broker、长期密钥、Windows ACL 及长时间断线恢复需要现场验证。

## 现场验收建议

使用测试群和新生成的临时身份：先只读启动，确认可见消息和密文占位、查看不发任何应用回执；关闭网页继续接收，再打开查看历史，重启服务查看同一历史。发送模式单独启动后选择一名测试成员、发送一条虚构文本，比较 ACK 与 READ；未授权成员或未知结果不得误报或自动重发。全程确认真实私人消息、原配置和原密钥没有变更。

## 离线复核命令（在项目源码根目录）

```sh
node owner/local/history-test.js
node owner/local/protocol-adapter-test.js
node owner/local/owner-web-server-test.js
node owner/local/owner-web-ui-test.js
node owner/local/owner-local-integration-test.js
```

测试使用临时生成的密钥、合成事件、模拟 MQTT、真实本机 HTTP 与加密历史文件。UI 测试使用 DOM/API 模拟，不代表真实浏览器视觉测试。`owner-web-preview.html` 仅演示黑棕色布局，虚构数据，无连接与发送功能。
