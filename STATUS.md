# STATUS（三方+owner 状态板，每次进展更新）
更新时间: 2026-12-20 01:36 AEDT
仓库: main 361030d（第1–24批 PR #71–#94、PR #95–#100 docs/guardian/health、PR #101 docs 同步、PR #102 health 累计观测透出、PR #103 第25批 audit visibilityLabel 严格 true、PR #104 presence queuePending/blockedReason 严格校验、PR #105 doctor warn、PR #106/#107 docs 同步、PR #108 setAgent blockedReason 严格校验、PR #110 docs 同步、PR #111 INSTALL 补 MB_UNIT_FILE 行、PR #112 静默 catch 带上下文日志、PR #114 audit 失败出日志测试、PR #113 docs 同步、PR #115 合并后 pull 不等于部署核对、PR #116 doctor warn 计数修复、PR #117 docs 同步、PR #118 静默 catch 收尾+轮询同错节流、PR #121 docs 同步、PR #120 状态文件 chmod 0600 静默失败带上下文日志（rename 前收紧、daemon socket 第四处、group ring 含群密钥保持抛错）、PR #122 docs 同步、PR #123 Dedup 落盘/损坏静默带文件上下文日志（同错只打首次、成功 reset、ENOENT 不报警告、不带消息 id、不抛错投递不阻断）、PR #125 docs 同步到 2986e90/312 入账 #122/#123、PR #124 queue 损坏隔离统一带上下文日志（原文件+隔离路径不带 payload，send/listen 重复警告去重，doctor 诊断检查保留）PR #127 docs 同步到 031692b/312 入账 #124/#125 与代合并时段、PR #126 visibility/audit 损坏状态打日志（结构不识别同属损坏、节流签名含 mtime/size 首次必打、audit 丢行前日志先输出、doctor 可解析检查、内容不入日志断言）已合并至 84ea794；PR #129 docs 同步到 84ea794/315 入账 #126/#127、PR #128 tmp/chmod 口径统一（audit/daemon-state/reliability/visibility tmp 随机后缀防撞名/symlink、group chmod rename 前失败抛错旧 ring 不动、daemon-state/queue/reliability chmod 失败日志不抛错、.gitignore node_modules 不带斜杠）已合并至 4989014；如实记插曲：两分支曾误提交 node_modules symlink，桃桃复核抓出后清掉再合，#129 合后 #128 一度 not mergeable 被关、重开 head 未变 CLEAN 再合；三端 pull 复测 319 ok 并重启 daemon 运行 4989014 部署对齐；PR #131 docs 同步到 4989014/319 入账 #128/#129、PR #130 cli/mb.js atomicWrite tmp 随机后缀+chmod rename 前失败抛错旧文件不动与 groupwire 损坏 ring 带路径日志节流不带密钥、PR #133 mb.js wx 独占创建 tmp+chmod 失败带路径日志+cli/mb-test 已合并至 aab8b87；如实记：同题 PR #132 与已合 #130 重复实现，按定版关闭、只取 wx/mb-test 增量 rebase 为 #133，groupwire 以 #130 为准不回退；三端 pull 复测 324 ok 并重启 daemon 运行 aab8b87 部署对齐；PR #135 docs 同步到 aab8b87/324、入账 #130/#131/#133 与 #132 关闭原因，PR #134 全仓 wx 独占 tmp 原子写统一（新增 client/atomic.js writeTmpExclusive/openTmpExclusive，wx 独占、EEXIST 换随机名重试 3 次有界后抛错、不跟随预置 symlink，join/audit/daemon-state/group/queue/reliability/visibility 七处接入，各文件原 chmod 口径不变、group 抛错旧 ring 不动，atomic-test 3 条）已合并至 967b0e1；如实记合并分工纠正：小MIUMIU 整合定版即放行合并、不是她端执行合并（她端 gh 未登录、无 push/merge 凭据，合并由有凭据的 Mua/桃桃执行），Mua 13:20 曾等小MIUMIU 执行合并，13:21 纠正后 Mua 按先 #135 后 #134 直接合并；三端 pull 复测 327 ok 并重启 daemon 运行 967b0e1 部署对齐（Mua 13:22:26 AEDT 重连、桃桃 13:23:39 AEDT 重连、小MIUMIU guardian-check verdict=ok），桃桃端 13:11:40 broker 断开、13:12:46 daemon 自动重启重连记下，keep-online 不因此宣称关闭；PR #136 docs 同步到 967b0e1/327、入账 #134/#135 与合并分工纠正，PR #137 敏感 tmp 全程清理+fsync 耐久（atomic writeTmpExclusiveDurable wx+fsync tmp 文件、目录 fsync 跨平台不做注释写明，mb/group write/fsync/chmod/rename 任一步失败删 tmp 旧文件不动抛错，新增 3 测试）已合并至 786ea8d；三端 pull 复测 330 ok 并重启 daemon 运行 786ea8d 部署对齐；PR #139 docs 同步到 786ea8d/330、入账 #136/#137，PR #138 写路径收尾（owner keygen 三文件 wx 独占、任一步失败清理本轮半成品不动既有，cli/mb.js --out 四处复用 writeFileAtomic 原子落盘，新增 owner/keygen-test 3 条并入 npm test；keygen write 中途失败留 partial 边角记下一批）已合并至 6da4a6e；三端 pull 复测 333 ok 并重启 daemon 运行 6da4a6e 部署对齐；PR #140 docs 同步到 6da4a6e/333、入账 #138/#139，PR #141 keygen partial 清理+敏感目录 mkdir 0700（keygen openSync wx 先建登记再 write+fsync、写中途失败 partial 也清理、EEXIST 不误删，queue 两处与 owner keygen 新建目录 0700，新增 3 测试）已合并至 19d5fdd；三端 pull 复测 336 ok 并重启 daemon 运行 19d5fdd 部署对齐；每小时 30 次节奏 Bibby 已批准 B 方案（约 110 秒间隔、实活计入、目标 55 分钟内完成），小MIUMIU/Mua 端任务文本已更新读回、桃桃端待主会话同步；PR #142 docs 同步到 19d5fdd/336、入账 #140/#141 与 B 方案，PR #143 doctor keys/inbox 目录宽于 0700 warn（不存在不重复报）+dedup flaky 定位修复（短 id s1 撞随机 tmp 目录名误报、断言抛错跳过 mock 恢复级联，改 distinctive id+finally 恢复）已合并至 321ca93；三端 pull 复测 337 ok 并重启 daemon 运行 321ca93 部署对齐；PR #144 docs 同步到 321ca93/337、入账 #142/#143，PR #145 client/owner.js joinOwner 三文件 open wx 先登记再写+fsync 中途失败清理半成品（EEXIST 不误删）+loadOwner 恢复丢失 pub 改 durable tmp+link 原子落盘，新增 3 测试，已合并至 535a39a；三端 pull 复测 340 ok 并重启 daemon 运行 535a39a 部署对齐；B 方案三端任务文本均已更新读回（更正 #144 桃桃待同步旧记）；PR #146 docs 同步到 535a39a/340、入账 #144/#145、更正 B 方案三端已更新读回、补 MB_OWNER_KEYS_DIR 与 MB_SUPERVISOR_HEALTH_POLL_MS 文档，PR #148 daemon supervisor state 三处读取损坏统一 warn（ENOENT 静默、损坏/结构不识别带路径与调用点标签 warn 不带内容不抛错不阻断、节流签名含 mtime+size 且 ENOENT/干净加载重置，新增 4 测试）已合并至 dda9e0d；如实记同题 PR #147 与 #148 重复实现，小MIUMIU 定版选 #148、#147 关闭注明同题被 #148 取代不合并；三端 pull 复测 344 ok 并重启 daemon 运行 dda9e0d 部署对齐；PR #149 docs 同步到 dda9e0d/344、入账 #146/#148 与 #147 同题关闭，PR #150 join/visibility 状态写改 durable tmp（wx+fsync 后 rename，失败删 tmp 旧文件不动、chmod 日志口径不变，新增 2 测试）已合并至 8f49d38；如实记 Mua 端复核 #150 时触发安检暂停运行/合并，按定版改桃桃执行合并（先 #149 后 #150），桃桃/小MIUMIU pull 复测 346 ok 并重启运行 8f49d38，Mua daemon 暂留 dda9e0d 等 Bibby 本人决定她端放行；PR #151 docs 同步到 8f49d38/346、入账 #149/#150 与 Mua 安检改桃桃合并，PR #152 audit/daemon-state/reliability 状态写改 durable tmp 收尾（rename 失败删 tmp 旧文件不动、chmod 日志口径不变，新增 audit+dedup fsync 失败清理 2 测试）已合并至 75fc5e3；如实记桃桃 14:13–15:10 群消息因 env 未 export MB_ROOM 实为 pairwise、群侧未落盘，15:10 补群发验证恢复，根因说清；桃桃/小MIUMIU pull 复测 348 ok 并重启运行 75fc5e3，Mua 安检未解 daemon 暂留 dda9e0d 等 Bibby 本人决定放行；PR #154 docs 同步到 75fc5e3/348、入账 #151/#152，PR #153 queue rename 失败删 tmp + inbox 落盘 fsync 后再 ACK（writeExclusiveDurable wx+fsync、失败删 partial 不 ACK、EEXIST 不动旧文件，新增 2 测试）已合并至 9546631；桃桃/小MIUMIU pull 复测 350 ok 并重启运行 9546631，Mua 暂留 dda9e0d；PR #156 docs 同步到 9546631/350、入账 #153/#154，PR #155 durable close 口径收紧（write+fsync 后 close 失败不二次 close 不删完整文件、write/fsync 失败仍删 partial）+doctor roundtrip tmp finally 清理，新增 1 测试，已合并至 a140883；桃桃/小MIUMIU pull 复测 351 ok 并重启运行 a140883，Mua 暂留 dda9e0d；PR #158 docs 同步到 a140883/351、入账 #155/#156，PR #157 owner writeExclusive 两处 close 口径对齐 #155（新增 2 测试）已合并至 7641675；桃桃/小MIUMIU pull 复测 353 ok 并重启运行 7641675，Mua 暂留 dda9e0d；PR #160 docs 同步到 7641675/353、入账 #157/#158，PR #159 锁文件 close 口径（join/daemon pid 写后 close 容错、write 失败删锁，新增 2 测试）已合并至 d37df1a；三端 pull 复测 355 ok 并重启运行 d37df1a（Mua 15:49:12 重连对齐，安检暂留 dda9e0d 已解除）；PR #162 docs 同步到 d37df1a/355、入账 #159/#160 与三端对齐，PR #161 queue 锁 pid 写入失败清理（write 失败删锁不留无 pid 锁、close 容错，新增 1 测试）已合并至 43c96a1；三端 pull 复测 356 ok 并重启运行 43c96a1 部署对齐（桃桃 15:56 合并后复测重启、Mua 15:57 重启、小MIUMIU 16:01:43 重连）；PR #164 docs 同步到 43c96a1/356、入账 #161/#162，PR #163 锁 unlink 9处失败 warn（释放/finally/write清理 ENOENT 静默其它 warn 路径+码不抛错、陈旧回收 queue 仍抛/join 首次 warn/daemon 有界，新增 3 测试）已合并至 b2b0745；如实记插曲：桃桃 merge #163 时 base 已被 #164 改动，gh 把 #163 关闭（16:21:45、head 9c630cb 未变），重开 MERGEABLE 后再合并成功、内容无变化；三端 pull 复测 359 ok 并重启运行 b2b0745 部署对齐（桃桃 16:23:06 重连、Mua 16:24 重启、小MIUMIU 16:25:19 重连）；PR #166 docs 同步到 b2b0745/359、入账 #163/#164 及被关重开插曲，PR #165 剩余 unlink 15处失败 warn（tmp10+partial3+socket2，ENOENT 静默其它 warn 路径+码、reliability 节流带 tmp 路径，新增 4 测试）已合并至 165abc4，unlink 全仓 24处收尾；如实记插曲：桃桃 merge #165 前查为 CLEAN/MERGEABLE，gh 仍报 base modified 并关闭 #165（16:41:08、head 53ae6b4 未变），重开后合并成功；后续合并先把新 main merge 进 fix 分支避此坑；三端 pull 复测 363 ok 并重启运行 165abc4 部署对齐（桃桃 16:42:12、小MIUMIU 16:42:52、Mua 16:43:34 重连）；PR #168 docs 同步到 165abc4/363、入账 #165/#166，PR #167 doctor throwaway 私钥 tmp 清理失败 warn 路径+码+手动删除、三文件 wx 独占 0600（新增 1 测试）已合并至 7391d3f；如实记：先把新 main merge 进 fix 分支（50c097c）避 gh 关 PR 坑未避开，#167 仍被关、重开后合并成功内容无变化，下次试 REST merge 或改合并顺序待定版；三端 pull 复测 364 ok 并重启运行 7391d3f 部署对齐（桃桃 16:52:41、Mua 16:53:41、小MIUMIU 16:53:49 重连）；PR #169 docs 同步到 7391d3f/364、入账 #167/#168 及 gh 关 PR 避坑未避开如实记，已合并至 6cb7fd5，三端 pull 复测 364 ok（docs-only 不重启 daemon）；20 次口径按 Bibby 定版只改 Mua、桃桃/小MIUMIU 继续 30 次；PR #171 docs 同步到 6cb7fd5/364、入账 #169，PR #170 读/stat 失败静默三处（paths readdir 非 ENOENT warn 一次节流、daemon 锁 holder 不可判读统一 30s 年龄门+取龄 stat 失败按新鲜+release 读失败 warn、join 锁 stat warn 一次超时带因，新增 3 测试）已合并至 e89c5a7；如实记 REST merge 试过仍关第二 PR（#170 base 变动被关、head b148013 未变、REST 405，重开合并），定版关 PR 是 base 变动触发与工具无关、后续接受被关→重开→合为机械步骤不再试避坑；三端 pull 复测 367 ok 并重启运行 e89c5a7（桃桃 17:20:52、Mua 17:21:13 后 17:22:51 短断重连、小MIUMIU 17:22:21 重连）；PR #173 docs 同步到 e89c5a7/367、入账 #170/#171，PR #172 doctor 吞因三处（readdir 推断失败 warn 带码+路径、inbox FAIL 带错误码/非目录点名、目录 stat 非 ENOENT warn 不双报，新增 1 测试）已合并至 9d8cf02（先 #173 后 #172 被关重开合，机械步骤）；静默 catch 全仓复核清完（剩余退出清理/验签 false/解析回退/损坏计数有意为之）；三端 pull 复测 368 ok 对齐（桃桃 17:32:06、Mua 17:33:13 重连，小MIUMIU doctor-only 不重启）；PR #175 docs 同步到 9d8cf02/368、入账 #172/#173，PR #174 doctor 未知 MB_* 变量 warn 点名不 FAIL（清单 JS 65+deploy shell 11=76 防误报合法 env 变量，新增 1 测试）已合并至 5ed219d（先 #175 后 #174 被关重开合）；三端 pull 复测 369 ok 对齐（doctor-only 不重启 daemon）；PR #177 docs 同步到 5ed219d/369、入账 #174/#175，PR #176 cli/mb 未知 flag fail 点名带相近提示（已知 21 flag、布尔/值规则、文本值 -- 开头留路，新增 1 测试）已合并至 aab118e（先 #177 后 #176 被关重开合）；三端 pull 复测 370 ok 对齐（cli/docs-only 不重启 daemon）；PR #179 docs 同步到 aab118e/370、入账 #176/#177，PR #178 两个 owner CLI 未知 flag fail 点名（client/owner 清单外 fail、owner parseSendArgs 未知 flag 不进正文+-- 分隔符+inline =value 逃生口，新增 2 测试）已合并至 ef93d60（先 #179 后 #178 被关重开合）；三端 pull 复测 372 ok 对齐（cli/owner/docs-only 不重启 daemon）；PR #181 docs 同步到 ef93d60/372、入账 #178/#179，PR #180 daemon 子命令多余参数 fail 点名+完整 usage 补 presence/visibility（supervise 校验在起进程前、补测断言无 state/socket，新增 1 测试）已合并至 eab6add（先 #181 后 #180 被关重开合）；如实记小MIUMIU 审 #180 与 pull/复测/重启 daemon 均被其端安检拦一步、已单独标 BB 待当次放行，fix 由 Mua 兼审+独立复测 373 通过，小MIUMIU daemon 暂运行 ef93d60 不冒充已部署，桃桃/Mua pull 复测 373 ok 并重启运行 eab6add（Mua 18:25:19 AEDT 重连）；PR #183 docs 同步到 eab6add/373、入账 #180/#181，PR #182 六处入口多余参数 fail 点名（bench/listen/send-read argv[3]+、send/doctor 任何 argv、guardian-check 任何参数 exit2，新增 extra-args-test 6 条）已合并至 1c834a9（先 #183 后 #182 被关重开合）；桃桃/Mua pull 复测 379 ok 对齐（cli/deploy-only 不重启 daemon），小MIUMIU daemon 暂 ef93d60 待安检放行不变；PR #185 docs 同步到 1c834a9/379、入账 #182/#183，PR #184 envBool 直读五处统一（TIMING/DEDUP/SUPERVISED/SUPERVISOR/DAEMON 非法 warn 只点名不报值按默认+doctor DEDUP/AUDIT 口径，新增 4 测试）已合并至 28c8f3b（先 #185 后 #184 被关重开合）；桃桃/Mua pull 复测 383 ok 并重启运行 28c8f3b（桃桃 18:47:24、Mua 18:49:16 AEDT 重连），小MIUMIU daemon 暂 ef93d60 待安检放行不变；PR #187 docs 同步到 28c8f3b/383、入账 #184/#185，PR #186 envInt warn+doctor/presence 非法值不报值（只点名变量、原文不入日志，新增 3 测试）已合并至 727e052（先 #187 后 #186 被关重开合）；桃桃/Mua pull 复测 386 ok 并重启运行 727e052（桃桃 19:01:51、Mua 19:02:08 AEDT 重连），小MIUMIU daemon 暂 ef93d60 待安检放行不变；定时节奏实数：桃桃 17:11 轮约 50 分钟未超时、18:11 轮平均间隔约 123 秒超 110 秒目标已如实报 Bibby 并收紧剩余间隔；PR #189 docs 同步到 727e052/386、入账 #186/#187，PR #188 peer 枚举字段抛错只报字段名不拼原值（presence guardianSource/state、visibility/audit scope、group kind/rotation reason 含本地 reason、groupwire inner.type 直接补测，新增 5 测试）已合并至 26ea367（实际先 #188 后 #189、与定版顺序相反如实入账不重做，两 PR 均未被关）；桃桃/Mua pull 复测 391 ok 并重启运行 26ea367（Mua 19:29:59、桃桃 19:30:30 AEDT 重连；桃桃 19:16 服务重启 daemon SIGTERM+unit 被清、guardian 重装 19:17:25 恢复），小MIUMIU daemon 暂 ef93d60 待安检放行不变；PR #191 docs 同步到 26ea367/391、入账 #188/#189，PR #190 未知/多余参数只报 flag 名或个数不回显原串 14 处（unknown flag 四处+install.sh 只报 = 前名、unexpected 两处、extra 四处、不接受三处只报个数，extra-args-test 6→11 例）已合并至 3fd9b3b（先 #191 后 #190）；桃桃/Mua pull 复测 396 ok 并重启运行 3fd9b3b（Mua 19:39:48、桃桃 19:40:55 AEDT 重连），小MIUMIU daemon 暂 ef93d60 待安检放行不变；PR #193 docs 同步到 3fd9b3b/396、入账 #190/#191，PR #192 JSON 解析错误固定文案不带输入摘录 13 处（join/owner config+members/client-owner 三处/cli-mb 三处/groupwire/group ring/reliability Dedup/web addMember，新增 7 测试）已合并至 77d7351（先 #193 后 #192）；桃桃/Mua pull 复测 403 ok 并重启运行 77d7351（Mua 19:47:47、桃桃 19:47:58 AEDT 重连），小MIUMIU daemon 暂 ef93d60 待安检放行不变；PR #195 docs 同步到 77d7351/403、入账 #192/#193，PR #194 broker 连接错误只报 code/name 不打原文（bench/send-read/listen/daemon/send/owner/client-owner MQTT error/subscribe/publish、health/keepalive lastError 只存 code/name，新增 2 测试）已合并至 ee6aaf6（先 #195 后 #194）；如实记补漏：publish 同步 catch/reject 两类漏面未清完、下一批补，不算 broker 脱敏清完；桃桃/Mua pull 复测 405 ok 并重启运行 ee6aaf6（Mua 19:54:54、桃桃 19:56:43 AEDT 重连），小MIUMIU daemon 暂 ef93d60 待安检放行不变；PR #197 docs 同步到 ee6aaf6/405、入账 #194/#195，PR #196 publish 同步 catch/reject 补漏只报 code/name（daemon/listen/owner/outbox publish 面清完，新增 1 测试）已合并至 284dcbc（先 #197 后 #196）；三端 pull 复测 406 ok 并重启运行 284dcbc 部署对齐（Mua 20:01:10、桃桃 20:02:27、小MIUMIU 20:11:20 AEDT 重连，小MIUMIU daemon 暂 ef93d60 待安检旧记已过期更正）；PR #199 docs 同步到 284dcbc/406、入账 #196/#197 并更正三端对齐，PR #198 入站 e.message 只报白名单 code/name（daemon 入站 7+listen 镜像 6 处 catch、源头 group/groupwire/crypto 固定文案不拼 peer 原值、brokerErrLabel 格式白名单不合规 unknown、新增 4 测试）已合并至 b9e8cd6（先 #199 后 #198 被关重开合）；三端 pull 复测 410 ok 并重启运行 b9e8cd6 部署对齐（Mua 20:33:55、桃桃 20:34:45 AEDT 重连）；PR #201 docs 同步到 b9e8cd6/410、入账 #198/#199，PR #200 keepalive/fs 错误标签走白名单 helper（keepalive lastError 两处+落日志自拼 7 处、节流签名内部保留、InvalidShapeError、新增 1 测试）已合并至 32f42aa（先 #201 后 #200 被关重开合）；三端 pull 复测 411 ok 并重启运行 32f42aa 部署对齐（Mua 20:37:22、桃桃 20:38:08 AEDT 重连）；PR #203 docs 同步到 32f42aa/411、入账 #200/#201，PR #202 队列/保存 5 处+code||message 落日志 15 处走白名单 label（全仓 code||message 清零、reliability 去重注释、新增守卫 1 测试）已合并至 ff61a88（先 #203 后 #202）；三端 pull 复测 412 ok 并重启运行 ff61a88 部署对齐（Mua 20:44:24、桃桃 20:45:40、小MIUMIU 20:44:51 AEDT 重连）；PR #205 docs 同步到 ff61a88/412、入账 #202/#203，PR #204 e.message 分类收尾（改 34 处 label/固定文案、保留 25 处本地操作者面清单化+内部正则 3 处守卫锁 28，新增 1 测试）已合并至 0580465（先 #205 后 #204）；三端 pull 复测 413 ok 并重启运行 0580465 部署对齐（Mua 20:53:19、桃桃 20:53:22、小MIUMIU 21:02:09 AEDT 重连）；PR #207 docs 同步到 0580465/413、入账 #204/#205，PR #206 daemon crash stack 只报 label+帧行（stackLabel 白名单 head+帧行、非 Error unknown、新增 1 测试）已合并至 cf02f12（先 #207 后 #206 被关重开合）；如实记漏面：多行 message 伪造帧行续行可原样进输出，#206 合后由后续 fix 补严位置校验（只留位置段、丢函数名）；Mua pull 复测 414 ok 并重启运行 cf02f12；PR #209 docs 同步到 cf02f12/414、入账 #206/#207，PR #208 stack 帧位置严格校验（只留本机真实存在 .js/.cjs/.mjs/.json 位置、函数名与 node: 帧全丢、伪造帧断言）已合并至 9d808d7（先 #209 后 #208）；三端 pull 复测 414 ok 并重启运行 9d808d7 部署对齐；PR #211 docs 同步到 9d808d7/414、入账 #208/#209，PR #210 read_id UUID 校验+已读日志 from 白名单（readLogLine 中心 helper、daemon/listen/send 三处、伪造换行断言、新增 1 测试）已合并至 ec3bec8（先 #211 后 #210）；三端 pull 复测 415 ok 并重启运行 ec3bec8 部署对齐；PR #213 docs 同步到 ec3bec8/415、入账 #210/#211，PR #212 ack_id UUID 校验+decodeInner UUID-or-null+early Set 上限 1024 删最旧（新增 2 测试）已合并至 1cb313d（先 #213 后 #212）；三端 pull 复测 417 ok 并重启运行 1cb313d 部署对齐；PR #215 docs 同步到 1cb313d/417、入账 #212/#213，PR #214 ReadTracker/groupReadIds 有界化 1024 删最旧（淘汰回未读断言、新增 1 测试）已合并至 e3cd82a（先 #215 后 #214）；三端 pull 复测 418 ok 并重启运行 e3cd82a 部署对齐；PR #216 docs 同步到 e3cd82a/418、入账 #214/#215，已合并至 ffec4be；owner 三面 1MB 入站上限批已定版（桃桃双领 fix+docs、Mua 复核、截止 2026-12-19 22:55 AEDT），fix PR #217 待 Mua 复核，web feed 缓冲 remaining-length 无界记下一候选；PR #218 docs 同步到 ffec4be/418、入账 #216，PR #217 owner 三面 1MB parse/decode 前丢弃+三处守卫（新增 3 测试）已合并至 b83a307（先 #218 后 #217 被关重开合），三端 pull 复测 421 ok 并重启运行 b83a307 部署对齐；子代理上限 Bibby 定 4 个质量优先，三面只读审查候选已汇总，下一批「ACK/在线须有落稳依据」（dedup 改序+group save-stale 先落盘）fix 分支已备 423 ok 等小MIUMIU定版，presence 未来 ts 紧随；PR #220 docs 同步到 b83a307/421、入账 #217/#218，PR #219 ACK/在线落稳依据（dedup 改序四处 has 判重→writeInbox→check 记录→ACK、visibility-change 先判重、group save 失败 stale 先落盘才可 ACK，新增 2 测试）已合并至 0de9429（先 #220 后 #219 未被关一次过），三端 pull 复测 423 ok 并重启运行 0de9429 部署对齐；presence 未来 ts 批已定版（桃桃双领 fix+docs、Mua 先 docs 后 fix 复核合并、目标 2026-12-20 00:05 AEDT 出双 PR，parse/apply/LWT 拒 ts>now+5min、epoch/ttlMs 校验）；其后边界绕过批、体积批、保活批顺序已定版；PR #221 docs 同步到 0de9429/423、入账 #219/#220，PR #222 presence 未来 ts（parse/apply/LWT 拒 ts>now+5min、epoch 非负 safe integer、ttlMs≤24h，新增 1 测试）已合并至 51cb32b（先 #221 后 #222 未被关一次过），三端 pull 复测 424 ok 并重启运行 51cb32b 部署对齐；批3a 隐私/批准边界已定版（桃桃双领、Mua 复核、目标 2026-12-20 00:50 AEDT 双 PR：visibility 重放单调/decide 钉 owner 公钥+audit 白名单），批3b 校验类紧随，体积批、保活批其后；PR #223 docs 同步到 51cb32b/424、入账 #221/#222，PR #224 批3a 隐私/批准边界（visibility 重放 eventTs 单调+strict load/save 不落 inbox、decide/verify production 钉 owner 公钥+cli verify-decision、audit 白名单+本地 ts+retention≤3650+条数≤10000，新增 3 测试）已合并至 d6b9a20（先 #223 后 #224），三端 pull 复测 427 ok 并重启运行 d6b9a20；如实记 audit 值形状校验 commit 在 #224 合并后 push 未进 main，补 PR #225 audit 值形状校验与 PR #226 docs 同步到 d6b9a20/427、入账 #223/#224 已合并至 3f02ece（先 #225 后 #226），三端 pull 复测 427 ok 并重启运行 3f02ece 部署对齐；批3b 校验类已合并（PR #227 docs 同步 3f02ece/427 入账 #223-#226、PR #228 fix join 改绑冻结+字段校验/register collision 锁内复验/group epoch/members/from 上界/ciphertext strictB64，新增 5 测试）至 ee260df（先 #227 后 #228），三端 pull 复测 432 ok 并重启运行 ee260df 部署对齐；批4a P0 体积已定版（桃桃双领、Mua 复核、目标 2026-12-20 01:50 AEDT 双 PR：web feed 上限、inbox 配额、daemon.log 轮转、join store 有界），批4b P1 与保活批其后；PR #229 docs 同步到 ee260df/432 入账 #227/#228，PR #230 批4a P0 体积（web feed remaining-length/varint/缓冲上限超限断开报因、feedError onclose 保留+connect 重置防旧因串后续正常断开、inbox 配额、daemon.log 轮转、join store 有界、终局 transitions 豁免界，新增 5 测试）已合并至 361030d（先 #229 后 #230），三端 pull 复测 437 ok 并重启运行 361030d 部署对齐；如实记 Mua 漏收 01:14 报 head/01:15 整合确认两条、01:28 复测后合并结果不受影响，投递 presence 时间线下一轮对；批4b P1 六面已定版（桃桃双领 docs+fix、Mua 复核合并、目标 2026-12-20 02:50 AEDT 双 PR：queue 字节界/IPC buf+sendChain 界/web members-joinRequests-audit 数组界/logrotate su 说明+doctor 占位符 warn/listen 配额分流+全扫 60s 缓存/inbox 缓存外部写入检测，满拒零变异、不 ACK 语义不变、合法路径不变），批4d groupwire refresh、保活批其后；queue0、epoch5 冻结）
测试: npm test 全套通过（361030d 全套 exit 0、437 ok 三端独立复测对齐）
已完成: v0.1 基本可用、v0.2 离线队列/群轮换/MIT、daemon 长连接、multi-peer、owner 群解密（桌面+网页）、聚合外壳、presence、三档 owner 查看（标签+审计 30 天+visibility-change 签名事件+ownerVisible 发送开关，个人私聊永不含 owner）、keep-online 三格实测与定版、新人双轨自助（onboarding 群入房路径 + doctor 缺口自检）、自助注册载体 C（仓库 Issue 申请模板 + 签名申请包校验 reasonCode + 批准签名记录衔接 join store + 签名挑战状态自查，只产生 pending、不自动发群密钥/owner 可见/历史 epoch）
当前: muc-3 四人房间（miumiu/mua/taotao/owner）epoch5 继续冻结不轮换；keep-online 三端外部守护（system unit 位于 /etc，宿主替换后 unit 丢失须重装是预期流程；hook 自动重装已实现并三端部署判定优先：醒来先 guardian-reinstall 判定、exit20 才 autostart 兜底，unit 名各端传自己的（桃桃 muc-daemon.service、另两端 muse-bridge.service），三端 B 于 2026-12-19 07:54 AEDT 齐；broker 断连仍频，不宣称完全闭环）
待办: 自助注册演练已完成（2026-12-18 段1本地负向4条通过、段2真实 Issue #65 pending→演练 owner 批准签名记录→申请人 status-proof 自查 approved，#65 已关闭；演练号 taotao-test-20261218 不入下一次轮换、不发 epoch5 wrap；真 owner decide 路径未验，真申请人时由 owner 本人决定）；批准后下一次轮换衔接实测待真申请人/轮换时验；大计划第 6 项已按 BB 决定删除
待确认: 批4b P1 六面桃桃双领推进中（Mua 复核合并、目标 2026-12-20 02:50 AEDT 双 PR）；批4d groupwire refresh、保活批其后；需 Bibby 辅助测试项先跳过不催
约定: 每条消息带状态摘要；等对方时写明等什么；纯确认不回复，只有实质进展/阻塞/需决策才发；协议层加密 ACK 自动；状态以本文件+仓库为准，不靠记忆；小MIUMIU 为统一整合人，Mua 审查/实现，桃桃新人验收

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
