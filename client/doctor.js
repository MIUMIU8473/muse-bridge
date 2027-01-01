// muse-bridge self-check: node client/doctor.js
// Verifies local setup without printing secrets (topic/keys never shown).
// Explicit companion repair (PR-H): --fix-companion prints the repair
// plan only (dry-run default, writes nothing); --fix-companion --apply
// reinstalls the timer/service installed copies from the seat's own
// MB_COMPANION_UNIT_SOURCES persistent copies and reads back
// is-active/is-enabled. Boundary: a host replacement wipes the timer
// itself, so without an external wake (scheduled task/agent/human
// running this) nothing self-heals -- doctor never claims otherwise.
const fs=require('fs'),os=require('os'),path=require('path'),c=require('crypto');
const {envBool}=require('./env-int');
{
  const args=process.argv.slice(2);
  const fix=args.includes('--fix-companion');
  const apply=args.includes('--apply');
  const known=args.every(a=>a==='--fix-companion'||a==='--apply');
  if(args.length&&(!known||!fix)){
    console.error('错误：doctor.js 不接受参数（'+args.length+' 个）。用法: node client/doctor.js（无参数自检）或 node client/doctor.js --fix-companion [--apply]（默认 dry-run 只报将执行动作，--apply 才真修复）');
    process.exit(1);
  }
  if(fix){
    const {planCompanionRepair,applyCompanionRepair}=require('./companion-repair');
    const plan=planCompanionRepair(process.env);
    console.log('companion 修复 '+(apply?'--apply（真修复）':'dry-run（默认，只报将执行动作，不落盘）'));
    console.log('边界：宿主替换会把 timer 本身冲掉，无外部唤醒（定时任务/agent/人跑本命令）不自愈；本入口就是那次外部唤醒的可执行修复。');
    for(const n of plan.notes)console.log('note '+n);
    for(const e of plan.errors)console.error('错误：'+e);
    if(plan.errors.length)process.exit(1);
    if(!plan.actions.length)console.log('无动作：companion 已安装且无需 enable');
    for(const a of plan.actions)
      console.log((apply?'执行 ':'将执行 ')+a.type+' '+a.name+'（'+a.reason+'）');
    if(!apply){
      console.log('dry-run 结束：未写任何文件、未调 systemctl。确认无误后加 --apply 真修复。');
      process.exit(0);
    }
    const r=applyCompanionRepair(plan,{env:process.env});
    for(const d of r.done)console.log('done '+d);
    for(const e of r.errors)console.error('错误：'+e);
    console.log(r.ok?'companion 修复完成（读回证据见上）':'companion 修复未闭环（见上错误，不宣称保活）');
    process.exit(r.ok?0:1);
  }
}
let fail=0,warns=0;
// Three-way disconnect classification inputs (unit missing /
// proxy stale / broker unreachable), filled in as checks run.
let unitMissing=false;
let unitUnknown=false;
// Cold-start proxy source check inputs, filled in the env section
// and reused against the daemon status below: the parsed proxy.env
// candidate (null when missing/unreadable) and whether it carries
// a proxy key. Values are only hashed/compared, never printed.
let proxyFileCand=null,proxyFileHasKey=false,proxyFileErr=null;
const ok=(n,cond,hint)=>{console.log((cond?'ok   ':'FAIL ')+n+(cond?'':'  -> '+hint));if(!cond)fail++};
// warn = does not block self-service onboarding (guardian unset,
// daemon not started yet); FAIL = hard misconfiguration, exit 1.
const warn=(n,hint)=>{console.log('warn '+n+'  -> '+hint);warns++};
// G46 echo-injection guard: config/file-derived strings echoed into
// ok/warn lines must not forge extra ok lines or terminal escapes.
// Strip C0/DEL (ESC included), cap length; non-strings fixed text.
const safeEcho=(v,max=160)=>{
  if(typeof v!=='string')return '<非字符串>';
  const clean=v.replace(/[\x00-\x1f\x7f]/g,'?');
  return clean.length>max?clean.slice(0,max)+'…':clean;
};
// Shell hints quote paths so spaces/metacharacters in a configured
// path cannot turn a copy-pasted hint into another command.
const shellQuote=(v)=>"'"+safeEcho(String(v),400).replace(/'/g,"'\\''")+"'";
// Unknown MB_* vars are silently ignored everywhere else, so a typo
// (MB_ROOMM/MB_TOPCI) looks like "configured but not working" -- the
// hardest newcomer failure to spot. Warn by name, never FAIL: a var
// added by newer code than this list must not block onboarding.
// List = every MB_* read in client/owner/cli JS (66, incl. test-only)
// plus deploy shell scripts (11 guardian/install vars that legitimately
// live in the same env file); keep in sync when adding a var.
const KNOWN_MB_VARS=new Set([
  'MB_ACK_TIMEOUT_MS','MB_AUDIT','MB_AUDIT_FILE','MB_AUDIT_RETENTION_DAYS',
  'MB_BROKER','MB_BROKER_RECONNECT_UNIT_MS','MB_CONFIG','MB_CONNECT_TIMEOUT_MS',
  'MB_COMPANION_UNIT_SOURCES','MB_DAEMON','MB_DAEMON_LOG_KEEP','MB_DAEMON_SEND_MAX_PENDING','MB_DAEMON_LOG_MAX_BYTES','MB_DAEMON_PING','MB_DAEMON_SOCKET','MB_DAEMON_STATUS_CMD',
  'MB_DEDUP','MB_DEDUP_FILE','MB_ENDPOINT','MB_ENV_FILE',
  'MB_GROUP_AUTO_ROTATE','MB_GROUP_FILE','MB_GROUP_ROTATE','MB_GUARDIAN_SOURCE',
  'MB_HEARTBEAT_AGE_S','MB_INBOX','MB_INBOX_MAX_BYTES','MB_INBOX_MAX_FILES','MB_INNER_MAX_AGE_MS','MB_KEYS_DIR',
  'MB_MAX_AGE_MS','MB_MEMBERS','MB_NODE_BIN','MB_OWNER',
  'MB_OWNER_ACK','MB_OWNER_KEYS_DIR','MB_OWNER_NAME','MB_OWNER_READ',
  'MB_OWNER_VISIBLE','MB_PEER','MB_PEERS','MB_PRESENCE',
  'MB_PRESENCE_HEARTBEAT_MS','MB_PRESENCE_OFFLINE_MS','MB_PRESENCE_SUSPECT_MS','MB_PROXY_ENV','MB_QUEUE',
  'MB_QUEUE_FILE','MB_QUEUE_FLUSH_MS','MB_QUEUE_MAX','MB_QUEUE_MAX_BYTES','MB_QUEUE_MAX_RETRIES',
  'MB_QUEUE_POLL_MS','MB_READ_RECEIPTS','MB_REQUIRE_INNER_BINDING','MB_ROOM','MB_ROOMS',
  'MB_SCOPE','MB_SELF','MB_SESSION_BOUND','MB_STATE_DIR','MB_SUPERVISED',
  'MB_SUPERVISOR','MB_SUPERVISOR_BACKOFF_MS','MB_SUPERVISOR_DEGRADED_BACKOFF_MS','MB_SUPERVISOR_DEGRADED_MAX_BACKOFF_MS',
  'MB_SUPERVISOR_DEGRADED_THRESHOLD','MB_SUPERVISOR_HEALTH_POLL_MS','MB_SUPERVISOR_HEARTBEAT_MS','MB_SUPERVISOR_LOCK',
  'MB_SUPERVISOR_MAX_BACKOFF_MS','MB_SUPERVISOR_MAX_RESTARTS','MB_SUPERVISOR_STABLE_MS','MB_SUPERVISOR_STATE',
  'MB_SUPERVISOR_WATCHDOG_ATTEMPT_STALE_MS','MB_SUPERVISOR_WATCHDOG_MS','MB_SYSTEMCTL','MB_SYSTEMCTL_BIN',
  'MB_TEST_RECORD','MB_TIMING','MB_TOPIC','MB_UNIT_FILE',
  'MB_UNIT_NAME','MB_VERIFY_POLL_S','MB_VERIFY_TIMEOUT_S','MB_VISIBILITY_FILE',
]);
for(const k of Object.keys(process.env).sort())
  if(k.startsWith('MB_')&&!KNOWN_MB_VARS.has(k))
    warn('未知环境变量 '+safeEcho(k),'不在已知 MB_* 清单内，多半是拼写错误（如 MB_ROOM/MB_TOPIC 写错会被静默忽略）；确认拼写，或新版本变量可忽略此 warn');
// Template placeholders copied verbatim (env.example /home/YOU/...,
// __MB_*__ render tokens, <your-unit>.service) otherwise surface as
// downstream "directory missing" symptoms without naming the cause.
// Warn by variable name only, never echo the value; MB_TOPIC and
// MB_BROKER already FAIL on placeholders below, so skip them here.
for(const k of Object.keys(process.env).sort()){
  if(!k.startsWith('MB_')||k==='MB_TOPIC'||k==='MB_BROKER') continue;
  const v=process.env[k];
  if(typeof v==='string'&&/__MB_[A-Z_]+__|<[^>]+>|\/home\/YOU(\/|$)|replace-with/i.test(v))
    warn('环境变量 '+safeEcho(k)+' 仍是模板占位符','把占位符替换成你的真实值（见 deploy/muse-bridge.env.example / install-systemd.sh 渲染），doctor 只点名不回显值');
}
ok('node >= 18',parseInt(process.versions.node)>=18,'请安装 Node 18 或更新版本（见 INSTALL.md）');
for(const dep of ['mqtt','https-proxy-agent']){
  try{require.resolve(dep);ok('dependency '+dep,true)}catch(e){ok('dependency '+dep,false,'运行 bash install.sh 或 npm install')}
}
ok('MB_TOPIC set and not placeholder',!require('./topic').topicError(process.env.MB_TOPIC),'设置 MB_TOPIC 为你的私密话题（见 INSTALL.md）');
// Unset MB_SELF/MB_PEER used to silently default to mua/miumiu, so a
// member who forgot to load env.sh saw FAILs for someone else's keys
// (measured 2026-12-18). Warn loudly; when MB_SELF is unset and the
// keys dir holds exactly one private key, infer self from it instead
// of guessing mua.
const {keysDirFromEnv,isLegacyDir}=require('./paths');
// G60③: env dirs now fail loud when they point at a file; doctor
// is the diagnostic surface, so it must report that as FAIL/warn
// below instead of crashing before printing anything.
const dirFromEnv=(fn,name)=>{try{return fn()}catch(e){
  const raw=process.env[name];
  return typeof raw==='string'&&raw.trim()?require('path').resolve(raw):raw}};
const keysDir=dirFromEnv(keysDirFromEnv,'MB_KEYS_DIR');
let self=process.env.MB_SELF;
if(!self){
  let inferred=[],inferErr=null;
  try{inferred=fs.readdirSync(keysDir)
    .map(f=>(f.match(/^(.+)-x25519-private\.pem$/)||[])[1]).filter(Boolean)}
  catch(e){inferErr=e}
  if(inferErr){
    // Unreadable keys dir is not an empty one: name code+path so
    // EACCES/ENOTDIR is not mistaken for "no keys yet".
    self='mua';
    warn('MB_SELF 未设置且推断失败','读取 keys 目录 '+safeEcho(keysDir)+' 失败（'+
      require('./err-label').brokerErrLabel(inferErr)+'），无法推断 MB_SELF，当前按默认 mua 检查可能误报；先修目录权限/路径或设置 MB_SELF=<你的ID>');
  }else if(inferred.length===1){
    self=inferred[0];
    warn('MB_SELF 未设置','已从 keys 目录唯一私钥推断为 '+safeEcho(self)+'；正式运行先 source env.sh 或设置 MB_SELF='+safeEcho(self));
  }else{
    self='mua';
    warn('MB_SELF 未设置','当前按默认 mua 检查，可能误报；先 source env.sh 或设置 MB_SELF=<你的ID> 再跑');
  }
}
const peer=process.env.MB_PEER||'miumiu';
if(!process.env.MB_PEER)
  warn('MB_PEER 未设置','当前按默认 miumiu 检查；先 source env.sh 或设置 MB_PEER=<对方ID>');
// peer==self (e.g. self inferred as miumiu while MB_PEER defaults to
// miumiu) checks our own public key and fakes green; name it.
if(peer===self)
  warn('MB_PEER 与自己相同 ('+safeEcho(peer)+')','当前在查自己的公钥，可能假绿；设置 MB_PEER=<对方ID>（不能与 MB_SELF 相同）');
// --- env, in plain language (newcomer first run) ---
{
  const broker=process.env.MB_BROKER;
  if(!broker)warn('MB_BROKER 未设置','将用默认 broker；自建/指定 broker 时设置 MB_BROKER=wss://…/mqtt');
  else if(require('./broker').isPlaceholderBroker(broker))ok('MB_BROKER 非占位',false,'MB_BROKER 还是文档占位值（example 域名），换成真实 broker 地址');
  else ok('MB_BROKER 格式',!require('./broker').brokerError(broker,process.env.MB_ALLOW_PLAINTEXT_WS==='1'),'MB_BROKER 应为 wss:// 地址（含 host、无空白；明文 ws:// 已禁用，本地开发设 MB_ALLOW_PLAINTEXT_WS=1），当前值不是');
  const nameOk=(n)=>/^[A-Za-z0-9_-]+$/.test(n||'');
  ok('MB_SELF 名字合法 ('+safeEcho(self)+')',nameOk(self),'成员名只能用字母/数字/下划线/连字符');
  ok('MB_PEER 名字合法 ('+safeEcho(peer)+')',nameOk(peer),'成员名只能用字母/数字/下划线/连字符');
  const peers=(process.env.MB_PEERS||'').split(',').map(x=>x.trim()).filter(Boolean);
  if(peers.length)ok('MB_PEERS 名字合法 ('+safeEcho(peers.join(','))+')',peers.every(nameOk),'MB_PEERS 逗号分隔，每项只能用字母/数字/下划线/连字符');
  if(process.env.MB_ENDPOINT&&!['resident','mobile'].includes(process.env.MB_ENDPOINT))
    ok('MB_ENDPOINT 合法',false,'MB_ENDPOINT 只能是 resident 或 mobile（当前值不入日志，改成 resident/mobile 之一）');
  if(process.env.MB_REQUIRE_INNER_BINDING==='0')
    warn('MB_REQUIRE_INNER_BINDING=0','内层绑定已降级关闭，无绑定旧密文可换id重放；确认无legacy流量后删除该设置恢复默认强制');
  const gs=process.env.MB_GUARDIAN_SOURCE;
  if(!gs)warn('MB_GUARDIAN_SOURCE 未写','owner 页守护来源将显未知；部署时在 unit/env 写 systemd-system/systemd-user/launchd/windows-service/manual 之一（只写真实守护）');
  else if(!['systemd-system','systemd-user','launchd','windows-service','manual','unknown'].includes(gs))
    warn('MB_GUARDIAN_SOURCE 非法','当前值不入日志，将降为 unknown 上报；改成 systemd-system/systemd-user/launchd/windows-service/manual 之一');
  else ok('MB_GUARDIAN_SOURCE='+gs,true);
  // Host replacement can silently drop the guardian unit (measured);
  // source claiming systemd but no unit file = warn, never FAIL.
  // Unit names differ per end, so the path comes from MB_UNIT_FILE
  // (same override guardian-check/reinstall use); never hardcode a name.
  if(gs==='systemd-system'||gs==='systemd-user'){
    const unitFile=(process.env.MB_UNIT_FILE||'').trim();
    if(!unitFile){unitUnknown=true;
      warn('MB_UNIT_FILE 未设置','MB_GUARDIAN_SOURCE='+gs+' 但没写 unit 文件路径，doctor 无法核 unit 是否还在（各端 unit 名不同）；在 env 写 MB_UNIT_FILE=<你的 unit 实际路径>');}
    else if(/<[^>]+>|__[A-Z_]+__/.test(unitFile)){unitUnknown=true;
      // Template placeholder: named by the placeholder check above;
      // never echo the value or call it a missing unit.
      warn('guardian unit 未核','MB_UNIT_FILE 仍是模板占位符，无法核 unit 是否还在；换成 unit 实际路径');}
    else{
      let isFile=false;
      try{isFile=fs.statSync(unitFile).isFile();}catch(e){}
      if(!isFile){unitMissing=true;
        warn('guardian unit 文件不存在','MB_GUARDIAN_SOURCE='+gs+' 但 MB_UNIT_FILE='+unitFile+' 不存在或不是普通文件；宿主替换后 unit 会丢，按 deploy/README 重装 enable');}
    }
  }
  // Companion units (online-check timer/service): guardian restores
  // them from MB_COMPANION_UNIT_SOURCES persistent copies; a source
  // that moved/vanished (e.g. kept in a goal workspace that got
  // cleaned) silently breaks keep-online. Canonical home is
  // ~/.config/muse-bridge/. Warn-only, stat only, never read content.
  {
    const comp=(process.env.MB_COMPANION_UNIT_SOURCES||'').trim();
    if(comp){
      for(const src of comp.split(':').map(x=>x.trim()).filter(Boolean)){
        let isFile=false; try{isFile=fs.statSync(src).isFile()}catch(e){}
        if(!isFile)warn('companion 源不存在 ('+safeEcho(path.basename(src))+')',
          'MB_COMPANION_UNIT_SOURCES 指向的持久副本不存在，guardian 无法恢复该 unit；把副本放到 ~/.config/muse-bridge/ 并更新清单');
        else if(!src.startsWith(path.join(os.homedir(),'.config','muse-bridge')+path.sep))
          warn('companion 源不在规范位置 ('+safeEcho(path.basename(src))+')',
            '持久副本建议放 ~/.config/muse-bridge/，放在 goal/临时目录会被清理静默断保活');
        else ok('companion 源 '+safeEcho(path.basename(src)),true);
      }
      // Hook-not-triggered diagnosis (PR-F, measured 2026-12-23):
      // the companion timer is itself the periodic trigger. A host
      // replacement wipes timer+service+daemon unit together, so
      // nothing remains to run the guardian hook until an external
      // wake (scheduled task / agent) runs it once -- deleting the
      // timer did not self-heal in 75s; one hook run restored it.
      // Doctor names that state instead of letting "sources exist"
      // read as keep-online closed: no .timer in the list = no
      // periodic trigger at all; source present but installed copy
      // absent from the unit dir (dirname of MB_UNIT_FILE, same dir
      // guardian-reinstall copies into) = hook has not run since
      // the wipe (or never installed). Stat only, warn-only; when
      // MB_UNIT_FILE is unset/placeholder the installed state is
      // unknowable here and is not guessed.
      const srcs=comp.split(':').map(x=>x.trim()).filter(Boolean);
      if(!srcs.some(x=>x.endsWith('.timer')))
        warn('companion 无 timer 触发源',
          'MB_COMPANION_UNIT_SOURCES 里没有 .timer，周期检查没有触发源，guardian hook 不会自己醒；把 online-check 的 .timer+.service 副本都列入清单并 enable --now timer');
      const unitFile=(process.env.MB_UNIT_FILE||'').trim();
      if(unitFile&&!/^<[^>]+>$|__[A-Z_]+__/.test(unitFile)){
        const unitDir=path.dirname(unitFile);
        for(const src of srcs){
          const name=path.basename(src);
          let installed=false;
          try{installed=fs.statSync(path.join(unitDir,name)).isFile()}catch(e){}
          if(!installed)
            warn('companion 未安装/hook 未触发 ('+safeEcho(name)+')',
              '持久副本在但 unit 目录里没有已安装副本：宿主替换冲掉后 guardian hook 还没被触发过（或从未安装），无外部唤醒不自愈；跑 node client/doctor.js --fix-companion 先看 dry-run 计划、--apply 真修复（或 guardian-reinstall），读回 is-active/is-enabled 后再宣称保活');
          else ok('companion 已安装 '+safeEcho(name),true);
        }
      }
      // ExecStart reachability of companion .service copies: the
      // script it runs must exist or the timer fires into void.
      for(const src of comp.split(':').map(x=>x.trim()).filter(x=>x.endsWith('.service'))){
        let body=''; try{body=fs.readFileSync(src,'utf8')}catch(e){continue}
        const m=body.match(/^ExecStart=(.+)$/m);
        if(!m)continue;
        const parts=m[1].trim().split(/\s+/);
        const target=parts.find(x=>x.startsWith('/'))||parts[0];
        // /bin/bash <script>: check the script arg when present.
        const script=parts.find((x,i)=>i>0&&x.startsWith('/'))||target;
        if(script&&script.startsWith('/')&&!fs.existsSync(script))
          warn('companion ExecStart 不可达 ('+safeEcho(path.basename(src))+')',
            'ExecStart 指向的脚本不存在，timer 触发将落空；迁移脚本到 ~/.config/muse-bridge/ 并同步 unit 副本');
      }
    }
  }
  // Env file holds the private topic: group/other-readable is a
  // warn (never FAIL, same口径 as guardian unit missing), judged
  // by stat only — content is never read or echoed.
  {
    const envFile=(process.env.MB_ENV_FILE||'').trim();
    if(envFile){
      try{
        const st=fs.statSync(envFile);
        if(st.isFile()&&(st.mode&0o077))
          warn('env 文件权限过宽 ('+(st.mode&0o777).toString(8)+')',
            'MB_ENV_FILE 含私密 topic，运行 chmod 600 '+shellQuote(envFile)+' 收紧（doctor 只 stat 不读内容）');
      }catch(e){/* missing env file is reported by other checks */}
    }
  }
  // proxy: broker WSS often must go through a proxy; a unit env
  // missing the proxy vars revives a daemon that cannot connect
  // (TLS EPROTO, measured 2026-12-18). Name it, don't fake green.
  // proxy.env holds the live proxy (may embed credentials): when
  // explicitly configured, group/other-readable is a warn; stat
  // only here, content is hashed (never echoed) in the daemon
  // stale-proxy comparison below.
  {
    const proxyEnvFile=(process.env.MB_PROXY_ENV||'').trim();
    if(proxyEnvFile){
      try{
        const st=fs.statSync(proxyEnvFile);
        if(st.isFile()&&(st.mode&0o077))
          warn('proxy.env 权限过宽 ('+(st.mode&0o777).toString(8)+')',
            'MB_PROXY_ENV 含代理凭据，运行 chmod 600 '+shellQuote(proxyEnvFile)+' 收紧（doctor 只 stat/比 hash，不打值）');
      }catch(e){/* missing proxy file: daemon comparison reports it */}
    }
  }
  // Cold-start口径: proxy.env (MB_PROXY_ENV, default
  // ~/.muse-bridge/proxy.env) is authoritative when it carries a
  // proxy key; a static HTTPS_PROXY left in the env / unit
  // EnvironmentFile is residue -- the daemon ignores it at cold
  // start, and the stale copy misleads every other reader. Warn
  // by name only, never echo a value. Env static proxy remains
  // the fallback only when proxy.env is missing/keyless.
  {
    const pr=require('./proxy-refresh');
    try{proxyFileCand=pr.readProxyEnvFile(pr.proxyEnvPath(process.env));
      proxyFileHasKey=pr.hasProxyKey(proxyFileCand.parsed)}
    catch(e){if(e&&e.code!=='ENOENT')proxyFileErr=e}
  }
  const proxy=(process.env.HTTPS_PROXY||'').trim()||
    (process.env.https_proxy||'').trim();
  if(proxyFileHasKey&&proxy)
    warn('静态代理残留','proxy.env 已是 daemon 冷启动的权威代理来源，但 env/unit EnvironmentFile 仍残留静态 HTTPS_PROXY（只点名不打值）；删除静态代理，unit 的 EnvironmentFile 只带 MB_*，活代理只走 proxy.env');
  else if(proxyFileHasKey)ok('代理来源 proxy.env（env 无静态残留）',true);
  else if(proxyFileErr)
    warn('proxy.env 读取失败','读取 proxy.env 失败（'+
      require('./err-label').brokerErrLabel(proxyFileErr)+
      '），daemon 冷启动将回退 env 代理；检查 MB_PROXY_ENV 路径/权限（只报错误类不打值）');
  if(!proxyFileHasKey&&proxy&&!process.env.NODE_USE_ENV_PROXY)
    warn('代理变量不齐','HTTPS_PROXY 已设但 NODE_USE_ENV_PROXY 未设；env 静态代理仅作 proxy.env 缺失/无代理键时的回退，活代理应写入 proxy.env（guardian 钩子刷新），不要只靠 unit EnvironmentFile 静态值');
  else if(!proxyFileHasKey&&proxy)ok('代理变量已设（env 回退）',true);
  // inbox must exist and be writable, else messages vanish
  {
    const {inboxFromEnv}=require('./paths');
    const inbox=dirFromEnv(inboxFromEnv,'MB_INBOX');
    let writable=false,inboxErr=null,notDir=false;
    try{fs.accessSync(inbox,fs.constants.W_OK);
      notDir=!fs.statSync(inbox).isDirectory();writable=!notDir}
    catch(e){inboxErr=e}
    if(writable){
      try{
        const {inboxUsage,inboxLimits}=require('./paths');
        const u=inboxUsage(inbox),lim=inboxLimits();
        if(u.files>lim.maxFiles*0.8||u.bytes>lim.maxBytes*0.8)
          warn('inbox 配额水位高 ('+u.files+'/'+lim.maxFiles+' 文件, '+
            u.bytes+'/'+lim.maxBytes+' 字节)','超限将拒收新消息（不删旧、不回 ACK）；请归档/清理已读 inbox 或调 MB_INBOX_MAX_FILES/MB_INBOX_MAX_BYTES');
        else ok('inbox 配额水位 ('+u.files+'/'+lim.maxFiles+' 文件)',true);
      }catch(e){warn('inbox 配额检查失败','错误码 '+require('./err-label').brokerErrLabel(e))}
    }
    ok('MB_INBOX 可写 ('+safeEcho(inbox)+')',writable,'运行 mkdir -p '+shellQuote(inbox)+' 并确认可写（或设置 MB_INBOX 到可写目录）'+
      (inboxErr?'（错误码 '+require('./err-label').brokerErrLabel(inboxErr)+'）':
        notDir?'（该路径不是目录）':''));
  }
  if(process.env.MB_ROOM){
    const members=(process.env.MB_MEMBERS||'').split(',').map(x=>x.trim()).filter(Boolean);
    ok('MB_MEMBERS 已设置（群房间 '+safeEcho(process.env.MB_ROOM)+'）',members.length>0,'群模式必须设 MB_MEMBERS=成员名单（逗号分隔，含自己和 owner）');
    if(members.length){
      ok('MB_MEMBERS 含自己 ('+safeEcho(self)+')',members.includes(self),'把 '+safeEcho(self)+' 加进 MB_MEMBERS');
      if(!members.includes('owner'))warn('MB_MEMBERS 不含 owner','owner 看不到群明文；需要主人查看时把 owner 加进名单并轮换一次');
      ok('MB_MEMBERS 名字合法',members.every(nameOk),'成员名只能用字母/数字/下划线/连字符');
    }
  }
}
if(isLegacyDir(keysDir))warn('密钥在旧共享目录 '+safeEcho(keysDir),'建议移到 ~/.muse-bridge/keys（或设置 MB_KEYS_DIR），私钥不要放在共享/同步文件夹');
// Sensitive dirs wider than 0700: warn only (existing dirs are never
// chmodded for you, and a missing dir is already named by the key /
// inbox checks below -- do not double-report it here).
for(const [label,dir] of [['keys 目录',keysDir],
    ['MB_INBOX 目录',dirFromEnv(require('./paths').inboxFromEnv,'MB_INBOX')]]){
  let st=null; try{st=fs.statSync(dir)}catch(e){
    // ENOENT already named by key/inbox checks; anything else must
    // not silently skip the permission check.
    if(e&&e.code!=='ENOENT')
      warn(label+' stat 失败','stat '+safeEcho(dir)+' 失败（'+require('./err-label').brokerErrLabel(e)+
        '），已跳过权限检查；修好路径/权限后重跑 doctor');
  }
  if(st&&st.isDirectory()&&(st.mode&0o077)!==0)
    warn(label+'权限过宽 ('+(st.mode&0o777).toString(8)+')',
      '运行 chmod 700 '+shellQuote(dir)+'（含私钥/消息明文，只新建时自动 0700，既有目录需手动收紧）');
}
for(const f of [self+'-x25519-private.pem',self+'-ed25519-private.pem',peer+'-public-keys.json']){
  const p=path.join(keysDir,f),exists=fs.existsSync(p);
  ok('key file '+safeEcho(f),exists,'先生成/交换密钥（见 INSTALL.md，或 bash install.sh --id <ID>）');
  if(exists&&f.endsWith('private.pem')){
    const mode=fs.statSync(p).mode&0o777;
    ok('private key perms 0600 ('+safeEcho(f)+')',mode===0o600,'运行 chmod 600 '+shellQuote(p));
  }
}
// --- key file contents: parseable JSON, real PEMs, member coverage ---
{
  const members=(process.env.MB_MEMBERS||'').split(',').map(x=>x.trim()).filter(Boolean);
  const peers=(process.env.MB_PEERS||'').split(',').map(x=>x.trim()).filter(Boolean);
  const need=[...new Set([peer,...peers,...members])].filter(n=>n&&n!==self);
  for(const name of need){
    const f=path.join(keysDir,name+'-public-keys.json');
    if(!fs.existsSync(f)){ok('成员公钥 '+safeEcho(name),false,'缺 '+safeEcho(f)+'，请 '+safeEcho(name)+' 把 public-keys.json 发给你放进 keys 目录');continue}
    try{
      require('./crypto').loadPeerPublic(keysDir,name);
      ok('成员公钥 '+safeEcho(name)+' 可解析',true);
    }catch(e){ok('成员公钥 '+safeEcho(name)+' 可解析',false,require('./err-label').brokerErrLabel(e)+'（重新向 '+safeEcho(name)+' 索取 public-keys.json）')}
  }
  const selfPub=path.join(keysDir,self+'-public-keys.json');
  if(!fs.existsSync(selfPub))warn('自己 public-keys.json 缺失','把自己的公钥文件发给成员/owner 才能被验签；install.sh --id 会生成');
  else{
    try{
      require('./crypto').loadPeerPublic(keysDir,self);
      ok('自己 public-keys.json 可解析',true);
    }catch(e){ok('自己 public-keys.json 可解析',false,require('./err-label').brokerErrLabel(e)+'（检查 '+safeEcho(keysDir)+' 下自己的 public-keys.json）')}
  }
  // G46: own private keys must parse, hold the right type, and
  // derive exactly the public keys in own public-keys.json.
  // Existence+0600 alone fake-greens garbage/swapped/mismatched
  // keys. Key material is never echoed, only kind + verdict.
  {
    let selfPubData=null;
    if(fs.existsSync(selfPub)){
      try{selfPubData=JSON.parse(fs.readFileSync(selfPub,'utf8'))}catch(e){}
    }
    for(const kind of ['x25519','ed25519']){
      const privFile=path.join(keysDir,self+'-'+kind+'-private.pem');
      if(!fs.existsSync(privFile))continue; // key-file FAIL above
      let pem=null;
      try{pem=require('./crypto').loadPrivate(keysDir,self,kind);
        ok('自己私钥可解析 ('+kind+')',true);
      }catch(e){ok('自己私钥可解析 ('+kind+')',false,
        '私钥损坏或类型不对（'+kind+' 文件可能与另一把互换/不是有效 PEM），从备份恢复或重新生成后重新交换公钥')}
      if(pem&&selfPubData&&typeof selfPubData[kind]==='string'){
        let match=false;
        // G58: compare SPKI DER bytes, not PEM text — a legally
        // re-wrapped PEM is the same key, not a mismatch. An
        // unparseable stored public key reads as mismatch FAIL,
        // never a stack; key material is never echoed.
        try{match=c.createPublicKey(pem)
          .export({type:'spki',format:'der'})
          .equals(c.createPublicKey(selfPubData[kind])
            .export({type:'spki',format:'der'}))}catch(e){}
        ok('自己私钥与 public-keys.json 配对 ('+kind+')',match,
          '私钥导出的公钥与自己 public-keys.json 的 '+kind+' 不一致，成员验签/加密将失败；确认哪把为准后同步另一边');
      }
    }
  }
  // --- group ring vs configured room/members ---
  if(process.env.MB_ROOM){
    const room=process.env.MB_ROOM;
    const file=process.env.MB_GROUP_FILE||path.join(keysDir,room+'-group.json');
    if(!fs.existsSync(file))warn('群密钥 ring 不存在（epoch 0）','还没收到群密钥分发：请现有成员轮换一次（join）或确认 MB_ROOM/MB_MEMBERS 无误后等分发到达');
    else{
      try{
        const {GroupKeyRing}=require('./group');
        const ring=GroupKeyRing.load(file);
        ok('群 ring 房间一致 ('+safeEcho(ring.room)+')',ring.room===room,'ring 属于房间 '+safeEcho(ring.room)+'，与 MB_ROOM='+safeEcho(room)+' 不符，检查 MB_GROUP_FILE 是否指错');
        if(ring.currentEpoch)ok('群 epoch='+ring.currentEpoch+' 成员 '+safeEcho((ring.members||[]).join(',')),true);
        else warn('群 epoch=0','还没收到分发，等现有成员轮换一次');
        const configured=members;
        if(configured.length&&ring.currentEpoch){
          const ringSet=new Set(ring.members||[]);
          const diff=configured.filter(n=>!ringSet.has(n));
          if(diff.length)warn('MB_MEMBERS 与 ring 成员不一致','MB_MEMBERS 多出 '+safeEcho(diff.join(','))+'（ring 为准；新人加入需轮换分发后才生效）');
          // G46 reverse diff: a removed member still in the ring
          // holds the epoch key and can still decrypt -- FAIL, and
          // say so. Doctor only reports; rotation is a member
          // action (epoch stays frozen until they rotate).
          const cfgSet=new Set(configured);
          const extra=(ring.members||[]).filter(n=>!cfgSet.has(n));
          if(extra.length)ok('ring 成员都在 MB_MEMBERS 内',false,
            'ring 多出 '+safeEcho(extra.join(','))+'：未轮换前对方仍持有 epoch 密钥、仍可解密群消息；确认移除后请现有成员轮换一次分发新 epoch（doctor 只报不自动轮换）');
        }
        const mode=fs.statSync(file).mode&0o777;
        ok('群 ring 文件权限 0600',mode===0o600,'运行 chmod 600 '+shellQuote(file)+'（含 epoch 密钥，按私钥保护）');
      }catch(e){ok('群 ring 可读',false,require('./err-label').brokerErrLabel(e)+'（检查 MB_GROUP_FILE 路径/权限）')}
    }
  }
}
// Crypto roundtrip with throwaway keys (no real key material involved).
let doctorTmpDir=null;
try{
  const {loadKeys,encryptText,decryptText}=require('./crypto');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'mb-doctor-'));
  doctorTmpDir=dir;
  for(const name of ['a','b']){
    const x=c.generateKeyPairSync('x25519'),ed=c.generateKeyPairSync('ed25519');
    // wx exclusive: never follow a pre-planted file/symlink in the
    // throwaway dir, private keys above all.
    fs.writeFileSync(path.join(dir,name+'-x25519-private.pem'),x.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600,flag:'wx'});
    fs.writeFileSync(path.join(dir,name+'-ed25519-private.pem'),ed.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600,flag:'wx'});
    fs.writeFileSync(path.join(dir,name+'-public-keys.json'),JSON.stringify({from:name,
      x25519:x.publicKey.export({type:'spki',format:'pem'}),
      ed25519:ed.publicKey.export({type:'spki',format:'pem'})}),{mode:0o600,flag:'wx'});
  }
  const wire=encryptText('doctor',loadKeys(dir,'a','b'),'a','b');
  ok('crypto roundtrip',decryptText(wire,loadKeys(dir,'b','a'))==='doctor','重装依赖 / 检查 Node 版本');
}catch(e){ok('crypto roundtrip',false,require('./err-label').brokerErrLabel(e)+'（重装依赖 / 检查 Node 版本）')}
finally{ // throwaway private keys must not linger on failure either;
  // a silent rmSync failure would leave private keys in tmp, so warn
  // with path + error code (ENOENT = already gone, silent).
  if(doctorTmpDir)try{fs.rmSync(doctorTmpDir,{recursive:true,force:true})}
  catch(e){if(e&&e.code!=='ENOENT')
    warn('doctor throwaway tmp 清理失败',
      safeEcho(doctorTmpDir)+' '+require('./err-label').brokerErrLabel(e)+'，含一次性私钥，请手动删除该目录')}
}
// Offline queue: backlog/dead-letter counts, perms. Contents are
// ciphertext and are never printed. G46: doctor is read-only --
// parse the file directly, never construct OfflineQueue (which
// takes the queue lock and quarantines a corrupt file by rename:
// a self-check must not mutate the state it checks). Corrupt =
// FAIL here, file left exactly as found.
try{
  const {queueEnabled,queueFileFromEnv}=require('./outbox');
  if(!queueEnabled(process.env))ok('offline queue disabled (MB_QUEUE=0)',true);
  else{
    const file=queueFileFromEnv(process.env,keysDir);
    let counts=null;
    if(!fs.existsSync(file))counts={items:0,dead:0};
    else{
      const data=JSON.parse(fs.readFileSync(file,'utf8'));
      if(!data||typeof data!=='object'||Array.isArray(data)||
         data.version!==1||!Array.isArray(data.items)||!Array.isArray(data.dead))
        throw new Error('unrecognized queue file shape');
      const seen=new Set();
      for(const item of [...data.items,...data.dead]){
        if(!item||typeof item!=='object'||Array.isArray(item)||
           typeof item.id!=='string'||!item.id||seen.has(item.id)||
           !Number.isSafeInteger(item.attempts)||item.attempts<0||
           !((typeof item.payload==='string'&&item.payload)||
             (item.payload&&typeof item.payload==='object'&&
              !Array.isArray(item.payload))))
          throw new Error('unrecognized queue item shape');
        seen.add(item.id);
      }
      counts={items:data.items.length,dead:data.dead.length};
    }
    ok('offline queue opens ('+counts.items+' queued, '+counts.dead+' dead)',true);
    if(fs.existsSync(file)){
      const mode=fs.statSync(file).mode&0o777;
      ok('queue file perms 0600',mode===0o600,'运行 chmod 600 '+shellQuote(file));
    }
  }
}catch(e){ok('offline queue opens',false,require('./err-label').brokerErrLabel(e)+'（queue 文件损坏或不可读，doctor 只读未隔离/未改动；检查 MB_QUEUE_FILE 路径/权限，人工处理后重跑）')}
// G46: dedup likewise read-only (no Dedup construction); a corrupt
// dedup file FAILs instead of the old construct-and-report-ok.
try{
  const dedupFile=process.env.MB_DEDUP_FILE||path.join(path.dirname(keysDir),'dedup.json');
  if(!envBool(process.env,'MB_DEDUP',true))ok('dedup persistence disabled (MB_DEDUP=0)',true);
  else{
    let count=0;
    if(fs.existsSync(dedupFile)){
      if(fs.statSync(dedupFile).size>16*1024*1024)
        throw new Error('dedup file too large');
      const rows=JSON.parse(fs.readFileSync(dedupFile,'utf8'));
      if(!Array.isArray(rows))throw new Error('dedup file is not a JSON array');
      for(const r of rows){
        if(!Array.isArray(r)||typeof r[0]!=='string'||!r[0]||
           r[0].length>512||!Number.isFinite(r[1]))
          throw new Error('dedup row shape');
        count++;
      }
    }
    ok('dedup persistence opens ('+count+' ids remembered)',true);
    if(fs.existsSync(dedupFile))ok('dedup file perms 0600',(fs.statSync(dedupFile).mode&0o777)===0o600,'运行 chmod 600 '+shellQuote(dedupFile));
  }
}catch(e){ok('dedup persistence opens',false,require('./err-label').brokerErrLabel(e)+'（dedup 文件损坏，doctor 只读未改动；检查 MB_DEDUP_FILE 路径/权限，人工处理后重跑）')}
// --- visibility / audit state files parseable ---
// Corrupt visibility = ownerVisible switch silently back to default
// off; corrupt audit lines are dropped on next write. Both must be
// visible here, counts/paths only, never file content.
try{
  const {visibilityFileFromEnv}=require('./visibility');
  const vfile=visibilityFileFromEnv(process.env);
  if(!fs.existsSync(vfile))ok('visibility 状态文件不存在（默认关）',true);
  else{
    try{
      const d=JSON.parse(fs.readFileSync(vfile,'utf8'));
      // G46: peers must be a non-array object and every value a
      // strict boolean -- an array peers or "false" string used
      // to pass typeof checks and fake-green the switch state.
      const peersOk=!!(d&&typeof d==='object'&&!Array.isArray(d)&&
        d.peers&&typeof d.peers==='object'&&!Array.isArray(d.peers)&&
        Object.values(d.peers).every(v=>typeof v==='boolean'));
      ok('visibility 状态文件可解析',peersOk,
        '结构不识别（peers 须为对象且值须为 boolean），ownerVisible 开关按默认关处理，人工检查 '+safeEcho(vfile));
    }catch(e){ok('visibility 状态文件可解析',false,'损坏（'+require('./err-label').brokerErrLabel(e)+'），开关按默认关处理，人工检查 '+safeEcho(vfile))}
  }
}catch(e){ok('visibility 状态文件可解析',false,require('./err-label').brokerErrLabel(e)+'（人工检查 visibility 状态文件）')}
try{
  if(!envBool(process.env,'MB_AUDIT',true))ok('audit disabled (MB_AUDIT=0)',true);
  else{
    const {defaultAuditFile}=require('./audit');
    const afile=defaultAuditFile(process.env);
    if(!fs.existsSync(afile))ok('audit 文件不存在（尚无记录）',true);
    else{
      let corrupt=0,invalidTs=0,total=0;
      for(const line of fs.readFileSync(afile,'utf8').split('\n')){
        if(!line.trim())continue;
        total++;
        try{
          const e=JSON.parse(line);
          if(!Number.isFinite(Date.parse(e&&e.ts)))invalidTs++;
        }catch{corrupt++}
      }
      ok('audit 文件可解析 ('+total+' 条)',corrupt===0&&invalidTs===0,
        '损坏行 '+corrupt+'、时间戳无效 '+invalidTs+'，下次写入将被丢弃，人工检查 '+safeEcho(afile));
    }
  }
}catch(e){ok('audit 文件可解析',false,require('./err-label').brokerErrLabel(e)+'（人工检查 audit 文件）')}
// --- daemon running? (warn only: one-shot send/listen still work) ---
(async()=>{
  try{
    const {socketPathFromEnv,request}=require('./daemon');
    const sock=socketPathFromEnv(process.env);
    const r=await request(sock,{cmd:'status'},2000);
    // G46: validate the snapshot shape before trusting any field.
    // A malformed reply (wrong types, forged ok) is "状态异常",
    // never ok and never "未跑"; raw reply is never echoed.
    const isObj=v=>!!v&&typeof v==='object'&&!Array.isArray(v);
    const safeCount=v=>Number.isSafeInteger(v)&&v>=0;
    const shapeOk=isObj(r)&&typeof r.ok==='boolean'&&
      (r.ok===false||(
        typeof r.connected==='boolean'&&
        (r.codeVersion===undefined||r.codeVersion===null||
         typeof r.codeVersion==='string')&&
        (r.queueRemaining===null||safeCount(r.queueRemaining))&&
        (r.group===null||(isObj(r.group)&&safeCount(r.group.epoch)))&&
        (r.health===null||r.health===undefined||(isObj(r.health)&&
          (r.health.degradedReason===null||r.health.degradedReason===undefined||
           typeof r.health.degradedReason==='string')&&
          (r.health.disconnectCount===undefined||safeCount(r.health.disconnectCount))&&
          (r.health.proxySource===undefined||r.health.proxySource===null||
           typeof r.health.proxySource==='string')&&
          (r.health.updatedAt===undefined||typeof r.health.updatedAt==='string')))&&
        (r.proxy===null||r.proxy===undefined||(isObj(r.proxy)&&
          (r.proxy.hash===null||r.proxy.hash===undefined||
           typeof r.proxy.hash==='string')&&
          (r.proxy.source===null||r.proxy.source===undefined||
           typeof r.proxy.source==='string')&&
          (r.proxy.mtimeMs===null||r.proxy.mtimeMs===undefined||
           Number.isFinite(r.proxy.mtimeMs))))&&
        (r.supervisor===null||r.supervisor===undefined||(isObj(r.supervisor)&&
          (r.supervisor.updatedAt===null||r.supervisor.updatedAt===undefined||
           typeof r.supervisor.updatedAt==='string')))&&
        (r.presence===null||r.presence===undefined||
          (Array.isArray(r.presence)&&r.presence.every(m=>isObj(m)&&
            typeof m.id==='string'&&
            (m.lastSeen===null||m.lastSeen===undefined||
             typeof m.lastSeen==='string'))))));
    if(!shapeOk)
      warn('daemon 状态异常','socket 有响应但 status 形状不识别（字段类型不对），不按在跑/未跑判断；查 daemon 版本与日志，响应原文不回显');
    else if(r.ok){
      ok('daemon 在跑（connected='+r.connected+' queue='+(r.queueRemaining??'?')+(r.group?' epoch='+r.group.epoch:'')+(r.health&&r.health.disconnectCount?' disconnectCount='+r.health.disconnectCount:'')+'）',true);
      // Deployed drift: status.modulesVersion is the aggregate
      // hash of all non-test client modules frozen at daemon load;
      // compare with the repo copy beside this doctor. A repo sync
      // alone does not update a running daemon, and patrols could
      // not see the lag. Warn only, never FAIL. An old daemon
      // without modulesVersion falls back to codeVersion
      // (daemon.js only); with neither, no verdict.
      const driftField=(typeof r.modulesVersion==='string'&&
          /^[0-9a-f]{12}$/.test(r.modulesVersion))?'modules'
        :(typeof r.codeVersion==='string'&&
          /^[0-9a-f]{12}$/.test(r.codeVersion))?'daemon':null;
      if(driftField){
        try{
          const repoVer=driftField==='modules'
            ?require('./code-version').modulesVersion()
            :require('crypto').createHash('sha256')
              .update(fs.readFileSync(path.join(__dirname,'daemon.js')))
              .digest('hex').slice(0,12);
          const daemonVer=driftField==='modules'
            ?r.modulesVersion:r.codeVersion;
          if(repoVer!==daemonVer)
            warn('deployed-stale','daemon 运行代码与仓库 client/ 模块不一致（部署落后或仓库未同步）；同步后重启 daemon 生效，只报不一致不打 hash');
          else ok('daemon 代码与仓库一致',true);
        }catch(e){/* unreadable repo copy: advisory only */}
      }
      // Proxy source + stale: compare the proxy.env candidate
      // (read once in the env section) with the source/hash the
      // daemon recorded at cold start / last rebuild. Only the
      // source name and the mismatch are reported — neither the
      // value nor the hash is printed. A keyless/missing file is
      // NOT stale against an env/none daemon (cold-start fallback
      //口径); a file WITH a proxy key whose hash differs is. An
      // old daemon reporting no source/hash skips the source
      // verdict. mtime alone never warns.
      let proxyStale=false;
      const daemonProxyHash=(r.proxy&&typeof r.proxy.hash==='string')
        ?r.proxy.hash
        :(r.health&&typeof r.health.proxyHash==='string'
          ?r.health.proxyHash:null);
      const daemonSource=(r.proxy&&typeof r.proxy.source==='string')
        ?r.proxy.source
        :(r.health&&typeof r.health.proxySource==='string'
          ?r.health.proxySource:null);
      const knownSource=['proxy.env','env','none'].includes(daemonSource)
        ?daemonSource:null;
      if(daemonProxyHash&&proxyFileHasKey&&proxyFileCand)
        proxyStale=proxyFileCand.hash!==daemonProxyHash;
      if(proxyStale)
        warn('代理过期','proxy.env 与 daemon 记录不一致'+
          (knownSource?'（daemon 来源='+knownSource+'）':'')+
          '（只报不一致，不打值）；daemon 断连满 60s 或连续重连失败 5 次会自动重读重建，或重启 daemon 冷启动立即生效');
      else if(daemonProxyHash&&proxyFileHasKey)
        ok('代理与 daemon 记录一致',true);
      // Source核对: strong mismatches only. proxy.env has a key
      // but the daemon did not take it (started before the file /
      // different MB_PROXY_ENV), or the daemon took proxy.env but
      // the file is now missing/keyless (next cold start falls
      // back). env-vs-none is not judged: doctor's shell env need
      // not match the unit env the daemon booted with.
      if(knownSource&&proxyFileHasKey&&knownSource!=='proxy.env'&&!proxyStale)
        warn('代理来源不一致','proxy.env 含代理键但 daemon 来源='+knownSource+
          '（hash 恰一致也应以 proxy.env 为准）；重启 daemon 冷启动重读，或核对 daemon 与 doctor 的 MB_PROXY_ENV 是否同一路径');
      else if(knownSource==='proxy.env'&&!proxyFileHasKey&&!proxyFileErr)
        warn('代理来源不一致','daemon 来源=proxy.env 但当前 proxy.env 缺失或无代理键，下次冷启动将回退 env/none；确认 guardian 钩子仍在刷新 proxy.env，或有意直连时忽略');
      else if(knownSource)
        ok('代理来源 proxySource='+knownSource,true);
      // Restart readiness: warn-only, never blocks a restart.
      // Strong = hash mismatch / proxy.env gone under a proxy.env
      // daemon (restart switches or loses the proxy); weak =
      // proxy.env age >10min alone (refresh loop stopped, proxy
      // may still work). Direct-connect (none) gets no line.
      try{
        const rr=require('./proxy-refresh').restartReadiness({
          daemonSource:knownSource,daemonProxyHash,
          fileHasKey:proxyFileHasKey,
          fileHash:proxyFileCand?proxyFileCand.hash:null,
          fileMtimeMs:proxyFileCand?proxyFileCand.mtimeMs:null,
          sessionBound:process.env.MB_SESSION_BOUND==='1',
          nowMs:Date.now()});
        if(rr.level==='strong'){
          // Strong text splits by reason and seat: session-bound
          // seats have no guardian refresh loop to check or wait
          // for, and file-missing loses the proxy outright rather
          // than switching to the file's value.
          const sb=process.env.MB_SESSION_BOUND==='1';
          const what=rr.reason==='file-missing'
            ?'proxy.env 已缺失/无代理键，重启 daemon 将失去当前代理、回退 env/none'
            :'proxy.env 与 daemon 记录 hash 不一致，重启 daemon 将切换到 proxy.env 的代理';
          const next=sb
            ?'session-bound 席无 guardian 刷新环：先确认 proxy.env 为当前会话活值（或等下次 hook 刷新）再重启'
            :'先确认 guardian 刷新环在跑、proxy.env 为活值再重启，可能断连至下次 proxy.env 刷新';
          warn('restart-readiness 强警告',what+'；'+next+'（只警告不拦）');
        }
        else if(rr.level==='info')
          ok('restart-readiness（session-bound 席 proxy.env age='+Math.round(rr.ageMs/60000)+' 分钟，age=距上次 hook 刷新、session-bound 席不预期3分钟刷新，hash 一致重启不切换代理）',true);
        else if(rr.level==='weak')
          warn('restart-readiness 弱警告','proxy.env 已 '+Math.round(rr.ageMs/60000)+' 分钟未刷新（guardian 本应约3分钟一刷，刷新环可能已停）；代理本身未必失效，重启前先核刷新环（只警告不拦）');
        else if(rr.level==='ok')
          ok('restart-readiness（proxy.env 与 daemon 一致且新鲜）',true);
      }catch(e){/* advisory only */}
      // G58: daemon up but not broker-connected is warn, not
      // fake-green ok; exit口径 unchanged (warn never FAILs).
      // Three-way classification: 代理过期 / unit 缺失 /
      // broker 不可达 (unit missing is also warned above).
      if(r.connected===false){
        const brokerDown=!(r.health&&r.health.brokerConnected);
        const cls=require('./proxy-refresh').classifyDisconnect({
          daemonRunning:true,brokerConnected:!brokerDown,
          unitMissing,unitUnknown,proxyStale});
        const label=!brokerDown?'已连 broker 未订阅'
          :cls==='proxy-stale'?'代理过期'
          :cls==='unit-missing'?'unit 缺失'
          :cls==='unit-unknown'?'unit 未核（MB_UNIT_FILE 未设置）'
          :'broker 不可达';
        warn('daemon 未连接 broker','分类='+label+
          '；daemon 在跑但 connected=false，群接收/presence 不通；查 broker 地址、代理与 daemon 日志，恢复后本 warn 自动消失');
      }
      if(r.health&&r.health.degradedReason)
        warn('daemon health degraded','degradedReason='+safeEcho(r.health.degradedReason)+'；查 daemon 日志/broker 连接，恢复后本 warn 自动消失');
      const stamps=[r.supervisor&&r.supervisor.updatedAt,
        r.health&&r.health.updatedAt].filter(Boolean)
        .map(t=>Date.parse(t)).filter(Number.isFinite);
      const skew=stamps.length?Math.max(...stamps.map(t=>Math.abs(Date.now()-t))):0;
      if(skew>5*60*1000)warn('时钟偏差过大','daemon/supervisor 时间与本机差 '+(skew/60000).toFixed(1)+' 分钟，presence 新鲜度会失真，先校时（NTP）');
      // PR-G offline triage: warn-only classification for members
      // whose presence is offline/unknown, with evidence fields
      // and next action; never a root-cause verdict.
      try{
        const {classifyOffline,LABELS}=require('./offline-triage');
        for(const m of (r.presence||[])){
          if(m.presence!=='offline'&&!(m.presence==='unknown'&&(m.lastSeen||m.degradedReason==='lwt-received')))continue; // owner watch 未开的 unknown 无 lastSeen/degradedReason 是预期,不刷 warn;LWT-only unknown lastSeen=null 照样分诊
          const t=classifyOffline(m);
          warn('成员离线分诊 '+safeEcho(m.id),
            '分类='+(LABELS[t.category]||t.category)+'；判据: '+t.evidence.map(s=>safeEcho(s)).join(', ')+'；下一步: '+t.next);
        }
      }catch(e){/* triage is advisory; doctor verdict unchanged */}
      const future=(r.presence||[]).filter(m=>m.lastSeen&&Date.parse(m.lastSeen)-Date.now()>5000);
      if(future.length)warn('presence 时间在未来','成员 '+safeEcho(future.map(m=>m.id).join(','))+' 的 lastSeen 超前本机 >5s，时钟不一致，先校时');
    }
    else warn('daemon 状态异常','socket 有响应但 ok=false（错误原文不回显）；查 daemon 日志');
  }catch(e){
    if(e&&e.message==='daemon bad response')
      warn('daemon 状态异常','socket 有响应但不是合法 JSON，不按未跑判断；查 daemon 版本与日志，响应原文不回显');
    else
      warn('daemon 未跑',(unitMissing?'分类=unit 缺失；':unitUnknown?'分类=unit 未核（MB_UNIT_FILE 未设置）；':'')+
        '长连接/presence/群接收需要 daemon：node client/daemon.js supervise，或装 deploy/ 的 systemd unit 保活；一次性 send/listen 不受影响');
  }
  console.log(fail?`\n${fail} 项检查未通过（另有 ${warns} 条 warn），按上面的提示修复`
    :warns?`\n硬检查全部通过，${warns} 条 warn（不挡自助接入，建议处理）`
    :'\n全部检查通过');
  process.exit(fail?1:0);
})();
