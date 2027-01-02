# Optical —— 跨平台网关（转发 / 路由 / WAF / TLS）

Rust 写的单进程网关：HTTP 转发与路由、命名后端池、响应缓存、九类 WAF 规则族、
TLS 1.2/1.3、WebSocket 隧道、gRPC 透传，配 CLI + WebUI 双操作面（中英双语、明暗主题）。

设计底线只有一条：**配置里出现的开关必须真的生效**，不做"选项在、逻辑是空壳"的东西。

---

## 能力矩阵

| # | 需求 | 实现方式 | 状态 |
| --- | --- | --- | --- |
| 1 | 运行概览（UA/IP/带宽/缓存命中率/规则命中率） | 每秒采样 + Top-N 计数 + 4 组图表 | ✅ 真数据 |
| 2 | 常规 DoS WAF | header/cookie/URL/body 体积闸门、**cookie 压缩比（真解压，64 KiB 上限）**、单 IP 并发与每秒新建连接双限 | ✅ |
| 3 | 常规 XML WAF | DOCTYPE / 外部实体 / XInclude / 嵌套深度 / 实体引用炸弹 | ✅ |
| 4 | 帧限制 | `X-Frame-Options` + CSP `frame-ancestors`（deny / sameorigin / allow-from） | ✅ |
| 5 | JWT WAF | alg=none、算法白名单、kid 注入、过期、超长 | ✅ |
| 6 | SQL WAF | 关键字/注释/联合查询/时间盲注/文件读写评分 | ✅ |
| 7 | SSRF WAF | 参数名匹配 + 内网/回环/元数据地址 + 危险协议 | ✅ |
| 8 | BOLA WAF | 同身份窗口内对象 ID 遍历计数 | ✅ |
| 9 | 路径穿越 / 未授权重路由 | `../`、二次编码、敏感文件、开放重定向参数 | ✅ |
| 10 | 缓存欺骗 | 动态路径伪装静态扩展名、路径段堆叠 | ✅ |
| 11 | 参数污染 (HPP) | 同名参数多值检测 + 参数总数上限 | ✅ |
| 12 | WebUI 认证 + TOTP 2FA | argon2id 口令、RFC 6238 TOTP（**摘要可配 sha1/sha256/sha512**）、内存会话、登录限速 | ✅ |
| 13 | 配置回溯 | 每次落盘存快照（毫秒级 ID），三重配额裁剪，一键回滚 | ✅ |
| 14 | 头改写 | 请求/响应两阶段，set/add/remove + 路径/Host/状态码条件 | ✅ |
| 15 | QUIC / HTTP3 | quinn 传输 + h3 帧层（强制 TLS1.3），与 TCP 共用证书和 `proxy::handle`；HTTPS 响应带 `Alt-Svc: h3`；WebSocket 升级在 h3 上暂不支持（走 TCP） | ✅ |
| 16 | gRPC | h2 入站走 h2 出站，保留 `te: trailers` 与流式 body | ✅ 透传 |
| 17 | WS | http1 手工握手 + 双向字节隧道 | ✅ 透传 |
| 18 | TLS 1.2/1.3 | rustls 终止，可强制 1.3，无证书时自动生成自签 | ✅ |
| 19 | 后端服务管理 | 命名后端 + **分组 + 备注 + 负载均衡（wrr / rr / iphash / random）**、主动探活、路由可引用 | ✅ |
| 20 | 中英双语 + 明暗切换 | 无 CDN 依赖（全部内嵌/自托管），localStorage 记忆 | ✅ |
| 20a | WebUI 实时通道 | `/api/ws` 每秒推送快照，断线自动回退轮询并重连 | ✅ |
| 20b | TOTP 二维码 | 服务端渲染 SVG（`/api/totp/qr`），不引前端库/CDN | ✅ |
| 21 | 自定义错误页 | 目录 `<status>.html` → 内联模板 → 内置模板；占位符替换；`no-store` 防 CDN 缓存 5xx | ✅ |
| 22 | 非固化路径 | `[paths]` 统一解析 data/history/audit/tls/error-pages；相对路径按 data_dir，`~/` 展开 | ✅ |
| 22a | 配置乐观锁 | `GET /api/config` 返回 `rev`，写入需带 `x-optical-config-rev`；旧页面覆盖会被 409 拒绝 | ✅ |
| 23 | 响应 Server 头 | `server.server_header`：非空统一覆盖（含转发响应），空串删除该头，不泄露上游版本 | ✅ |
| 24 | IPv6 监听 | `listen_v6` / `admin_listen_v6` / `tls.listen_v6`，留空即关闭；支持 `[IPv6]:端口` 或只填 IPv6 地址（端口跟随对应 IPv4 监听，保存时自动归一化，不再报 `invalid socket address syntax`）；管理面 IPv6 与 IPv4 共用同一套自动自签 HTTPS；自签证书 SAN 自动带出口 IPv4 **与 IPv6**，SAN 变化（换 IP/新分配 v6/改 `tls.san`）自动重签 | ✅ |
| 25 | 粒度 / 范围分离 | 概览右上角两个下拉：粒度 15秒~1天、范围 15分~30天，**纯查询参数**（`/api/history?gran=&range=`），不写配置、不产生会话冲突；服务端单条序列写满自动降采样（内存恒定，窗口一直往前推） | ✅ |
| 26 | 排行榜多维细分 | 概览排行榜跟随时间范围，可按 路由 / 后端 / 域名 / 状态码 / IP / UA / 规则 分组；筛选条件 `字段 运算 值`（等于/不等于/包含/不包含），组合维度之间可交叉筛选；同样不写配置；支持一键导出 **CSV**（UTF-8 BOM，Excel 直接打开不乱码）与 **TXT**（等宽对齐表，含维度/范围/筛选/总计/导出时间） | ✅ |
| 27 | 自定义规则 | 匹配域名/路径/完整路径/查询串/后缀/文件名/请求头/协议/客户端 IP/方法/Cookie × 等于/不等于/包含/不包含/前缀/后缀/通配/网段；动作：节点与浏览器缓存 TTL、自定义 cache key、server 名、强制 HTTPS、WS 开关、上传上限、回源超时、Host 头改写、回源 URL 重写、URL 重定向、自定义返回、Token 鉴权、附加响应头。规则自上而下合并，命中会写 `x-optical-rule` 便于排查；分片回源/OCSP/下行限速未做（不给空开关） | ✅ |
| 28 | 分析页 | 流量曲线 + 排行榜独立成页（概览只留 KPI）；左侧四个指标条带 sparkline、点一下切主曲线；底部三张 mini 排行卡（首张跟随当前维度）。排行榜 Top 5/10/20/50/100/200 或**全部**（`limit=0` 真的不截断，表格内部滚动、表头 sticky）。换视角时有加载遮罩，8 秒兜底收起 | ✅ |
| 29 | 概览增强 | 状态码分布 / 缓存命中两个环形图 + 本进程内存、CPU、线程、运行时长（Linux 读 /proc，macOS 走 ps，Windows 用 GetProcessMemoryInfo/GetProcessTimes，读不到显示「—」） | ✅ |
| 30 | WS 承载配置 | 配置版本号变化时 WS 直接推 `rev` + 完整 `config`，别的会话改完规则/路由这边不用刷新就能看到；本页正在编辑时不覆盖，保存后自动同步 | ✅ |
| 31 | 静态站点 | `[[sites]]`：host → 目录直出，ETag/304、SPA 回退、内存文件缓存（LRU + 64 MiB 字节预算，identity/gzip/br 分变体）、gzip/brotli 压缩（站点级 inherit/off/gzip/br/both）、边缘缓存 s-maxage、请求方法白名单（`allow_methods`，默认只放 GET/HEAD，可开 POST/PUT 或 WebDAV 动词；只对站点内真实存在的文件生效，非站点路径如 `/api/*` 的 POST 交回路由/上游，不再 405）、站点级 Server 头、额外响应头；路径解码后逐段校验 + canonicalize 防穿越；未命中继续走路由（等价 try_files） | ✅ |
| 32 | 动态项目 | `[[apps]]`：Go/Rust/PHP/Java/Python/.NET/Node 由网关拉起并守护（autostart / 崩溃重启 / 退避；Rust 空入口默认 `cargo run --release`），端口映射到 host+path_prefix（**一个应用支持多个 hostname**，展开为多条同名合成路由，校验不再误报重名），CORS（预检 + 真实响应，支持 *.example.com 通配且按 `.` 边界匹配——notexample.com / evil-example.com 不再误放，credentials 与 `*` 互斥），启停/重启/日志尾巴走管理面；停了的服务返回 503 而不是 502；配置项与占位符中英全量翻译；未保存草稿点启停会被拦下并高亮「保存」按钮（守护同理） | ✅ |
| 33 | 端口放行 | 单独一页：端口 = "包能不能进内核栈"，与 URL/域名规则分开；按监听端口自动推导，幂等写入 nft / iptables / ufw（只 ACCEPT 不 DROP），配置保存后自动重放 | ✅ |
| 34 | SSL / 密钥交换 | 自签证书带真实 SAN（`tls.san` + 域名），可一键重签；外部 cert/key 不会被覆盖；`tls.http_redirect` 全局 301；证书页展示来源/SAN/到期时间/生效的密钥交换组；**后量子混合密钥交换**（`tls.key_exchange`）：默认 `X25519MLKEM768 → X25519 → secp256r1 → secp384r1`，可切 `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` / 纯 `MLKEM768/1024`，TCP 与 QUIC 同序 | ✅ |
| 35 | 内存回收 | 统计桶回收复用 + 裁剪迟滞；静态文件缓存 LRU + 字节预算（64 MiB / 4096 条，单文件 ≤1 MiB）；按 `server.heap_trim_secs`（默认 5 秒）高频轻扫归还空闲页 | ✅ |
| 36 | Cloudflare Turnstile（旋转门） | 按 host 分组（site_key/secret_key），host 归一化后匹配（`Host: 站点:端口` 不再绕过），未过验证弹挑战页、过测发 HttpOnly 会话 cookie（TTL 可配）；bypass 规则放行探针/API；挑战页与验证响应 no-store + Vary 防缓存串味 | ✅ |
| 37 | 管理面 TLS | `admin.tls = auto/on/off`：非回环 + 未开 `tls.enabled` 时自动签自签证书把管理面挂到 HTTPS（宝塔式兜底），会话 cookie 的 Secure 跟实际协议走，不再出现"强制 Secure 导致明文 http 永远登不进去" | ✅ |
| 39 | 端口转发（L4 反代） | `[[forwards]]`：TCP / UDP / both 原始字节转发（监听 IP:端口 → 目标 host:端口），不经过 HTTP 管线/WAF/规则/缓存；独立任务按配置指纹热对齐（2 秒内生效、删除即停、绑定失败显示原因并每 3 秒重试）；每项统计连接数/活跃数/上下行字节；`/api/forwards`、WS 查询、快照推送、`/api/health` 不受影响；WebUI 在「路由」页下方 | ✅ |
| 40 | 外观增强 | 个性化资源默认 gzip（`appearance.gzip` 可关，SVG/CSS 等文本资源生效，已压缩位图不再二次压）；支持上传/编辑**自定义 CSS**（`branding/custom.css`，≤512 KB，`/api/branding/css` 外链注入，保存即生效、自动启用外观） | ✅ |
| 41 | 排行榜导出扩展 | 导出 CSV / TXT 可选「详细数据」或「仅列表（一行一个 key，无表头无 BOM）」——列表可直接粘进 IP 黑白名单导入框 | ✅ |
| 49 | 全站移动端适配打磨（0.3.84） | 分析页：图表头部改为可换行（标签页独占一行、粒度/范围一行、峰值/降采样说明整行折行，不再被压成竖排单字或溢出卡片），指标卡改 2 列网格不再整屏竖排；全站表单：390px 下 `.agrid` 因 `span 2` 子项凭空造出第二列（232px+86px）的问题修复为单列，配置页长字段/占位符改单列，`≤360px` 其余窄字段也退单列；表格：后端分组表加宽最小宽（备注列不再被压成 18px 竖排）、WAF 头改写表与历史快照/审计表补横向滚动容器与最小宽（不再被裁切）；访问控制条目改两行 flex 布局；外观 CSS 页脚按钮/说明换行；顶栏窄屏隐藏安装按钮、品牌面包屑省略、按钮收紧；概览 2 列 KPI 边框修正、极窄屏饼图图例防溢出 | ✅ |
| 50 | 每连接内存瘦身（0.3.85） | 4000 并发后内存爬升过快：① 网关/TLS 不再用 hyper-util auto builder —— 它先预读 24 字节再 Rewind 交给 http1，导致 http1 读缓冲被 reserve 从 8KB 撑到 16KB（每连接白吃 8KB）；改为网关用 `MSG_PEEK` 只看不取嗅探 h2c 前导、TLS 直接按 ALPN 选 http1/http2，流原样交给对应 builder ② 服务 future 装箱：http1 Dispatcher 每条连接会 `Box<Option<S::Future>>`，不装箱时按整个 handle 状态机大小（~3.7KB）为每条空闲连接预留；装箱后连接只占一个指针，盒子仅在请求在途时存在 | ✅ |
| 51 | 自助更新（0.3.86） | WebUI 侧栏版本号点开「关于」弹层：圆角 logo、版本号、项目链接、当前二进制 SHA-256（点击复制）、在线更新入口（粘贴 release zip 链接：下载 → 校验 → 替换二进制 → 重启，重启后自动刷新）；CLI `optical update <url|zip>` 共用同一套流程；zip 解析手写（stored/deflate + CRC32，不引依赖），解压前按 OS/架构挑条目，替换前落 `*.new[.exe]` 跑 `--version` 验证，旧文件留 `*.old[.exe]` 备份、失败回滚；重启按 systemd / 独立进程分别处理，更新后同步 `optical install` 的 PATH 副本 | ✅ |
| 48 | 多核扩展与线程模型（0.3.83） | ① **每核一个数据面 worker**：网关/TLS 用 SO_REUSEPORT 绑 N 个监听器，每个独占 OS 线程 + current_thread 运行时，连接 accept 后只在本核被 poll（不再被多线程运行时 work-stealing 在核间搬）；worker 数默认 CPU 核数并受 cgroup `cpu.max` 配额约束，可 `server.worker_threads` 覆盖，Windows/不支持 reuse_port 自动退回单监听 ② **统计分片**：UA/IP/状态码/规则计数 + 排行榜聚合从一把全局 Mutex 拆成 16 片按线程本地分片，`record_hit` 每请求只锁自己分片；`StatsStore` 维度键改驻留 u32 ID（每请求省 6 个 String 分配），查询跨片合并（含延迟直方图）③ **标量计数器分片**：`requests/bytes_in/bytes_out/...` 改按线程分片 Counter，不再每请求抢同一条缓存行 ④ **在途背压**：单键上限被总闸蕴含时跳过建表；按键计数分片 + 线程本地热键缓存 + `Arc<AtomicUsize>`，归还零锁零分配 ⑤ **配置热读**：`ArcSwap` 无锁读取取代每请求 tokio RwLock ⑥ **静态站点**：元数据改同步 stat（去掉每请求 spawn_blocking 派发到阻塞线程池），文件缓存每线程一条热点快照绕过 RwLock，ETag/Last-Modified/Cache-Control 缓存复用，host/mime/方法判定去分配 | ✅ |
| 52 | 管理面 HTTPS 策略与重启提示（0.3.87） | WebUI「管理面安全」新增 `admin.tls` 下拉（auto / on / off）；配置保存响应新增 `admin_tls_restart_required`，表单保存和原始 TOML 保存都会提示「管理面 HTTPS 策略变更需重启进程生效」——修掉改成 `off` 后界面只提示已保存、管理面监听仍是 HTTPS 的“SSL 关不掉”问题；`optical setup --no-webui-ssl` 文案补上重启生效说明 | ✅ |
| 53 | 彻底移除 hyper / axum（0.3.88） | 数据面与管理面全部换成自研 tokio 协议栈：① `h1` 直读直写 HTTP/1.1（4KB 起始读缓冲、keep-alive、chunked、Expect/100-continue、HEAD/204/304、101 WebSocket 升级、拒绝 TE+CL 走私）② `h2srv` 基于 `h2` crate 的服务端，流式响应带流控（reserve/poll_capacity，大文件不无上限缓冲）③ `body` 自研 body 组合子（Full/Empty/StreamBody/Limited/BoxBody/collect）④ `client` 自研上游客户端（HTTP/1.1 keep-alive 池 + 死连接重试，HTTP/2 多路复用连接池 + 流控，通用 http/https fetch）⑤ `weblite` 极简内部框架替代 axum 管理面（Router/提取器/中间件/WebSocket/JSON）⑥ echo / 一键更新 / IP 名单 / Turnstile 全切到自研客户端；Cargo 移除 hyper、hyper-util、hyper-rustls、http-body-util、axum、tower | ✅ |
| 54 | 站点独占域名 + 全新默认错误页（0.3.89） | ① 命中 `[[sites]]` 的域名由本地文件接管：文件存在直接吐，文件不存在不再回落 `server.default_upstream`（此前会因默认后端挂掉变成 502 / 挂 CF 变 522，连错误页都没有），仅在命中显式路由（含 `[[apps]]` 合成路由）或规则显式指定回源时继续转发，否则本地渲染 404 错误页 ② 内置默认错误页换上 ZAKOFLARE 风格模板（11 个状态页：400/403/404/405/414/416/500/501/502/503/504 + 兜底页），样式与吉祥物图全部内联（WebP data URI），支持明暗主题切换、光线 ID，保留 `{{status}} {{reason}} {{message}} {{footer}}` 占位且自定义文件/内联模板仍优先 | ✅ |
| 55 | 默认上游开关（0.3.90） | `[server] default_upstream_enabled`（默认 true，兼容旧配置）：设为 false 后，未命中任何站点/路由/应用且规则没有显式回源的请求不再转发 `default_upstream`，直接返回本地 404 错误页；关闭时允许 `default_upstream` 留空；WebUI「服务 / 传输」加下拉开关并带 ? 提示，概览卡片显示已禁用，CLI `optical config set default-upstream-enabled false` 可改，config validate/启动横幅/status 同步显示 | ✅ |
| 56 | 高并发内存与尾延迟治理（0.3.91） | ① HTTP/1 连接瘦身：handler future 装箱（不再让每条空闲连接按完整 handle 状态机大小预留）、h1/h2 分支 future 装箱、读缓冲压到 1KB、切片原地解析避免 `split_to` 把 BytesMut 提升为共享缓冲后越用越大（旧实现 keep-alive 多请求后每条连接涨到 4~8KB）、响应头+首帧改 vectored 零拷贝写（不再把 body 收集进每连接 scratch），大缓冲在空闲时回收 ② 静态站点小文件（≤1MiB 缓存路径）改同步 canonicalize/read：冷启动时首个请求立刻填好文件缓存，消除数万请求同时 cache miss 挤爆 tokio 阻塞池、各自读盘+压缩的踩踏；实测 2c4g gzip 32k 并发峰值内存 1200MB→439MB、RSS 677MB→196MB，超时 7650→0，吞吐 125k→135k rps | ✅ |
| 47 | 绕过 WAF（0.3.82） | 前面挂了其他云厂商 CDN 时网关侧 WAF 收益低还烧 CPU，新增分级绕过开关：动态项目 `apps[].bypass_waf = true`、静态站点 `sites[].bypass_waf = true`、规则动作 `actions.bypass_waf = true/false`（None 跟随项目，`true` 绕过，`false` 强制走 WAF——可在开了绕过的项目里把 `/admin` 拉回）。绕过时连 body 检查缓冲、`dos-body-size` 闸门与帧响应头一起跳过；优先级：全局 `waf.enabled=false` 一票否决 > 规则（后者覆盖前者）> 命中项目/站点 > 全局开 | ✅ |
| 46 | 吞吐性能（0.3.81） | release 构建换 `opt-level = 3` + fat LTO + `codegen-units = 1`；Linux 全局分配器换 **mimalloc**（musl 自带 malloc 是全局锁，热点里 malloc/free/`__lock` 曾占两成 CPU）；网关 / TLS / 管理面 accept 后补 `TCP_NODELAY`；UA/IP 计数命中已有键时不再每请求分配 String | ✅ |
| 45 | IPv6 管理面与自签证书（0.3.80） | 裸 IPv6 监听自动补端口（端口跟随对应 IPv4 监听）；`listen_is_loopback` 正确识别裸 IPv6，v6 非回环触发管理面自动 HTTPS；自签证书 SAN 增加出口 IPv6，并在 SAN 变化时自动重签（旧证书不会在换 IP 后一直复用）；后台校验报错给出 `[IPv6]:端口` 示例 | ✅ |
| 44 | 安全与正确性修复（0.3.79） | ① WAF Cookie 压缩比方向纠正（正常压缩不再 403，炸弹真拦，顶到 64 KiB 也算）② chunked/无 Content-Length 请求体纳入 WAF 检查与 `max_body_bytes` 闸门 ③ Turnstile 归一化 Host 去端口 ④ 静态站点方法白名单只对真实文件生效 ⑤ 远程 IP 订阅固定按封禁生效 ⑥ 管理面 CORS 同源需同端口 + `/api/ws` 校验 Origin ⑦ 登录限速按 IP 原子预占、错用户名不跑 Argon2、Argon2 移出 async 线程 ⑧ TLS 生产 acceptor 补 ALPN(h2/http1.1) 与会话复用配置 ⑨ App CORS `*.example.com` 按 `.` 边界 ⑩ 守护降权先 `initgroups` 清附属组 + App 崩溃退避真暂停 5 秒 ⑪ 路由 `path_prefix` 以 `/` 结尾可匹配子路径 ⑫ 共享缓存补齐 Vary/Cookie/max-age=0/Content-Encoding 否决，命中时照常压缩 | ✅ |
| 42 | CLI 与实例定位修复 | `optical install` 写 `optical.conf` 指针（PATH 副本不再把 `passwd` 写进 cwd 影子配置 → 改了密码仍 401）；配置解析顺序加指针与 `/opt/Optical/optical.toml` 兜底；pid 文件在 bind 成功后才写、退出只删自己的；systemd 托管实例的 `stop/start/restart` 自动走 `systemctl` 并等健康；pid 文件失效时按 `--config`/cwd 在 `/proc` 精确找回同配置实例 | ✅ |
| 43 | 全局检索对齐 | 输入框与「跳过去」按钮统一 34px 高、左右内边距与卡片头对齐（14px，移动端 12px），计数区固定宽度防跳动；空查询不再重复右上角提示 | ✅ |
| 38 | 进程守护（Supervisor 式） | `[[daemons]]`：单一二进制托管，不映射端口；启动用户（Unix getpwnam_r + uid/gid，连同 HOME/USER）、运行目录、启动命令、进程数量（1..64，每份注入 PROCESS_NUM/PROCESS_COUNT）、环境变量（KEY=VALUE）、自动重启、自动启动；独立进程组 SIGTERM→SIGKILL 收尾；`/api/daemons` 与 `/api/daemons/{name}/{start,stop,restart}`、WS `daemon.*`、快照推送与日志尾巴；WebUI 在「应用」页下半部分，开关样式向 Supervisor 看齐 | ✅ |

> **关于 QUIC**：HTTP/3 已落地（`tls.quic = true`）：quinn 传输 + h3 帧层 + TLS1.3，
> 和 TCP 上的 HTTPS 走同一个 `proxy::handle`，WAF/规则/缓存/站点一条不少；
> 证书与 TCP 共用同一对，HTTPS 响应带 `Alt-Svc: h3=":端口"` 引导浏览器升级。
> 证书热载仍只在 TCP 侧生效（QUIC 端点配置固定，换证书需重启）。原来的说明保留如下——
> 与其塞一个跑不起来的 `enabled=true`，不如明说没做。

---

## 项目结构

```
optical/
├── Cargo.toml
├── config.example.toml          全量配置样例（每项带注释；默认不含演示路由/后端）
├── scripts/build.sh             跨平台构建（含 macOS 两系芯片）
├── scripts/smoke.sh             219 项端到端断言
├── scripts/deploy-prod.sh       安全部署：等旧进程退净 + 健康校验 + 失败回滚
└── src/
    ├── main.rs                  入口
    ├── cli.rs / commands.rs     clap 命令与实现（run / config / route / passwd / status / upstream-echo）
    ├── config.rs                TOML 模型 + 校验 + 原子写盘 + 启动覆盖语义
    ├── state.rs                 共享状态：指标 / 采样 / 连接池 / 缓存 / 后端 / 认证 / 存储
    ├── route.rs                 路由匹配 + 上游选择策略
    ├── proxy.rs                 转发核心（WAF → 缓存 → 路由 → 头改写 → 上游 → 计量）
    ├── waf.rs                   九族规则引擎（评分制）
    ├── cache.rs                 响应缓存（TTL + 字节/条数双限额 LRU）
    ├── sites.rs                 静态站点直出 + 文件缓存（LRU 字节预算）+ 压缩
    ├── compress.rs              gzip/brotli 协商与编码（Accept-Encoding 解析）
    ├── backends.rs              后端池 + 分组选路 + 四种负载均衡 + 主动探活
    ├── apps.rs                  动态项目（拉起/守护/日志/端口映射）+ 进程守护（Supervisor 式：用户/份数/环境变量）
    ├── forward.rs               L4 端口转发（TCP/UDP 反代：字节转发/会话回收/流量统计）
    ├── turnstile.rs             Cloudflare Turnstile 人机验证（挑战页 + 会话 cookie）
    ├── errors.rs                自定义错误页（文件 / 内联 / 内置三级回退）
    ├── auth.rs                  argon2id + TOTP（可配摘要）+ 会话 + 限速
    ├── storage.rs               配置快照 + 审计日志（三重配额）
    ├── tls.rs                   rustls 终止 + 自签证书生成
    ├── update.rs                自助更新：zip 解析/校验、原子替换二进制、重启助手
    ├── admin.rs                 管理面 REST + 认证中间件
    ├── echo.rs                  演示上游（含 /ws 升级端点）
    └── webui/index.html         单页控制台（14 个标签页，内嵌）
```

---

## 构建

```bash
cargo build --release          # 本机目标，产物 target/release/optical
cargo test                     # 198 个单元测试
```

统一入口 `scripts/build.sh`（Linux / macOS / Windows Git Bash 通用）：

```bash
./scripts/build.sh               # 本机目标
./scripts/build.sh windows       # Windows x64（gnu，需 mingw-w64）
./scripts/build.sh linux-musl    # Linux x64 静态（任何发行版都能跑）
./scripts/build.sh linux-arm64   # Linux arm64 静态（ARM v8）
./scripts/build.sh linux-armv7    # Linux armv7 静态（ARM v7，硬浮点）
./scripts/build.sh macos-arm64   # Apple Silicon（M 系列，仅 macOS）
./scripts/build.sh macos-x64     # Intel（仅 macOS）
./scripts/build.sh all           # 本机能编的都编，编不动的跳过并提示
```

### 目标矩阵

| 目标 | 平台 | 在哪编 |
| --- | --- | --- |
| `x86_64-pc-windows-gnu` | Windows x64 | Linux/macOS 交叉（需 mingw-w64）；Windows 本机直接 MSVC |
| `x86_64-unknown-linux-musl` | Linux x64 静态 | 任意平台交叉（需 musl） |
| `aarch64-unknown-linux-musl` | Linux arm64 静态（ARM v8） | 任意平台交叉（需 musl + 交叉工具链） |
| `armv7-unknown-linux-musleabihf` | Linux armv7 静态（ARM v7） | 任意平台交叉（需 musl + 交叉工具链） |
| `aarch64-apple-darwin` | macOS Apple Silicon | **仅 macOS 本机 / macOS CI** |
| `x86_64-apple-darwin` | macOS Intel | **仅 macOS 本机 / macOS CI** |

### 苹果两系芯片为什么不能在 Windows/Linux 上交叉

TLS 后端 ring 需要为目标平台编译 C/asm，macOS 目标必须有 **macOS SDK + clang**，
Windows 和 Linux 上都交叉不出来。这是所有带 ring 的 Rust 项目的共同限制，不是本项目的问题。
要出 macOS 产物，在 mac 上跑 `./scripts/build.sh macos-arm64` / `macos-x64`，或挂 macOS CI runner。

> 已验证：`x86_64-unknown-linux-gnu`（本机）、`x86_64-unknown-linux-musl`、
> `x86_64-pc-windows-gnu`。macOS 两系芯片走 CI：`.github/workflows/build.yml` 的
> macOS runner 编译 `aarch64-apple-darwin` + `x86_64-apple-darwin`（打 `v*` tag 或手动触发）。

---

## 启动

```bash
# 首次运行会生成配置并打印随机管理面口令（只打印一次）
./target/release/optical run

# 覆盖关键参数（只影响本次进程，不写回文件）
./target/release/optical run \
  --listen 0.0.0.0:8080 --admin-listen 127.0.0.1:9100 \
  --upstream http://127.0.0.1:8081 --timeout-ms 15000 --log-level debug
```

启动横幅会打印：网关/HTTPS/管理面地址、后端数、WAF 状态、配置路径、管理面认证状态。

### 启动覆盖 vs 文件值（四条规则）

1. 启动参数只影响本次进程的生效值，**永不写回文件**。
2. 文件被外部改动后重新加载，覆盖继续生效（否则 `--upstream` 会被一次无关热重载悄悄顶掉）。
3. 管理面显式提交视作"用户此刻的明确意图"，解除上游/超时/日志三类覆盖；
   监听地址已 bind，只能重启换端口，因此永远以实际绑定为准。
4. WebUI 保存时界面上看到什么就写什么（包括被锁定字段显示的生效值）。

被覆盖的字段在 WebUI 里会禁用并标注，`GET /api/status` 的 `overrides` 列出当前锁定项。

---

## CLI

```bash
optical run [--listen --admin-listen --upstream --timeout-ms --log-level]
optical config show | path | init [--force] | validate | set <key> <value>
optical route list | add [--backend NAME | --backend-group GROUP] | remove
optical passwd <明文口令> [--print]      # 生成 argon2 哈希并写入配置（默认写入；--print 只打印）
optical status [--json] [--admin ADDR]
optical                                  # 没有实例就启动；已有实例时 = optical logs
optical logs [-n 40] [-f] [--json]        # 看日志（自动识别 out.log / *.log / data_dir）
optical setup [--domain H] [--cert-source acme|self-signed|url|path] [--no-webui-ssl] [--yes]
optical restore [--config-only | --with-certs | --all] [--yes]   # 回到初始状态（自动备份）
optical stop [--timeout 30] [--force]     # 优雅关闭：停接入 → 排空在途 → 收托管应用
optical start [--wait 15] [--if-not-running] [RUN_ARGS…]   # 后台起，等健康检查通过
optical restart | reboot [--timeout 30]   # = stop + start
optical upstream-echo --listen 127.0.0.1:8081
optical install [--dir DIR] [--force] [--no-path]   # 把 optical 装进 PATH，任何目录都能敲
optical update <url|zip> [--bin PATH] [--no-restart] # 从 release zip 更新：下载→校验→替换→重启
optical totp status | off                           # 离线看/关 2FA（忘密钥时的应急出口）
```

`optical update` 与 WebUI「关于 → 在线更新」共用同一套逻辑：下载 release zip（http/https，跟随 302）→
手写 zip 解析（仅 stored/deflate，CRC32 校验）→ 按当前 OS/架构挑出 `optical` / `optical.exe` →
先写到目标同目录的 `*.new[.exe]` 并跑 `--version` 验证能执行 → `target → *.old[.exe]` 备份后
原子 rename 到位 → 重启实例（systemd 走 `systemctl restart`，否则停止旧进程后用新二进制拉起并等
健康检查）。旧二进制留作回滚备份；WebUI 更新时管理面会短暂断开，重启后需要重新登录。关于弹层里
显示的 SHA-256 同时出现在 `/api/status`（`sha256` 字段）。

`status` 通过进程启动时写下的本地令牌（配置同目录、0600、退出即删）访问管理面，
不靠"回环免登录"这种口子。

`stop` / `restart` 的停止动作走**文件式请求**（`<data_dir>/optical.stop`），不是信号：
Windows 上根本没有 SIGTERM，`TerminateProcess` 是硬杀——硬杀就等于丢在途请求、
留孤儿进程。网关每 250ms 轮询这个文件，命中后走和 SIGINT/SIGTERM 完全相同的排空链
（停止接入 → 等在途连接 → 收托管应用）。`--force` 只在超时后补 SIGKILL / `taskkill /F`。

`install` 复制二进制时会在安装目录写一个 `optical.conf` 指针，记下当前实例的配置绝对路径。
之后在任何目录敲 `optical`（PATH 里那份副本）都会顺着指针找到真实配置，不会再把口令写进
`cwd/optical.toml` 这种影子配置；旧安装没有指针时兜底探测 `/opt/Optical/optical.toml`。
配置查找顺序：`-c/--config` > `OPTICAL_CONFIG` > 可执行文件同目录 `optical.toml` > 安装指针
> `/opt/Optical/optical.toml` > 当前目录 `optical.toml`。

若实例由 systemd 单元托管（进程在 `.service` cgroup 里，或 unit 的 `ExecStart` 用的正是
这份配置），`stop/start/restart` 自动改用 `systemctl stop/start/restart <unit>` 并等健康检查——
否则 `Restart=always` 会在两秒后把进程重新拉起，看起来就是"stop 不生效"。pid 文件在必需监听
真正绑定成功后才写入，退出时只清理属于自己的 pid；端口冲突的短命进程不会再覆盖/删掉正在
运行实例的 pid 文件。pid 文件失效时，`stop/start/restart/status` 还会按命令行里的 `--config`
（或 cwd）在 `/proc` 里精确找回同一份配置的实例。

`start` 是后台拉起（Unix `setsid`、Windows `DETACHED_PROCESS`），日志写到
`<配置名>.out.log`；`--wait N` 会等到 `/api/health` 通过才算成功——spawn 成功不等于
起了（端口被占、证书炸了都在 banner 之后才暴露）。进程号落在 `<data_dir>/optical.pid`。

**不带子命令时不会硬起第二个实例**：检测到已有进程就退化成 `optical logs`
（先报 pid 与运行状态，再给最近的日志）。一台机器上放多个 Optical 是特例，
默认行为应该服务于常态——而不是让用户看到 `Address in use` 然后自己猜。

### 首次配置向导

```bash
optical setup                     # 交互：WebUI 用域名还是 IP、证书从哪来
optical setup --no-webui-ssl      # 直接关掉 WebUI 的 HTTPS（admin.tls = off）
```

四种证书来源：

| 来源 | 适用 | 说明 |
| --- | --- | --- |
| `acme` | 域名 + 公网 80 可达 | shell 调 `certbot certonly --standalone`，续期交给 certbot timer |
| `self-signed` | 域名或 IP | 网关启动时自签；IP 会写进 SAN，用 IP 访问才不报名称不匹配 |
| `url` | 已有证书托管在别处 | `--cert-url/--key-url` 下载到 `tls_dir`，私钥落盘 0600 |
| `path` | 本机已有文件 | `--cert/--key`，**当场校验存在性**，不等启动才 502 |

向导开头会提示：**NAT 服务器（公网 IP 不在本机网卡）与纯 IPv6 服务器上，基于域名/公网可达性的方案可能不可用**——
这类机器请用 `self-signed` 或 `path`。`--yes` 走全默认（脚本/CI）。

向导还会问"要不要把 WebUI 端口从 9100 改到 443/8443"——9100 往往要额外放行安全组，
而 443/8443 通常早就开着；想改就改，撞上网关自己的 443 会自动退到 8443。

### 一个实例挂多个域名（SNI 多证书）

同一个 IP 上放了第二个域名，访问它必然报 `ERR_CERT_COMMON_NAME_INVALID`——
除非服务端按 SNI 发不同证书。现在会自动装配：

| 来源 | 说明 |
| --- | --- |
| `tls.cert/key` | 默认证书（SNI 不匹配或无 SNI 时用它） |
| `tls.certs[]` | 显式映射，一张证书可覆盖多个域名，支持 `*.example.com` |
| `/etc/letsencrypt/live/<域名>/` | certbot 目录约定，自动发现 |
| `<tls_dir>/<域名>.pem` + `.key.pem` | 手动投放 |

自动发现只扫"这台实例可能被访问的域名"（`sites[].hosts` + `tls.san` + `tls.certs[].domains`），
不去遍历无关目录。网关、管理面、QUIC **共用同一个选择器**——三条腿签出不同身份是最糟的情况。

### 管理面 CORS

`admin.cors_origins` 默认空 = **只放行同源（主机 + 端口都一致，Host 缺端口按默认 80/443 判）**。
跨端口场景（站点 `example.com:443` 调控制台 `example.com:9100`）必须把 origin 显式写进列表，
`*` 全放行。只比主机、忽略端口等于任何本地端口的页面都能带 Cookie 读管理面。
`/api/ws` 握手同样校验 `Origin`（无 Origin 的 CLI 客户端不受此限，仍需 Cookie 鉴权）。
预检（OPTIONS）在最外层处理，不进鉴权——预检不带 Cookie，进鉴权只会拿到 401。

### WebUI 也要 HTTP/3

`admin.quic = true`（默认跟随 admin.tls 是否启用）会给管理面开 UDP 监听，
并在 HTTPS 响应里下发 `Alt-Svc: h3=":<port>"`。**只开安全组 UDP 端口是不够的**——
没有 Alt-Svc，浏览器根本不会尝试升级；没有 UDP 监听，Alt-Svc 就是空头支票。

### 证书签发与管理（不用再开运维面板）

WebUI「访问控制 → HTTPS 证书 → 签发 / 续期」：自签 / ACME / 下载 / 引用路径四种方式，
外加 `certbot renew` 一键续期。ACME 走 **webroot**：网关自己应答
`/.well-known/acme-challenge/*`（从 `<data_dir>/acme-webroot` 读），不用停服务、
不用额外开临时端口。签发后 TCP 侧热载，QUIC 需重启。

### 语言

CLI 支持中/英：`--lang en`、环境变量 `OPTICAL_LANG=en`，否则跟随 `LANG`/`LC_ALL`
（`zh*` 中文，`C`/`POSIX`/未设置回落中文，其它语言英文）。`--help` 也会跟着切。

`config set` 支持 `listen / admin-listen / default-upstream / timeout-ms / log-level / waf-mode`。

`install` 默认装到 `~/.local/bin`（Windows 是 `%LOCALAPPDATA%\Programs\Optical`），
Unix 写进 `~/.bashrc`/`~/.zshrc`，Windows 只改用户 PATH（用 `[Environment]` 而不是会截断的 `setx`）。

### 二次验证（TOTP）注意

- **算法要和 App 一致**：Google Authenticator 会忽略 otpauth 里的 `algorithm` 参数、永远用 SHA1；
  选 SHA256/SHA512 必须用 1Password / Aegis / FreeOTP 这类支持该参数的 App，否则验证码永远对不上。
- WebUI「安全」里保存 2FA 前会先让你验证一次当前验证码——算法/密钥不一致当场拦下，不会存完就登不进去。
- 真被锁在门外：服务器上执行 `optical totp off` 即可离线关掉，热重载立即生效。

---

## WAF 语义

**绕过 WAF**：流量先过其他云厂商 CDN（已做过滤）时，网关侧 WAF 收益低、每请求评分还占 CPU，
可分级关闭：`[[apps]]` / `[[sites]]` 里设 `bypass_waf = true`；或用规则 `actions.bypass_waf = true`
按 host/路径精确绕过。规则写 `bypass_waf = false` 可在已绕过的项目里把某条路径（如 `/admin`）
拉回 WAF。优先级：全局 `[waf] enabled = false` 一票否决 > 规则动作（后命中覆盖前者）
> 命中的动态项目/静态站点 > 全局开。绕过时该请求不缓冲请求体、不评分、不做
`max_body_bytes` 413 闸门、不加帧响应头（Turnstile 是独立功能不受影响）。

**评分制**：每个命中项带 severity（1~5），累计值 ≥ `waf.score_threshold`（默认 4）才处置。

- 4~5 分是"单条即可拦"的高置信信号：SQL 联合查询、开放重定向、缓存欺骗、HPP、外部实体、alg=none。
- 1~3 分是弱信号：空 UA、URL 超长、注释符，需要叠加才触发。
- `mode = "monitor"` 时只记录不拦，用于上线前的灰度验证。

**body 检查窗口**：`server.max_inspect_bytes`（默认 8192）以内读满交给 WAF；有 `Content-Length`
且超窗口的流式透传并计入 `waf_skipped`。**没有 `Content-Length`（chunked / HTTP2 流式）的请求也要读**：
先读到 `max(检查窗口, max_body_bytes)`，边读边执行 `max_body_bytes` 闸门（超限立刻 413），
超过检查窗口但未超闸门则带着已读前缀继续流式转发（不计漏检）。以前这类请求直接透传，
WAF body 检查与体积闸门全被绕开。

**cookie 压缩比**：cookie 值若是 base64 编码的 gzip/zlib，会用 `flate2` 真解压（**上限 64 KiB**），
解压比（解压后/原始）**高于** `cookie_compression_ratio` 或解压顶到 64 KiB 上限即判定为压缩炸弹。
解压有硬上限，不会被炸弹反噬。

---

## 管理面认证

- 口令用 **argon2** 哈希，明文只在登录请求里出现一次，不落盘。
- `totp_enabled = true` 时要求 6 位动态码（RFC 6238，30s，窗口 ±1）。
  `totp_algorithm` 可选 `sha1`（默认）/`sha256`/`sha512`，otpauth URI 会同步算法。
  WebUI「安全」页可一键生成 Base32 密钥与 URI。
- **关于 SHA1**：这里只为兼容验证器（RFC 6238 默认就是 HMAC-SHA1）。口令存储是 argon2id，
  会话令牌是 256 位 CSPRNG；代码里另一个 SHA1 是 WebSocket 握手的 `Sec-WebSocket-Accept`，
  由 RFC 6455 强制，且它只是握手校验和，不承担任何安全强度。
- 会话是**内存态**：进程重启全部失效。对网关管理面来说这是特性，不是缺陷。
- 登录失败按 `username@ip` 计数，超过 `max_failed_attempts` 在窗口期内直接 429。
- `admin.enabled = false` 时完全放行——只建议本机调试用。

---

## 后端与缓存

**后端池**：`[[backends]]` 定义命名上游（url / group / note / weight / health_path / interval），
`[[backend_groups]]` 给分组写备注与策略，路由用 `backend = "app-1"` 或 `backend_group = "app"` 引用。

**选路规则（硬约束）**：
- 单后端目标只会在那个后端里挑，**不会**因为别的后端健康就分过去；
- 分组目标只在本组成员里挑，绝不跨组；
- 组内全不健康时才降级为"组内按权重赌一把"并打 warn，不会去借别的组；
- 策略优先级：路由 `lb` > 分组 `strategy` > 全局 `server.lb`；
- 支持 `wrr / rr / iphash / random`。**不做 least-conn**——它要求把在飞请求数挂到响应体生命周期上，
  做不到就会系统性算错长连接，宁缺毋滥。

响应头 `x-optical-backend` 和 `x-optical-lb` 直接给出本次实际后端与策略，排查不用猜。

**缓存**：GET/HEAD + 可缓存扩展名 + 可缓存状态码才进缓存，TTL 过期，字节/条数双限额 LRU 淘汰。
共享缓存只存**未压缩原文**，缓存键含 host/path/query/规则自定义 key（不含 Accept-Encoding）——
命中时按本次请求的 `Accept-Encoding` 现场协商压缩，不会出现"缓存命中就不压缩"，
也不会把 gzip 响应发给不支持它的客户端。下列请求/响应一律绕开共享缓存：
带 Authorization 或 Cookie 的请求、请求/响应 `Cache-Control` 含 `no-store`/`no-cache`/`private`/`max-age=0`、
响应带 `Set-Cookie` 或 `Content-Encoding`（上游已压过）、以及按 `Accept-Encoding` 以外的字段 `Vary`
（`Vary: Origin` 等缓存键里没有的维度）。响应头 `x-optical-cache: HIT|MISS|BYPASS` 可现场验证。
只有 ≤ `max_bytes/4` 的响应才缓存（超过就流式直传，不为了缓存牺牲转发）。

**静态站点文件缓存**：`[[sites]]` 的静态文件按 mtime+size 失效，命中后零文件 IO（跳过 canonicalize/read，
高并发下不再打满 tokio blocking 池）。淘汰是真 LRU（按命中时间）+ 64 MiB 字节预算，单文件 ≤1 MiB；
identity 与 gzip/br 变体各自独立缓存，命中后不再每请求重压。超过上限的大文件照旧读盘直传。

---

## WebUI

`http://<admin_listen>/`，14 个标签页：

| 页 | 内容 |
| --- | --- |
| 概览 | 采样粒度 + 8 格 KPI（请求/带宽/缓存命中率/规则命中率/时长/TLS/路由后端/上游）+ 状态码与缓存两个环形图 + 本进程资源占用 + 全局检索 |
| 分析 | 流量曲线 + 排行榜独立成页（路由/后端/域名/状态码/IP/UA/规则 多维分组，交叉筛选，P50/P999 分位；导出 CSV / TXT 支持详细数据或仅列表；自定义规则命中的流量记作 `rule:<名字>` 而不再混进 default） |
| 路由 | 行内编辑、backend / 分组下拉引用、筛选、整表保存；下方为 L4 端口转发（TCP/UDP 反代）配置与实时状态 |
| 站点 | `[[sites]]` 静态站点直出，ETag/304、SPA 回退、内存缓存、压缩策略（gzip/br/both）、边缘缓存、请求方法白名单、站点级 Server 头、额外响应头 |
| 应用 | `[[apps]]` 动态项目：启停/重启/日志尾巴、端口映射、CORS；`[[daemons]]` 进程守护：启动用户 / 运行目录 / 进程数量 / 环境变量 / 自动重启 / 自动启动 |
| 端口 | 端口放行（nft / iptables / ufw，只 ACCEPT 不 DROP） |
| WAF | 总开关 + 模式 + 阈值；九族规则卡片（每族独立开关与参数，悬停 `?` 说明） |
| 访问控制 | IP 黑白名单（CIDR/IPv6、远程订阅、状态码可自定义不限 4xx~5xx） |
| 自定义 | 规则编辑器：匹配维度 × 操作符；动作按「缓存与响应 / 回源与改写 / 访问与拦截 / 鉴权与限流」分节，统一为一格一控件（不再混用双输入拼格与英文占位符） |
| 后端 | 分组（备注 + 策略 + 实时成员健康）、后端 CRUD、状态徽标；轮询只更新徽标不打断编辑 |
| 配置 | 服务/传输/交付形态（三档）、TLS 会话复用、存储配额、自定义错误页、原始 TOML |
| 历史 | 配置快照（回滚/删除）+ 审计日志 |
| 安全 | 认证开关、改口令、TOTP 生成与启用、会话列表、单点登录 |
| 外观 | 主题色/图表样式/面板不透明度（1%~100%）+ 四张图（本地上传或外链 URL）+ 自定义 CSS 上传/编辑 + 资源 gzip 开关 |

顶栏：连接状态、中/EN、明/暗、热重载、退出。全部资源内嵌，**不依赖任何 CDN**。

---

## 验证

```bash
cargo build --release && ./scripts/smoke.sh
```

覆盖 219 项断言：认证（401/错误口令/登录/会话）、转发与路由、后端探活、
**分组内双后端轮询且不跨组、单后端路由不串成员**、自定义 502 错误页（占位符 + footer + no-store）、
**data_dir 迁移后 status 反映实际路径**、缓存命中、九个 WAF 族各一发、413 体积闸门、
帧限制头、自定义头改写、**转发与错误页都带统一 Server 头**、WS 101、TLS 握手与版本、
配置快照与回滚、审计日志、Top 指标、CLI status。

---

## 明确没用/没做

| 项 | 原因 |
| --- | --- |
| 上游 TLS | 上游只走明文 http；接 https 上游需要另一套连接器 |
| least-conn 负载均衡 | 需要准确的在飞请求计数（挂在响应体生命周期上），近似值会误导扩缩容 |
| 上游 5xx 替换成自定义页 | 自定义错误页目前只用于网关本地生成的错误；改上游响应要缓冲 body，与流式转发冲突 |
| header 级 body 检查 | 大 body 只流式透传不检查，是刻意的性能取舍 |
| 分布式会话 | 单机内存会话；多实例需 Redis 或共享令牌 |
| 规则热更新 | 规则是编译进二进制的常量，改规则要重新构建（配置只能调阈值与开关） |
| 慢请求检测 | 未实现。原来的 `slow_request_ms` 是从不参与判断的空开关，已删除而不是留着装样子 |
