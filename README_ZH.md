# Vexora

> [English](README.md) | **简体中文**

<p align="center">
  <code>86 个侦察模块</code> · <code>MITRE ATT&amp;CK</code> · <code>MCP 服务端</code> · <code>RubyGems</code> · Ruby 2.6+ · 零运行时依赖
</p>

<p align="center">
  <a href="https://rubygems.org/gems/Vexora"><img src="https://img.shields.io/gem/v/Vexora?color=red&label=rubygems" alt="RubyGems"></a>
  <img src="https://img.shields.io/badge/ruby-%3E%3D%202.6-CC342D" alt="Ruby >= 2.6">
  <img src="https://img.shields.io/badge/modules-86-0A66C2" alt="86 Modules">
  <img src="https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-8A2BE2" alt="MCP Server">
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License"></a>
</p>

`Vexora` 是面向授权安全测试的模块化侦察控制台与 **MCP（Model Context Protocol）服务端**：
将页面与脚本被动分析、HTTP 安全头审计、有界主动探测、TLS/DNS 检查、外部威胁情报富化与平台指纹识别整合进一套 Metasploit 风格的交互式 CLI 与 stdio MCP 服务端。

- **零运行时依赖**：完全基于 Ruby 标准库（`Ruby >= 2.6.0`）实现，一条 `gem install Vexora` 即可安装，支持所有主流平台。
- **9 大类 86 个侦察模块**：覆盖被动 DOM/脚本/密钥采集、响应头审计、主动路径/VCS 元数据/备份文件探测（含 IIS2Bleed HTTP/2 Range 越界读检测）、网络/TLS/DNS 与局域网服务发现（mDNS、SSDP、SSH、MQTT）、公开情报源查询（crt.sh、Wayback、RDAP、Shodan、Censys、NVD）、平台枚举（GitHub、GitLab、WordPress、AWS、Azure、Jenkins、Datadog、Docker、Keycloak）、暴露的管理面板与服务（Spring Boot Actuator、Grafana、Kibana、Prometheus、QuestDB、Kubernetes Dashboard 及常见端口服务扫描）、本机 Wi-Fi/蓝牙无线电资产盘点及全量聚合器。
- **Metasploit 风格控制台 + 脚本化 CLI**：支持 `use` / `set` / `run` 交互式操作，也支持 `vexora -x "..."` 一行命令串联执行与 `vexora -r recon.rc` 资源脚本批量运行。
- **内建 MITRE ATT&CK 映射**：统一维护 31 项 ATT&CK 技术编号、名称与战术（[`lib/Vexora/mitre.rb`](lib/Vexora/mitre.rb)），自动附加到每个模块输出及单条发现中。
- **可被 LLM 直接调用（`vexora-mcp`）**：内置零依赖 MCP stdio 服务端，暴露 **92 个工具**（全部 86 个模块 + 6 个辅助工具，带 `ToolAnnotations` 与 `structuredContent`）、5 个只读 Resources、2 个资源模板与 4 个引导 Prompt，开箱接入 Claude Code、Claude Desktop、Cursor、Trae、OpenCode、VS Code/Copilot、Windsurf、Cline、Roo Code 与 Zed。
- **高信噪比与安全护栏**：密钥值与 JWT 声明默认原样输出（便于授权测试取证）；可在 `secrets`、`firebase`、`jwt`、`dot_git` 上设置 `REDACT=true` 后再脱敏值、签名或远端 URL 凭据；主动探测使用无害金丝雀标记（`recon-tool-canary.example`）；路径枚举先做软 404 校准抑制误报；需要 API Key 的模块缺少凭据时明确报错而非静默返回空结果。
- **留痕日志与终端友好**：`all` 模块实时打印进度并将完整 JSON 结果写入 `out/{timestamp}_{target}.log`；交互终端启用 ANSI 语法高亮，管道重定向或设置 `NO_COLOR=1` 时自动切换纯文本。

> ⚠️ 仅可用于你**拥有或取得明确书面授权**的目标。主动探测、枚举与外部查询会在目标服务器、WAF 与防火墙中留下访问日志。

---

## 安装

### RubyGems（推荐）

```bash
gem install Vexora
vexora --version
```

安装后会自动将 `vexora`（命令行控制台）与 `vexora-mcp`（MCP stdio 服务端）加入 `PATH`。

### Bundler（`Gemfile`）

```ruby
gem "Vexora"
```

```bash
bundle install
```

也可直接从 GitHub 仓库安装最新 `main` 分支：

```ruby
gem "Vexora", github: "ctkqiang/Vexora"
```

### 从源码构建

```bash
git clone https://github.com/ctkqiang/Vexora
cd Vexora
make install          # 构建 pkg/Vexora-<版本>.gem 并安装到本地
# 或手动构建安装：
gem build Vexora.gemspec
gem install ./Vexora-*.gem
```

也可以不安装 gem，直接在源码目录运行：

```bash
ruby -Ilib exe/vexora
ruby -Ilib exe/vexora-mcp
```

### 可选 API Key

绝大多数被动、主动、网络与平台模块无需任何密钥；以下环境变量仅用于提升限流或启用外部情报源模块：

| 环境变量 | 适用模块 | 用途 |
| --- | --- | --- |
| `GITHUB_TOKEN` | `github` | 提高 GitHub REST API 速率限制（等效于 `set TOKEN`） |
| `SHODAN_API_KEY` | `shodan` | 查询 Shodan 开放端口、服务横幅与已知漏洞 |
| `CENSYS_API_ID` + `CENSYS_API_SECRET` | `censys` | 查询 Censys 主机服务与证书信息 |

---

## 快速开始

```bash
vexora                                                          # 启动交互式控制台
vexora --version                                                # 查看版本
vexora -x "show modules"                                        # 列出全部 86 个模块
vexora -x "use secrets; set TARGET https://example.com; run"    # 运行单个模块
vexora -x "use gitlab; set TARGET https://gitlab.example.com; run"
vexora -x "use wordpress; set TARGET https://example.com; run"
vexora -x "use rdap; set TARGET example.com; run"
vexora -x "use wifi; set TARGET en0; run"                       # 本机 Wi-Fi 资产盘点
vexora -x "use bluetooth; set TARGET default; run"              # 本机蓝牙资产盘点
vexora -x "use ssh; set TARGET host.example.com; run"           # SSH 横幅与算法审计
vexora -x "use docker; set TARGET http://127.0.0.1:2375; run"   # Docker API 暴露检测
vexora -x "use spring_actuator; set TARGET https://example.com; run"
vexora -x "use grafana; set TARGET http://127.0.0.1:3000; run"
vexora -x "use questdb; set TARGET 127.0.0.1; run"
vexora -x "use all; set TARGET https://example.com; set SKIP shodan,censys,wifi,bluetooth; run"
vexora -r recon.rc                                              # 执行资源脚本文件
```

---

## 控制台与命令行

运行 `vexora` 进入 Metasploit 风格交互会话，模块输出默认带 JSON 语法高亮：

```text
╭──────────────────────────────────────────────────────╮
│ V E X O R A                                          │
│ reconnaissance console  ·  v0.1.0                    │
╰──────────────────────────────────────────────────────╯

vexora ❯ use datadog
✔ Using datadog

vexora (datadog) ❯ show options

  Module options (datadog)
  ────────────────────────────────────────────────────────────────────────────────────────
  Name              Current Setting       Required  Description
  TARGET            (unset)               yes       Target URL to scan
  MAX_REDIRECTS     5                     no        Maximum number of redirects to follow

vexora (datadog) ❯ set TARGET https://example.com
TARGET => https://example.com

vexora (datadog) ❯ run
```

### 控制台命令

| 命令 | 说明 |
| --- | --- |
| `show modules` | 列出全部 86 个可用侦察模块 |
| `use <module>` | 选中指定模块 |
| `show options` | 查看当前模块的选项、当前值与必填项 |
| `set <OPTION> <value>` | 设置选项值 |
| `unset <OPTION>` | 清空选项值 |
| `run` / `exploit` | 校验必填项并运行当前模块 |
| `back` | 返回顶层提示符 |
| `help` / `?` | 显示控制台命令帮助 |
| `exit` / `quit` | 退出控制台 |

### CLI 参数

| 参数 | 说明 |
| --- | --- |
| `-x, --execute SCRIPT` | 执行以 `;` 分隔的控制台命令序列后退出 |
| `-r, --resource FILE` | 从 `.rc` 脚本文件读取并执行命令后退出 |
| `-v, --version` | 输出 Vexora 版本号后退出 |
| `-h, --help` | 输出命令行帮助后退出 |

### 终端显示策略

- **TTY 自动着色**：交互终端中对提示符、表格、状态标识（`✔`、`✖`、`[-]`）与 JSON 键值自动启用 ANSI 配色。
- **脚本友好纯文本**：管道重定向（如 `vexora -x "..." | jq .`）或设置 `NO_COLOR=1` 时自动关闭转义符，直接输出干净 JSON。

---

## 模块总览

Vexora 共内置 **86 个模块**，按能力与侵入程度分为 9 组。所有模块均接收 `TARGET` 参数，其余参数均为可选（可通过 `show options` 查看）。本机无线电模块（`wifi`、`bluetooth`）的 `TARGET` 为本地网卡或作用域标签（如 `en0`、`hci0`、`local`），会拒绝 URL；对远程目标运行 `all` 时可使用 `SKIP wifi,bluetooth` 跳过。已有的 `github`、`jenkins`、`swagger`、`dot_git` 模块继续保留，新增的 `vcs_dirs` 与 `backup_files` 补充非 Git 版本控制元数据与备份/转储文件发现。

| 分组 | 数量 | 模块列表 | 核心能力 |
| --- | :---: | --- | --- |
| **被动分析（页面与脚本）** | 20 | `secrets`, `security_headers`, `cookies`, `tech_fingerprint`, `sri`, `source_maps`, `endpoints`, `firebase`, `cloud_buckets`, `third_parties`, `pii`, `comments`, `verbose_errors`, `mixed_content`, `websocket_endpoints`, `spa_routes`, `forms`, `dom_sinks`, `jwt`, `postmessage` | 获取目标页面与同源脚本，分析响应内容、HTML 标记与前端 JavaScript 暴露面。 |
| **响应头审计** | 5 | `waf_cdn`, `cors`, `csp`, `cache_headers`, `redirects` | 识别 WAF/CDN/缓存层，审计 CORS、CSP、缓存控制与跳转链配置缺陷。 |
| **有界主动探测** | 22 | `sensitive_paths`, `api_docs`, `http_methods`, `robots`, `well_known`, `api_versions`, `swagger`, `graphql_schema`, `open_redirect`, `host_header`, `method_override`, `crawler`, `dot_git`, `gitlab`, `gitlab_api`, `gitlab_ci`, `crossdomain`, `security_txt`, `sitemap`, `vcs_dirs`, `backup_files`, `ii2bleed` | 发送少量有界 HTTP 请求，枚举敏感路径、VCS 元数据、备份归档/数据库转储、API 文档、元数据文件，检测重定向/Host 头/方法覆写行为，并通过只读 GET 探测 IIS2Bleed HTTP/2 Range 越界读。 |
| **网络 / TLS / DNS / 服务** | 11 | `tls`, `tls_deep`, `dns_records`, `dnssec`, `mx_provider`, `zone_transfer`, `subdomain_takeover`, `mdns`, `ssdp`, `ssh`, `mqtt` | 检查 TLS 证书与过时协议、解析 DNS 记录、评估 SPF/DMARC/DNSSEC/邮件服务商、测试 AXFR 域传送与悬空 CNAME 接管；发现局域网 mDNS/SSDP/UPnP 服务，审计 SSH 横幅/KEXINIT 算法，检测 MQTT broker 是否允许匿名连接。 |
| **外部情报富化** | 9 | `subdomains`, `cert_transparency`, `wayback`, `favicon`, `passive_dns`, `shodan`, `censys`, `known_vulns`, `rdap` | 查询公开情报源（crt.sh、Wayback Machine、被动 DNS、Shodan、Censys、RDAP、NVD）或计算 Favicon 关联哈希（`mmh3` / MD5 / SHA256）。 |
| **平台专项** | 8 | `datadog`, `github`, `wordpress`, `aws`, `azure`, `jenkins`, `docker`, `keycloak_version` | 针对特定平台做指纹识别与未授权暴露面枚举：Datadog SDK/Token、GitHub 组织/仓库、WordPress、公有 S3/Azure 存储桶、Jenkins 控制台、Docker Engine API，以及被动的 Keycloak 版本/CVE-2026-18963 暴露检查。 |
| **暴露服务与面板** | 7 | `exposed_services`, `spring_actuator`, `grafana`, `k8s_dashboard`, `kibana`, `prometheus`, `questdb` | 识别暴露的管理/数据服务并探测未授权 API：Spring Boot Actuator（含旧版路径）、Grafana、Kibana、Prometheus、QuestDB（9000 端口）、Kubernetes Dashboard，以及常见端口服务扫描（含 Redis/Memcached/Elasticsearch/Docker 未授权检测）。 |
| **本机主机与无线电** | 2 | `wifi`, `bluetooth` | 以只读方式盘点本机无线电：周边 Wi-Fi 安全态势（开放/WEP/旧版 WPA/WPS、重复 SSID）与蓝牙适配器/配对设备状态（可发现/可配对）。 |
| **聚合运行** | 2 | `report`, `all` | 批量运行所有非聚合模块并汇总结果；`all` 还会输出进度并将完整日志写入 `out/{timestamp}_{target}.log`。 |

<details>
<summary><strong>展开查看全部 86 个模块说明</strong></summary>

| 模块 | 说明 |
| --- | --- |
| `all` | 运行全部模块并将完整日志写入 `out/{timestamp}_{target}.log`。 |
| `api_docs` | 发现暴露的 API 文档（Swagger/OpenAPI）与 GraphQL 端点。 |
| `api_versions` | 探测常见 API 版本前缀（`/api/v1`、`/v2`、`/rest`）。 |
| `aws` | 提取 S3 存储桶引用并检测公有列桶权限，盘点 CloudFront 域名。 |
| `azure` | 提取 Azure Blob 容器与 App Service 引用，检测容器公有列举。 |
| `backup_files` | 探测暴露的备份归档、数据库转储、SQLite 文件及配置文件备份副本（内置软 404 校准）。 |
| `bluetooth` | 盘点本机蓝牙适配器与已配对/已知设备，标记可发现与可配对状态。 |
| `cache_headers` | 分析 `Cache-Control` / `Vary` / `Age` 头部的缓存投毒与信息泄露风险。 |
| `censys` | 通过 Censys 查询主机暴露服务与证书信息。 |
| `cert_transparency` | 查询证书透明日志，提取签发机构、有效期与 SAN 列表。 |
| `cloud_buckets` | 从页面与脚本中检索 S3、GCS、Azure、Spaces 存储桶引用。 |
| `comments` | 提取有价值的 HTML/JS 注释（TODO、内部主机、敏感线索）。 |
| `cookies` | 检查 `Set-Cookie` 是否缺失 `Secure` / `HttpOnly` / `SameSite` 属性。 |
| `cors` | 检测通配符、`null` 来源及任意 Origin 反射型 CORS 配置错误。 |
| `crawler` | 在限定范围内爬取同源页面并盘点站内链接。 |
| `crossdomain` | 获取 `crossdomain.xml` / `clientaccesspolicy.xml` 并标记通配跨域授权。 |
| `csp` | 解析 `Content-Security-Policy` 并标记不安全指令与配置缺口。 |
| `datadog` | 识别 Datadog 前端 SDK、上报端点与暴露的客户端 Token。 |
| `dns_records` | 收集 `A`、`AAAA`、`MX`、`NS`、`TXT`、`CNAME` 记录与 SPF/DMARC 配置。 |
| `dnssec` | 检查域名是否发布 `DNSKEY` / `DS` 记录。 |
| `docker` | 探测 Docker Engine API 是否存在未授权访问，并盘点容器、镜像、卷与网络。 |
| `dom_sinks` | 映射危险 JavaScript 汇聚点（`innerHTML`、`eval`、`document.write`）。 |
| `dot_git` | 检测暴露的 `/.git/` 目录并报告可读的仓库构件。 |
| `endpoints` | 从页面和同源脚本中提取 API 端点与内部路径。 |
| `exposed_services` | 扫描精选的管理/数据库/缓存/Web 服务端口，指纹识别 HTTP 服务，并标记未授权的 Redis/Memcached/Elasticsearch/Docker 暴露。 |
| `favicon` | 获取网站图标并计算 Shodan 兼容的 `mmh3`、MD5 与 SHA256 哈希。 |
| `firebase` | 识别暴露的 Firebase 配置并提示核查数据库与存储安全规则（可选 `REDACT=true` 脱敏）。 |
| `forms` | 盘点 HTML 表单并标记缺失 CSRF Token 或不安全提交地址的表单。 |
| `github` | 枚举 GitHub 组织或仓库的公开项目、工作流与安全配置。 |
| `gitlab` | 识别自建 GitLab 实例并枚举版本披露、开放注册等未授权暴露面。 |
| `gitlab_api` | 探测 GitLab API v4 中无需认证即可访问的端点。 |
| `gitlab_ci` | 检测暴露的 `.gitlab-ci.yml` 并汇总任务、引用与环境变量。 |
| `grafana` | 识别 Grafana、披露版本，并检测是否存在匿名访问仪表盘、数据源与用户 API 的问题。 |
| `graphql_schema` | 发现 GraphQL 端点并在开启内省时导出 Schema。 |
| `host_header` | 发送伪造 `Host` / 转发头并检测反射行为（Host 头注入）。 |
| `http_methods` | 枚举允许的 HTTP 方法（`OPTIONS` / `TRACE` / `HEAD`）并标记高危方法。 |
| `ii2bleed` | 检测 IIS2Bleed（CVE-2026-145705）HTTP/2 多 Range 越界读，预热 `/WEB~1.CON` 并提取泄露的 `web.config`/`machineKey` 证据（仅 GET）。 |
| `jenkins` | 识别 Jenkins 并探测 API、登录、管理界面与脚本控制台暴露面。 |
| `jwt` | 提取页面与脚本中的 JWT，解码头部与载荷（默认原样输出，可选 `REDACT=true` 脱敏）。 |
| `k8s_dashboard` | 识别 Kubernetes Dashboard 并探测其 API 是否存在未授权的 namespace、用户与设置访问。 |
| `keycloak_version` | 被动识别 Keycloak、提取其披露的版本并标记 CVE-2026-18963 受影响版本区间（仅被动 GET，不执行重置流程或修改账号）。 |
| `kibana` | 识别 Kibana、披露版本，并检测 spaces 与 saved objects API 是否无需认证即可访问。 |
| `known_vulns` | 识别目标组件版本并对接 NVD 查询已知 CVE。 |
| `mdns` | 通过 mDNS/DNS-SD 发现本地链路主机广播的服务类型与实例（SRV/TXT/A）。 |
| `method_override` | 检测服务端是否信任 `X-HTTP-Method-Override` 请求头。 |
| `mixed_content` | 标记 HTTPS 页面中加载的不安全 `http://` 资源。 |
| `mqtt` | 发送匿名 MQTT 3.1.1 CONNECT，标记接受未认证客户端的 broker。 |
| `mx_provider` | 解析 MX 记录并归属域名的邮件服务商。 |
| `open_redirect` | 探测常见跳转参数是否存在开放重定向行为。 |
| `passive_dns` | 通过被动 DNS 数据源反查域名关联主机名。 |
| `pii` | 提取页面与脚本中暴露的邮箱地址与电话号码。 |
| `postmessage` | 盘点 `postMessage` 调用与 `message` 监听器，标记通配目标与缺失来源校验。 |
| `prometheus` | 识别 Prometheus 并检测 buildinfo、抓取配置、活动 target 与告警规则是否存在未授权暴露（配置文件只报告任务名与是否含凭据线索）。 |
| `questdb` | 检测 9000 端口的 QuestDB、披露版本，并在识别成功后对 `/exec` 发送只读 `SELECT 1` 探针确认未授权查询。 |
| `rdap` | 查询域名与 IP 注册信息（注册商、生命周期、状态、NS 服务器）。 |
| `redirects` | 追踪跳转链并标记明文 HTTP 跃点、外链跳转及过长跳转链。 |
| `report` | 批量执行所有非聚合模块并汇总输出。 |
| `robots` | 解析 `robots.txt` 与 `sitemap.xml` 中的隐藏路径和接口线索。 |
| `secrets` | 扫描页面与同源脚本中的泄露密钥与凭据（默认原样输出，可选 `REDACT=true` 脱敏）。 |
| `security_headers` | 检查缺失或偏弱的 HTTP 安全响应头。 |
| `security_txt` | 按 RFC 9116 解析 `security.txt` 的联系人、过期时间与策略元数据。 |
| `sensitive_paths` | 探测暴露的敏感文件与管理后台路径（内置软 404 校准）。 |
| `shodan` | 通过 Shodan 查询目标主机的开放端口、横幅与已知漏洞。 |
| `sitemap` | 解析 `sitemap.xml` 及嵌套索引，标记管理/API 类敏感路径。 |
| `source_maps` | 检测页面或脚本引用的暴露 JavaScript Source Map（`.js.map`）。 |
| `spa_routes` | 从前端脚本提取 React Router / Vue Router / Angular 客户端路由。 |
| `spring_actuator` | 探测 Spring Boot Actuator 端点（含旧版根路径），发现暴露的 env、heapdump、jolokia、configprops、gateway routes 等敏感面（绝不调用 shutdown/restart 等变更端点）。 |
| `sri` | 发现未配置 Subresource Integrity（SRI）的跨域脚本与样式表。 |
| `ssdp` | 发现本地链路 UPnP/SSDP 设备、解析设备描述并标记 Internet Gateway 设备。 |
| `ssh` | 读取 SSH 横幅与 KEXINIT 算法列表，标记 SSHv1 及过时 KEX/加密/MAC/主机密钥算法。 |
| `subdomain_takeover` | 解析 CNAME 链并标记指向可认领服务的悬空记录。 |
| `subdomains` | 从证书透明日志（`crt.sh`）枚举子域名。 |
| `swagger` | 定位并解析暴露的 Swagger/OpenAPI 规范（接口、服务地址、鉴权方式）。 |
| `tech_fingerprint` | 识别 Web 服务器、后端框架、CMS 与前端依赖库指纹。 |
| `third_parties` | 映射页面加载的外部域名（供应链与数据流向）。 |
| `tls` | 检查主机的 TLS 证书、协议版本与加密套件。 |
| `tls_deep` | 枚举主机接受的所有 TLS 协议版本并标记已废弃协议。 |
| `vcs_dirs` | 探测暴露的 Subversion、Mercurial、Bazaar、CVS 与 Darcs 元数据目录（Git 由 `dot_git` 负责）。 |
| `verbose_errors` | 检测详细报错页面、堆栈跟踪与调试输出泄露。 |
| `waf_cdn` | 从响应头、Cookie 与 Banner 识别 WAF、CDN 与缓存层。 |
| `wayback` | 从 Wayback Machine CDX API 采集目标历史 URL。 |
| `websocket_endpoints` | 从页面与脚本中提取 `ws://` / `wss://` WebSocket 端点。 |
| `well_known` | 探测 `/.well-known/` 元数据路径（`security.txt`、OIDC、`assetlinks.json` 等）。 |
| `wifi` | 通过本地网卡盘点周边 Wi-Fi 网络，标记开放、WEP、旧版 WPA、WPS 与重复 SSID（疑似邪恶双胞胎）。 |
| `wordpress` | 识别 WordPress 并枚举 REST API、XML-RPC、readme 与作者枚举面。 |
| `zone_transfer` | 对目标域名权威 DNS 尝试 AXFR 域传送检测。 |

</details>

---

## 工作方式

### 设计约定与安全护栏

- **可选脱敏**：匹配值默认原样返回；在 `secrets`、`firebase`、`jwt`、`dot_git` 上设置 `REDACT=true` 可在输出前遮盖类密钥值（如 `AKIA**************LE`）、敏感 JWT 声明/签名（`sub`、`email` 等）或远端 URL 中内嵌凭据。
- **软 404 校准**：`sensitive_paths` 探测前会先请求随机不存在路径建立基线，避免全站返回 `200` 造成满屏误报。
- **无害金丝雀探针**：`cors`、`open_redirect` 与 `host_header` 使用 `recon-tool-canary.example` 标记，仅在目标反射或采信该值时报告，不发送破坏性载荷。
- **客观呈现 Firebase 配置**：Firebase 客户端 API Key 本身按设计公开，模块仅报告配置并提醒核验 Realtime Database / Firestore / Storage 安全规则，不夸大定性。
- **支持情报关联**：`favicon` 输出与 Shodan 一致的 `mmh3` 哈希及 MD5/SHA256；`known_vulns` 将 `tech_fingerprint` 识别出的版本接入 NVD 匹配 CVE。
- **API Key 缺失明确报错**：`shodan` 与 `censys` 缺少密钥时直接返回清晰错误，不静默产出误导性的空结果。

### Secrets 模块与 JSON 结构

`secrets` 会抓取目标页面并跟进同源 `<script src="...">`（可通过 `SCAN_SCRIPTS` 与 `MAX_SCRIPTS` 控制范围），匹配 AWS、Google、GitHub、GitLab、Slack、Stripe、Square、Datadog、SendGrid、Mailgun、Mailchimp、Twilio、JWT、私钥块、内嵌认证 URL 等规则；匹配到的值默认原样输出，设置 `REDACT=true` 时进行脱敏：

```json
{
  "secrets_found": true,
  "summary": { "total": 1, "by_type": { "aws_access_key_id": 1 }, "by_category": { "cloud": 1 } },
  "findings": [
    {
      "type": "aws_access_key_id",
      "category": "cloud",
      "confidence": "high",
      "mitre": [
        { "id": "T1552.001", "name": "Unsecured Credentials: Credentials In Files", "tactic": "Credential Access" },
        { "id": "T1078.004", "name": "Valid Accounts: Cloud Accounts", "tactic": "Defense Evasion, Persistence, Privilege Escalation, Initial Access" }
      ],
      "value": "AKIAIOSFODNN7EXAMPLE",
      "occurrences": [{ "source": "https://example.com/app.js", "line": 12 }]
    }
  ]
}
```

### 全量运行聚合器（`all`）

`all` 按字母序依次执行所有非聚合模块，实时输出每个模块状态，并将完整 JSON 结果写入 `out/{timestamp}_{target}.log`（`out/` 已加入 `.gitignore`）：

```bash
vexora -x "use all; set TARGET https://example.com; set SKIP shodan,censys; run"
# 日志输出至 out/20261210T213000Z_example.com.log
```

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `TARGET` | *（必填）* | 目标 URL 或主机 |
| `SKIP` | `""` | 跳过指定模块，逗号分隔（如 `shodan,censys`） |
| `ONLY` | `""` | 仅运行白名单子集，逗号分隔（如 `secrets,wordpress`） |
| `OUTPUT_DIR` | `out` | 自定义日志输出目录 |

---

## MITRE ATT&CK 映射

所有模块与签名均基于统一映射表（[`lib/Vexora/mitre.rb`](lib/Vexora/mitre.rb)）自动解析为 MITRE ATT&CK 技术 ID、名称与战术。即使某模块未产生发现，`Vexora::Mitre.attach` 也会为结果附加模块级 `mitre` 字段。

完整签名映射表与反向索引（Technique → Modules）见 [English README](README.md#mitre-attck-mapping) 或直接查询 MCP 资源 `vexora://mitre`。

---

## MCP（LLM 接入）

Vexora 内置零依赖 **MCP（Model Context Protocol）stdio 服务端**（`vexora-mcp`），遵循 JSON-RPC 2.0，兼容 `2024-11-05` 至 `2025-11-25` 协议版本，可让 AI Agent 以结构化方式直接调用侦察能力。

```bash
vexora-mcp                                     # RubyGems 安装后直接运行
ruby /absolute/path/to/Vexora/exe/vexora-mcp   # 本地源码路径运行
make mcp                                       # 通过 Makefile 启动
```

### 第一步：安装 Vexora

先安装 gem，确认 `vexora-mcp` 已在 `PATH` 中：

```bash
gem install Vexora
which vexora-mcp
```

若从本地源码运行，先获取可执行文件的绝对路径：

```bash
realpath exe/vexora-mcp
# 例如：/Users/you/Vexora/exe/vexora-mcp
```

> **桌面端客户端提示（Claude Desktop / Cursor / Zed / Windsurf）**：GUI 应用启动时往往不会加载完整的 shell `PATH`（例如 rbenv/rvm/Homebrew Ruby）。如提示找不到命令，请把 `"vexora-mcp"` 替换为 `which vexora-mcp` 的绝对路径（或使用 `which ruby` 绝对路径 + `exe/vexora-mcp`）。

### 第二步：按平台配置 MCP

#### Claude Code

通过 CLI 一行接入（gem 安装版）：

```bash
# 当前项目生效（默认）
claude mcp add vexora -- vexora-mcp

# 全局用户级生效（所有项目可用）
claude mcp add --scope user vexora -- vexora-mcp

# 附带可选 API Key 环境变量
claude mcp add --scope user \
  -e GITHUB_TOKEN=ghp_xxx \
  -e SHODAN_API_KEY=xxx \
  vexora -- vexora-mcp
```

本地源码目录接入：

```bash
claude mcp add vexora -- ruby /absolute/path/to/Vexora/exe/vexora-mcp
```

验证是否注册成功：

```bash
claude mcp list
```

也可直接写入项目根目录 `.mcp.json`（模板见 [`lib/Vexora/mcp/clients/claude_code.json`](lib/Vexora/mcp/clients/claude_code.json)）：

```json
{
  "mcpServers": {
    "vexora": {
      "command": "vexora-mcp",
      "env": {}
    }
  }
}
```

#### OpenCode（V2）

在项目根目录的 `opencode.json` / `opencode.jsonc` 或全局 `~/.config/opencode/opencode.json` 中添加（模板见 [`lib/Vexora/mcp/clients/opencode.json`](lib/Vexora/mcp/clients/opencode.json)）：

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "vexora": {
        "type": "local",
        "command": ["vexora-mcp"],
        "protocol": "legacy",
        "timeout": {
          "execution": 600000
        },
        "environment": {
          "GITHUB_TOKEN": "",
          "SHODAN_API_KEY": ""
        }
      }
    }
  }
}
```

本地源码运行请将 `"command"` 改为 `["ruby", "/absolute/path/to/Vexora/exe/vexora-mcp"]`。
`"protocol": "legacy"` 使用标准 `initialize` 握手，`timeout.execution`（10 分钟）可避免 `all` / `report` 全量扫描超时；接入后工具名形如 `vexora_secrets`。

#### Claude Desktop

编辑对应平台的配置文件并重启客户端：

- **macOS**：`~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**：`~/.config/Claude/claude_desktop_config.json`
- **Windows**：`%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "vexora": {
      "command": "vexora-mcp",
      "env": {
        "GITHUB_TOKEN": "",
        "SHODAN_API_KEY": ""
      }
    }
  }
}
```

#### Cursor

将上述 `mcpServers` 配置写入 `~/.cursor/mcp.json`（全局）或 `.cursor/mcp.json`（项目级），然后重载窗口（模板见 [`lib/Vexora/mcp/clients/cursor.json`](lib/Vexora/mcp/clients/cursor.json)）。

#### VS Code / GitHub Copilot

在工作区创建或编辑 `.vscode/mcp.json`（模板见 [`lib/Vexora/mcp/clients/vscode.json`](lib/Vexora/mcp/clients/vscode.json)）：

```json
{
  "servers": {
    "vexora": {
      "type": "stdio",
      "command": "vexora-mcp",
      "env": {}
    }
  }
}
```

#### Zed

在 `~/.config/zed/settings.json` 中添加 `context_servers`（模板见 [`lib/Vexora/mcp/clients/zed.json`](lib/Vexora/mcp/clients/zed.json)）：

```json
{
  "context_servers": {
    "vexora": {
      "command": {
        "path": "vexora-mcp",
        "args": [],
        "env": {}
      }
    }
  }
}
```

#### Trae、Windsurf、Cline 与 Roo Code

以下客户端均使用与 Claude Desktop 相同的 `mcpServers` JSON 结构：

| 平台 | 配置文件路径 / 入口 | 模板文件 |
| --- | --- | --- |
| **Trae** | `~/.trae/mcp.json` 或 `.trae/mcp.json` | [`trae.json`](lib/Vexora/mcp/clients/trae.json) |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | [`windsurf.json`](lib/Vexora/mcp/clients/windsurf.json) |
| **Cline** | Cline 面板 → **MCP Servers** → **Configure MCP Servers** | [`claude_desktop.json`](lib/Vexora/mcp/clients/claude_desktop.json) |
| **Roo Code** | Roo Code 面板 → **MCP Servers** → **Edit Global / Project MCP**（`.roo/mcp.json`） | [`claude_desktop.json`](lib/Vexora/mcp/clients/claude_desktop.json) |

完整本地源码配置与排错指南见 [`lib/Vexora/mcp/README.md`](lib/Vexora/mcp/README.md)。

### 对话示例

| 你对模型说 | 模型自动调用 |
| --- | --- |
| 列出 Vexora 可用模块及其 MITRE 映射 | `list_modules` |
| 搜索与暴露面板或 MITRE `T1046` 相关的模块 | `search_modules`（`query="panel"`、`mitre="T1046"`） |
| 对 `https://example.com` 做技术指纹识别与安全头审计 | `tech_fingerprint`、`security_headers` |
| 使用共享目标一次批量运行安全头、Cookie 与密钥检测 | `run_modules`（`modules=[...]`、`options={"TARGET": ...}`） |
| 扫描授权测试环境页面及脚本中的泄露密钥 | `secrets` |
| 评估自建 GitLab 暴露面、`.git` 与 CI 配置 | `gitlab`、`gitlab_api`、`gitlab_ci`、`dot_git` |
| 跑一组定向模块并保存详细日志 | `all`（`ONLY="secrets,security_headers,wordpress"`） |

本地无需客户端即可验证 MCP 协议通路：

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_modules","arguments":{}}}' \
  | vexora-mcp 2>/dev/null
```

### 暴露的 MCP 能力

| 类型 | 名称 / URI | 用途 |
| --- | --- | --- |
| **模块工具（86）** | `<module>`（如 `secrets`、`wordpress`、`github`、`all`） | 每个侦察模块对应一个带强类型 Schema 的工具（同时兼容 `vexora_<module>` 别名） |
| **辅助工具（6）** | `list_modules`、`search_modules`、`module_info`、`run_module`、`run_modules`、`console` | 模块目录查询与关键词/MITRE 搜索、选项与 ATT&CK 详情、单个/批量调度、脚本化控制台执行 |
| **只读资源（5）** | `vexora://modules`、`vexora://mitre`、`vexora://readme`、`vexora://version`、`vexora://changelog` | 完整模块目录 JSON、MITRE ATT&CK 映射表、README、版本信息与更新日志 |
| **资源模板（2）** | `vexora://modules/{module}`、`vexora://mitre/{technique}` | 单模块选项/MITRE 摘要与单个 ATT&CK 技术及其关联模块 |
| **预设提示词（4）** | `authorized_recon`、`web_recon`、`exposed_panels_recon`、`local_radio_recon` | 授权起步、Web 侦察、暴露面板/服务检查与本机无线电盘点工作流 |

协议约定：

- **纯净 stdio 通道**：`stdout` 仅输出 JSON-RPC 2.0 报文，模块控制台输出与 `all` 进度均在内部捕获，绝不污染协议流。
- **结构化输出**：工具结果同时提供 JSON `content` 与 `structuredContent`，并自动附带 MITRE ATT&CK 映射。
- **凭据安全**：请通过客户端配置的 `env` 块传入 `GITHUB_TOKEN`、`SHODAN_API_KEY`、`CENSYS_API_ID` 与 `CENSYS_API_SECRET`，避免把密钥写进对话参数中。

---

## 扩展开发（编写自定义模块）

在 `lib/Vexora/modules/` 下新建文件并继承 `Vexora::Module`，控制台、聚合器与 MCP 服务端会自动发现并注册，无需手动维护注册表：

```ruby
# frozen_string_literal: true

module Vexora
  module Modules
    class MyTool < Vexora::Module
      describe "mytool", "What this tool does."

      option "TARGET", description: "Target URL to scan", required: true
      option "TIMEOUT", description: "Request timeout in seconds", default: 10

      def run
        # 返回 Hash（自动渲染为高亮 JSON），或抛出 Vexora::Error
        { target: self["TARGET"], findings: [] }
      end
    end
  end
end
```

---

## 开发与测试

```bash
make help         # 查看全部 Makefile 目标
make check        # 语法检查（ruby -c）
make test         # 语法检查 + 完整 Minitest 测试套件（96 个测试文件）
make lint         # RuboCop 代码风格检查
make format       # RuboCop 自动修复格式
make run          # 从源码目录启动交互式控制台
make list         # 从源码目录列出全部模块
make mcp          # 从源码目录启动 MCP stdio 服务端
make build        # 构建 pkg/Vexora-<版本>.gem
make binaries     # 通过 OCRAN + CosmoRuby 构建 Linux/macOS/Windows 通用 .com 可执行文件到 dist/
make install      # 本地构建并安装 gem
make clean        # 清理构建产物
```

测试套件基于 **Minitest**，所有扫描器测试均通过进程内本地模拟 HTTP 服务（[`test/test_helper.rb`](test/test_helper.rb)）运行，完全离线、可重复且不访问外网。

---

## 发布与持续集成

### 跨平台产物

每次发布同时提供 RubyGem 与单文件通用可执行程序：

| 产物 | 支持平台 | 说明 |
| --- | --- | --- |
| `Vexora-<版本>.gem` | 任意安装 Ruby >= 2.6 的操作系统（Linux / macOS / Windows） | 纯 Ruby gem（`platform: ruby`），安装后提供 `vexora` 与 `vexora-mcp` 命令。 |
| `vexora-<版本>-universal.com` | Linux / macOS / Windows（x86-64 与 ARM） | 使用 Ruby 4.0 + [OCRAN](https://github.com/Largo/ocran) + CosmoRuby 构建的 Cosmopolitan APE 单文件程序，目标机器无需安装 Ruby。 |
| `vexora-mcp-<版本>-universal.com` | Linux / macOS / Windows（x86-64 与 ARM） | MCP stdio 服务端的通用单文件版本。 |
| `SHA256SUMS` | — | 所有发布产物的 SHA-256 校验和。 |

本地或 CI 构建通用二进制：

```bash
gem install ocran --no-document   # 构建机需要 Ruby >= 3.3 与 curl
make binaries                     # 或：bash script/build-binaries.sh dist
```

`script/build-binaries.sh` 会将 CosmoRuby 的 `ruby.com` 缓存到 `.cache/ruby.com`（可通过 `COSMO_RUBY=/path/to/ruby.com` 或 `COSMO_RUBY_URL=...` 覆盖），输出 `dist/vexora-<版本>-universal.com`、`dist/vexora-mcp-<版本>-universal.com` 与 `dist/SHA256SUMS`。

### GitHub Actions

- **`.github/workflows/ci.yml`**：在 push、PR 与手动触发时运行：
  - 在 `ubuntu-latest` 上测试 Ruby **2.6–4.0**，并在 `macos-15`、`windows-2025` 上测试 Ruby 4.0。
  - 运行 `make check`、`make mcp-test`，构建并验证 RubyGem 与两个通用可执行文件。
  - 上传 `gem` 与 `universal-binaries` 工作流产物；RuboCop 对全仓库执行代码风格检查。
- **`.github/workflows/release.yml`**：由 `v*` 标签触发（手动触发仅构建产物，不发布）：
  - 校验标签与 `lib/Vexora/version.rb` 中的 `Vexora::VERSION` 一致，运行完整测试并构建全部产物。
  - 配置 `RUBYGEMS_API_KEY` 仓库 Secret 时自动 `gem push` 到 RubyGems.org，否则打印提示并跳过。
  - 创建/更新 GitHub Release，附带 gem、两个 `.com` 通用二进制与 `SHA256SUMS`。

### GitLab CI

- **`.gitlab-ci.yml`** 包含 `test`（Ruby 4.0 + 3.3）、`lint`（RuboCop 1.93.0）、`build:gem`、`build:binaries` 以及仅标签触发的 `release:gem` 阶段。
- `release:gem` 会校验标签与版本号一致；若配置了 GitLab CI/CD 变量 `RUBYGEMS_API_KEY` 则推送到 RubyGems.org；随后将 gem、通用二进制与 `SHA256SUMS` 上传到 GitLab Generic Package Registry，并创建关联这些资产的 GitLab Release。

### 发布流程

1. 更新 [`lib/Vexora/version.rb`](lib/Vexora/version.rb) 中的 `Vexora::VERSION` 与 [`CHANGELOG.md`](CHANGELOG.md)。
2. 本地验证：

```bash
make test
make build
```

3. 提交并打标签推送（GitHub Actions 自动发布 GitHub Release，配置 Secret 后同时发布 RubyGems；GitLab 标签流水线同样自动发布）：

```bash
git tag -a v0.1.0 -m "Vexora 0.1.0"
git push origin main --tags
# 或手动发布：
make build
gem push pkg/Vexora-*.gem
```

---

<div align="center">

<h2>支持</h2>

<p>如果您觉得本项目对您有帮助，欢迎请我喝杯咖啡</p>
<p><sub>您的支持是我持续维护和改进的动力</sub></p>

<br/>

<strong>微信扫码捐赠</strong><br/><br/>
<img src="https://raw.gitcode.com/ctkqiang_sr/ctkqiang_sr/raw/main/mm_reward_qrcode_1778988737577.png"
     alt="微信扫码捐赠"
     width="240"
     style="border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.15);" />

<br/>
<br/>

</div>

---

## 参与贡献

欢迎前往 [github.com/ctkqiang/Vexora](https://github.com/ctkqiang/Vexora) 提交 Issue 与 Pull Request。参与协作请遵守 [行为准则](CODE_OF_CONDUCT.md)。

## License

MIT — 见 [LICENSE.txt](LICENSE.txt)。
