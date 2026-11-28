# QK-Vuln 外部资产暴露面与漏洞管理平台

QK-Vuln 是一套以授权范围为核心的自动化资产暴露面与漏洞管理平台。平台负责任务编排、执行控制、结果标准化和风险管理，底层扫描能力由成熟开源工具提供。

当前版本处于持续开发阶段，已打通从授权单、资产、任务调度、Worker 执行到漏洞管理的真实闭环。

## 核心能力

- **授权优先**：授权单、包含/排除规则、有效期、扫描级别、时间窗口、速率限制和紧急停止，默认拒绝越界目标。
- **任务编排**：快速、标准、深度三种策略，支持审批、暂停、恢复、取消、租约回收和指数退避重试。
- **安全执行**：Worker 通过 gRPC + mTLS 注册和领取任务，非 root 运行，仅授予 `NET_RAW`，支持超时和进程组强制终止。
- **资产与暴露面**：域名、IP、CIDR、URL、DNS 记录、端口、服务、Web 站点、技术指纹和证书。
- **漏洞管理**：Nuclei 签名模板、证据脱敏、指纹去重、观测历史、风险评分和处置状态。
- **结果追溯**：原始产物写入 MinIO，记录 SHA-256、引擎版本和解析状态，当前状态与观测历史分离。

## 已接入引擎

| 引擎 | 用途 |
|---|---|
| Subfinder | 被动子域名发现 |
| DNSx | DNS 解析与记录采集 |
| Naabu | TCP 端口发现 |
| Nmap | 服务和版本识别 |
| httpx | HTTP/HTTPS 服务及技术指纹探测 |
| tlsx | TLS 协议和证书采集 |
| Nuclei | 非侵入式漏洞检测 |

## 安全设计

- 任务创建、子任务投递、Worker 执行和结果入库均进行授权校验。
- HTTP 请求经 Worker 本地出口代理，校验重定向、CNAME、解析 IP 和危险地址，并固定本批次 DNS 结果。
- 未授权解析 IP 不进入端口扫描，但可在明确域名授权下进行 Web 探测。
- Nuclei 默认关闭 Interactsh，排除 `dos`、`intrusive`、`fuzz`、`bruteforce`，禁止 `code`、`headless` 模板。
- 自定义 Nuclei 模板必须经过 Ed25519 签名，缺失或错误签名拒绝执行。
- 原始扫描产物进行哈希校验，漏洞证据入库前脱敏并限制大小。

**只应对你拥有或已获得明确授权的目标执行扫描。**

## 技术架构

- Go 1.24、Gin、GORM
- PostgreSQL 16、Redis 7、Redis Streams
- gRPC + mTLS Worker Gateway
- MinIO / S3 对象存储
- Docker Compose

```text
REST API / Scope Guard / Task Orchestrator / Result Processor
                         |
                  Worker Gateway (gRPC + mTLS)
                         |
                   Scanner Worker
                         |
       Subfinder / DNSx / Naabu / Nmap / httpx / tlsx / Nuclei
                         |
              MinIO + PostgreSQL + Redis
```

## 快速启动

### 环境要求

- Docker 与 Docker Compose
- Go 1.24+（本地开发时）
- `protoc` 及 Go 插件（仅修改 gRPC 协议时需要）

### 启动完整开发环境

```bash
# 启动 PostgreSQL、Redis、MinIO
make compose-up

# 生成本地开发证书
make certs

# 启动 Server、Worker、CoreDNS 和内部 Nginx 靶场
QK_DEV_UID=$(id -u) QK_DEV_GID=$(id -g) \
  docker compose -f deploy/compose/docker-compose.yml \
  --profile execution up -d --build
```

健康检查：

```bash
curl http://127.0.0.1:18080/healthz
```

本地开发管理员：

```text
username: admin
password: LocalDevOnly!2026
```

以上凭据和 Compose 中的密钥仅用于本机开发，**生产环境必须全部更换，并通过安全的配置或密钥管理系统注入**。

### 常用命令

```bash
make build             # 构建 Server 和 Worker
make vet               # 静态检查
go test ./...          # Go 测试
make compose-down      # 停止 Compose 环境
```

重新生成 gRPC 代码：

```bash
make proto
```

为自定义 Nuclei 模板重新签名：

```bash
./scripts/sign-templates.sh
```

模板私钥只保存在已忽略的 `data/` 目录，不应提交到仓库。

## API 概览

统一前缀：`/api/v1`

| 模块 | 主要接口 |
|---|---|
| 认证 | `POST /auth/login`、`POST /auth/refresh`、`POST /auth/logout`、`GET /auth/me` |
| 用户与角色 | `GET/POST /users`、`GET /roles` |
| 业务系统 | `GET/POST /projects` |
| 授权单 | `GET/POST /authorizations`、`POST /authorizations/:id/approve`、`POST /authorizations/:id/emergency-stop` |
| 资产 | `GET/POST /assets`、`POST /assets/import`、`PUT/DELETE /assets/:id` |
| 扫描策略与任务 | `GET /scan-policies`、`GET/POST /scan-tasks`、`POST /scan-tasks/:id/pause`、`/resume`、`/cancel` |
| 暴露面 | `GET /ports`、`GET /web-endpoints`、`GET /dns-records`、`GET /fingerprints`、`GET /certificates` |
| 漏洞 | `GET /findings`、`GET /findings/:id/occurrences`、`POST /findings/:id/verify`、`POST /findings/:id/status` |
| 运行状态 | `GET /workers`、`GET /engines`、`GET /scan-tasks/:id/subtasks`、`GET /scan-tasks/:id/logs` |

登录示例：

```bash
curl -X POST http://127.0.0.1:18080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"LocalDevOnly!2026"}'
```

创建扫描任务前，需要先创建授权单并审批。任务目标必须全部命中授权范围。

## 内部验证环境

Compose 内置 Nginx 靶场和 CoreDNS：

- `nginx.qk.test` → `172.30.0.10`
- HTTP/HTTPS、TLS、DNS、端口、服务识别、证书和 Nuclei 签名模板验证
- 不需要主动扫描互联网目标

## 目录结构

```text
cmd/                 Server 与 Worker 入口
internal/            API、授权、任务、调度、Gateway、处理、存储等模块
pkg/                 引擎适配器、解析器、统一模型、安全工具
migrations/          PostgreSQL 版本化迁移
proto/               Worker Gateway 协议
configs/             服务端与 Worker 示例配置
deploy/              Docker 镜像与 Compose
scripts/             证书和模板签名工具
templates/           自定义 Nuclei 模板及公钥
docs/                立项、系统架构与数据库设计
```

## 当前限制

- 尚无 Vue 管理前端和 HTML/PDF 报告。
- 尚未同步完整官方 CVE 模板库，当前仅有经过审核签名的自定义模板。
- 尚未实现自动修复判定、CVE 情报同步、完整模板在线审核流程。
- 尚未接入 OpenVAS、ZAP、Interactsh、Kubernetes 和多租户。
- 当前没有自动化测试文件，主要通过真实 API、数据库和内部靶场进行验证。

后续计划见 [TODO.md](TODO.md)。架构与设计依据见 [系统架构设计](docs/系统架构设计.md) 和 [数据库设计](docs/数据库设计.md)。
