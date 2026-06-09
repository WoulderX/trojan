# Trojan Manager 二次开发版

本项目基于 [Jrohy/trojan](https://github.com/Jrohy/trojan) 进行二次开发，保留原项目的 Trojan 多用户管理、命令行管理、Web 管理、流量统计、TLS 配置、Clash 订阅等能力，并在此基础上增加/调整了：

- 飞书 / Casdoor OIDC SSO 登录能力。
- 登录页、用户订阅页、Admin 管理页 UI 风格统一优化。
- 前后端目录拆分，便于维护和部署。
- 敏感信息占位化与本地构建产物忽略。

> 注意：本项目仍沿用原项目的 Go module 名称 `trojan`，核心服务为一个 Go 二进制，前端静态资源通过 `go:embed` 内嵌进后端二进制。

## 目录结构

```text
.
├── backend/                  # Go 后端、CLI、内嵌资源和部署脚本
│   ├── cmd/                  # Cobra CLI 命令
│   ├── core/                 # 配置、MySQL、LevelDB、导入导出等底层逻辑
│   ├── trojan/               # Trojan 安装、控制、用户管理业务逻辑
│   ├── util/                 # 系统命令、格式化、WebSocket 等工具
│   ├── web/                  # Gin Web 服务、认证、控制器
│   │   └── templates/        # 构建时从 frontend/templates 同步的内嵌前端资源
│   ├── asset/                # 客户端模板、安装脚本、systemd service 等资源
│   ├── config/               # 示例配置
│   ├── tools/                # 辅助工具示例
│   ├── scripts/              # 构建辅助脚本
│   ├── go.mod
│   └── build.sh
├── frontend/                 # 前端构建产物和订阅页静态页面
│   ├── templates/            # Web 管理面板静态资源
│   └── marzban-sub-index.html
├── examples/                 # 非敏感占位示例
├── result/                   # 本地构建产物，已被 .gitignore 忽略
├── .env.example              # 部署变量占位示例
├── .gitignore
└── README.md
```

## 敏感信息处理

仓库中不应提交真实密钥、证书、Token、生产域名密码或构建产物。

已处理内容：

- SSO 默认地址改为 `https://sso.example.com` 占位。
- 测速脚本节点域名和 Trojan 密码改为 `CHANGE_ME_*` 占位。
- 证书示例放在 `examples/certs/`，真实证书应放在服务器或本地私有路径。
- `.gitignore` 已忽略 `*.key`、`*.pem`、`.env*`、二进制、`result/` 等文件。

部署时请复制 `.env.example` 为本地 `.env` 或在服务器配置中填入真实值，切勿提交真实 `.env`。

## 本地构建

### 使用本机 Go

```bash
cd backend
./scripts/sync-frontend.sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o ../result/trojan-linux-amd64 .
```

也可以直接运行：

```bash
cd backend
./build.sh
```

`backend/build.sh` 会先把 `frontend/templates` 同步到 `backend/web/templates`，再构建 Linux amd64/arm64 二进制。

### 使用 Docker Go 容器

本机没有 Go 时可使用 Docker：

```bash
docker run --rm --platform linux/amd64 \
  -v "$PWD":/src -w /src/backend golang:1.21 \
  bash -lc '../backend/scripts/sync-frontend.sh && /usr/local/go/bin/go mod download && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 /usr/local/go/bin/go build -trimpath -ldflags="-s -w" -o ../result/trojan-linux-amd64 .'
```

> 某些 Docker 镜像环境中 `go` 不在 `PATH`，可使用 `/usr/local/go/bin/go`。

## 部署流程

以下流程适用于已有 Trojan Manager 服务的服务器，服务文件通常为 `/etc/systemd/system/trojan-web.service`，二进制通常位于 `/usr/local/bin/trojan`。

1. 本地构建二进制：

```bash
cd backend
./scripts/sync-frontend.sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o ../result/trojan-linux-amd64 .
```

2. 上传到服务器：

```bash
scp result/trojan-linux-amd64 root@YOUR_SERVER_IP:/tmp/trojan-linux-amd64.new
```

3. 服务器备份旧版本并替换：

```bash
ssh root@YOUR_SERVER_IP '
  set -e
  cp /usr/local/bin/trojan /usr/local/bin/trojan.bak.$(date +%Y%m%d%H%M%S)
  install -m 755 /tmp/trojan-linux-amd64.new /usr/local/bin/trojan
  systemctl restart trojan-web
  systemctl is-active trojan-web
'
```

4. 验证 Web 服务：

```bash
ssh root@YOUR_SERVER_IP 'journalctl -u trojan-web -n 20 --no-pager'
```

浏览器访问你的管理域名或服务器地址，若静态资源有缓存，请强刷页面。

## SSO 配置

飞书登录通过 Casdoor/OIDC 中转，配置命令示例：

```bash
trojan feishu \
  --client-id YOUR_CLIENT_ID \
  --client-secret YOUR_CLIENT_SECRET \
  --endpoint https://sso.example.com \
  --redirect https://YOUR_DOMAIN/auth/feishu/callback
```

查看当前配置：

```bash
trojan feishu --show
```

`client_secret` 会被遮罩显示。真实 SSO 配置会写入服务端本地 LevelDB，不应进入 Git 仓库。

## 常用命令

```bash
# 启动 Web 管理服务
trojan web

# 查看 Trojan 服务状态
trojan status

# 用户管理
trojan add
trojan del
trojan info

# Web 服务 systemd 管理
trojan web restart
trojan web status
trojan web log
```

## 开发说明

- 修改前端静态资源后，先运行 `backend/scripts/sync-frontend.sh`，再构建后端二进制。
- 修改 Go 代码后，在 `backend/` 下执行 `go test ./...` 或构建命令。
- `backend/web/templates/` 是 Go embed 的实际读取路径，由 `frontend/templates/` 同步生成。
- 请不要提交 `result/`、证书、私钥、`.env`、生产节点密码等敏感或临时文件。

## License

原项目采用 GPL-3.0，本二次开发项目继续保留原许可证要求。详见 `LICENSE`。
