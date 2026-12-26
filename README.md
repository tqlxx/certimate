<h1 align="center">🔒 Certimate</h1>

<div align="center">

[![Stars](https://img.shields.io/github/stars/certimate-go/certimate?style=flat)](https://github.com/certimate-go/certimate)
[![Forks](https://img.shields.io/github/forks/certimate-go/certimate?style=flat)](https://github.com/certimate-go/certimate)
[![Docker Pulls](https://img.shields.io/docker/pulls/certimate/certimate?style=flat)](https://hub.docker.com/r/certimate/certimate)
[![Release](https://img.shields.io/github/v/release/certimate-go/certimate?style=flat&sort=semver)](https://github.com/certimate-go/certimate/releases)
[![License](https://img.shields.io/github/license/certimate-go/certimate?style=flat)](https://mit-license.org/)

</div>

<div align="center">

[![Ask DeepWiki](https://deepwiki.com/badge.svg?style=flat)](https://deepwiki.com/certimate-go/certimate)
[![Ask Zread](https://img.shields.io/badge/Ask_Zread-_.svg?style=flat&color=00b0aa&labelColor=000000&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB3aWR0aD0iMTYiIGhlaWdodD0iMTYiIHZpZXdCb3g9IjAgMCAxNiAxNiIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPHBhdGggZD0iTTQuOTYxNTYgMS42MDAxSDIuMjQxNTZDMS44ODgxIDEuNjAwMSAxLjYwMTU2IDEuODg2NjQgMS42MDE1NiAyLjI0MDFWNC45NjAxQzEuNjAxNTYgNS4zMTM1NiAxLjg4ODEgNS42MDAxIDIuMjQxNTYgNS42MDAxSDQuOTYxNTZDNS4zMTUwMiA1LjYwMDEgNS42MDE1NiA1LjMxMzU2IDUuNjAxNTYgNC45NjAxVjIuMjQwMUM1LjYwMTU2IDEuODg2NjQgNS4zMTUwMiAxLjYwMDEgNC45NjE1NiAxLjYwMDFaIiBmaWxsPSIjZmZmIi8%2BCjxwYXRoIGQ9Ik00Ljk2MTU2IDEwLjM5OTlIMi4yNDE1NkMxLjg4ODEgMTAuMzk5OSAxLjYwMTU2IDEwLjY4NjQgMS42MDE1NiAxMS4wMzk5VjEzLjc1OTlDMS42MDE1NiAxNC4xMTM0IDEuODg4MSAxNC4zOTk5IDIuMjQxNTYgMTQuMzk5OUg0Ljk2MTU2QzUuMzE1MDIgMTQuMzk5OSA1LjYwMTU2IDE0LjExMzQgNS42MDE1NiAxMy43NTk5VjExLjAzOTlDNS42MDE1NiAxMC42ODY0IDUuMzE1MDIgMTAuMzk5OSA0Ljk2MTU2IDEwLjM5OTlaIiBmaWxsPSIjZmZmIi8%2BCjxwYXRoIGQ9Ik0xMy43NTg0IDEuNjAwMUgxMS4wMzg0QzEwLjY4NSAxLjYwMDEgMTAuMzk4NCAxLjg4NjY0IDEwLjM5ODQgMi4yNDAxVjQuOTYwMUMxMC4zOTg0IDUuMzEzNTYgMTAuNjg1IDUuNjAwMSAxMS4wMzg0IDUuNjAwMUgxMy43NTg0QzE0LjExMTkgNS42MDAxIDE0LjM5ODQgNS4zMTM1NiAxNC4zOTg0IDQuOTYwMVYyLjI0MDFDMTQuMzk4NCAxLjg4NjY0IDE0LjExMTkgMS42MDAxIDEzLjc1ODQgMS42MDAxWiIgZmlsbD0iI2ZmZiIvPgo8cGF0aCBkPSJNNCAxMkwxMiA0TDQgMTJaIiBmaWxsPSIjZmZmIi8%2BCjxwYXRoIGQ9Ik00IDEyTDEyIDQiIHN0cm9rZT0iI2ZmZiIgc3Ryb2tlLXdpZHRoPSIxLjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPgo8L3N2Zz4K&logoColor=ffffff)](https://zread.ai/certimate-go/certimate)

</div>

<div align="center">

<a href="https://trendshift.io/repositories/23513?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-23513" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/23513/daily" alt="certimate-go%2Fcertimate | Trendshift" width="250" height="55"/></a>
<a href="https://trendshift.io/repositories/23513?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-23513" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/23513/weekly?language=Go" alt="certimate-go%2Fcertimate | Trendshift" width="250" height="55"/></a>
<a href="https://trendshift.io/repositories/23513?utm_source=trendshift-badge&amp;utm_medium=badge&amp;utm_campaign=badge-trendshift-23513" target="_blank" rel="noopener noreferrer"><img src="https://trendshift.io/api/badge/trendshift/repositories/23513/monthly?language=Go" alt="certimate-go%2Fcertimate | Trendshift" width="250" height="55"/></a>

</div>

<div align="center">

English ｜ [简体中文](README_zh.md)

</div>

---

## 🚩 Introduction

An open-source and free self-hosted SSL certificates ACME tool, automates the full-cycle of issuance, deployment, renewal, and monitoring visually.

- **Self-hosted**: Private deployment. All data is stored locally, to ensure data privacy and security.
- **Cross Platforms**: Compatible with various operating systems, including Windows/Linux/macOS.
- **Zero Dependencies**: No need to install databases, runtimes, or any frameworks. Ready to use out of the box.
- **Low Resource Usage**: Extremely lightweight, requiring only ~20 MB of memory.
- **Easy to Use**: Automates certificate management with a visual workflow — all with just a few simple configurations.

## 💡 Features

- Flexible workflow orchestration, fully automation from certificate application to deployment.
- Supports requesting single/multiple/wildcard domain certificates, IP address certificates, with options for RSA or ECC key.
- Supports DNS-01 challenge and HTTP-01 challenge both.
- Supports various certificate formats such as PEM, PFX, JKS.
- Supports more than 70+ domain registrars (e.g., AWS, Cloudflare, GoDaddy, Alibaba Cloud, Tencent Cloud, etc. [Check out full providers](https://docs.certimate.me/en-US/docs/reference/providers#supported-dns-providers)).
- Supports more than 160+ deployment destinations (e.g., Kubernetes, CDN, WAF, load balancers, etc. [Check out full providers](https://docs.certimate.me/en-US/docs/reference/providers#supported-hosting-providers)).
- Supports multiple notification channels including email, Discord, Slack, Telegram, DingTalk, Feishu, WeCom, and more.
- Supports multiple ACME CAs including Let's Encrypt, Actalis, Google Trust Services, SSL.com, ZeroSSL, and more.
- More features waiting to be discovered.

## 🚀 Quick Start

**Run Certimate in 1 minute!**

<details>
<summary>👉 Binary Installation: </summary>

Download the archived package of precompiled executable files directly from [GitHub Releases](https://github.com/certimate-go/certimate/releases), extract and then execute:

```bash
./certimate serve
```

</details>

<details>
<summary>👉 Docker Installation: </summary>

```bash
docker run -d \
  --name certimate \
  --restart unless-stopped \
  -p 8090:8090 \
  -v /etc/localtime:/etc/localtime:ro \
  -v /etc/timezone:/etc/timezone:ro \
  -v $(pwd)/data:/app/pb_data \
  certimate/certimate:latest
```

</details>

Visit `http://127.0.0.1:8090` in your browser.

Default administrator account:

- Username: `admin@certimate.fun`
- Password: `1234567890`

Work with Certimate right now. Or read other content in the documentation to learn more.

## 🔐 Fork Enhancements

This repository ([tqlxx/certimate](https://github.com/tqlxx/certimate)) adds the following enhancements while keeping existing `_superusers` accounts and PocketBase data completely untouched:

### 1. Casdoor SSO Login

> [!CAUTION]
> **Security Warning: Certimate does NOT support multi-tenancy!** Every user who signs in via Casdoor SSO receives full PocketBase superuser (`_superusers`) access and can view/modify all certificates, private keys, workflows, and cloud provider credentials.
> You **MUST configure `CERTIMATE_CASDOOR_ALLOWED_EMAILS`** (allowed email allowlist) when enabling Casdoor SSO. SSO login is strictly blocked if it is unset.

**No real secrets or instance URLs are hardcoded in the repository.** Configure Casdoor strictly via environment variables at runtime:

| Environment Variable | Required | Description |
| --- | --- | --- |
| `CERTIMATE_CASDOOR_ENDPOINT` | Yes | Casdoor server URL, e.g. `https://casdoor.example.com` |
| `CERTIMATE_CASDOOR_CLIENT_ID` | Yes | Casdoor application Client ID |
| `CERTIMATE_CASDOOR_CLIENT_SECRET` | Yes | Casdoor application Client Secret |
| `CERTIMATE_CASDOOR_ALLOWED_EMAILS` | **Yes** | **Required** comma-separated email allowlist; SSO login is blocked when unset because Certimate does not support multi-tenancy |
| `CERTIMATE_CASDOOR_ENABLED` | No | Explicit toggle (`true`/`false`); when unset, auto-enabled if endpoint/ID/secret are all set |
| `CERTIMATE_CASDOOR_REDIRECT_URL` | No | Custom callback URL; defaults to `{scheme}://{host}/api/auth/casdoor/callback` |

- **Redirect URLs to add in Casdoor**:
  - Production: `https://<your-certimate-domain>/api/auth/casdoor/callback`
  - Local testing: `http://127.0.0.1:8090/api/auth/casdoor/callback`
- **Compatibility & fallback**:
  - When enabled, `/#/login` automatically redirects to Casdoor SSO; signing out redirects to `/#/login?logged_out=1` to avoid redirect loops.
  - Original email/password login remains available at **`/#/login?local=1`**.
  - Existing `_superusers` passwords and data are never modified; a new record with a random password is only created if the email does not yet exist.
- **Linux startup example**:

```bash
export CERTIMATE_CASDOOR_ENDPOINT="https://casdoor.example.com"
export CERTIMATE_CASDOOR_CLIENT_ID="your-client-id"
export CERTIMATE_CASDOOR_CLIENT_SECRET="your-client-secret"
# Required: Certimate does not support multi-tenancy; specify allowed emails
export CERTIMATE_CASDOOR_ALLOWED_EMAILS="admin@example.com"
# Optional
# export CERTIMATE_CASDOOR_REDIRECT_URL="https://certimate.example.com/api/auth/casdoor/callback"

chmod +x ./certimate_linux_amd64
./certimate_linux_amd64 serve --http 0.0.0.0:8090
```

- **Docker startup example**:

```bash
docker run -d \
  --name certimate \
  --restart unless-stopped \
  -p 8090:8090 \
  -e CERTIMATE_CASDOOR_ENDPOINT="https://casdoor.example.com" \
  -e CERTIMATE_CASDOOR_CLIENT_ID="your-client-id" \
  -e CERTIMATE_CASDOOR_CLIENT_SECRET="your-client-secret" \
  -e CERTIMATE_CASDOOR_ALLOWED_EMAILS="admin@example.com" \
  -v $(pwd)/data:/app/pb_data \
  certimate/certimate:latest
```

### 2. DNS Record Management (`/dns`)

- Adds a **`/dns`** sidebar entry that reuses existing DNS provider credentials stored in `access` for listing, creating, updating, and deleting DNS records.
- Covers all **72** DNS providers (69 full DNS CRUD adapters; `acmedns`, `acmehttpreq`, and `anyns` are ACME-only providers and clearly flagged as unsupported for record CRUD).

### 3. Linux Binaries & Building from Source

- **GitHub Actions artifact**: Every push to `main` runs the `Build Linux Binaries` workflow and uploads `certimate-linux-binaries` (`certimate_linux_amd64` and `certimate_linux_arm64`).
- **Build from source on Linux**:

```bash
git config --global url."https://github.com/".insteadOf "git@github.com:"
git submodule update --init --depth 1 pkg/sdk3rd-forked

npm --prefix=./ui ci
npm --prefix=./ui run build

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/certimate_linux_amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/certimate_linux_arm64 .
```

## 📄 Documentation

For full documentation, please visit [docs.certimate.me](https://docs.certimate.me/).

Related articles:

> - [_Migrate to v0.4_](https://docs.certimate.me/en-US/docs/migrations/migrate-to-v0.4)
> - [_使用 CNAME 完成 ACME DNS-01 质询_](https://docs.certimate.me/en-US/blog/cname)
> - [_Why Certimate?_](https://docs.certimate.me/en-US/blog/why-certimate)

## 🖥️ Screenshot

[![Screenshot](https://i.imgur.com/CYqgkpH.gif)](https://www.youtube.com/watch?v=JPMBRyoGMMA)

## 🤝 Contributing

Certimate is a free and open-source project, and your feedback and contributions are needed and always welcome. Contributions include but are not limited to: submitting code, reporting bugs, sharing ideas, or showcasing your use cases based on Certimate. We also encourage users to share Certimate on personal blogs or social media.

For those who'd like to contribute code, see our [Contribution Guide](./CONTRIBUTING.md).

[Issues](https://github.com/certimate-go/certimate/issues) and [Pull Requests](https://github.com/certimate-go/certimate/pulls) are opened at https://github.com/certimate-go/certimate.

#### Contributors

[![Contributors](https://contrib.rocks/image?repo=certimate-go/certimate)](https://github.com/certimate-go/certimate/graphs/contributors)

## ⛔ Disclaimer

This repository is available under the [MIT License](https://opensource.org/licenses/MIT), and distributed “as-is” without any warranty of any kind. The authors and contributors are not responsible for any damages or losses resulting from the use or inability to use this software, including but not limited to data loss, business interruption, or any other potential harm.

**No Warranties**: This software comes without any express or implied warranties, including but not limited to implied warranties of merchantability, fitness for a particular purpose, and non-infringement.

**User Responsibilities**: By using this software, you agree to take full responsibility for any outcomes resulting from its use.

## 🌐 Join the Community

- [Telegram](https://t.me/+ZXphsppxUg41YmVl)
- Wechat Group (contact to the author [@usual2970](https://github.com/usual2970) to getting invitation)

  <img src="https://i.imgur.com/8xwsLTA.png" width="200"/>

## ⭐ Star History

Star Certimate on GitHub and be instantly notified of new releases!

<a href="https://www.star-history.com/?repos=certimate-go%2Fcertimate&type=date&legend=bottom-right">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=certimate-go/certimate&type=date&theme=dark&legend=bottom-right&sealed_token=H4DPGE1XAt_F9BtU6OvSVvl5JuCYxptPOWaNf2PJ-jnenuG4X9BoFD21CJyriYWd-2kUWZabZ3yzUivF-6Q0gxFQythEiGTEvMQZuyz2lwn3ZEsMkdra35MkGHqr7dPjtgEJI6bD_-y_rZkm0r5POO6ChejyCg78P3sT_BmCt6HIbu_Jy8FqRB8IRl39" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=certimate-go/certimate&type=date&legend=bottom-right&sealed_token=H4DPGE1XAt_F9BtU6OvSVvl5JuCYxptPOWaNf2PJ-jnenuG4X9BoFD21CJyriYWd-2kUWZabZ3yzUivF-6Q0gxFQythEiGTEvMQZuyz2lwn3ZEsMkdra35MkGHqr7dPjtgEJI6bD_-y_rZkm0r5POO6ChejyCg78P3sT_BmCt6HIbu_Jy8FqRB8IRl39" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=certimate-go/certimate&type=date&legend=bottom-right&sealed_token=H4DPGE1XAt_F9BtU6OvSVvl5JuCYxptPOWaNf2PJ-jnenuG4X9BoFD21CJyriYWd-2kUWZabZ3yzUivF-6Q0gxFQythEiGTEvMQZuyz2lwn3ZEsMkdra35MkGHqr7dPjtgEJI6bD_-y_rZkm0r5POO6ChejyCg78P3sT_BmCt6HIbu_Jy8FqRB8IRl39" />
 </picture>
</a>
