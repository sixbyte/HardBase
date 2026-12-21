# SecureOS

Docker / Kubernetes 向けの最小・硬化済みコンテナ基盤。設計の全体像は設計書「SecureOS 全体設計」を参照。
いまは Docker 側（最小OSイメージ、標準サービス、テンプレート、CI）を実装している。

## 使い方

```sh
docker compose up -d
```

これだけで次のことを順に行う。

1. 最小OSイメージ（`base-static`、`base-glibc`）をビルドする
2. 各サービスをビルドし、硬化チェックに通らなければ失敗させる
3. DB と Redis のパスワードを生成する（初回のみ）
4. DB を初期化する（初回のみ）
5. 硬化した実行設定で全サービスを起動する → http://127.0.0.1:8080

| 操作 | コマンド |
| --- | --- |
| サービスを変更した後 | `docker compose up -d --build` |
| 停止 | `docker compose down` |
| データとパスワードも削除 | `docker compose down -v` |
| Dockerfile の検査 / 脆弱性スキャン | `make lint` / `make scan` |

最小OSのビルドでは毎回 `apt-get upgrade` でセキュリティ更新を取り込む。`deb.debian.org` に出られない環境では、
更新を止めて、必要なパッケージ入りの Debian trixie 系イメージをビルダーに指定する。
例: `APT_UPGRADE=0 BUILDER_IMAGE=golang:1.27-trixie docker compose up -d`

## 構成

```
[nginx :8080] → [web (Go)] → [db (PostgreSQL)]
                     frontend   backend(internal) ← [redis]
```

| パス | 内容 | サイズ |
| --- | --- | --- |
| `images/base-static/` | 静的バイナリ用の最小OS。シェル・libc なし | 約1MB |
| `images/base-glibc/` | 動的リンク用の最小OS。glibc / libstdc++ / OpenSSL / zlib / C.UTF-8 のみ | 約23MB |
| `images/nginx/` | リバースプロキシ兼静的配信 | 約42MB |
| `images/web-go/` | Web アプリの例（static-pie の Go） | 約22MB |
| `images/postgres/` | PostgreSQL 17 サーバーのみ（公式は約670MB） | 約130MB |
| `images/redis/` | Redis 8 サーバーのみ。危険コマンド無効、パスワード必須 | 約79MB |
| `images/tools/` | `collect.sh`（実行ファイルと依存 .so を集める）、`harden-check.sh`（硬化チェック） | |
| `templates/` | 新しいサービスを作るひな形と手順 | |
| `compose.yaml` | 全サービスと共通の硬化設定 | |
| `policies/` | seccomp / WorkloadProfile（今後追加） | |
| `k8s/` | Kubernetes 展開（後続フェーズ） | |
| `.github/workflows/images.yml` | CI | |

## 硬化の内容

**ビルド時（`harden-check.sh`。違反するとビルドが止まる）**
- シェル、パッケージマネージャ、curl / wget / nc / python などが入っていない
- setuid / setgid ファイルがない
- sticky bit なしで誰でも書き込める場所がない
- 実行ファイルは Dockerfile で許可したものだけ
- `/etc/shadow` やパスワードハッシュがない

**実行時（`compose.yaml` の `x-hardening` で全サービスに適用）**
- 非 root 実行、`read_only: true`、書き込みは `tmpfs`（`noexec,nosuid,nodev`）とボリュームのみ
- `cap_drop: [ALL]`、`no-new-privileges`
- `pids_limit`、メモリ・CPU 上限、ログローテーション
- DB と Redis は `internal: true` のネットワークだけに接続し、ホストへ公開しない
- パスワードはサービスごとに別のボリュームに置き、他のサービスからは見えない

## 初期化の仕組み

最小OSにはシェルがないため、初期化はシェル入りの公式イメージで動く一時サービスに分けている。
`secrets-init` がパスワードを生成し、`db-init` が `initdb` を行う。どちらも終わったら停止し、
2回目以降は何もしない。常駐するのは硬化済みのサービスだけになる。

## 新しいサービスの追加

[templates/README.md](templates/README.md) を参照。

## CI

- PR: `make lint` → `make build`（硬化チェック込み）→ `make scan` → `make smoke`（起動して応答を確認）
- main: amd64 / arm64 でビルドして GHCR に push し、Cosign で署名する。SBOM と来歴（provenance）も添付する。サービスは署名を確認した最小OSの上でビルドする

## 自動メンテナンス

| 仕組み | 頻度 | 内容 |
| --- | --- | --- |
| `images.yml`（定期実行） | 毎週月曜 03:00 JST | キャッシュを使わず再ビルドし、Debian と公式イメージのセキュリティ修正を取り込んで公開・署名する |
| `scan.yml` | 毎日 06:00 JST | 公開中のイメージをスキャンし、修正版のある HIGH/CRITICAL があれば再ビルドを起動して Issue を作る |
| `renovate.json` | 毎週月曜 | Go・公式イメージ・Actions の新版を検知して更新 PR を作る（DB のメジャー版は個別 PR） |

人が行うのは、更新 PR の確認とマージ、DB のメジャー版移行（データ移行を伴う）くらいになる。
Renovate を使うには、リポジトリに [Renovate GitHub App](https://github.com/apps/renovate) をインストールする。

## 未対応・次の作業

- サービス別 seccomp プロファイル（学習で生成）と AppArmor
- MySQL / MariaDB など他の DB
- Kubernetes マニフェストと Argo CD
