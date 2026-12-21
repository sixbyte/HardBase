# SecureOS

[English](README.md)

Docker / Kubernetes 向けに、**最小構成で硬化済みのコンテナイメージ**を作るためのテンプレートリポジトリです。検知ログとコンテナの起動停止ログを syslog や SIEM へ送る**セキュリティ監視**も組み込まれています。

- **最小OSイメージ**：`base-static`（約1MB）と `base-glibc`（約23MB）。シェル、パッケージマネージャ、coreutils を含まず、既定で非 root です。
- **ビルド時の硬化チェック**：すべてのサービスイメージは `harden-check.sh` を通ります。シェル、パッケージマネージャ、setuid ファイル、誰でも書き込める場所、許可していない実行ファイルが含まれているとビルドが失敗します。
- **実行時の硬化**：読み取り専用ルート、capabilities の全削除、`no-new-privileges`、リソース上限。
- **sentinel**：監視エージェントです。コンテナの起動停止、コンテナへの `exec`、硬化違反、（任意で）Falco によるカーネルレベルの検知を、stdout・syslog（RFC 5424）・SIEM の Webhook へ出力します。
- **すぐ使えるサービス**：nginx、PostgreSQL、Redis、サンプル Web アプリ。`compose.yaml` のブロックのコメントを外すだけで有効になります。

## クイックスタート

```sh
docker compose up -d
```

最小OSイメージをビルドし、sentinel を起動します。アプリはまだ動きません。リポジトリのトップは OS レイヤーだけです。

フルスタック（nginx → Web アプリ → PostgreSQL / Redis）を試す場合：

```sh
cd examples/full-stack
docker compose up -d
curl http://127.0.0.1:8080/        # nginx が配信する静的ページ
curl http://127.0.0.1:8080/app/    # サンプル Web アプリへのプロキシ
```

## リポジトリ構成

| パス | 内容 |
| --- | --- |
| `compose.yaml` | OS レイヤー（最小イメージ + sentinel）。nginx・PostgreSQL・Redis・サンプル Web アプリのブロックをコメントアウトして収録 |
| `os/base-static/`, `os/base-glibc/` | 最小OSイメージ |
| `os/sentinel/` | 監視エージェント（Go） |
| `os/tools/` | ビルド補助。`collect.sh` は実行ファイルと依存する共有ライブラリを集め、`harden-check.sh` はビルド時の硬化チェックを行う |
| `services/` | 硬化済みのサービス定義：`nginx`、`postgres`、`redis`、`sample-web` |
| `templates/` | 独自サービス用の Dockerfile ひな形 |
| `examples/full-stack/` | 全サービスを有効にした構成と、ログ出力テスト |
| `policies/` | SecureOS 用の Falco ルール。seccomp とワークロードプロファイル（予定） |
| `.github/workflows/` | CI、週次の再ビルド、毎日の脆弱性スキャン |

## nginx・PostgreSQL・Redis を追加する

`compose.yaml` を開き、使いたいサービスのブロックのコメントを外します。各ブロックには、一緒に外す必要がある行が書いてあります。

| サービス | コメントを外すもの | イメージサイズ |
| --- | --- | --- |
| nginx | `nginx`、ネットワーク `frontend` | 約42MB |
| サンプル Web アプリ | `web`、ネットワーク `frontend` と `backend` | 約22MB |
| PostgreSQL 17 | `db`、`db-init`、`secrets-init`、ネットワーク `backend`、`volumes:` セクション | 約130MB（公式イメージは約670MB） |
| Redis 8 | `redis`、`secrets-init`、ネットワーク `backend`、`volumes:` セクション | 約79MB |

そのあと、もう一度 `docker compose up -d` を実行します。PostgreSQL と Redis のパスワードは初回起動時に生成され、サービスごとのボリュームに保存されます。distroless の DB イメージにはシェルがないため、`initdb` は公式イメージで動く一時コンテナ `db-init` で1回だけ実行されます。常駐するのは硬化済みのイメージだけです。

静的ファイルは `services/nginx/static/` に置きます。nginx は `/` でそれを配信し、`/app/` を `web` サービスへプロキシします。

## 独自の硬化イメージを作る

すべてのサービスは同じ4段構成の Dockerfile で作ります。

1. **build**：シェルと apt がある普通のイメージです。インストール、コンパイル、設定を自由に行えます。この段階のものは最終イメージに残りません。
2. **runtime**：`FROM base`（最小OS）に、コピーしたファイルだけを載せます。
3. **check**：runtime のファイルシステムに対して、許可する実行ファイルの一覧を渡して `harden-check.sh` を実行します。違反があればビルドが失敗します。
4. **final**：runtime に検査結果（`/etc/secureos/hardened`）を加え、非 root で起動します。

手順：

1. 出発点を選びます。
   - Go・Rust・C などの自作アプリ：`templates/static-app/`
   - 既存ソフト（apt パッケージや公式イメージ）：`templates/dynamic-app/`、または `services/nginx`・`services/postgres`・`services/redis` のうち近いものをコピー
2. `services/<名前>/` にコピーし、`TODO` を埋めます。既存ソフトの場合は、実行ファイルと設定ファイルを `collect.sh` に列挙します。依存する共有ライブラリは自動で見つけてコピーされます。
3. `compose.yaml` にサービスを追加します（`nginx` のブロックをコピーして名前を変えます）。
   ```yaml
   myservice:
     <<: [*hardening, *tmp]
     image: ${REGISTRY:-secureos}/myservice:${TAG:-dev}
     build:
       context: ./services/myservice
       additional_contexts:
         <<: *contexts
         base: service:base-glibc      # 静的バイナリなら service:base-static
     networks: [backend]
   ```
4. 書き込みが必要な場所は、すべて `tmpfs` かボリュームで宣言します。どうしても capability が必要な場合は、その1つだけを `cap_add` で追加し、sentinel 向けにラベル `secureos.allow-caps: "NAME"` で許可します。
5. `docker compose up -d --build` を実行します。硬化チェックに失敗した場合は、runtime に入れてはいけないファイルがエラーに表示されます。
6. サービスの実行ファイルを `policies/falco/secureos_rules.yaml` の `secureos_allowed_binaries` に、サービスを `.github/workflows/images.yml` の CI マトリクスに追加します。

既存ソフトを移すときの注意：

- `docker-entrypoint.sh` はシェルが前提なので使えません。設定ファイルと起動オプションで同じことをします。
- 初期化にシェルが必要な処理（DB の初期化など）は、`db-init` のように公式イメージで動く一時コンテナに分けます。
- データディレクトリを既存ソフトの UID のまま使う場合は、対応する `/etc/passwd` を用意します（`services/postgres/prepare.sh` を参照）。

## セキュリティ監視とログ出力

sentinel は OS レイヤーと一緒に起動し、次のイベントを出力します。

| イベント | 重要度 | 発生元 |
| --- | --- | --- |
| `container.start` / `stop` / `die` / `restart` / `oom` / `unhealthy` | info〜medium | Docker イベント |
| `detection.container_exec`：コンテナへの `docker exec`（ヘルスチェックは除外） | SecureOS イメージなら high | Docker イベント |
| `detection.hardening_violation`：SecureOS イメージが特権、root、書き込み可能なルート、追加 capabilities、ホストの名前空間、Docker ソケットのいずれかで起動した | high | Docker イベント |
| `detection.runtime`：許可外のプロセス、ファイルレス実行、想定外の書き込み、認証情報の読み取り、特権 syscall、データストアからの外部通信 | medium〜critical | Falco（任意） |
| `agent.start` / `stop` / `heartbeat` / `docker_disconnected` | info〜medium | sentinel |

sentinel は Docker に直接触れず、`docker-socket-proxy` 経由で読み取ります。このプロキシは events と containers への `GET` だけを通します。

出力先は環境変数で設定します（`compose.yaml` と同じ場所の `.env` ファイルなど）。

| 変数 | 例 | 補足 |
| --- | --- | --- |
| `SYSLOG_ADDR` | `udp://10.0.0.5:514`、`tcp://siem:514`、`tls://siem:6514` | RFC 5424。TCP と TLS は RFC 6587 の octet counting |
| `SYSLOG_FACILITY` | `local0` | |
| `WEBHOOK_URL` | `https://siem.example.com/ingest` | 各イベントを JSON で POST |
| `WEBHOOK_AUTH` | `Bearer xxx`、`Splunk xxx` | `Authorization` ヘッダーとして送信 |
| `WEBHOOK_FORMAT` | `raw`、`splunk-hec` | |
| `MIN_SEVERITY` | `info`、`low`、`medium`、`high`、`critical` | これより低いイベントは出力しない |
| `HEARTBEAT_INTERVAL` | `1h` | sentinel が止まったことを SIEM 側で検知できるようにする |

イベントは常に stdout にも JSON Lines で出力されます（`docker compose logs sentinel`）。JSON の形式は OCSF を参考にしています。

Falco によるカーネルレベルの検知（eBPF のため特権コンテナが必要）：

```sh
docker compose --profile falco up -d
```

### ログ出力のテスト

```sh
make test-logging
```

テスト用の受信機つきでフルスタックのサンプルを起動し、コンテナの再起動、`exec` の試行、硬化方針に反するコンテナの起動、テスト用の検知イベントの送信を行います。そのうえで、すべてのイベントが syslog（TCP）と Webhook の両方に届いたかを確認します。実際の出力先へテストイベントを1件だけ送る場合：

```sh
docker compose run --rm --no-deps sentinel test-event
```

## deb.debian.org に接続できない環境でのビルド

最小OSイメージは、ビルドのたびに `apt-get upgrade` でセキュリティ修正を取り込みます。apt に接続できない環境では、これを止めて、必要なパッケージが入ったビルダーイメージを指定します。

```sh
APT_UPGRADE=0 BUILDER_IMAGE=golang:1.27-trixie docker compose up -d
```

## CI と自動メンテナンス

| ワークフロー | タイミング | 内容 |
| --- | --- | --- |
| `images.yml`（PR） | プルリクエスト | lint、ビルド（硬化チェック込み）、脆弱性スキャン、起動確認、ログ出力テスト |
| `images.yml`（main・週次） | main への push、毎週月曜 03:00 JST | キャッシュなしのマルチアーキ（amd64・arm64）ビルド、GHCR への push、Cosign のキーレス署名、SBOM と来歴 |
| `scan.yml` | 毎日 06:00 JST | 公開中のイメージをスキャンし、修正版のある HIGH/CRITICAL が見つかれば再ビルドと Issue 作成 |
| `renovate.json` | 毎週月曜 | Go・ベースイメージ・Actions の更新 PR（Actions は SHA で固定、DB のメジャー版は個別 PR） |

更新 PR を受け取るには、リポジトリに [Renovate GitHub App](https://github.com/apps/renovate) をインストールしてください。

## Make ターゲット

| ターゲット | 内容 |
| --- | --- |
| `make up` / `make down` | OS レイヤーの起動・停止 |
| `make example-up` / `make example-down` / `make example-clean` | フルスタックのサンプルの起動・停止・削除 |
| `make lint` | 全 Dockerfile に hadolint |
| `make scan` | 全イメージに Trivy |
| `make smoke` | サンプルを起動して応答を確認 |
| `make test-logging` | ログ出力テスト |

## ロードマップ

- 学習によるサービス別 seccomp プロファイルとワークロード許可リスト
- Kubernetes マニフェスト（Kustomize）と Argo CD
- イミュータブルなノードOS
