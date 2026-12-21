# SecureOS

Docker / Kubernetes 向けの最小・硬化済みコンテナ基盤。設計の全体像は設計書「SecureOS 全体設計」を参照。
このリポジトリは Docker 側（ベースイメージ、サービスイメージ、硬化済み Compose、CI）から先に実装している。

## 構成

| パス | 内容 |
| --- | --- |
| `images/base-static/` | 静的リンクバイナリ用ベース（約1MB）。シェル・libc なし |
| `images/base-glibc/` | 動的リンク用ベース（約23MB）。glibc / libstdc++ / OpenSSL / zlib / C.UTF-8 のみ |
| `images/web-go/` | Web サービス例。static-pie の Go バイナリ + シェル不要のヘルスチェック |
| `images/postgres/` | DB 例。PostgreSQL 17 サーバーのみの distroless イメージ（約130MB、公式は約670MB） |
| `compose/` | 硬化済み Compose（Web + DB） |
| `policies/` | seccomp / WorkloadProfile（今後追加） |
| `k8s/` | Kubernetes 展開（後続フェーズ） |
| `.github/workflows/images.yml` | CI: PR で lint・ビルド・スキャン・起動確認、main でマルチアーキ push・署名 |

## 使い方

```sh
make build          # 全イメージをビルド
make up             # DB パスワードを生成して Web + DB を起動（http://127.0.0.1:8080）
make down           # 停止
make clean          # 停止して DB ボリュームも削除
make lint scan      # hadolint / trivy
```

apt リポジトリに出られない環境では、必要パッケージ入りの Debian trixie 系イメージをビルダーに指定する。

```sh
make build BUILDER_IMAGE=golang:1.25-trixie
```

## 全サービス共通の硬化

- シェル・パッケージマネージャ・coreutils なし（`docker exec ... sh` は失敗する）
- 非 root 実行（Web: 65532、DB: 999）
- `read_only: true`、書き込みは `tmpfs`（`noexec,nosuid,nodev`）と永続ボリュームのみ
- `cap_drop: [ALL]`、`no-new-privileges`
- `pids_limit`、メモリ・CPU 上限、ログローテーション
- DB は `internal: true` のネットワークのみに接続し、ホストへ公開しない

## DB の初期化について

distroless の DB イメージにはシェルが無く `initdb` を実行できないため、初回だけ公式イメージで初期化する
`db-init` サービスを使う。初期化済みなら何もせず終了し、常駐するのは distroless の `db` だけになる。
JIT（LLVM）は依存が大きいため含めず、`jit=off` で起動する。

## 新しいサービスを追加するとき

1. 静的バイナリなら `base-static`、動的リンクなら `base-glibc` を `BASE_IMAGE` にする
2. 実行ファイルと必要な共有ライブラリだけを `COPY` する（`images/postgres/collect.sh` が参考）
3. 書き込みが必要なパスを洗い出し、Compose では `tmpfs` かボリュームとして明示する
4. 必要な capabilities があれば `cap_add` で個別に足す（既定はゼロ）
5. Makefile と CI のマトリクスに追加する

## 未対応・次の作業

- サービス別 seccomp プロファイル（学習で生成）と AppArmor
- Nginx など他の Web / DB サービスのイメージ
- CI の Actions をコミット SHA で固定する
- Kubernetes マニフェストと Argo CD
