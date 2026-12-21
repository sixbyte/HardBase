# templates/ — 新しいサービスを追加する手順

すべてのサービスは同じ4段構成の Dockerfile で作る。

1. **build**: 普通のイメージで、インストールやビルドを自由に行う（最終イメージには残らない）
2. **runtime**: 最小OS（`base-static` か `base-glibc`）に、成果物と必要な `.so` だけをコピーする
3. **check**: `harden-check.sh` で検査する。シェル・パッケージマネージャ・setuid・誰でも書ける場所・許可外の実行ファイルがあればビルド失敗
4. **最終**: 検査結果を `/etc/secureos/hardened` に入れ、非 root で起動する

## どのひな形を使うか

| 作りたいもの | 使うもの |
| --- | --- |
| Go / Rust / C などの自作アプリ | `templates/static-app/` |
| apt や公式イメージにある既存ソフト | `templates/dynamic-app/` |
| Web サーバー / リバースプロキシ | `images/nginx/`（実例） |
| RDB | `images/postgres/`（実例。初期化は `db-init`） |
| キャッシュ / KVS | `images/redis/`（実例。パスワードは `secrets-init` が生成） |
| Web アプリ | `images/web-go/`（実例） |

## 追加の手順

1. ひな形か実例を `images/<名前>/` にコピーし、`TODO` を埋める
2. `compose.yaml` にサービスを追加する（下の雛形）。実行時の硬化は `x-hardening` で自動的に付く
3. 書き込みが必要な場所は `tmpfs` かボリュームで明示する。必要な capabilities があれば `cap_add` で個別に足す
4. `docker compose up -d --build` で起動する。硬化チェックに落ちたら、エラーに出たファイルを runtime に入れないよう直す
5. CI のマトリクス（`.github/workflows/images.yml` の `publish-services`）に追加する

```yaml
  myservice:
    <<: [*hardening, *tmp]
    image: ${REGISTRY:-secureos}/myservice:${TAG:-dev}
    build:
      context: ./images/myservice
      additional_contexts:
        <<: *contexts
        base: service:base-glibc     # 静的バイナリなら service:base-static
    expose: ["8080"]
    mem_limit: 256m
    cpus: 1.0
    networks: [backend]
```

## 既存ソフトを移すときの注意

- 起動スクリプト（`docker-entrypoint.sh`）はシェルが前提なので使えない。設定ファイルと起動オプションで同じことをする
- 初期化にシェルが必要な処理（DB の初期化など）は、公式イメージで動く一時サービス（`db-init` のような形）に分ける
- 実行ユーザーの UID が既存ソフトと違うとデータの権限が合わない。必要なら `/etc/passwd` を runtime に用意する（`images/postgres/prepare.sh` が参考）
