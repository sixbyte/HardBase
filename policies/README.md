# policies/

検知・制限ポリシーを置く場所（設計書「検知層」参照）。

- `profiles/` … ワークロードごとの許可パターン `WorkloadProfile`（学習で生成し、PRでレビュー）
- `seccomp/` … サービス別 seccomp プロファイル（学習結果から生成）。compose の `security_opt` で指定する

現時点では Docker 既定の seccomp プロファイルを使用している。
