# SecureOS の操作は基本的に `docker compose up -d` だけでよい。
# このMakefileは CI と、lint / scan などの補助コマンド用。
REGISTRY ?= secureos
TAG      ?= dev
IMAGES   := base-static base-glibc web-go nginx postgres redis
export REGISTRY TAG

.PHONY: build up down clean lint scan smoke

build:            ## 最小OSと全サービスをビルド（硬化チェック込み）
	docker compose build
up:               ## ビルドして起動
	docker compose up -d --build
down:
	docker compose down
clean:            ## 停止してデータ・パスワードのボリュームも削除
	docker compose down -v

lint:             ## Dockerfile の静的検査
	set -e; for f in images/*/Dockerfile templates/*/Dockerfile; do \
	  echo "hadolint $$f"; docker run --rm -i -v $(CURDIR)/.hadolint.yaml:/.config/hadolint.yaml:ro hadolint/hadolint hadolint - < $$f; done

scan:             ## HIGH/CRITICAL の脆弱性があれば失敗
	set -e; for i in $(IMAGES); do \
	  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image \
	    --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(REGISTRY)/$$i:$(TAG); \
	done

smoke:            ## 起動して応答を確認
	docker compose up -d --build --wait
	curl -fsS http://127.0.0.1:8080/ && curl -fsS http://127.0.0.1:8080/nginx-health
