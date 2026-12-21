# SecureOS ローカルビルド用。CI も同じターゲットを使う。
REGISTRY ?= secureos
TAG      ?= dev
# Debian trixie 系のビルダー。apt に出られない環境では必要パッケージ入りのイメージを指定する
BUILDER_IMAGE ?= debian:trixie-slim
DOCKER_BUILD  ?= docker build
IMAGES := base-static base-glibc web-go postgres

.PHONY: all build base apps base-static base-glibc web-go postgres lint scan up down clean secrets

all: build
build: base apps
base: base-static base-glibc
apps: web-go postgres

base-static:
	$(DOCKER_BUILD) --build-arg BUILDER_IMAGE=$(BUILDER_IMAGE) -t $(REGISTRY)/base-static:$(TAG) -f images/base-static/Dockerfile images
base-glibc:
	$(DOCKER_BUILD) --build-arg BUILDER_IMAGE=$(BUILDER_IMAGE) -t $(REGISTRY)/base-glibc:$(TAG) -f images/base-glibc/Dockerfile images
web-go: base-static
	$(DOCKER_BUILD) --build-arg BASE_IMAGE=$(REGISTRY)/base-static:$(TAG) -t $(REGISTRY)/web-go:$(TAG) images/web-go
postgres: base-glibc
	$(DOCKER_BUILD) --build-arg BASE_IMAGE=$(REGISTRY)/base-glibc:$(TAG) -t $(REGISTRY)/postgres:$(TAG) images/postgres

lint:
	docker run --rm -i hadolint/hadolint hadolint --ignore DL3008 - < images/base-static/Dockerfile
	docker run --rm -i hadolint/hadolint hadolint --ignore DL3008 - < images/base-glibc/Dockerfile
	docker run --rm -i hadolint/hadolint hadolint --ignore DL3008 - < images/web-go/Dockerfile
	docker run --rm -i hadolint/hadolint hadolint --ignore DL3008 - < images/postgres/Dockerfile

scan:
	set -e; for i in $(IMAGES); do \
	  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image \
	    --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(REGISTRY)/$$i:$(TAG); \
	done

secrets: compose/secrets/pg_password.txt
compose/secrets/pg_password.txt:
	mkdir -p compose/secrets
	head -c 24 /dev/urandom | base64 | tr -d '/+=' > $@
	chmod 644 $@

up: secrets
	cd compose && REGISTRY=$(REGISTRY) TAG=$(TAG) docker compose up -d
down:
	cd compose && docker compose down
# ボリューム（DBデータ）も消す
clean:
	cd compose && docker compose down -v
