# Helper targets for CI and day-to-day checks. Users normally only need `docker compose up -d`.
REGISTRY ?= hardbase
TAG      ?= dev
EXAMPLE  ?= examples/full-stack
OS_IMAGES      := base-static base-glibc sentinel
EXAMPLE_IMAGES := sample-web nginx postgres redis
export REGISTRY TAG

.PHONY: build up down lint scan example-build example-up example-down example-clean smoke test-logging test-enforce test-enforce-host test-demo test-unit test-k8s k8s-policy k8s-check bpf bpf-check enforcer-install enforcer-uninstall status example-status policy policy-check

build:            ## Build the minimal OS images and sentinel (incl. hardening check)
	docker compose build
up:               ## Build and start the OS layer (sentinel monitoring)
	docker compose up -d --build
down:
	docker compose down

example-build:    ## Build the service images (nginx, sample web app, PostgreSQL, Redis)
	cd $(EXAMPLE) && docker compose build
example-up:       ## Build and start the full-stack example (nginx, web, PostgreSQL, Redis)
	cd $(EXAMPLE) && docker compose up -d --build
example-down:
	cd $(EXAMPLE) && docker compose down
example-clean:    ## Stop the example and delete its data and password volumes
	cd $(EXAMPLE) && docker compose --profile test down -v

lint:             ## Static checks for every Dockerfile
	set -e; for f in os/*/Dockerfile services/*/Dockerfile templates/*/Dockerfile; do \
	  echo "hadolint $$f"; docker run --rm -i -v $(CURDIR)/.hadolint.yaml:/.config/hadolint.yaml:ro hadolint/hadolint hadolint - < $$f; done

scan:             ## Fail on fixable HIGH/CRITICAL vulnerabilities, or if an image was not really scanned
	rc=0; for i in $(OS_IMAGES) $(EXAMPLE_IMAGES); do \
	  os/tools/scan-image.sh $(REGISTRY)/$$i:$(TAG) $(SCAN_DOCKER_ARGS) || rc=1; done; exit $$rc

smoke:            ## Start the example and check that it answers
	cd $(EXAMPLE) && docker compose up -d --build --wait
	curl -fsS http://127.0.0.1:8080/ && curl -fsS http://127.0.0.1:8080/app/ && curl -fsS http://127.0.0.1:8080/nginx-health

test-logging:     ## Check that start/stop and detection logs reach syslog and the webhook
	$(EXAMPLE)/test-logging.sh

test-enforce:     ## Check that the enforcer blocks, allows and notifies as policy.yaml says (needs eBPF)
	ENFORCE=container tests/enforce/run.sh
	tests/enforce/example.sh
test-enforce-host: ## The same with the enforcer as a host service (needs systemd and sudo; installs, then removes it)
	NO_BUILD=1 ENFORCE=host tests/enforce/run.sh

test-demo:        ## Run the attack demo of the README and check that everything is blocked and reported (needs eBPF)
	tests/demo/run.sh

test-k8s:         ## Deploy k8s/ to a new kind cluster and test it (needs kind, kubectl and `make build example-build`)
	tests/k8s/run.sh

test-unit:        ## Unit tests of sentinel
	docker run --rm -v "$(CURDIR)/os/sentinel/src":/src:ro -w /src golang:1.27-trixie go test ./...

# The compiled checks are committed, so building the images needs no BPF compiler.
BPF_BUILDER := ubuntu:24.04
bpf:              ## Rebuild the kernel checks after editing os/sentinel/bpf/enforce.bpf.c
	docker run --rm -v "$(CURDIR)/os/sentinel":/s $(BPF_BUILDER) sh /s/bpf/build.sh /s/src/enforce.o
bpf-check:        ## Fail if the committed kernel checks do not match their source
	docker run --rm -v "$(CURDIR)/os/sentinel":/s:ro $(BPF_BUILDER) sh -c 'sh /s/bpf/build.sh /tmp/new.o && cmp /tmp/new.o /s/src/enforce.o && echo "enforce.o matches its source"'

enforcer-install: ## ENFORCE=host: install or update the enforcer as a systemd service (run with sudo)
	os/sentinel/enforcer/install.sh
enforcer-uninstall: ## Remove the systemd service again (run with sudo)
	os/sentinel/enforcer/install.sh uninstall

status:           ## Show the security status of every running container (top-level stack)
	docker compose exec sentinel /app/sentinel status $(ARGS)
example-status:   ## Same as status, for the full-stack example
	cd $(EXAMPLE) && docker compose exec sentinel /app/sentinel status $(ARGS)

policy:           ## Recompile policy.yaml files after editing them, and reload Falco if it runs
	docker compose run --rm --no-deps policy
	-docker compose restart falco 2>/dev/null
policy-check:     ## Validate every policy.yaml and sample policy (needs the sentinel image: make build)
	docker run --rm --network none -v "$(CURDIR)":/src:ro $(REGISTRY)/sentinel:$(TAG) \
	  policy check /src/services /src/os/sentinel $(addprefix /src/,$(wildcard policies/examples/*.yaml))

K8S_SENTINEL = docker run --rm --network none -v "$(CURDIR)":/src:ro $(REGISTRY)/sentinel:$(TAG) policy
K8S_POLICY   = $(K8S_SENTINEL) k8s -root /src -manifests /src/k8s/base /src/services
K8S_BUNDLE   = $(K8S_SENTINEL) bundle -root /src /src/services /src/os/sentinel
k8s-policy:       ## Regenerate the NetworkPolicies and the policies for monitoring in k8s/ after editing a policy.yaml or a workload
	np=$$($(K8S_POLICY)) && bundle=$$($(K8S_BUNDLE)) && \
	  printf '%s\n' "$$np" > k8s/base/network-policies.yaml && printf '%s\n' "$$bundle" > k8s/monitoring/policies.json
k8s-check:        ## Fail if the generated files in k8s/ do not match, or a workload leaves its policy.yaml
	$(K8S_POLICY) | diff -u k8s/base/network-policies.yaml -
	$(K8S_BUNDLE) | diff -u k8s/monitoring/policies.json - && echo "k8s/ matches services/*/policy.yaml"
