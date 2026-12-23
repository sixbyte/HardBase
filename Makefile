# Helper targets for CI and day-to-day checks. Users normally only need `docker compose up -d`.
REGISTRY ?= hardbase
TAG      ?= dev
EXAMPLE  ?= examples/full-stack
OS_IMAGES      := base-static base-glibc sentinel
EXAMPLE_IMAGES := sample-web nginx postgres redis
export REGISTRY TAG

.PHONY: build up down lint scan example-up example-down example-clean smoke test-logging status example-status policy policy-check

build:            ## Build the minimal OS images and sentinel (incl. hardening check)
	docker compose build
up:               ## Build and start the OS layer (sentinel monitoring)
	docker compose up -d --build
down:
	docker compose down

example-up:       ## Build and start the full-stack example (nginx, web, PostgreSQL, Redis)
	cd $(EXAMPLE) && docker compose up -d --build
example-down:
	cd $(EXAMPLE) && docker compose down
example-clean:    ## Stop the example and delete its data and password volumes
	cd $(EXAMPLE) && docker compose --profile test down -v

lint:             ## Static checks for every Dockerfile
	set -e; for f in os/*/Dockerfile services/*/Dockerfile templates/*/Dockerfile; do \
	  echo "hadolint $$f"; docker run --rm -i -v $(CURDIR)/.hadolint.yaml:/.config/hadolint.yaml:ro hadolint/hadolint hadolint - < $$f; done

scan:             ## Fail on fixable HIGH/CRITICAL vulnerabilities
	set -e; for i in $(OS_IMAGES) $(EXAMPLE_IMAGES); do \
	  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image \
	    --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(REGISTRY)/$$i:$(TAG); \
	done

smoke:            ## Start the example and check that it answers
	cd $(EXAMPLE) && docker compose up -d --build --wait
	curl -fsS http://127.0.0.1:8080/ && curl -fsS http://127.0.0.1:8080/app/ && curl -fsS http://127.0.0.1:8080/nginx-health

test-logging:     ## Check that start/stop and detection logs reach syslog and the webhook
	$(EXAMPLE)/test-logging.sh

status:           ## Show the security status of every running container (top-level stack)
	docker compose exec sentinel /app/sentinel status $(ARGS)
example-status:   ## Same as status, for the full-stack example
	cd $(EXAMPLE) && docker compose exec sentinel /app/sentinel status $(ARGS)

policy:           ## Recompile policy.yaml files after editing them, and reload Falco if it runs
	docker compose run --rm --no-deps policy
	-docker compose restart falco 2>/dev/null
policy-check:     ## Validate every policy.yaml and sample policy (needs the sentinel image: make build)
	docker run --rm --network none -v "$(CURDIR)":/src:ro $(REGISTRY)/sentinel:$(TAG) \
	  policy check -host /src/policies/host.yaml /src/services /src/os/sentinel $(addprefix /src/,$(wildcard policies/examples/*.yaml))
