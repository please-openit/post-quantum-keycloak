# Build, run and test the Keycloak PQC distribution.
COMPOSE := docker compose -f deploy/compose/docker-compose.yml

.PHONY: build patches image certs up down e2e test unit logs bench k8s-up k8s-e2e k8s-down

## Unit tests and provider jars
build:
	mvn -B -q package

unit:
	mvn -B verify

## Patched Keycloak core jars (keycloak-patches/)
patches:
	@if [ -x keycloak-patches/build.sh ]; then keycloak-patches/build.sh; fi

## Docker image please-open-it/keycloak-pqc:26.8.2
image: build
	pqc-dist/build-image.sh

## Test PKI for HTTPS / Envoy (deploy/compose/tls/out, ignored by git)
certs:
	deploy/compose/tls/gen-certs.sh

up: certs
	$(COMPOSE) up -d --wait

down:
	$(COMPOSE) down -v

logs:
	$(COMPOSE) logs -f keycloak

e2e:
	cd e2e && npm ci --silent && npm test

## Envoy Gateway on kind (deploy/k8s): needs kind, kubectl, helm and `make image`; HTTPS on localhost:10443
k8s-up: certs
	deploy/k8s/kind-up.sh

k8s-e2e:
	cd e2e && npm ci --silent && KEYCLOAK_URL=https://localhost:10443 NODE_EXTRA_CA_CERTS=$(CURDIR)/deploy/compose/tls/out/ca.pem npm run test:k8s

k8s-down:
	kind delete cluster --name keycloak-pqc

## Full pipeline: unit tests, image, fresh stack, end-to-end tests
test: unit image
	$(MAKE) down up e2e

## Latency and size benchmarks on the image JDK 25 (docs/benchmarks/resultats.md); BENCH_BUDGET_MS per operation
IMAGE ?= please-open-it/keycloak-pqc:26.8.2
BENCH_BUDGET_MS ?= 1500
bench:
	mvn -B -q -pl pqc-bench -am package dependency:build-classpath -DskipTests \
	  -Dmdep.outputFile=target/classpath.txt -Dmdep.includeScope=test
	mkdir -p docs/benchmarks
	docker run --rm -v $(HOME)/.m2:$(HOME)/.m2:ro -v $(CURDIR):$(CURDIR) -w $(CURDIR) --entrypoint java $(IMAGE) \
	  -Dbench.budgetMs=$(BENCH_BUDGET_MS) -cp pqc-bench/target/classes:$$(cat pqc-bench/target/classpath.txt) \
	  it.pleaseopen.keycloak.pqc.bench.Bench docs/benchmarks/resultats.md
