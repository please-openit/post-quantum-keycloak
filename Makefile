# Build, run and test the Keycloak PQC distribution.
COMPOSE := docker compose -f deploy/compose/docker-compose.yml

.PHONY: build patches image certs up down e2e test unit logs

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

## Full pipeline: unit tests, image, fresh stack, end-to-end tests
test: unit image
	$(MAKE) down up e2e
