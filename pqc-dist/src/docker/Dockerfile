# Keycloak 26.8.2 running on Eclipse Temurin 25 (>= 25.0.5).
# JDK 25.0.5 provides ML-DSA / ML-KEM (JEP 496/497) and the hybrid TLS 1.3 key exchange (JEP 527 backport).
# The official image ships JDK 21, which has none of them.
ARG KEYCLOAK_VERSION=26.8.2
FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION} AS keycloak

FROM eclipse-temurin:25-jre AS builder
COPY --from=keycloak /opt/keycloak /opt/keycloak
# Patched core jars (keycloak-patches/) replace the stock ones when present.
COPY lib-overlay/ /opt/keycloak/lib/lib/main/
COPY providers/ /opt/keycloak/providers/
ENV KC_DB=postgres \
    KC_HEALTH_ENABLED=true \
    KC_FEATURES=dpop,token-exchange
RUN /opt/keycloak/bin/kc.sh build

FROM eclipse-temurin:25-jre
# UID 1000 already exists in the Ubuntu base (user "ubuntu"); Keycloak runs as that non-root UID.
COPY --from=builder --chown=1000:1000 /opt/keycloak /opt/keycloak
USER 1000
EXPOSE 8080 8443 9000
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
