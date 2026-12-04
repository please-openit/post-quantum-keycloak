package it.pleaseopen.keycloak.pqc.common;

import java.io.InputStream;
import java.util.HexFormat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

final class Vectors {

    private Vectors() {
    }

    static JsonNode load(String resource) throws Exception {
        try (InputStream in = Vectors.class.getResourceAsStream("/" + resource)) {
            return new ObjectMapper().readTree(in);
        }
    }

    static byte[] hex(JsonNode n, String field) {
        return HexFormat.of().parseHex(n.get(field).asText());
    }
}
