package eu.gillstrom.e2e;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

record Fixture(
        String vendor,
        String hsmVendor,
        String csrPem,
        String attestationData,
        String attestationSignature,
        List<String> attestationCertChain,
        String expectedFingerprint,
        String expectedVendorName) {

    static final String ORGANISATION_NUMBER = "5569743098";

    static final String SWISH_NUMBER = "1231015932";
    /**
     * The Swish numbers of the gatekeeper-direct path and of the revocation
     * drill. gatekeeper 1.9.0 registers one certificate for a key and a
     * Swish number, so each path that has a certificate issued for the same
     * attested key does so for a Swish number of its own; {@link #SWISH_NUMBER}
     * is the one a supplied BankID mandate is bound to (hsm path).
     */
    static final String DIRECT_SWISH_NUMBER = "1231015933";
    static final String REVOKED_SWISH_NUMBER = "1231015934";

    static Fixture load(String vendor) throws IOException {
        Path dir = E2eConfig.fixtureDir(vendor);
        JsonNode request = Http.JSON.readTree(dir.resolve("request.json").toFile());
        JsonNode expected = Http.JSON.readTree(dir.resolve("expected.json").toFile());
        List<String> chain = new ArrayList<>();
        request.path("attestationCertChain").forEach(node -> chain.add(node.asText()));
        return new Fixture(
                vendor,
                request.path("hsmVendor").asText(),
                request.path("csr").asText(),
                textOrNull(request, "attestationData"),
                textOrNull(request, "attestationSignature"),
                List.copyOf(chain),
                expected.path("csrPublicKeyFingerprint").asText(),
                expected.path("hsmVendor").asText());
    }

    String bankIdBinding() {
        // A mandate for one certificate; hsm reads it and no longer binds a CSR.
        return "hsm-mandate:v1;org=" + ORGANISATION_NUMBER
                + ";swish=" + SWISH_NUMBER
                + ";count=1";
    }

    /**
     * The text the BankID order has to show the signatory: hsm 1.9.0 accepts
     * only its mandate text (swish.bankid.visible-text-template, here the
     * built-in one) filled in with the request's values.
     */
    String bankIdVisibleText() {
        return "Fullmakt f\u00f6r Swish-certifikat\nOrganisationsnummer " + ORGANISATION_NUMBER + ", Swish-nummer "
                + SWISH_NUMBER + "\nH\u00f6gst 1 certifikat";
    }

    ObjectNode gatekeeperVerifyRequest(String swishNumber) {
        ObjectNode node = Http.JSON.createObjectNode();
        node.put("publicKey", csrPem);
        node.put("hsmVendor", hsmVendor);
        putAttestation(node);
        node.put("customerOrganisationNumber", ORGANISATION_NUMBER);
        node.put("customerSwishNumber", swishNumber);
        node.put("supplierIdentifier", ORGANISATION_NUMBER);
        node.put("supplierName", "e2e harness (gatekeeper-direct)");
        node.put("keyPurpose", "Swish SIGNING");
        return node;
    }

    ObjectNode hsmCertificateRequest(String bankIdSignature, String bankIdOcsp) {
        ObjectNode node = Http.JSON.createObjectNode();
        node.put("csr", csrPem);
        node.put("bankIdSignatureResponse", bankIdSignature);
        node.put("bankIdOcspResponse", bankIdOcsp);
        node.put("organisationNumber", ORGANISATION_NUMBER);
        node.put("swishNumber", SWISH_NUMBER);
        node.put("certificateType", "SIGNING");
        node.put("hsmVendor", hsmVendor);
        putAttestation(node);
        return node;
    }

    private void putAttestation(ObjectNode node) {
        if (attestationData != null) {
            node.put("attestationData", attestationData);
        }
        if (attestationSignature != null) {
            node.put("attestationSignature", attestationSignature);
        }
        ArrayNode chain = node.putArray("attestationCertChain");
        attestationCertChain.forEach(chain::add);
    }

    private static String textOrNull(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asText();
    }
}
