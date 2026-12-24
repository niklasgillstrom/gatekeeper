package eu.gillstrom.gatekeeper.model;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A settlement request and a {@code SIGNED} lifecycle event carry a SHA-512
 * digest: 128 hexadecimal characters (1.9.0). Until 1.8.0 the gatekeeper
 * verified any hexadecimal string, while railgate required this form of what
 * it sent.
 */
class DigestHexFormTest {

    private static final String DIGEST = "a3".repeat(64);
    private static final String MESSAGE = "digestHex must be 128 hexadecimal characters (SHA-512)";

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    private List<String> settlement(String digestHex) {
        return validator.validate(SignatureVerificationRequest.builder().certSerial("4c3a9f0e12d7")
                        .issuerDn("CN=Issuer").digestHex(digestHex).signatureBase64("c2ln").build())
                .stream().map(ConstraintViolation::getMessage).sorted().toList();
    }

    private List<String> signedEvent(String digestHex) {
        return validator.validate(KeyLifecycleRequest.builder().eventType("SIGNED").certSerial("4c3a9f0e12d7")
                        .issuerDn("CN=Issuer").digestHex(digestHex).signatureBase64("c2ln").build())
                .stream().map(ConstraintViolation::getMessage).sorted().toList();
    }

    @Test
    void aSha512DigestInEitherCaseIsAccepted() {
        assertThat(DIGEST).hasSize(128);
        assertThat(settlement(DIGEST)).isEmpty();
        assertThat(settlement(DIGEST.toUpperCase())).isEmpty();
        assertThat(signedEvent(DIGEST)).isEmpty();
        assertThat(SignatureVerificationRequest.DIGEST_HEX_PATTERN).isEqualTo("^[0-9a-fA-F]{128}$");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        // a SHA-256 digest
        "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
        "a3", "0x", "not hexadecimal"})
    void anotherDigestIsRefused(String other) {
        assertThat(settlement(other)).containsExactly(MESSAGE);
        assertThat(signedEvent(other)).containsExactly(MESSAGE);
    }

    @Test
    void oneCharacterMoreOrLessOrOneThatIsNotHexadecimalIsRefused() {
        assertThat(settlement(DIGEST.substring(1))).containsExactly(MESSAGE);
        assertThat(settlement(DIGEST + "a")).containsExactly(MESSAGE);
        assertThat(settlement(DIGEST.substring(1) + "g")).containsExactly(MESSAGE);
        assertThat(settlement(DIGEST + "\n")).containsExactly(MESSAGE);
        assertThat(signedEvent(DIGEST.substring(1) + "g")).containsExactly(MESSAGE);
    }

    @Test
    void aStatusChangingEventNeedsNoDigest() {
        assertThat(validator.validate(KeyLifecycleRequest.builder().eventType("REVOKED").certSerial("4c3a9f0e12d7")
                .issuerDn("CN=Issuer").reason("reported").build())).isEmpty();
    }
}
