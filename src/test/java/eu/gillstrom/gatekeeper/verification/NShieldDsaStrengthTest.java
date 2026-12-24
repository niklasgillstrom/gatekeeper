package eu.gillstrom.gatekeeper.verification;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The DSA keys of an nShield bundle, the module signing key and the security
 * officer's key, are at least 2048/224 bits (1.9.0).
 *
 * <p>Until 1.8.0 only the two legacy cipher suites were refused, by name. A
 * bundle that named another suite and carried a 1024/160 key was verified:
 * the JDK accepts SHA256withDSA under such a key.</p>
 */
class NShieldDsaStrengthTest {

    private static NShieldVerifier.KeyData dsaKeyOf(int pBits, int qBits) {
        return new NShieldVerifier.KeyData(NShieldVerifier.KEY_DSA_PUBLIC, 0, List.of(
                BigInteger.ONE.shiftLeft(pBits - 1), BigInteger.ONE.shiftLeft(qBits - 1), BigInteger.TWO,
                BigInteger.TWO));
    }

    @Test
    void aSignatureUnderA1024BitKeyIsRefusedThoughItVerifies() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(1024);
        KeyPair legacy = generator.generateKeyPair();
        NShieldVerifier.KeyData key = NShieldVerifier.keyData(new NShieldVerifier.In(NShieldVerifierTest.Nc.key(legacy.getPublic())), true);
        byte[] message = "module state".getBytes(StandardCharsets.US_ASCII);
        byte[] signature = NShieldVerifierTest.Nc.sign(legacy.getPrivate(), message);

        assertThatThrownBy(() -> NShieldVerifier.verify(key, signature, message))
                .isInstanceOf(NShieldVerifier.Refusal.class)
                .hasMessage("DSA key of 1024/160 bits is below 2048/224");
    }

    @ParameterizedTest
    @CsvSource({"2048, 224", "2048, 256", "3072, 256", "2049, 225"})
    void aKeyOfAtLeast2048And224BitsIsAccepted(int pBits, int qBits) {
        assertThatCode(() -> NShieldVerifier.requireDsaStrength(dsaKeyOf(pBits, qBits))).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @CsvSource({"2047, 224", "2048, 223", "1024, 160", "2047, 256", "3072, 160"})
    void aKeyBelowEitherBoundIsRefused(int pBits, int qBits) {
        assertThatThrownBy(() -> NShieldVerifier.requireDsaStrength(dsaKeyOf(pBits, qBits)))
                .isInstanceOf(NShieldVerifier.Refusal.class)
                .hasMessage("DSA key of " + pBits + "/" + qBits + " bits is below 2048/224");
    }

    @Test
    void theBoundsAreTheOnesStated() {
        assertThat(NShieldVerifier.MIN_DSA_P_BITS).isEqualTo(2048);
        assertThat(NShieldVerifier.MIN_DSA_Q_BITS).isEqualTo(224);
    }
}
