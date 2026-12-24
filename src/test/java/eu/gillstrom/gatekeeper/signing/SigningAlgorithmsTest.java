package eu.gillstrom.gatekeeper.signing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.PublicKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The gatekeeper signs with one of seven algorithms, the ones hsm and
 * railgate accept, and refuses to start with any other (1.9.0). Until 1.8.0
 * the configured name was anything the JCA knew.
 */
class SigningAlgorithmsTest {

    private static PublicKey key(String algorithm) throws Exception {
        return KeyPairGenerator.getInstance(algorithm).generateKeyPair().getPublic();
    }

    @Test
    void theListIsTheOneTheVerifiersAccept() {
        assertThat(SigningAlgorithms.ALLOWED).containsExactly("SHA256withRSA", "SHA384withRSA", "SHA512withRSA",
                "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA", "Ed25519");
    }

    @ParameterizedTest
    @ValueSource(strings = {"SHA1withRSA", "MD5withRSA", "NONEwithRSA", "RSASSA-PSS", "SHA256WITHRSA",
        "sha256withrsa", "1.2.840.113549.1.1.11", "SHA256withDSA", "", " SHA256withRSA"})
    void anyOtherNameIsNotAllowed(String algorithm) {
        assertThat(SigningAlgorithms.isAllowed(algorithm)).isFalse();
    }

    @Test
    void theSevenAreAllowedAndNoNameIsNot() {
        assertThat(SigningAlgorithms.ALLOWED).allMatch(SigningAlgorithms::isAllowed);
        assertThat(SigningAlgorithms.isAllowed(null)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"SHA1withRSA", "NONEwithRSA", "RSASSA-PSS"})
    void theSignerRefusesToStartWithAnAlgorithmOffTheList(String algorithm, @TempDir Path dir) {
        assertThatThrownBy(() -> new ConfiguredReceiptSigner(dir.resolve("no-keystore.p12").toString(), "pw",
                "seal", "pw", algorithm))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("gatekeeper.signing.algorithm " + algorithm + " is not one of [SHA256withRSA, "
                        + "SHA384withRSA, SHA512withRSA, SHA256withECDSA, SHA384withECDSA, SHA512withECDSA, "
                        + "Ed25519]. Refusing to start: hsm and railgate accept receipts and verdicts signed "
                        + "with these algorithms only.");
    }

    @Test
    void anRsaKeyIsCheckedWithTheRsaAlgorithmsTheSignersOwnFirst() throws Exception {
        PublicKey rsa = key("RSA");

        assertThat(SigningAlgorithms.forKey(rsa, "SHA256withRSA"))
                .containsExactly("SHA256withRSA", "SHA384withRSA", "SHA512withRSA");
        assertThat(SigningAlgorithms.forKey(rsa, "SHA512withRSA"))
                .containsExactly("SHA512withRSA", "SHA256withRSA", "SHA384withRSA");
        assertThat(SigningAlgorithms.forKey(rsa, "SHA384withECDSA"))
                .as("the signer's own algorithm does not fit a retired RSA key")
                .containsExactly("SHA256withRSA", "SHA384withRSA", "SHA512withRSA");
        assertThat(SigningAlgorithms.forKey(rsa, "SHA1withRSA"))
                .as("a name off the list is not tried").containsExactly("SHA256withRSA", "SHA384withRSA",
                        "SHA512withRSA");
        assertThat(SigningAlgorithms.forKey(rsa, null)).hasSize(3);
    }

    @Test
    void anEcKeyIsCheckedWithTheEcdsaAlgorithms() throws Exception {
        assertThat(SigningAlgorithms.forKey(key("EC"), "SHA384withECDSA"))
                .containsExactly("SHA384withECDSA", "SHA256withECDSA", "SHA512withECDSA");
        assertThat(SigningAlgorithms.forKey(key("EC"), "SHA256withRSA"))
                .containsExactly("SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA");
    }

    @Test
    void anEd25519KeyIsCheckedWithEd25519WhateverItsProviderCallsIt() throws Exception {
        assertThat(SigningAlgorithms.forKey(key("Ed25519"), "Ed25519")).containsExactly("Ed25519");
        assertThat(SigningAlgorithms.forKey(key("Ed25519"), "SHA256withRSA")).containsExactly("Ed25519");
        PublicKey namedByBouncyCastle = mock(PublicKey.class);
        when(namedByBouncyCastle.getAlgorithm()).thenReturn("Ed25519");
        assertThat(SigningAlgorithms.forKey(namedByBouncyCastle, "SHA256withRSA")).containsExactly("Ed25519");
        PublicKey namedByTheJdk = mock(PublicKey.class);
        when(namedByTheJdk.getAlgorithm()).thenReturn("EdDSA");
        assertThat(SigningAlgorithms.forKey(namedByTheJdk, null)).containsExactly("Ed25519");
    }

    @Test
    void aKeyOfAnotherKindIsCheckedWithNothing() throws Exception {
        assertThat(SigningAlgorithms.forKey(key("DSA"), "SHA256withRSA")).isEmpty();
    }
}
