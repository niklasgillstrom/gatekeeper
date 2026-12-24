package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.controller.VerificationController;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.model.VerificationRequest;
import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;
import eu.gillstrom.gatekeeper.testsupport.ServiceFixture;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import eu.gillstrom.gatekeeper.util.Fingerprints;
import eu.gillstrom.gatekeeper.verification.TrustAnchors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.ResponseEntity;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/**
 * A key has one certificate for a Swish number (1.9.0). A verification of a
 * key that already has it is refused with 409 before anything is written, a
 * confirmation stores no second certificate, and a verification id is
 * registered once.
 *
 * <p>Until 1.8.0 the same key and number could be verified and confirmed
 * again without limit, each time with a new certificate, so a certificate the
 * supervisor had revoked could be replaced by a new one for the same key.</p>
 */
class KeyHasOneCertificateTest {

    private static final String OTHER_SWISH_NUMBER = "1239999999";

    @TempDir
    Path dir;

    private Path journal() {
        return dir.resolve("registry.jsonl");
    }

    private ApprovalRegistry registry(String kind) throws Exception {
        if ("file".equals(kind)) {
            AppendOnlyFileApprovalRegistry registry = new AppendOnlyFileApprovalRegistry(journal().toString());
            registry.initialise();
            return registry;
        }
        return new InMemoryApprovalRegistry();
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void aKeyThatHasItsCertificateIsNotVerifiedAgainForTheSameSwishNumber(String kind) throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, registry(kind));
        KeyPair key = TestPki.newRsaKeyPair(2048);
        String fingerprint = Fingerprints.ofPublicKey(key.getPublic());
        VerificationResponse receipt = fixture.service.verify(fixture.request(key));
        assertThat(fixture.registry.findCertificateHolder(fingerprint, TestPki.CUSTOMER_SWISH_NUMBER))
                .as("a verification alone is no certificate").isEmpty();
        // A verification made again before any certificate exists is a retry, and allowed.
        VerificationResponse retry = fixture.service.verify(fixture.request(key));
        assertThat(retry.isCompliant()).isTrue();

        assertThat(fixture.service.confirmIssuance(fixture.issued(receipt, fixture.certificate(key)), "SE")
                .getRegistryStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);

        assertThat(fixture.registry.findCertificateHolder(fingerprint, TestPki.CUSTOMER_SWISH_NUMBER))
                .get().extracting(RegistryEntry::getVerificationId).isEqualTo(receipt.getVerificationId());
        long entries = fixture.registry.getStats("SE").total();
        long audited = fixture.auditLog.size();
        assertThatThrownBy(() -> fixture.service.verify(fixture.request(key)))
                .isInstanceOf(KeyAlreadyRegisteredException.class)
                .hasMessageStartingWith("A certificate is already registered for this key and this Swish number.")
                .hasMessageNotContaining(fingerprint)
                .hasMessageNotContaining(receipt.getVerificationId());
        assertThat(fixture.registry.getStats("SE").total()).as("nothing is registered").isEqualTo(entries);
        assertThat(fixture.auditLog.size()).isEqualTo(audited);
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void theSameKeyMayHaveACertificateForAnotherSwishNumber(String kind) throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, registry(kind));
        KeyPair key = TestPki.newRsaKeyPair(2048);
        String fingerprint = Fingerprints.ofPublicKey(key.getPublic());
        VerificationResponse first = fixture.service.verify(fixture.request(key));
        fixture.service.confirmIssuance(fixture.issued(first, fixture.certificate(key)), "SE");

        VerificationRequest other = fixture.request(key, TestPki.CUSTOMER_ORGANISATION_NUMBER, OTHER_SWISH_NUMBER);
        VerificationResponse second = fixture.service.verify(other);
        X509Certificate certificate = fixture.certificate(key, TestPki.CUSTOMER_ORGANISATION_NUMBER,
                OTHER_SWISH_NUMBER);
        IssuanceConfirmationResponse confirmed = fixture.service.confirmIssuance(fixture.issued(second, certificate,
                TestPki.CUSTOMER_ORGANISATION_NUMBER, OTHER_SWISH_NUMBER), "SE");

        assertThat(confirmed.getRegistryStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(fixture.registry.findCertificateHolder(fingerprint, OTHER_SWISH_NUMBER))
                .get().extracting(RegistryEntry::getVerificationId).isEqualTo(second.getVerificationId());
        assertThat(fixture.registry.findCertificateHolder(fingerprint, TestPki.CUSTOMER_SWISH_NUMBER))
                .get().extracting(RegistryEntry::getVerificationId).isEqualTo(first.getVerificationId());
        assertThat(fixture.registry.findCertificateHolder(
                Fingerprints.ofPublicKey(TestPki.newRsaKeyPair(2048).getPublic()), TestPki.CUSTOMER_SWISH_NUMBER))
                .as("another key").isEmpty();
        assertThat(fixture.registry.findCertificateHolder(null, TestPki.CUSTOMER_SWISH_NUMBER)).isEmpty();
        assertThat(fixture.registry.findCertificateHolder(fingerprint, null)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void aSecondCertificateForTheSameKeyAndNumberIsNotStored(String kind) throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, registry(kind));
        KeyPair key = TestPki.newRsaKeyPair(2048);
        // Both verifications are open before either is confirmed.
        VerificationResponse first = fixture.service.verify(fixture.request(key));
        VerificationResponse second = fixture.service.verify(fixture.request(key));
        X509Certificate firstCertificate = fixture.certificate(key);
        X509Certificate secondCertificate = fixture.certificate(key);
        assertThat(secondCertificate.getSerialNumber()).isNotEqualTo(firstCertificate.getSerialNumber());
        fixture.service.confirmIssuance(fixture.issued(first, firstCertificate), "SE");
        long journalBefore = "file".equals(kind) ? Files.size(journal()) : 0;

        IssuanceConfirmationResponse refused =
                fixture.service.confirmIssuance(fixture.issued(second, secondCertificate), "SE");

        assertThat(refused.getRegistryStatus()).isEqualTo(RegistryStatus.ANOMALY_CERTIFICATE_ALREADY_REGISTERED);
        assertThat(refused.isLoopClosed()).isFalse();
        assertThat(refused.getAnomalies()).singleElement().asString()
                .contains("or another certificate for the same key and Swish number");
        RegistryEntry open = fixture.registry.lookup(second.getVerificationId()).orElseThrow();
        assertThat(open.getStatus()).as("still awaiting confirmation").isNull();
        assertThat(open.getConfirmationNonce()).as("the nonce is unspent").isEqualTo(second.getConfirmationNonce());
        assertThat(open.getIssuedCertificatePem()).isNull();
        assertThat(fixture.registry.findByIssuedCertificate(secondCertificate.getSerialNumber(),
                secondCertificate.getIssuerX500Principal())).isEmpty();
        if ("file".equals(kind)) {
            assertThat(Files.size(journal())).as("nothing is journalled").isEqualTo(journalBefore);
        }
        // A confirmation that no certificate was issued still closes the second verification.
        assertThat(fixture.service.confirmIssuance(fixture.notIssued(second, "the first one stands"), "SE")
                .getRegistryStatus()).isEqualTo(RegistryStatus.VERIFIED_NOT_ISSUED);
    }

    @Test
    void aBatchWithAKeyThatHasItsCertificateIsRefusedWhole() throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, new InMemoryApprovalRegistry());
        KeyPair registered = TestPki.newRsaKeyPair(2048);
        KeyPair fresh = TestPki.newRsaKeyPair(2048);
        VerificationResponse receipt = fixture.service.verify(fixture.request(registered));
        fixture.service.confirmIssuance(fixture.issued(receipt, fixture.certificate(registered)), "SE");
        long entries = fixture.registry.getStats("SE").total();

        assertThatThrownBy(() -> fixture.service.verifyBatch(
                List.of(fixture.request(fresh), fixture.request(registered))))
                .isInstanceOf(KeyAlreadyRegisteredException.class);

        assertThat(fixture.registry.getStats("SE").total())
                .as("not even the key before it in the batch is registered").isEqualTo(entries);
    }

    @Test
    void aRequestWhoseKeyCannotBeReadIsLeftForTheVerificationToRefuse() throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, new InMemoryApprovalRegistry());
        VerificationRequest request = fixture.request(TestPki.newRsaKeyPair(2048));
        request.setPublicKey("not a key");

        VerificationResponse receipt = fixture.service.verify(request);

        assertThat(receipt.isCompliant()).isFalse();
        assertThat(receipt.getErrors()).anyMatch(error -> error.startsWith("Invalid public key"));
    }

    @Test
    void theRefusalIsAnswered409WithItsReason() {
        VerificationController controller = new VerificationController(mock(VerificationService.class),
                mock(ApprovalRegistry.class), mock(TrustAnchors.class));

        ResponseEntity<Map<String, String>> answer =
                controller.keyAlreadyRegistered(new KeyAlreadyRegisteredException());

        assertThat(answer.getStatusCode().value()).isEqualTo(409);
        assertThat(answer.getBody()).containsEntry("reason", "KEY_ALREADY_REGISTERED");
        assertThat(answer.getBody().get("message"))
                .isEqualTo("A certificate is already registered for this key and this Swish number. "
                        + "A key has one certificate for a Swish number; a renewal takes a new key.");
        assertThat(answer.getBody().keySet()).containsExactly("reason", "message");
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void aVerificationIdIsRegisteredOnce(String kind) throws Exception {
        ApprovalRegistry registry = registry(kind);
        registry.register("id-1", "nonce-1", true, "aa", "TL", "Supplier", "YUBICO", "YubiHSM 2", "SE");
        long journalBefore = "file".equals(kind) ? Files.size(journal()) : 0;

        assertThatThrownBy(() -> registry.register("id-1", "nonce-2", false, "bb", "TL", "Supplier", "YUBICO",
                "YubiHSM 2", "SE"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("verificationId 'id-1' is already registered");

        RegistryEntry kept = registry.lookup("id-1").orElseThrow();
        assertThat(kept.getConfirmationNonce()).as("the first registration stands").isEqualTo("nonce-1");
        assertThat(kept.getPublicKeyFingerprint()).isEqualTo("aa");
        if ("file".equals(kind)) {
            assertThat(Files.size(journal())).as("nothing is journalled").isEqualTo(journalBefore);
            AppendOnlyFileApprovalRegistry replayed = new AppendOnlyFileApprovalRegistry(journal().toString());
            replayed.initialise();
            assertThat(replayed.lookup("id-1").orElseThrow().getConfirmationNonce()).isEqualTo("nonce-1");
        }
    }

    @Test
    void anEntryIsNotRefusedBecauseOfItself() {
        RegistryEntry entry = RegistryEntry.builder().verificationId("a").issuedCertificatePem("pem")
                .publicKeyFingerprint("aa").customerSwishNumber("1231015932").build();
        RegistryEntry other = RegistryEntry.builder().verificationId("b")
                .publicKeyFingerprint("aa").customerSwishNumber("1231015932").build();

        ApprovalRegistry.requireKeyWithoutCertificate(List.of(entry), entry);
        ApprovalRegistry.requireKeyWithoutCertificate(List.of(), other);
        assertThatThrownBy(() -> ApprovalRegistry.requireKeyWithoutCertificate(List.of(entry), other))
                .isInstanceOf(ApprovalRegistry.CertificateAlreadyRegisteredException.class)
                .hasMessage("The certificate confirmed for verificationId=b, or another certificate for the same "
                        + "key and Swish number, is already registered under verificationId=a");
    }

    @Test
    void aRegistryThatKeepsNoIndexFindsNoHolder() {
        ApprovalRegistry plain = mock(ApprovalRegistry.class, org.mockito.Mockito.CALLS_REAL_METHODS);

        assertThat(plain.findCertificateHolder("aa", "1231015932")).isEmpty();
    }
}
