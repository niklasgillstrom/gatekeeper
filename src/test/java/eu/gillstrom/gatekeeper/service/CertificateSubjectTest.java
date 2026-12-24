package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.audit.AuditEntry;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;
import eu.gillstrom.gatekeeper.testsupport.ServiceFixture;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import org.bouncycastle.asn1.x500.X500Name;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The certificate confirmed for a verification is issued for that
 * verification's customer (1.9.0): the organisation (O) and the common name
 * (CN) of its subject are the organisation number and the Swish number the
 * key was verified for.
 *
 * <p>Until 1.8.0 the gatekeeper compared the certificate's key and chain and
 * never whom it was issued for, so a certificate issued for one customer
 * could be stored under a verification that names another.</p>
 */
class CertificateSubjectTest {

    private static final String ORG_MISMATCH = "the organisation (O) in the certificate's subject is not the "
            + "customerOrganisationNumber of the verification";
    private static final String CN_MISMATCH = "the common name (CN) in the certificate's subject is not the "
            + "customerSwishNumber of the verification";

    @TempDir
    Path dir;

    private ServiceFixture fixture;
    private KeyPair key;

    @BeforeEach
    void setUp() throws Exception {
        fixture = new ServiceFixture(dir, new InMemoryApprovalRegistry());
        key = TestPki.newRsaKeyPair(2048);
    }

    private X509Certificate withSubject(String subject) throws Exception {
        return TestPki.endEntity(key, new X500Name(subject), fixture.issuerCa, fixture.issuerKp.getPrivate());
    }

    private static RegistryEntry verifiedFor(String organisationNumber, String swishNumber) {
        return RegistryEntry.builder().verificationId("id-1")
                .customerOrganisationNumber(organisationNumber).customerSwishNumber(swishNumber).build();
    }

    @ParameterizedTest
    @CsvSource({
        // the certificate's O, the verification's organisation number
        "5569743098,   5569743098",
        "556974-3098,  5569743098",
        "5569743098,   165569743098",
        "165569743098, 5569743098",
        "198501011234, 198501011234"})
    void aCertificateForTheCustomerOfTheVerificationIsAccepted(String organisation, String verified)
            throws Exception {
        X509Certificate certificate = withSubject("C=SE,O=" + organisation + ",CN=1231015932");

        assertThat(VerificationService.certificateSubjectMismatch(certificate, verifiedFor(verified, "1231015932")))
                .isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "C=SE,O=5560000000,CN=1231015932",
        "C=SE,CN=1231015932",
        "C=SE,O=5569743098,O=5560000000,CN=1231015932",
        "C=SE,O=5569743098+OU=Payments,CN=1231015932",
        "C=SE,O=8501011234,CN=1231015932"})
    void aCertificateForAnotherOrganisationOrForNoneIsAMismatch(String subject) throws Exception {
        String verified = subject.contains("8501011234") ? "198501011234" : "5569743098";

        assertThat(VerificationService.certificateSubjectMismatch(withSubject(subject),
                verifiedFor(verified, "1231015932"))).isEqualTo(ORG_MISMATCH);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "C=SE,O=5569743098,CN=1239999999",
        "C=SE,O=5569743098",
        "C=SE,O=5569743098,CN=1231015932,CN=1239999999",
        "C=SE,O=5569743098,CN=1231015932+OU=Payments",
        "C=SE,O=5569743098,CN=123-1015932"})
    void aCertificateForAnotherSwishNumberOrForNoneIsAMismatch(String subject) throws Exception {
        assertThat(VerificationService.certificateSubjectMismatch(withSubject(subject),
                verifiedFor("5569743098", "1231015932"))).isEqualTo(CN_MISMATCH);
    }

    @Test
    void aCertificateIssuedForAnotherCustomerIsRefusedAndTheVerificationCanStillBeConfirmed() throws Exception {
        VerificationResponse receipt = fixture.service.verify(fixture.request(key));
        X509Certificate forAnother = fixture.certificate(key, TestPki.CUSTOMER_ORGANISATION_NUMBER, "1239999999");
        long audited = fixture.auditLog.size();

        IssuanceConfirmationResponse refused =
                fixture.service.confirmIssuance(fixture.issued(receipt, forAnother), "SE");

        assertThat(refused.getRegistryStatus()).isEqualTo(RegistryStatus.ANOMALY_CUSTOMER_MISMATCH);
        assertThat(refused.isLoopClosed()).isFalse();
        assertThat(refused.getSignature()).as("the refusal is signed").isNotBlank();
        assertThat(refused.getAnomalies()).containsExactly("ANOMALY: The submitted signing certificate is not issued "
                + "for the customer of verification " + receipt.getVerificationId() + ": " + CN_MISMATCH
                + ". Nothing was changed.");
        assertThat(refused.getAnomalies().get(0)).as("the numbers are not repeated")
                .doesNotContain("1239999999").doesNotContain(TestPki.CUSTOMER_SWISH_NUMBER);
        RegistryEntry entry = fixture.registry.lookup(receipt.getVerificationId()).orElseThrow();
        assertThat(entry.getStatus()).as("still awaiting confirmation").isNull();
        assertThat(entry.getConfirmationNonce()).as("the nonce is unspent").isEqualTo(receipt.getConfirmationNonce());
        assertThat(entry.getIssuedCertificatePem()).isNull();
        assertThat(fixture.registry.findByIssuedCertificate(forAnother.getSerialNumber(),
                forAnother.getIssuerX500Principal())).as("the certificate is not stored").isEmpty();
        assertThat(fixture.auditLog.size()).isEqualTo(audited + 1);
        AuditEntry entryInLog = fixture.auditLog.head().orElseThrow();
        assertThat(entryInLog.operation()).isEqualTo("CONFIRM");
        assertThat(entryInLog.compliant()).isFalse();
        assertThat(entryInLog.registryStatus()).isEqualTo("ANOMALY_CUSTOMER_MISMATCH");
        assertThat(entryInLog.certSerialHex()).as("the certificate that was refused is on record")
                .isEqualTo(forAnother.getSerialNumber().toString(16));

        assertThat(fixture.service.confirmIssuance(fixture.issued(receipt, fixture.certificate(key)), "SE")
                .getRegistryStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
    }

    @Test
    void aCertificateForAnotherOrganisationIsRefusedTheSameWay() throws Exception {
        VerificationResponse receipt = fixture.service.verify(fixture.request(key));
        X509Certificate forAnother = fixture.certificate(key, "5560000000", TestPki.CUSTOMER_SWISH_NUMBER);

        IssuanceConfirmationResponse refused =
                fixture.service.confirmIssuance(fixture.issued(receipt, forAnother), "SE");

        assertThat(refused.getRegistryStatus()).isEqualTo(RegistryStatus.ANOMALY_CUSTOMER_MISMATCH);
        assertThat(refused.getAnomalies()).singleElement().asString().contains(ORG_MISMATCH);
    }

    @Test
    void theSubjectIsReadOnlyFromACertificateOfATrustedIssuer() throws Exception {
        VerificationResponse receipt = fixture.service.verify(fixture.request(key));
        KeyPair strangerKp = TestPki.newRsaKeyPair(2048);
        X509Certificate stranger = TestPki.selfSignedCa(strangerKp, "Stranger");
        X509Certificate untrusted = TestPki.customerCertificate(key, "5560000000", "1239999999", stranger,
                strangerKp.getPrivate());

        IssuanceConfirmationResponse response =
                fixture.service.confirmIssuance(fixture.issued(receipt, untrusted), "SE");

        assertThat(response.getAnomalies()).singleElement().asString()
                .startsWith("ANOMALY: Submitted signing certificate is not issued by a trusted issuer CA");
        assertThat(response.getRegistryStatus()).isNotEqualTo(RegistryStatus.ANOMALY_CUSTOMER_MISMATCH);
    }
}
