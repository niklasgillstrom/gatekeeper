package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.audit.AppendOnlyFileAuditLog;
import eu.gillstrom.gatekeeper.audit.AuditEntry;
import eu.gillstrom.gatekeeper.audit.MtlsPrincipalResolver;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmation;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.model.VerificationRequest;
import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.signing.ConfirmationCanonicalizer;
import eu.gillstrom.gatekeeper.signing.EphemeralReceiptSigner;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import eu.gillstrom.gatekeeper.util.Fingerprints;
import eu.gillstrom.gatekeeper.verification.AzureHsmVerifier;
import eu.gillstrom.gatekeeper.verification.Crypto4AVerifier;
import eu.gillstrom.gatekeeper.verification.FortanixVerifier;
import eu.gillstrom.gatekeeper.verification.GoogleCloudHsmVerifier;
import eu.gillstrom.gatekeeper.verification.MarvellHsmVerifier;
import eu.gillstrom.gatekeeper.verification.NShieldVerifier;
import eu.gillstrom.gatekeeper.verification.SecurosysVerifier;
import eu.gillstrom.gatekeeper.verification.ThalesLunaVerifier;
import eu.gillstrom.gatekeeper.verification.YubicoVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * A key is verified for a customer, and the confirmation of the issued
 * certificate is about the same customer.
 *
 * <p>Until 1.8.0 a verification could leave out the customer's organisation
 * number and Swish number, and the key was then registered as approved for
 * nobody. The two numbers of a confirmation were accepted and never read, so
 * a certificate could be confirmed under a verification made for another
 * customer. The controller refuses both with 400 when a number is missing
 * ({@code CustomerNumbersRequiredTest}); this class is the service behind it.</p>
 */
class CustomerOfAVerificationTest {

    private static final String ORG = "5569743098";
    private static final String SWISH = "1231015932";
    private static final String VID = "VID-CUSTOMER";
    private static final String NONCE = "nonce-customer";

    @TempDir
    Path tempDir;

    private InMemoryApprovalRegistry registry;
    private AppendOnlyFileAuditLog auditLog;
    private VerificationService service;
    private SecurosysVerifier securosys;
    private YubicoVerifier yubico;
    private KeyPair leafKp;
    private KeyPair rootKp;
    private X509Certificate root;
    private String certificatePem;

    private final EphemeralReceiptSigner signer = new EphemeralReceiptSigner(2048);

    @BeforeEach
    void setUp() throws Exception {
        rootKp = TestPki.newRsaKeyPair(2048);
        root = TestPki.selfSignedCa(rootKp, "TEST-ISSUER-ROOT");
        leafKp = TestPki.newRsaKeyPair(2048);
        certificatePem = TestPki.toPem(TestPki.customerCertificate(leafKp, root, rootKp.getPrivate()));

        Path bundle = tempDir.resolve("issuer-ca-bundle.pem");
        Files.writeString(bundle, TestPki.toPem(root), StandardCharsets.UTF_8);

        auditLog = new AppendOnlyFileAuditLog(
                tempDir.resolve("audit.jsonl").toString(), new EphemeralReceiptSigner(2048));
        auditLog.initialise();

        registry = new InMemoryApprovalRegistry();
        securosys = mock(SecurosysVerifier.class);
        yubico = mock(YubicoVerifier.class);
        service = new VerificationService(
                securosys,
                yubico,
                mock(AzureHsmVerifier.class),
                mock(GoogleCloudHsmVerifier.class),
                mock(MarvellHsmVerifier.class),
                mock(ThalesLunaVerifier.class),
                mock(Crypto4AVerifier.class),
                mock(FortanixVerifier.class),
                mock(NShieldVerifier.class),
                registry,
                signer,
                new IssuerCaValidator(bundle.toString()),
                auditLog,
                new MtlsPrincipalResolver(),
                KeyPolicy.defaults(),
                false);
    }

    // ---------------------------------------------------------------- verification

    private VerificationRequest request(String organisationNumber, String swishNumber) {
        VerificationRequest request = new VerificationRequest();
        request.setPublicKey("-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(leafKp.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----");
        request.setHsmVendor("YUBICO");
        request.setAttestationCertChain(List.of("-----BEGIN CERTIFICATE-----"));
        request.setCustomerOrganisationNumber(organisationNumber);
        request.setCustomerSwishNumber(swishNumber);
        request.setCountryCode("SE");
        return request;
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NULL", ignoreLeadingAndTrailingWhitespace = false, textBlock = """
            NULL|1231015932|customerOrganisationNumber
            ''|1231015932|customerOrganisationNumber
            ' '|1231015932|customerOrganisationNumber
            5569743098|NULL|customerSwishNumber
            5569743098|''|customerSwishNumber
            5569743098|' '|customerSwishNumber
            NULL|NULL|customerOrganisationNumber
            """)
    void aVerificationThatNamesNoCustomerApprovesNothing(String organisationNumber, String swishNumber,
            String missing) {
        VerificationResponse receipt = service.verify(request(organisationNumber, swishNumber));

        assertThat(receipt.isCompliant()).isFalse();
        assertThat(receipt.getErrors()).containsExactly(
                "CUSTOMER_REQUIRED: " + missing + " is missing. A key is verified for a customer.");
        assertThat(registry.lookup(receipt.getVerificationId()).orElseThrow().getStatus())
                .isEqualTo(RegistryStatus.REJECTED_NOT_ISSUED);
        AuditEntry audited = auditLog.head().orElseThrow();
        assertThat(audited.operation()).isEqualTo("VERIFY");
        assertThat(audited.verificationId()).isEqualTo(receipt.getVerificationId());
        assertThat(audited.compliant()).isFalse();
        verifyNoInteractions(yubico, securosys);
    }

    /** With a customer the same request is judged on what it submits: here a key that is none. */
    @Test
    void aVerificationThatNamesItsCustomerIsJudgedOnItsKey() {
        VerificationRequest request = request(ORG, SWISH);
        request.setPublicKey("not a key");

        VerificationResponse receipt = service.verify(request);

        assertThat(receipt.getErrors()).hasSize(1).allMatch(e -> e.startsWith("Invalid public key: "));
        assertThat(receipt.getCustomerOrganisationNumber()).isEqualTo(ORG);
        assertThat(receipt.getCustomerSwishNumber()).isEqualTo(SWISH);
    }

    @Test
    void aBatchElementThatNamesNoCustomerApprovesNothing() {
        var batch = service.verifyBatch(List.of(request(ORG, null)));

        assertThat(batch.getCompliantCount()).isZero();
        assertThat(batch.getNonCompliantCount()).isEqualTo(1);
        assertThat(auditLog.head().orElseThrow().operation()).isEqualTo("BATCH_VERIFY");
        assertThat(auditLog.head().orElseThrow().compliant()).isFalse();
        verifyNoInteractions(yubico, securosys);
    }

    // ---------------------------------------------------------------- confirmation

    private void register(String organisationNumber, String swishNumber) {
        // The certificate is issued for the customer the key is verified for.
        try {
            certificatePem = TestPki.toPem(TestPki.customerCertificate(leafKp, organisationNumber, swishNumber,
                    root, rootKp.getPrivate()));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        registry.register(VID, NONCE, true, Fingerprints.ofPublicKey(leafKp.getPublic()),
                new ApprovalRegistry.Parties(organisationNumber, swishNumber, null, null, null),
                "SECUROSYS", "Primus HSM", "SE", null);
    }

    private IssuanceConfirmation confirmation(String organisationNumber, String swishNumber) {
        IssuanceConfirmation confirmation = new IssuanceConfirmation();
        confirmation.setVerificationId(VID);
        confirmation.setConfirmationNonce(NONCE);
        confirmation.setIssued(true);
        confirmation.setSigningCertificatePem(certificatePem);
        confirmation.setTimestamp(Instant.now().toString());
        confirmation.setOrganisationNumber(organisationNumber);
        confirmation.setSwishNumber(swishNumber);
        return confirmation;
    }

    private void assertRefusedAndNothingChanged(IssuanceConfirmationResponse response, String reason)
            throws Exception {
        assertThat(response.getRegistryStatus()).isEqualTo(RegistryStatus.ANOMALY_CUSTOMER_MISMATCH);
        assertThat(response.isLoopClosed()).isFalse();
        assertThat(response.getAnomalies()).containsExactly(
                "ANOMALY: The confirmation is not about the customer of verification " + VID + ": "
                        + reason + ". Nothing was changed.");

        // Signed like every other answer to a confirmation.
        java.security.PublicKey key = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(
                        response.getSigningCertificate().getBytes(StandardCharsets.UTF_8)))
                .getPublicKey();
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(key);
        signature.update(ConfirmationCanonicalizer.canonicalize(response));
        assertThat(signature.verify(Base64.getDecoder().decode(response.getSignature()))).isTrue();

        // The entry is as it was registered: awaiting confirmation, nonce unspent, no certificate.
        ApprovalRegistry.RegistryEntry entry = registry.lookup(VID).orElseThrow();
        assertThat(entry.getStatus()).isNull();
        assertThat(entry.getConfirmationNonce()).isEqualTo(NONCE);
        assertThat(entry.isCertificateReceived()).isFalse();
        assertThat(entry.getIssuedCertificateSerial()).isNull();

        // The attempt is in the audit log, with the attested key and no certificate.
        AuditEntry audited = auditLog.head().orElseThrow();
        assertThat(audited.operation()).isEqualTo("CONFIRM");
        assertThat(audited.verificationId()).isEqualTo(VID);
        assertThat(audited.compliant()).isFalse();
        assertThat(audited.registryStatus()).isEqualTo("ANOMALY_CUSTOMER_MISMATCH");
        assertThat(audited.keyFingerprintHex()).isEqualTo(Fingerprints.ofPublicKey(leafKp.getPublic()));
        assertThat(audited.certSerialHex()).isNull();
    }

    @Test
    void aConfirmationForAnotherSwishNumberIsRefusedAndTheVerificationCanStillBeConfirmed() throws Exception {
        register(ORG, SWISH);

        assertRefusedAndNothingChanged(service.confirmIssuance(confirmation(ORG, "1239999999"), "SE"),
                "swishNumber is not the customerSwishNumber of the verification");

        IssuanceConfirmationResponse own = service.confirmIssuance(confirmation(ORG, SWISH), "SE");
        assertThat(own.getRegistryStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(own.isLoopClosed()).isTrue();
        assertThat(registry.lookup(VID).orElseThrow().getStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
    }

    @Test
    void aConfirmationForAnotherOrganisationIsRefused() throws Exception {
        register(ORG, SWISH);

        assertRefusedAndNothingChanged(service.confirmIssuance(confirmation("5560000000", SWISH), "SE"),
                "organisationNumber is not the customerOrganisationNumber of the verification");
    }

    /** The refusal names the field that differs and neither number: one can be a personal identity number. */
    @Test
    void theRefusalNamesNoNumber() {
        register(ORG, SWISH);

        IssuanceConfirmationResponse response =
                service.confirmIssuance(confirmation("5560000000", "1239999999"), "SE");

        assertThat(String.join(" ", response.getAnomalies()))
                .doesNotContain(ORG).doesNotContain(SWISH)
                .doesNotContain("5560000000").doesNotContain("1239999999");
    }

    @ParameterizedTest
    @CsvSource({
        // the verification's number, the confirmation's number
        "5569743098,   165569743098",
        "165569743098, 5569743098",
        "165569743098, 165569743098",
        "198501011234, 198501011234"})
    void sixteenAndTheTenDigitsIsTheSameOrganisationNumber(String verified, String confirmed) {
        register(verified, SWISH);

        assertThat(service.confirmIssuance(confirmation(confirmed, SWISH), "SE").getRegistryStatus())
                .isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
    }

    @ParameterizedTest
    @CsvSource({
        // twelve digits that do not start with 16 are not the ten that follow
        "8501011234,   198501011234",
        "198501011234, 8501011234",
        // sixteen and the ten digits only as a twelve-digit number
        "5569743098,   16556974309",
        "5569743098,   1655697430981",
        "5569743098,   556974309",
        // ten digits that start with 16 are a number of their own
        "12345678,     1612345678",
        "1612345678,   12345678"})
    void anotherFormOfTheNumberIsAnotherOrganisation(String verified, String confirmed) throws Exception {
        register(verified, SWISH);

        assertRefusedAndNothingChanged(service.confirmIssuance(confirmation(confirmed, SWISH), "SE"),
                "organisationNumber is not the customerOrganisationNumber of the verification");
    }

    /** A request that reaches the service without the fields the controller requires. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NULL", textBlock = """
            NULL|1231015932|organisationNumber is not the customerOrganisationNumber of the verification
            5569743098|NULL|swishNumber is not the customerSwishNumber of the verification
            NULL|NULL|organisationNumber is not the customerOrganisationNumber of the verification
            """)
    void aConfirmationThatNamesNoCustomerIsRefused(String organisationNumber, String swishNumber, String reason)
            throws Exception {
        register(ORG, SWISH);

        assertRefusedAndNothingChanged(
                service.confirmIssuance(confirmation(organisationNumber, swishNumber), "SE"), reason);
    }

    /**
     * A verification registered before 1.9.0 by a client that sent no
     * customer. No confirmation is about its customer; it is made again.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NULL", ignoreLeadingAndTrailingWhitespace = false, textBlock = """
            NULL|NULL
            NULL|1231015932
            5569743098|NULL
            ''|1231015932
            5569743098|' '
            """)
    void aVerificationThatNamesNoCustomerCannotBeConfirmed(String organisationNumber, String swishNumber)
            throws Exception {
        register(organisationNumber, swishNumber);

        assertRefusedAndNothingChanged(service.confirmIssuance(confirmation(ORG, SWISH), "SE"),
                "the verification names no customer and has to be made again");
    }

    @Test
    void aNoticeOfNonIssuanceForAnotherCustomerIsRefusedToo() throws Exception {
        register(ORG, SWISH);
        IssuanceConfirmation notice = confirmation(ORG, "1239999999");
        notice.setIssued(false);
        notice.setSigningCertificatePem(null);
        notice.setNonIssuanceReason("the customer withdrew the request");

        assertRefusedAndNothingChanged(service.confirmIssuance(notice, "SE"),
                "swishNumber is not the customerSwishNumber of the verification");
    }

    /** The customer is compared before the nonce is: a wrong nonce does not hide the mismatch, nor spend anything. */
    @Test
    void theCustomerIsComparedBeforeTheNonce() throws Exception {
        register(ORG, SWISH);
        IssuanceConfirmation wrongBoth = confirmation(ORG, "1239999999");
        wrongBoth.setConfirmationNonce("another-nonce");

        assertRefusedAndNothingChanged(service.confirmIssuance(wrongBoth, "SE"),
                "swishNumber is not the customerSwishNumber of the verification");

        IssuanceConfirmation wrongNonce = confirmation(ORG, SWISH);
        wrongNonce.setConfirmationNonce("another-nonce");
        assertThat(service.confirmIssuance(wrongNonce, "SE").getRegistryStatus())
                .isEqualTo(RegistryStatus.ANOMALY_NONCE_MISMATCH);
    }

    /** An unknown verification is answered as before, whatever customer the confirmation names. */
    @Test
    void anUnknownVerificationIsStillAnsweredAsUnknown() {
        IssuanceConfirmationResponse response =
                service.confirmIssuance(confirmation("5560000000", "1239999999"), "SE");

        assertThat(response.getRegistryStatus()).isEqualTo(RegistryStatus.ANOMALY_UNKNOWN_VERIFICATION);
    }
}
