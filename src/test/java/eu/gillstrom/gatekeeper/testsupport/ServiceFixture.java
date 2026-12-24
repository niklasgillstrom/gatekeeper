package eu.gillstrom.gatekeeper.testsupport;

import eu.gillstrom.gatekeeper.audit.AppendOnlyFileAuditLog;
import eu.gillstrom.gatekeeper.audit.MtlsPrincipalResolver;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmation;
import eu.gillstrom.gatekeeper.model.VerificationRequest;
import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry;
import eu.gillstrom.gatekeeper.service.IssuerCaValidator;
import eu.gillstrom.gatekeeper.service.KeyPolicy;
import eu.gillstrom.gatekeeper.service.VerificationService;
import eu.gillstrom.gatekeeper.signing.EphemeralReceiptSigner;
import eu.gillstrom.gatekeeper.verification.AzureHsmVerifier;
import eu.gillstrom.gatekeeper.verification.Crypto4AVerifier;
import eu.gillstrom.gatekeeper.verification.FortanixVerifier;
import eu.gillstrom.gatekeeper.verification.GoogleCloudHsmVerifier;
import eu.gillstrom.gatekeeper.verification.MarvellHsmVerifier;
import eu.gillstrom.gatekeeper.verification.NShieldVerifier;
import eu.gillstrom.gatekeeper.verification.SecurosysVerifier;
import eu.gillstrom.gatekeeper.verification.ThalesLunaVerifier;
import eu.gillstrom.gatekeeper.verification.YubicoVerifier;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A {@link VerificationService} over a registry of the test's choice, with a
 * test issuer CA and a file-backed audit log. Only the vendor verifier is a
 * stub ({@link #yubicoAnswers}), so the test holds the keys it verifies.
 */
public final class ServiceFixture {

    public final KeyPair issuerKp;
    public final X509Certificate issuerCa;
    public final YubicoVerifier yubico = mock(YubicoVerifier.class);
    public final EphemeralReceiptSigner signer = new EphemeralReceiptSigner(2048);
    public final AppendOnlyFileAuditLog auditLog;
    public final ApprovalRegistry registry;
    public final VerificationService service;

    public ServiceFixture(Path dir, ApprovalRegistry registry) throws Exception {
        this.registry = registry;
        issuerKp = TestPki.newRsaKeyPair(2048);
        issuerCa = TestPki.selfSignedCa(issuerKp, "TEST-ISSUER-ROOT");
        Path bundle = dir.resolve("fixture-issuer-bundle.pem");
        Files.writeString(bundle, TestPki.toPem(issuerCa), StandardCharsets.UTF_8);
        auditLog = new AppendOnlyFileAuditLog(dir.resolve("fixture-audit.jsonl").toString(), signer);
        auditLog.initialise();
        service = new VerificationService(
                mock(SecurosysVerifier.class), yubico, mock(AzureHsmVerifier.class),
                mock(GoogleCloudHsmVerifier.class), mock(MarvellHsmVerifier.class),
                mock(ThalesLunaVerifier.class), mock(Crypto4AVerifier.class), mock(FortanixVerifier.class),
                mock(NShieldVerifier.class), registry, signer, new IssuerCaValidator(bundle.toString()),
                auditLog, new MtlsPrincipalResolver(), new KeyPolicy("RSA-2048"), false);
        yubicoAnswers(true, "generated");
    }

    /** What the Yubico verifier says about every attestation from now on. */
    public void yubicoAnswers(boolean chainValid, String keyOrigin) {
        var result = mock(YubicoVerifier.YubicoAttestationResult.class);
        when(result.isValid()).thenReturn(chainValid);
        when(result.getErrors()).thenReturn(chainValid ? List.of() : List.of("Certificate chain verification failed"));
        when(result.isPublicKeyMatch()).thenReturn(true);
        when(result.isChainValid()).thenReturn(chainValid);
        when(result.getKeyOrigin()).thenReturn(keyOrigin);
        when(result.isKeyExportable()).thenReturn(false);
        when(result.getDeviceSerial()).thenReturn("12345678");
        when(yubico.verifyYubicoAttestation(any(), any())).thenReturn(result);
    }

    public static String publicKeyPem(KeyPair key) {
        return "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(key.getPublic().getEncoded()) + "\n-----END PUBLIC KEY-----";
    }

    /** A verification request for {@code key} and the tests' customer. */
    public VerificationRequest request(KeyPair key) {
        return request(key, TestPki.CUSTOMER_ORGANISATION_NUMBER, TestPki.CUSTOMER_SWISH_NUMBER);
    }

    public VerificationRequest request(KeyPair key, String organisationNumber, String swishNumber) {
        VerificationRequest request = new VerificationRequest();
        request.setCustomerOrganisationNumber(organisationNumber);
        request.setCustomerSwishNumber(swishNumber);
        request.setPublicKey(publicKeyPem(key));
        request.setHsmVendor("YUBICO");
        request.setAttestationCertChain(List.of("-----BEGIN CERTIFICATE-----"));
        request.setCountryCode("SE");
        return request;
    }

    /** A certificate for {@code key} and the tests' customer, issued by the fixture's CA. */
    public X509Certificate certificate(KeyPair key) throws Exception {
        return TestPki.customerCertificate(key, issuerCa, issuerKp.getPrivate());
    }

    public X509Certificate certificate(KeyPair key, String organisationNumber, String swishNumber) throws Exception {
        return TestPki.customerCertificate(key, organisationNumber, swishNumber, issuerCa, issuerKp.getPrivate());
    }

    /** A confirmation that {@code certificate} was issued, for the tests' customer. */
    public IssuanceConfirmation issued(VerificationResponse receipt, X509Certificate certificate) throws Exception {
        return issued(receipt, certificate, TestPki.CUSTOMER_ORGANISATION_NUMBER, TestPki.CUSTOMER_SWISH_NUMBER);
    }

    public IssuanceConfirmation issued(VerificationResponse receipt, X509Certificate certificate,
                                       String organisationNumber, String swishNumber) throws Exception {
        IssuanceConfirmation confirmation = statement(receipt, organisationNumber, swishNumber);
        confirmation.setIssued(true);
        confirmation.setSigningCertificatePem(TestPki.toPem(certificate));
        return confirmation;
    }

    /** A confirmation that no certificate was issued, with the reason given. */
    public IssuanceConfirmation notIssued(VerificationResponse receipt, String reason) {
        IssuanceConfirmation confirmation = statement(receipt, TestPki.CUSTOMER_ORGANISATION_NUMBER,
                TestPki.CUSTOMER_SWISH_NUMBER);
        confirmation.setIssued(false);
        confirmation.setNonIssuanceReason(reason);
        return confirmation;
    }

    /** The issuer's own time in every confirmation the fixture builds. */
    public static final String ISSUER_TIME = "2026-12-24T08:15:30Z";

    private static IssuanceConfirmation statement(VerificationResponse receipt, String organisationNumber,
                                                  String swishNumber) {
        IssuanceConfirmation confirmation = new IssuanceConfirmation();
        confirmation.setVerificationId(receipt.getVerificationId());
        confirmation.setConfirmationNonce(receipt.getConfirmationNonce());
        confirmation.setOrganisationNumber(organisationNumber);
        confirmation.setSwishNumber(swishNumber);
        confirmation.setTimestamp(ISSUER_TIME);
        return confirmation;
    }
}
