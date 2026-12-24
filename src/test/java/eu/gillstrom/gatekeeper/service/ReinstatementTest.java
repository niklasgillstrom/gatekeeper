package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.audit.AuditEntry;
import eu.gillstrom.gatekeeper.audit.MtlsPrincipalResolver;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.model.KeyLifecycleRequest;
import eu.gillstrom.gatekeeper.model.KeyStatusChangeResponse;
import eu.gillstrom.gatekeeper.model.SignatureVerificationRequest;
import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.StatusChange;
import eu.gillstrom.gatekeeper.testsupport.ServiceFixture;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;

/**
 * The supervisor, and only the supervisor, lifts a revocation (1.9.0): a
 * {@code REINSTATED} key-lifecycle event returns a revoked entry to the status
 * it was revoked from.
 *
 * <p>Until 1.8.0 nothing undid a revocation. The client that verified a key
 * may revoke its certificate, so one stolen client certificate could revoke
 * every certificate that client had verified, at the lifecycle rate limit,
 * and each customer then needed a new key and a new certificate.</p>
 */
class ReinstatementTest {

    @TempDir
    Path dir;

    @AfterEach
    void clearPrincipal() {
        SecurityContextHolder.clearContext();
    }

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

    private static void as(String principal, String role) {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken(principal, "", role));
    }

    /** A registry with one entry in {@code VERIFIED_AND_ISSUED}. */
    private ApprovalRegistry issued(String kind) throws Exception {
        ApprovalRegistry registry = registry(kind);
        registry.register("id-1", "nonce-1", true, "aa", "TL", "Supplier", "YUBICO", "YubiHSM 2", "SE");
        registry.confirm("id-1", "nonce-1", true, "aa", true,
                new ApprovalRegistry.IssuedCertificate("pem", "4c3a9f0e12d7", "CN=Issuer"));
        return registry;
    }

    // ------------------------------------------------------------------ registry

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void aRevokedEntryReturnsToTheStatusItWasRevokedFrom(String kind) throws Exception {
        ApprovalRegistry registry = issued(kind);
        registry.changeStatus("id-1", RegistryStatus.REVOKED, "reported stolen", null);
        RegistryEntry entry = registry.lookup("id-1").orElseThrow();
        assertThat(entry.getStatusBeforeRevocation()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        String revokedAt = entry.getStatusChangedAt();
        Instant before = Instant.now();

        StatusChange change = registry.reinstate("id-1", "the report was false");

        assertThat(change.isApplied()).isTrue();
        assertThat(change.previousStatus()).isEqualTo(RegistryStatus.REVOKED);
        assertThat(change.currentStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(Instant.parse(change.changedAt())).isBetween(before, Instant.now());
        assertThat(entry.getStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(entry.getStatusChangedAt()).isEqualTo(change.changedAt()).isNotNull();
        assertThat(revokedAt).isNotNull();
        assertThat(entry.getStatusChangeReason()).isEqualTo("the report was false");
        assertThat(entry.getStatusBeforeRevocation()).as("nothing left to return to").isNull();
        assertThat(entry.getIssuedCertificatePem()).as("the certificate was never removed").isEqualTo("pem");
        // The certificate can be revoked again, and reinstated again.
        assertThat(registry.changeStatus("id-1", RegistryStatus.REVOKED, "again", null).isApplied()).isTrue();
        assertThat(registry.reinstate("id-1", "and again").isApplied()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void aSupersededKeyThatWasRevokedReturnsToSuperseded(String kind) throws Exception {
        ApprovalRegistry registry = issued(kind);
        registry.changeStatus("id-1", RegistryStatus.SUPERSEDED, "rotated", "successor-1");
        registry.changeStatus("id-1", RegistryStatus.REVOKED, "reported stolen", null);

        StatusChange change = registry.reinstate("id-1", "the report was false");

        assertThat(change.currentStatus()).isEqualTo(RegistryStatus.SUPERSEDED);
        RegistryEntry entry = registry.lookup("id-1").orElseThrow();
        assertThat(entry.getStatus()).isEqualTo(RegistryStatus.SUPERSEDED);
        assertThat(entry.getSuccessorVerificationId()).as("the successor recorded at rotation stays")
                .isEqualTo("successor-1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void onlyARevokedEntryIsReinstated(String kind) throws Exception {
        ApprovalRegistry registry = issued(kind);
        long journalBefore = "file".equals(kind) ? Files.size(journal()) : 0;

        StatusChange notRevoked = registry.reinstate("id-1", "nothing to lift");
        assertThat(notRevoked.outcome()).isEqualTo(StatusChange.Outcome.REFUSED);
        assertThat(notRevoked.currentStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(registry.reinstate("no-such-id", "nothing").outcome()).isEqualTo(StatusChange.Outcome.NOT_FOUND);
        if ("file".equals(kind)) {
            assertThat(Files.size(journal())).as("a refusal is not journalled").isEqualTo(journalBefore);
        }

        registry.changeStatus("id-1", RegistryStatus.DECOMMISSIONED, "key destroyed", null);
        StatusChange decommissioned = registry.reinstate("id-1", "nothing to lift");
        assertThat(decommissioned.outcome()).isEqualTo(StatusChange.Outcome.REFUSED);
        assertThat(registry.lookup("id-1").orElseThrow().getStatus()).isEqualTo(RegistryStatus.DECOMMISSIONED);
        assertThat(registry.lookup("id-1").orElseThrow().getStatusChangeReason()).isEqualTo("key destroyed");
    }

    @Test
    void theReinstatementIsJournalledAndReplayed() throws Exception {
        ApprovalRegistry registry = issued("file");
        registry.changeStatus("id-1", RegistryStatus.REVOKED, "reported stolen", null);
        StatusChange change = registry.reinstate("id-1", "the report was false");

        List<String> lines = Files.readAllLines(journal(), StandardCharsets.UTF_8);
        assertThat(lines).hasSize(4);
        assertThat(lines.get(3)).isEqualTo("{\"op\":\"REINSTATE\",\"verificationId\":\"id-1\","
                + "\"status\":\"VERIFIED_AND_ISSUED\",\"previousStatus\":\"REVOKED\",\"statusChangedAt\":\""
                + change.changedAt() + "\",\"reason\":\"the report was false\"}");

        AppendOnlyFileApprovalRegistry replayed = new AppendOnlyFileApprovalRegistry(journal().toString());
        replayed.initialise();
        RegistryEntry entry = replayed.lookup("id-1").orElseThrow();
        assertThat(entry.getStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(entry.getStatusChangedAt()).isEqualTo(change.changedAt());
        assertThat(entry.getStatusChangeReason()).isEqualTo("the report was false");
        assertThat(entry.getStatusBeforeRevocation()).isNull();
        assertThat(replayed.changeStatus("id-1", RegistryStatus.REVOKED, "again", null).isApplied()).isTrue();
    }

    @Test
    void aReinstatementWithoutAReasonIsJournalledWithoutOne() throws Exception {
        ApprovalRegistry registry = issued("file");
        registry.changeStatus("id-1", RegistryStatus.REVOKED, "reported stolen", null);

        registry.reinstate("id-1", null);

        assertThat(Files.readAllLines(journal(), StandardCharsets.UTF_8).get(3)).doesNotContain("reason");
        AppendOnlyFileApprovalRegistry replayed = new AppendOnlyFileApprovalRegistry(journal().toString());
        replayed.initialise();
        assertThat(replayed.lookup("id-1").orElseThrow().getStatusChangeReason()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {
        // the entry is not revoked at that point in the journal
        "{\"op\":\"REINSTATE\",\"verificationId\":\"id-1\",\"status\":\"VERIFIED_AND_ISSUED\"}",
        // not the status the entry was revoked from
        "{\"op\":\"STATUS_CHANGE\",\"verificationId\":\"id-1\",\"status\":\"REVOKED\"}\n"
                + "{\"op\":\"REINSTATE\",\"verificationId\":\"id-1\",\"status\":\"SUPERSEDED\"}",
        "{\"op\":\"STATUS_CHANGE\",\"verificationId\":\"id-1\",\"status\":\"REVOKED\"}\n"
                + "{\"op\":\"REINSTATE\",\"verificationId\":\"id-1\",\"status\":\"REVOKED\"}",
        "{\"op\":\"STATUS_CHANGE\",\"verificationId\":\"id-1\",\"status\":\"REVOKED\"}\n"
                + "{\"op\":\"REINSTATE\",\"verificationId\":\"id-1\",\"status\":\"NOT_A_STATUS\"}",
        "{\"op\":\"REINSTATE\",\"verificationId\":\"no-such-id\",\"status\":\"VERIFIED_AND_ISSUED\"}"})
    void aReinstatementTheRegistryCannotHaveWrittenStopsTheStart(String lines) throws Exception {
        issued("file");
        Files.writeString(journal(), Files.readString(journal(), StandardCharsets.UTF_8) + lines + "\n",
                StandardCharsets.UTF_8);

        AppendOnlyFileApprovalRegistry replayed = new AppendOnlyFileApprovalRegistry(journal().toString());

        assertThatThrownBy(replayed::initialise).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("cannot be applied");
    }

    @Test
    void theRegistryJournalIsHeldForThisProcessOnceItIsOpened() throws Exception {
        assertThat(eu.gillstrom.gatekeeper.util.JournalLock.isHeld(journal())).isFalse();

        registry("file");

        assertThat(eu.gillstrom.gatekeeper.util.JournalLock.isHeld(journal())).isTrue();
        assertThat(journal().resolveSibling("registry.jsonl.lock")).exists();
    }

    @Test
    void theStatusAfterAReinstatementIsTheOneBeforeTheRevocation() {
        RegistryEntry entry = RegistryEntry.builder().verificationId("id-1").build();

        assertThat(ApprovalRegistry.statusAfterReinstatement(entry))
                .as("an entry revoked before 1.9.0 recorded nothing").isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        entry.setStatusBeforeRevocation(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(ApprovalRegistry.statusAfterReinstatement(entry)).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        entry.setStatusBeforeRevocation(RegistryStatus.SUPERSEDED);
        assertThat(ApprovalRegistry.statusAfterReinstatement(entry)).isEqualTo(RegistryStatus.SUPERSEDED);
    }

    @ParameterizedTest
    @EnumSource(value = RegistryStatus.class, names = {"SUPERSEDED", "DECOMMISSIONED"})
    void onlyARevocationRecordsWhatToReturnTo(RegistryStatus target) {
        RegistryEntry entry = RegistryEntry.builder().verificationId("id-1")
                .status(RegistryStatus.VERIFIED_AND_ISSUED).build();

        ApprovalRegistry.applyStatusChange(entry, target, "2026-12-24T00:00:00Z", "reason", null);

        assertThat(entry.getStatusBeforeRevocation()).isNull();
    }

    @Test
    void aRegistryWithoutReinstatementSaysSo() {
        ApprovalRegistry plain = mock(ApprovalRegistry.class, CALLS_REAL_METHODS);

        assertThatThrownBy(() -> plain.reinstate("id-1", "reason"))
                .isInstanceOf(UnsupportedOperationException.class)
                .hasMessageEndingWith("does not support reinstating a revoked entry");
    }

    // ------------------------------------------------------------------- service

    private ServiceFixture fixture;
    private SignatureVerificationService settlement;
    private KeyLifecycleService lifecycle;
    private X509Certificate certificate;
    private SignatureVerificationRequest payment;
    private VerificationResponse receipt;

    private void issueThroughTheService(boolean mtlsEnabled) throws Exception {
        fixture = new ServiceFixture(dir, registry("file"));
        MtlsPrincipalResolver principals = new MtlsPrincipalResolver();
        GatekeeperKeyDirectory keyDirectory = new GatekeeperKeyDirectory(fixture.signer, "");
        keyDirectory.initialise();
        settlement = new SignatureVerificationService(fixture.registry, fixture.auditLog, principals, fixture.signer,
                keyDirectory);
        lifecycle = new KeyLifecycleService(settlement, fixture.registry, fixture.auditLog, principals, mtlsEnabled);
        KeyPair key = TestPki.newRsaKeyPair(2048);
        as("FE-1", "ROLE_FE");
        receipt = fixture.service.verify(fixture.request(key));
        certificate = fixture.certificate(key);
        fixture.service.confirmIssuance(fixture.issued(receipt, certificate), "SE");
        byte[] digest = MessageDigest.getInstance("SHA-512").digest("pacs.008".getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance("SHA512withRSA");
        signature.initSign(key.getPrivate());
        signature.update(digest);
        payment = SignatureVerificationRequest.builder()
                .certSerial(certificate.getSerialNumber().toString(16))
                .issuerDn(certificate.getIssuerX500Principal().getName())
                .digestHex(HexFormat.of().formatHex(digest))
                .signatureBase64(Base64.getEncoder().encodeToString(signature.sign()))
                .build();
    }

    private KeyStatusChangeResponse event(String principal, String role, String eventType) {
        as(principal, role);
        return lifecycle.changeStatus("SE", KeyLifecycleRequest.builder()
                .eventType(eventType)
                .certSerial(certificate.getSerialNumber().toString(16))
                .issuerDn(certificate.getIssuerX500Principal().getName())
                .reason("as reported")
                .build());
    }

    private String settle() {
        as("RAIL-1", "ROLE_SETTLEMENT_RAIL");
        return settlement.verify(payment).getReason();
    }

    @Test
    void theSupervisorLiftsARevocationAndTheCertificateSettlesAgain() throws Exception {
        issueThroughTheService(true);
        assertThat(event("FE-1", "ROLE_FE", KeyLifecycleRequest.REVOKED).isApplied()).isTrue();
        assertThat(settle()).isEqualTo("CERT_REVOKED");

        KeyStatusChangeResponse lifted = event("NCA-1", "ROLE_SUPERVISOR", KeyLifecycleRequest.REINSTATED);

        assertThat(lifted.isApplied()).isTrue();
        assertThat(lifted.getReason()).isEqualTo("OK");
        assertThat(lifted.getEventType()).isEqualTo("REINSTATED");
        assertThat(lifted.getVerificationId()).isEqualTo(receipt.getVerificationId());
        assertThat(lifted.getPreviousStatus()).isEqualTo(RegistryStatus.REVOKED);
        assertThat(lifted.getRegistryStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(lifted.getSuccessorVerificationId()).isNull();
        AuditEntry audited = fixture.auditLog.head().orElseThrow();
        assertThat(audited.operation()).isEqualTo("REINSTATED");
        assertThat(audited.mtlsClientPrincipal()).isEqualTo("NCA-1");
        assertThat(audited.verificationId()).isEqualTo(receipt.getVerificationId());
        assertThat(audited.compliant()).isTrue();
        assertThat(audited.registryStatus()).isEqualTo("VERIFIED_AND_ISSUED");
        assertThat(audited.certSerialHex()).isEqualTo(certificate.getSerialNumber().toString(16));
        assertThat(lifted.getAuditEntryHashHex()).isEqualTo(audited.thisEntryHashHex());
        assertThat(settle()).isEqualTo("OK");
    }

    @Test
    void theClientThatRevokedCannotLiftItsOwnRevocation() throws Exception {
        issueThroughTheService(true);
        event("FE-1", "ROLE_FE", KeyLifecycleRequest.REVOKED);
        long journalBefore = Files.size(journal());

        KeyStatusChangeResponse refused = event("FE-1", "ROLE_FE", KeyLifecycleRequest.REINSTATED);

        assertThat(refused.isApplied()).isFalse();
        assertThat(refused.getReason()).isEqualTo("SUPERVISOR_REQUIRED");
        assertThat(refused.getEventType()).isEqualTo("REINSTATED");
        assertThat(refused.getVerificationId()).as("the answer says nothing about the certificate").isNull();
        assertThat(refused.getRegistryStatus()).isNull();
        assertThat(Instant.parse(refused.getProcessedAt())).isBeforeOrEqualTo(Instant.now());
        assertThat(Files.size(journal())).isEqualTo(journalBefore);
        AuditEntry audited = fixture.auditLog.head().orElseThrow();
        assertThat(audited.operation()).isEqualTo("REINSTATED");
        assertThat(audited.mtlsClientPrincipal()).isEqualTo("FE-1");
        assertThat(audited.verificationId()).isEqualTo(SignatureVerificationService.NO_REGISTRY_MATCH);
        assertThat(audited.compliant()).isFalse();
        assertThat(refused.getAuditEntryHashHex()).isEqualTo(audited.thisEntryHashHex());
        assertThat(settle()).isEqualTo("CERT_REVOKED");
    }

    @Test
    void aCertificateThatIsNotRevokedIsNotReinstated() throws Exception {
        issueThroughTheService(true);

        KeyStatusChangeResponse refused = event("NCA-1", "ROLE_SUPERVISOR", KeyLifecycleRequest.REINSTATED);

        assertThat(refused.isApplied()).isFalse();
        assertThat(refused.getReason()).isEqualTo("TRANSITION_NOT_ALLOWED");
        assertThat(refused.getRegistryStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(settle()).isEqualTo("OK");
    }

    @Test
    void withoutMtlsThereIsNoSupervisorToRequire() throws Exception {
        issueThroughTheService(false);
        event("anyone", "ROLE_FE", KeyLifecycleRequest.REVOKED);

        KeyStatusChangeResponse lifted = event("anyone", "ROLE_FE", KeyLifecycleRequest.REINSTATED);

        assertThat(lifted.isApplied()).as("the permissive reference chain binds no caller").isTrue();
        assertThat(settle()).isEqualTo("OK");
    }

    // --------------------------------------------------------------------- model

    @Test
    void aReinstatementIsAnEventOfItsOwnAndSaysWhy() {
        var validator = Validation.buildDefaultValidatorFactory().getValidator();
        KeyLifecycleRequest request = KeyLifecycleRequest.builder().eventType("REINSTATED")
                .certSerial("4c3a9f0e12d7").issuerDn("CN=Issuer").reason("the report was false").build();

        assertThat(KeyLifecycleRequest.REINSTATED).isEqualTo("REINSTATED");
        assertThat(validator.validate(request)).isEmpty();
        request.setReason(" ");
        assertThat(validator.validate(request)).extracting(ConstraintViolation::getMessage)
                .containsExactly("ROTATED, REVOKED, DECOMMISSIONED and REINSTATED require a reason");
        request.setReason("why");
        request.setSuccessorVerificationId("successor");
        assertThat(validator.validate(request)).extracting(ConstraintViolation::getMessage)
                .containsExactly("successorVerificationId is accepted only with ROTATED");
        request.setSuccessorVerificationId(null);
        request.setEventType("REINSTATE");
        assertThat(validator.validate(request)).extracting(ConstraintViolation::getMessage)
                .containsExactly("eventType must be one of SIGNED, ROTATED, REVOKED, DECOMMISSIONED, REINSTATED");
    }

    @Test
    void aReinstatementHasNoFixedTargetStatus() {
        assertThatThrownBy(() -> KeyLifecycleService.targetStatus("REINSTATED"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
