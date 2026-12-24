package eu.gillstrom.gatekeeper;

import eu.gillstrom.gatekeeper.audit.AppendOnlyFileAuditLog;
import eu.gillstrom.gatekeeper.audit.AuditEntry;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.model.VerificationRequest;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;
import eu.gillstrom.gatekeeper.service.AppendOnlyFileApprovalRegistry;
import eu.gillstrom.gatekeeper.signing.EphemeralReceiptSigner;
import eu.gillstrom.gatekeeper.timestamp.TimestampAnchorStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The files that gatekeeper 1.8.0 wrote, with Jackson 2, are read by this
 * version, with Jackson 3, and what this version writes looks the same. The
 * fixtures under {@code fixtures/format-1.8.0} were written by 1.8.0 itself.
 */
class JournalFormatCompatibilityTest {

    /** Digits that differ between two runs: timestamps with a fraction. */
    private static final String INSTANT = "\"\\d{4}-\\d\\d-\\d\\dT[0-9:.]+Z\"";

    @TempDir
    Path dir;

    private Path fixture(String name) throws Exception {
        Path file = dir.resolve(name);
        try (InputStream in = getClass().getResourceAsStream("/fixtures/format-1.8.0/" + name)) {
            Files.copy(in, file);
        }
        return file;
    }

    private static AppendOnlyFileApprovalRegistry registry(Path file) {
        AppendOnlyFileApprovalRegistry registry = new AppendOnlyFileApprovalRegistry(file.toString());
        ReflectionTestUtils.invokeMethod(registry, "initialise");
        return registry;
    }

    @Test
    void aRegistryJournalReplaysToTheSameEntries() throws Exception {
        AppendOnlyFileApprovalRegistry registry = registry(fixture("approval-registry.jsonl"));

        RegistryEntry revoked = registry.lookup("VID-1").orElseThrow();
        assertThat(revoked.getStatus()).isEqualTo(RegistryStatus.REVOKED);
        assertThat(revoked.getStatusChangeReason()).isEqualTo("key \"compromise\"");
        assertThat(revoked.getSupplierName()).isEqualTo("Leverantör & Söner AB");
        assertThat(revoked.getIssuedCertificateSerial()).isEqualTo("0a1b");
        assertThat(revoked.getConfirmationNonce()).as("spent").isNull();
        assertThat(revoked.getSubmission().getPublicKey()).contains("\nAAAA\n");
        assertThat(revoked.getSubmission().getAttestationCertChain()).containsExactly("cert-1", "cert-2");
        assertThat(Instant.parse(revoked.getStatusChangedAt())).isAfter(Instant.parse(revoked.getConfirmationTimestamp()));
        assertThat(registry.lookup("VID-2").orElseThrow().getStatus()).isEqualTo(RegistryStatus.VERIFIED_NOT_ISSUED);
        assertThat(registry.lookup("VID-3").orElseThrow().getStatus()).isEqualTo(RegistryStatus.REJECTED_NOT_ISSUED);
        assertThat(registry.confirm("VID-4", "nonce-4", true, "11:22", true)).as("a pending nonce is still good")
                .get().extracting(RegistryEntry::getStatus).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
    }

    /** The same calls as those that wrote the fixture give the same lines, but for the time of day. */
    @Test
    void aRegistryJournalIsWrittenAsBefore() throws Exception {
        List<String> before = Files.readAllLines(fixture("approval-registry.jsonl"), StandardCharsets.UTF_8);
        Path file = dir.resolve("new.jsonl");
        AppendOnlyFileApprovalRegistry r = registry(file);
        VerificationRequest q = new VerificationRequest();
        q.setPublicKey("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----");
        q.setHsmVendor("YUBICO");
        q.setAttestationCertChain(List.of("cert-1", "cert-2"));
        r.register("VID-1", "nonce-1", true, "aa:bb", new ApprovalRegistry.Parties("5569743098", "1231231231",
                "5560000001", "9871234567", "Leverantör & Söner AB"), q, "YUBICO", "YubiHSM 2", "SE",
                "CN=bank,O=Bank <AB>");
        r.confirm("VID-1", "nonce-1", true, "aa:bb", true, new ApprovalRegistry.IssuedCertificate(
                "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n", "0a1b", "CN=Issuer"));
        r.changeStatus("VID-1", RegistryStatus.REVOKED, "key \"compromise\"", null);
        r.register("VID-2", "nonce-2", true, "cc:dd", "5560000002", "Other AB", "SECUROSYS", "Primus HSM", "SE");
        r.confirm("VID-2", "nonce-2", false, null, false);
        r.register("VID-3", "nonce-3", false, "ee:ff", "5560000003", null, "GOOGLE", null, "FI");
        r.register("VID-4", "nonce-4", true, "11:22", "5560000004", "Pending AB", "SECUROSYS", "Primus HSM", "SE");

        List<String> after = Files.readAllLines(file, StandardCharsets.UTF_8);

        assertThat(after).map(l -> l.replaceAll(INSTANT, "\"T\""))
                .isEqualTo(before.stream().map(l -> l.replaceAll(INSTANT, "\"T\"")).toList());
    }

    /**
     * A log that ends in the remains of a failed append is written out again
     * from the entries that were read, so the file shows both directions: it
     * is, byte for byte, what 1.8.0 wrote.
     */
    @Test
    void anAuditLogIsReadAndWrittenByteForByte() throws Exception {
        Path file = fixture("audit-log.jsonl");
        byte[] before = Files.readAllBytes(file);
        Files.writeString(file, "{\"sequenceNumber\":3", StandardOpenOption.APPEND);

        AppendOnlyFileAuditLog log = new AppendOnlyFileAuditLog(file.toString(), new EphemeralReceiptSigner(2048));
        log.initialise();

        assertThat(Files.readAllBytes(file)).isEqualTo(before);
        assertThat(log.size()).isEqualTo(2);
        for (AuditEntry e : log.findInRange(Instant.EPOCH, Instant.now().plusSeconds(86_400L * 365_000))) {
            byte[] canonical = AuditEntry.canonicalBytesForHashV2(e.sequenceNumber(), e.timestamp(),
                    e.mtlsClientPrincipal(), e.operation(), e.verificationId(), e.requestDigestBase64(),
                    e.receiptDigestBase64(), e.compliant(), e.prevEntryHashHex(), e.keyFingerprintHex(),
                    e.certSerialHex(), e.certIssuerDn(), e.hsmVendor(), e.hsmSerial(), e.registryStatus(),
                    e.hsmFirmwareVersion(), e.hsmFipsApprovedMode(), e.prevKeyEntryHashHex());
            assertThat(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonical)))
                    .as("the hash 1.8.0 computed for entry " + e.sequenceNumber()).isEqualTo(e.thisEntryHashHex());
        }
    }

    @Test
    void anAnchorFileIsReadAndWrittenByteForByte() throws Exception {
        Path file = fixture("anchors.jsonl");
        byte[] before = Files.readAllBytes(file);
        Files.writeString(file, "{\"headSequenceNumber\":4", StandardOpenOption.APPEND);

        TimestampAnchorStore store = new TimestampAnchorStore(file);
        store.load();

        assertThat(Files.readAllBytes(file)).isEqualTo(before);
        assertThat(store.records()).extracting(r -> r.genTime().toString())
                .containsExactly("2026-11-10T09:15:00Z", "2026-11-10T09:15:00.123456789Z");
    }
}
