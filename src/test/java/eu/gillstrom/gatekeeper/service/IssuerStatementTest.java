package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.IssuerStatement;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;
import eu.gillstrom.gatekeeper.testsupport.ServiceFixture;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The issuer's own time and its reason for a refusal are kept on the registry
 * entry (1.9.0). Until 1.8.0 both were accepted and never read: the registry
 * showed that an approved key got no certificate, and not why.
 */
class IssuerStatementTest {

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
    void aRefusalKeepsTheIssuersTimeAndReason(String kind) throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, registry(kind));
        VerificationResponse receipt = fixture.service.verify(fixture.request(TestPki.newRsaKeyPair(2048)));

        assertThat(fixture.service.confirmIssuance(
                fixture.notIssued(receipt, "Technical supplier withdrew the request"), "SE").getRegistryStatus())
                .isEqualTo(RegistryStatus.VERIFIED_NOT_ISSUED);

        RegistryEntry entry = fixture.registry.lookup(receipt.getVerificationId()).orElseThrow();
        assertThat(entry.getIssuerTimestamp()).isEqualTo(ServiceFixture.ISSUER_TIME);
        assertThat(entry.getNonIssuanceReason()).isEqualTo("Technical supplier withdrew the request");
        assertThat(entry.getConfirmationTimestamp()).as("the gatekeeper's own clock is kept apart")
                .isNotEqualTo(ServiceFixture.ISSUER_TIME);
        if ("file".equals(kind)) {
            String line = Files.readAllLines(journal(), StandardCharsets.UTF_8).get(1);
            assertThat(line).contains("\"issuerTimestamp\":\"" + ServiceFixture.ISSUER_TIME + "\"")
                    .contains("\"nonIssuanceReason\":\"Technical supplier withdrew the request\"");
            AppendOnlyFileApprovalRegistry replayed = new AppendOnlyFileApprovalRegistry(journal().toString());
            replayed.initialise();
            RegistryEntry again = replayed.lookup(receipt.getVerificationId()).orElseThrow();
            assertThat(again.getIssuerTimestamp()).isEqualTo(ServiceFixture.ISSUER_TIME);
            assertThat(again.getNonIssuanceReason()).isEqualTo("Technical supplier withdrew the request");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void anIssuanceKeepsTheTimeAndNoReason(String kind) throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, registry(kind));
        KeyPair key = TestPki.newRsaKeyPair(2048);
        VerificationResponse receipt = fixture.service.verify(fixture.request(key));
        var confirmation = fixture.issued(receipt, fixture.certificate(key));
        confirmation.setNonIssuanceReason("a reason that explains nothing here");

        fixture.service.confirmIssuance(confirmation, "SE");

        RegistryEntry entry = fixture.registry.lookup(receipt.getVerificationId()).orElseThrow();
        assertThat(entry.getStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(entry.getIssuerTimestamp()).isEqualTo(ServiceFixture.ISSUER_TIME);
        assertThat(entry.getNonIssuanceReason()).isNull();
        if ("file".equals(kind)) {
            String line = Files.readAllLines(journal(), StandardCharsets.UTF_8).get(1);
            assertThat(line).contains("\"issuerTimestamp\"").doesNotContain("nonIssuanceReason");
            AppendOnlyFileApprovalRegistry replayed = new AppendOnlyFileApprovalRegistry(journal().toString());
            replayed.initialise();
            RegistryEntry again = replayed.lookup(receipt.getVerificationId()).orElseThrow();
            assertThat(again.getIssuerTimestamp()).isEqualTo(ServiceFixture.ISSUER_TIME);
            assertThat(again.getNonIssuanceReason()).isNull();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"memory", "file"})
    void aConfirmationWithoutAStatementRecordsNone(String kind) throws Exception {
        ApprovalRegistry registry = registry(kind);
        registry.register("id-1", "nonce-1", true, "aa", "TL", "Supplier", "YUBICO", "YubiHSM 2", "SE");

        registry.confirm("id-1", "nonce-1", false, null, false, null);

        RegistryEntry entry = registry.lookup("id-1").orElseThrow();
        assertThat(entry.getStatus()).isEqualTo(RegistryStatus.VERIFIED_NOT_ISSUED);
        assertThat(entry.getIssuerTimestamp()).isNull();
        assertThat(entry.getNonIssuanceReason()).isNull();
        assertThat(IssuerStatement.NONE).isEqualTo(new IssuerStatement(null, null));
        if ("file".equals(kind)) {
            List<String> lines = Files.readAllLines(journal(), StandardCharsets.UTF_8);
            assertThat(lines.get(1)).as("the line is the one 1.8.0 wrote")
                    .doesNotContain("issuerTimestamp").doesNotContain("nonIssuanceReason");
            AppendOnlyFileApprovalRegistry replayed = new AppendOnlyFileApprovalRegistry(journal().toString());
            replayed.initialise();
            assertThat(replayed.lookup("id-1").orElseThrow().getIssuerTimestamp()).isNull();
        }
    }

    @Test
    void aRegistryThatDoesNotKeepTheStatementStillConfirms() {
        ApprovalRegistry plain = mock(ApprovalRegistry.class, CALLS_REAL_METHODS);
        RegistryEntry entry = RegistryEntry.builder().verificationId("id-1").build();
        when(plain.confirm("id-1", "nonce", false, null, false, null)).thenReturn(Optional.of(entry));

        Optional<RegistryEntry> confirmed = plain.confirm("id-1", "nonce", false, null, false, null,
                new IssuerStatement("2026-12-24T08:15:30Z", "withdrawn"));

        assertThat(confirmed).containsSame(entry);
        verify(plain).confirm("id-1", "nonce", false, null, false, null);
    }

    @Test
    void theStatementIsAppliedAsTheConfirmationSays() {
        RegistryEntry entry = RegistryEntry.builder().verificationId("id-1").build();

        ApprovalRegistry.applyIssuerStatement(entry, false, new IssuerStatement("t1", "why"));
        assertThat(entry.getIssuerTimestamp()).isEqualTo("t1");
        assertThat(entry.getNonIssuanceReason()).isEqualTo("why");

        ApprovalRegistry.applyIssuerStatement(entry, true, new IssuerStatement("t2", "why"));
        assertThat(entry.getIssuerTimestamp()).isEqualTo("t2");
        assertThat(entry.getNonIssuanceReason()).isNull();
    }
}
