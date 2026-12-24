package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * A registry journal with a line that the registry cannot have written there.
 *
 * <p>Until 1.8.0 the line was logged at WARN and skipped. When it was the
 * {@code STATUS_CHANGE} of a revocation, the certificate was answered as valid
 * again after the restart. The registry now refuses to start, as the audit log
 * does.</p>
 */
class ApprovalRegistryDamagedJournalTest {

    @TempDir
    Path dir;

    private Path journal;

    /** Line 1 registers KEY, 2 confirms it, 3 revokes it, 4 registers PENDING. */
    @BeforeEach
    void aJournalWithARevokedKeyAndAPendingOne() throws IOException {
        journal = dir.resolve("approval-registry.jsonl");
        AppendOnlyFileApprovalRegistry registry = start();
        registry.register("KEY", "nonce", true, "fp", "5569743098", "Supplier AB", "SECUROSYS", "Primus HSM", "SE");
        registry.confirm("KEY", "nonce", true, "fp", true);
        assertThat(registry.changeStatus("KEY", RegistryStatus.REVOKED, "key compromise", null).isApplied()).isTrue();
        registry.register("PENDING", "n", true, "fp2", "5569743098", "Supplier AB", "SECUROSYS", "Primus HSM", "SE");
        assertThat(lines()).hasSize(4);
        assertThat(start().lookup("KEY").orElseThrow().getStatus()).isEqualTo(RegistryStatus.REVOKED);
    }

    private AppendOnlyFileApprovalRegistry start() throws IOException {
        AppendOnlyFileApprovalRegistry registry = new AppendOnlyFileApprovalRegistry(journal.toString());
        registry.initialise();
        return registry;
    }

    private List<String> lines() throws IOException {
        return new ArrayList<>(Files.readAllLines(journal, StandardCharsets.UTF_8));
    }

    private void write(List<String> lines) throws IOException {
        Files.writeString(journal, String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
    }

    private void refusesToStart(int line, String problem) throws IOException {
        byte[] before = Files.readAllBytes(journal);
        assertThatThrownBy(this::start).isInstanceOf(IllegalStateException.class)
                .hasMessageStartingWith("Approval-registry journal " + journal.toAbsolutePath() + ": line " + line
                        + " " + problem)
                .hasMessageContaining("Refusing to start")
                .hasCauseInstanceOf(RuntimeException.class);
        assertThat(Files.readAllBytes(journal)).as("the journal is left as it was").isEqualTo(before);
    }

    @Test
    void aDamagedRevocationStopsTheStart() throws Exception {
        List<String> lines = lines();
        lines.set(2, lines.get(2).substring(0, 40));
        write(lines);

        refusesToStart(3, "is not a record (");
    }

    @Test
    void aDamagedLastLineStopsTheStartWhenItsNewlineIsThere() throws Exception {
        List<String> lines = lines();
        lines.remove(3);
        lines.set(2, lines.get(2).replace("}", ""));
        write(lines);

        refusesToStart(3, "is not a record (");
    }

    @Test
    void aMissingRegistrationStopsTheStart() throws Exception {
        List<String> lines = lines();
        lines.remove(0);
        write(lines);

        refusesToStart(1, "cannot be applied (no earlier REGISTER for verificationId 'KEY')");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', textBlock = """
            {"op":"SOMETHING_ELSE"}                                                        | unknown op type 'SOMETHING_ELSE'
            {"verificationId":"KEY"}                                                       | unknown op type ''
            {"op":"REGISTER"}                                                              | REGISTER without an entry or its verificationId
            {"op":"REGISTER","entry":{"compliant":true}}                                   | REGISTER without an entry or its verificationId
            {"op":"REGISTER","entry":{"verificationId":"X","compliant":"perhaps"}}         | Cannot deserialize
            {"op":"CONFIRM","verificationId":"UNKNOWN","issued":true,"publicKeyMatch":true} | no earlier REGISTER for verificationId 'UNKNOWN'
            {"op":"CONFIRM"}                                                               | no earlier REGISTER for verificationId ''
            {"op":"STATUS_CHANGE","verificationId":"UNKNOWN","status":"REVOKED"}           | no earlier REGISTER for verificationId 'UNKNOWN'
            {"op":"STATUS_CHANGE","verificationId":"PENDING","status":"REVOKED"}           | STATUS_CHANGE null -> REVOKED is not an allowed transition
            {"op":"STATUS_CHANGE","verificationId":"KEY","status":"VERIFIED_NOT_ISSUED"}   | STATUS_CHANGE REVOKED -> VERIFIED_NOT_ISSUED is not an allowed transition
            {"op":"STATUS_CHANGE","verificationId":"KEY","status":"SUPERSEDED"}            | STATUS_CHANGE REVOKED -> SUPERSEDED is not an allowed transition
            {"op":"STATUS_CHANGE","verificationId":"KEY","status":"NO_SUCH_STATUS"}        | No enum constant
            {"op":"STATUS_CHANGE","verificationId":"KEY"}                                  | No enum constant
            {"op":"REGISTER","entry":{"verificationId":"KEY","compliant":true}}            | a second REGISTER for verificationId 'KEY'
            {"op":"CONFIRM","verificationId":"KEY","issued":true,"publicKeyMatch":true}    | a second CONFIRM for verificationId 'KEY'
            """)
    void aRecordThatDoesNotFitStopsTheStart(String record, String cause) throws Exception {
        List<String> lines = lines();
        lines.add(record);
        write(lines);

        refusesToStart(5, "cannot be applied (" + cause);
    }

    /**
     * The registry writes one REGISTER and at most one CONFIRM for a
     * verificationId. Until 1.9.0 a repeated one was applied: the journal
     * followed by a copy of its own first two lines, as when a backup is
     * appended to it, started with the revoked key valid again.
     */
    @Test
    void theJournalFollowedByACopyOfItsFirstLinesStopsTheStart() throws Exception {
        List<String> lines = lines();
        lines.add(lines.get(0));
        lines.add(lines.get(1));
        write(lines);

        refusesToStart(5, "cannot be applied (a second REGISTER for verificationId 'KEY')");

        lines.remove(4);
        write(lines);
        refusesToStart(5, "cannot be applied (a second CONFIRM for verificationId 'KEY')");
    }

    /** One confirmation each for two entries is what the registry writes. */
    @Test
    void aFirstConfirmationOfAnotherEntryIsApplied() throws Exception {
        List<String> lines = lines();
        lines.add("{\"op\":\"CONFIRM\",\"verificationId\":\"PENDING\",\"issued\":true,\"publicKeyMatch\":true}");
        write(lines);

        AppendOnlyFileApprovalRegistry registry = start();
        assertThat(registry.lookup("PENDING").orElseThrow().getStatus()).isEqualTo(RegistryStatus.VERIFIED_AND_ISSUED);
        assertThat(registry.lookup("KEY").orElseThrow().getStatus()).isEqualTo(RegistryStatus.REVOKED);
    }

    /** The two answers of a confirmation decide the entry's status, so neither is guessed. */
    @Test
    void aConfirmationWithoutItsOutcomeStopsTheStart() throws Exception {
        List<String> lines = lines();
        lines.add("{\"op\":\"CONFIRM\",\"verificationId\":\"PENDING\",\"publicKeyMatch\":true}");
        write(lines);
        refusesToStart(5, "cannot be applied ('issued' is missing or not true or false)");

        lines.set(4, "{\"op\":\"CONFIRM\",\"verificationId\":\"PENDING\",\"issued\":true}");
        write(lines);
        refusesToStart(5, "cannot be applied ('publicKeyMatch' is missing or not true or false)");
    }
}
