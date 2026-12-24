package eu.gillstrom.gatekeeper.model;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.json.JsonMapper;

import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What a Step 7 confirmation must say since 1.9.0: whether a certificate was
 * issued, why not when none was, and a verification id that cannot break a
 * log line.
 *
 * <p>Until 1.8.0 {@code issued} was a primitive, so a confirmation without it
 * was read as "not issued", recorded as {@code VERIFIED_NOT_ISSUED} and spent
 * the nonce (measured against a running 1.8.0 on 23 December 2026). The
 * reason for a refusal was optional and never read.</p>
 */
class IssuanceConfirmationRulesTest {

    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();
    private final JsonMapper json = JsonMapper.builder().build();

    private static IssuanceConfirmation confirmation(Boolean issued, String reason) {
        IssuanceConfirmation confirmation = new IssuanceConfirmation();
        confirmation.setVerificationId("3f2b8c1e-5d4a-4e7b-9a6c-0d1e2f3a4b5c");
        confirmation.setConfirmationNonce("nonce");
        confirmation.setIssued(issued);
        confirmation.setNonIssuanceReason(reason);
        confirmation.setTimestamp("2026-12-24T08:15:30Z");
        confirmation.setSwishNumber("1231015932");
        confirmation.setOrganisationNumber("5569743098");
        return confirmation;
    }

    private Set<String> violations(IssuanceConfirmation confirmation) {
        return validator.validate(confirmation).stream().map(ConstraintViolation::getMessage)
                .collect(Collectors.toSet());
    }

    @Test
    void aConfirmationSaysWhetherACertificateWasIssued() {
        assertThat(violations(confirmation(null, null))).containsExactly("issued is required");
        assertThat(violations(confirmation(true, null))).isEmpty();
    }

    @Test
    void aConfirmationWithoutTheFieldIsNotReadAsNotIssued() throws Exception {
        IssuanceConfirmation parsed = json.readValue("""
                {"verificationId":"v-1","confirmationNonce":"nonce","timestamp":"2026-12-24T08:15:30Z",
                 "swishNumber":"1231015932","organisationNumber":"5569743098"}""", IssuanceConfirmation.class);

        assertThat(parsed.getIssued()).isNull();
        assertThat(violations(parsed)).containsExactly("issued is required");
    }

    @Test
    void theFieldIsReadFromAndWrittenToJsonUnderItsOwnName() throws Exception {
        IssuanceConfirmation parsed = json.readValue("""
                {"verificationId":"v-1","confirmationNonce":"nonce","timestamp":"2026-12-24T08:15:30Z",
                 "swishNumber":"1231015932","organisationNumber":"5569743098","issued":false,
                 "nonIssuanceReason":"withdrawn"}""", IssuanceConfirmation.class);

        assertThat(parsed.getIssued()).isFalse();
        assertThat(violations(parsed)).isEmpty();
        String written = json.writeValueAsString(confirmation(true, null));
        assertThat(written).contains("\"issued\":true")
                .doesNotContain("nonIssuanceReasonGiven").doesNotContain("wasIssued");
    }

    @Test
    void aCertificateWasIssuedOnlyWhenTheFieldSaysSo() {
        assertThat(confirmation(true, null).wasIssued()).isTrue();
        assertThat(confirmation(false, "withdrawn").wasIssued()).isFalse();
        assertThat(confirmation(null, null).wasIssued()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\t"})
    void aRefusalSaysWhy(String noReason) {
        assertThat(violations(confirmation(false, null)))
                .containsExactly("nonIssuanceReason is required when issued is false");
        assertThat(violations(confirmation(false, noReason)))
                .containsExactly("nonIssuanceReason is required when issued is false");
        assertThat(violations(confirmation(false, "NON-COMPLIANT attestation"))).isEmpty();
    }

    @Test
    void theReasonIsNotAskedForUntilTheFieldIsThere() {
        IssuanceConfirmation confirmation = confirmation(null, null);

        assertThat(confirmation.isNonIssuanceReasonGiven())
                .as("a missing issued is one error, not two").isTrue();
        assertThat(confirmation(true, null).isNonIssuanceReasonGiven()).isTrue();
        assertThat(confirmation(false, null).isNonIssuanceReasonGiven()).isFalse();
        assertThat(confirmation(false, "x").isNonIssuanceReasonGiven()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"abc\ndef", "abc\rdef", "abc def", "abc\u2028def", "a|b", "a/b", "å"})
    void aVerificationIdThatCouldBreakALogLineIsRefused(String id) {
        IssuanceConfirmation confirmation = confirmation(true, null);
        confirmation.setVerificationId(id);

        assertThat(violations(confirmation)).containsExactly(
                "verificationId holds a character other than a letter, a digit, '.', '_' or '-'");
    }

    @ParameterizedTest
    @ValueSource(strings = {"3f2b8c1e-5d4a-4e7b-9a6c-0d1e2f3a4b5c", "VID-CUSTOMER", "v_1.2", "Az09"})
    void theIdsTheGatekeeperIssuesAndPlainOnesAreAccepted(String id) {
        IssuanceConfirmation confirmation = confirmation(true, null);
        confirmation.setVerificationId(id);

        assertThat(violations(confirmation)).isEmpty();
    }
}
