package eu.gillstrom.gatekeeper.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/** {@link LogText}: a value from a request cannot end a log line or start another. */
class LogTextTest {

    @Test
    void aLineBreakInAVerificationIdDoesNotStartANewLogLine() {
        String forged = "abc\r\n2026-12-24T00:00:00Z  INFO gatekeeper : Confirm accepted";

        assertThat(LogText.of(forged)).isEqualTo("abc__2026-12-24T00:00:00Z  INFO gatekeeper : Confirm accepted");
    }

    @ParameterizedTest
    @ValueSource(chars = {'\u0000', '\u0009', '\n', '\r', '\u001f', '\u007f', '\u0085', '\u009f', '\u2028', '\u2029'})
    void everyControlCharacterBecomesAnUnderscore(char control) {
        assertThat(LogText.of("a" + control + "b")).isEqualTo("a_b");
    }

    @ParameterizedTest
    @ValueSource(chars = {' ', '~', '\u00a0', 'å', '\u2027', '\u202a', '_'})
    void everyOtherCharacterIsKept(char kept) {
        assertThat(LogText.of("a" + kept + "b")).isEqualTo("a" + kept + "b");
    }

    @Test
    void noValueIsWrittenAsNull() {
        assertThat(LogText.of(null)).isEqualTo("null");
        assertThat(LogText.of("")).isEmpty();
    }

    @Test
    void whatFollowsTheLongestLengthIsDropped() {
        String exactly = "x".repeat(LogText.MAX_LENGTH);

        assertThat(LogText.MAX_LENGTH).isEqualTo(512);
        assertThat(LogText.of(exactly)).isEqualTo(exactly);
        assertThat(LogText.of(exactly + "y")).isEqualTo(exactly);
        assertThat(LogText.of("x".repeat(LogText.MAX_LENGTH - 1) + "\n" + "tail")).isEqualTo(
                "x".repeat(LogText.MAX_LENGTH - 1) + "_");
    }
}
