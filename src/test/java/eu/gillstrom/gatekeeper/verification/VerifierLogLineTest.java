package eu.gillstrom.gatekeeper.verification;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A malformed attestation is logged on one line and without a stack trace
 * (1.9.0). Until 1.8.0 each one wrote a trace of some forty lines, and the
 * exception's message, which can repeat the caller's text, went into the log
 * as it came.
 */
class VerifierLogLineTest {

    private final ListAppender<ILoggingEvent> yubicoLog = new ListAppender<>();
    private final ListAppender<ILoggingEvent> securosysLog = new ListAppender<>();
    private PublicKey key;

    @BeforeEach
    void attach() throws Exception {
        yubicoLog.start();
        securosysLog.start();
        ((Logger) LoggerFactory.getLogger(YubicoVerifier.class)).addAppender(yubicoLog);
        ((Logger) LoggerFactory.getLogger(SecurosysVerifier.class)).addAppender(securosysLog);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        key = generator.generateKeyPair().getPublic();
    }

    @AfterEach
    void detach() {
        ((Logger) LoggerFactory.getLogger(YubicoVerifier.class)).detachAppender(yubicoLog);
        ((Logger) LoggerFactory.getLogger(SecurosysVerifier.class)).detachAppender(securosysLog);
    }

    private static void assertOneLineWithoutATrace(ListAppender<ILoggingEvent> log, String start) {
        assertThat(log.list).isNotEmpty();
        ILoggingEvent event = log.list.get(log.list.size() - 1);
        assertThat(event.getFormattedMessage()).startsWith(start).doesNotContain("\n").doesNotContain("\r");
        assertThat(event.getThrowableProxy()).as("no stack trace").isNull();
    }

    @Test
    void aMalformedYubicoAttestationIsOneLogLine() {
        var result = new YubicoVerifier().verifyYubicoAttestation(
                List.of("-----BEGIN CERTIFICATE-----\nnot base64\r\nforged line\n-----END CERTIFICATE-----"), key);

        assertThat(result.isValid()).isFalse();
        assertOneLineWithoutATrace(yubicoLog, "Yubico attestation verification threw: ");
    }

    @Test
    void aMalformedSecurosysAttestationIsOneLogLine() {
        var result = new SecurosysVerifier().verifySecurosysAttestation(
                "not base64\r\nforged line", "not base64 either",
                List.of("-----BEGIN CERTIFICATE-----\nnot base64\r\nforged line\n-----END CERTIFICATE-----"), key);

        assertThat(result.isValid()).isFalse();
        assertOneLineWithoutATrace(securosysLog, "Securosys attestation verification threw: ");
    }
}
