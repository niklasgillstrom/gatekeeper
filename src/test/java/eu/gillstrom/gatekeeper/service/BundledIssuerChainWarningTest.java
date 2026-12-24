package eu.gillstrom.gatekeeper.service;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The gatekeeper says so at start when the bundled issuer chain is in use
 * (1.9.0). Until 1.8.0 it was used silently whenever no path was set, in the
 * {@code nca} and {@code org} profiles too.
 */
class BundledIssuerChainWarningTest {

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();

    @BeforeEach
    void attach() {
        log.start();
        ((Logger) LoggerFactory.getLogger(IssuerCaValidator.class)).addAppender(log);
    }

    @AfterEach
    void detach() {
        ((Logger) LoggerFactory.getLogger(IssuerCaValidator.class)).detachAppender(log);
    }

    private long warnings() {
        return log.list.stream()
                .filter(event -> event.getLevel() == Level.WARN)
                .filter(event -> event.getFormattedMessage().equals(IssuerCaValidator.BUNDLED_CHAIN_WARNING))
                .count();
    }

    @Test
    void theBundledChainIsNamedAsSuchAtStart() {
        new IssuerCaValidator("");

        assertThat(warnings()).isEqualTo(1);
        assertThat(IssuerCaValidator.BUNDLED_CHAIN_WARNING)
                .contains("gatekeeper.confirmation.issuer-ca-bundle-path is not set")
                .contains("a customer certificate issued under a bank's branch does not validate");
    }

    @Test
    void aBlankOrMissingPathIsTheBundledChainToo() {
        new IssuerCaValidator("  ");
        new IssuerCaValidator(null);

        assertThat(warnings()).isEqualTo(2);
    }

    @Test
    void aConfiguredChainIsNotWarnedAbout(@TempDir Path dir) throws Exception {
        KeyPair key = TestPki.newRsaKeyPair(2048);
        Path bundle = dir.resolve("issuers.pem");
        Files.writeString(bundle, TestPki.toPem(TestPki.selfSignedCa(key, "The supervisor's issuer")));

        new IssuerCaValidator(bundle.toString());

        assertThat(warnings()).isZero();
    }
}
