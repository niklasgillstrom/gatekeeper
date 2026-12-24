package eu.gillstrom.gatekeeper.service;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import eu.gillstrom.gatekeeper.audit.AuditLog;
import eu.gillstrom.gatekeeper.controller.GatekeeperController;
import eu.gillstrom.gatekeeper.controller.HealthStatus;
import eu.gillstrom.gatekeeper.signing.EphemeralReceiptSigner;
import eu.gillstrom.gatekeeper.signing.ReceiptSigner;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import eu.gillstrom.gatekeeper.util.CertificateValidity;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The gatekeeper says when its signing certificate has run out or is about
 * to, in its log at start and in the health answer, and goes on signing
 * (1.9.0). Until 1.8.0 nothing looked at the certificate's dates.
 */
class SigningCertificateValidityTest {

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();

    @BeforeEach
    void attach() {
        log.start();
        ((Logger) LoggerFactory.getLogger(GatekeeperKeyDirectory.class)).addAppender(log);
    }

    @AfterEach
    void detach() {
        ((Logger) LoggerFactory.getLogger(GatekeeperKeyDirectory.class)).detachAppender(log);
    }

    /** A signer whose certificate is valid from {@code from} for {@code period}. */
    private static ReceiptSigner signerValid(Instant from, Duration period) throws Exception {
        KeyPair key = TestPki.newRsaKeyPair(2048);
        X500Name subject = new X500Name("CN=TEST-NCA-SEAL");
        X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(subject, BigInteger.valueOf(42), Date.from(from),
                        Date.from(from.plus(period)), subject, key.getPublic())
                        .build(new JcaContentSignerBuilder("SHA256withRSA").build(key.getPrivate())));
        ReceiptSigner signer = mock(ReceiptSigner.class);
        when(signer.getSigningCertificatePem()).thenReturn(TestPki.toPem(certificate));
        return signer;
    }

    private List<String> warnings() {
        return log.list.stream().filter(event -> event.getLevel() == Level.WARN)
                .map(ILoggingEvent::getFormattedMessage).toList();
    }

    private static GatekeeperKeyDirectory directory(ReceiptSigner signer) {
        GatekeeperKeyDirectory directory = new GatekeeperKeyDirectory(signer, "");
        directory.initialise();
        return directory;
    }

    @Test
    void anExpiredSigningCertificateIsNamedAtStartAndTheStartGoesOn() throws Exception {
        Instant from = Instant.now().minus(Duration.ofDays(400)).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        GatekeeperKeyDirectory directory = directory(signerValid(from, Duration.ofDays(365)));

        assertThat(warnings()).singleElement().asString()
                .startsWith("GatekeeperKeyDirectory: the active signing certificate is EXPIRED (valid from " + from
                        + " until " + from.plus(Duration.ofDays(365)) + "). Receipts and verdicts are still signed");
        assertThat(directory.activeKeys()).as("the key is registered all the same").hasSize(1);
        assertThat(directory.activeCertificateValidity(Instant.now())).isEqualTo(CertificateValidity.EXPIRED);
        assertThat(directory.activeCertificateNotAfter()).isEqualTo(from.plus(Duration.ofDays(365)));
    }

    @Test
    void aCertificateWithLessThanThirtyDaysLeftIsNamedToo() throws Exception {
        directory(signerValid(Instant.now().minus(Duration.ofDays(350)), Duration.ofDays(365)));

        assertThat(warnings()).singleElement().asString().contains("is EXPIRES_SOON (valid from");
    }

    @Test
    void aCertificateThatIsNotYetValidIsNamedToo() throws Exception {
        directory(signerValid(Instant.now().plus(Duration.ofDays(2)), Duration.ofDays(365)));

        assertThat(warnings()).singleElement().asString().contains("is NOT_YET_VALID (valid from");
    }

    @Test
    void aCertificateWellWithinItsPeriodIsNotWarnedAbout() throws Exception {
        GatekeeperKeyDirectory directory = directory(
                signerValid(Instant.now().minus(Duration.ofDays(10)), Duration.ofDays(365)));

        assertThat(warnings()).isEmpty();
        assertThat(directory.activeCertificateValidity(Instant.now())).isEqualTo(CertificateValidity.VALID);
        assertThat(directory.activeCertificateValidity(Instant.now().plus(Duration.ofDays(400))))
                .as("the answer is for the moment asked about").isEqualTo(CertificateValidity.EXPIRED);
    }

    @Test
    void theEphemeralSignersOneDayCertificateIsNotWarnedAbout() {
        GatekeeperKeyDirectory directory = directory(new EphemeralReceiptSigner(2048));

        assertThat(warnings()).isEmpty();
        assertThat(directory.activeCertificateValidity(Instant.now())).isEqualTo(CertificateValidity.EXPIRES_SOON);
    }

    @Test
    void theHealthAnswerStatesTheValidityAtTheTimeOfTheRequest() throws Exception {
        Instant from = Instant.now().minus(Duration.ofDays(400)).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        ReceiptSigner signer = signerValid(from, Duration.ofDays(365));
        AuditLog auditLog = mock(AuditLog.class);
        when(auditLog.head()).thenReturn(Optional.empty());
        when(auditLog.cachedIntegrityStatus()).thenReturn(new AuditLog.IntegrityStatus(true, Instant.now()));
        GatekeeperController controller = new GatekeeperController(directory(signer), auditLog, signer, "configured");

        HealthStatus health = controller.health().getBody();

        assertThat(health.signingCertificateValidity()).isEqualTo("EXPIRED");
        assertThat(health.signingCertificateNotAfter()).isEqualTo(from.plus(Duration.ofDays(365)));
        assertThat(health.chainIntact()).as("the rest of the answer is as before").isTrue();
    }
}
