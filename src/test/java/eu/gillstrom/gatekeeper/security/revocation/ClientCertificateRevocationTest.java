package eu.gillstrom.gatekeeper.security.revocation;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import eu.gillstrom.gatekeeper.security.revocation.RevocationSource.Answer;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The rule for a client certificate its issuer may have revoked (1.9.0):
 * only a known revocation stops it, no request waits for the issuer, and a
 * revocation, once seen, stays. Until 1.8.0 nothing asked the issuer, and a
 * stolen certificate that had been revoked kept its role until it expired.
 */
class ClientCertificateRevocationTest {

    private static final Instant NOW = Instant.parse("2026-12-24T10:00:00Z");

    private static KeyPair caKey;
    private static X509Certificate ca;
    private static X509Certificate issuer;
    private static X509Certificate rail;

    @TempDir
    Path dir;

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();
    private final AtomicReference<Answer> answer = new AtomicReference<>(Answer.GOOD);
    private final List<List<X509Certificate>> asked = new ArrayList<>();
    private final AtomicReference<Instant> time = new AtomicReference<>(NOW);
    private final Clock clock = new Clock() {
        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return time.get();
        }
    };

    @BeforeAll
    static void certificates() throws Exception {
        caKey = TestPki.newRsaKeyPair(2048);
        ca = TestPki.selfSignedCa(caKey, "Client CA");
        issuer = TestPki.endEntity(TestPki.newRsaKeyPair(2048), "ISSUER-1", ca, caKey.getPrivate());
        rail = TestPki.endEntity(TestPki.newRsaKeyPair(2048), "RAIL-1", ca, caKey.getPrivate());
    }

    @BeforeEach
    void attach() {
        log.start();
        ((Logger) LoggerFactory.getLogger(ClientCertificateRevocation.class)).addAppender(log);
    }

    @AfterEach
    void detach() {
        ((Logger) LoggerFactory.getLogger(ClientCertificateRevocation.class)).detachAppender(log);
    }

    private Path file() {
        return dir.resolve("revoked.jsonl");
    }

    /** The check with the issuer asked at once, on the calling thread. */
    private ClientCertificateRevocation revocation(boolean enabled) throws Exception {
        ClientCertificateRevocation revocation = new ClientCertificateRevocation(enabled, chain -> {
            asked.add(chain);
            return answer.get();
        }, file(), clock, Runnable::run);
        revocation.load();
        return revocation;
    }

    private static X509Certificate[] chain(X509Certificate certificate) {
        return new X509Certificate[] {certificate, ca};
    }

    private List<String> logged(Level level) {
        return log.list.stream().filter(event -> event.getLevel() == level)
                .map(ILoggingEvent::getFormattedMessage).toList();
    }

    @Test
    void aCertificateTheIssuerVouchesForIsLetThroughAndFollowed() throws Exception {
        ClientCertificateRevocation revocation = revocation(true);

        assertThat(revocation.isRevoked(chain(issuer))).isFalse();

        assertThat(asked).as("the issuer is asked when the certificate is first seen")
                .containsExactly(List.of(issuer, ca));
        assertThat(revocation.health()).isEqualTo(new ClientCertificateRevocation.Health(true, 1, 0, 0, NOW));
        assertThat(revocation.isRevoked(chain(issuer))).isFalse();
        assertThat(asked).as("a request does not ask again").hasSize(1);
        assertThat(file()).doesNotExist();
    }

    @Test
    void aCertificateTheIssuerHasRevokedIsRefusedFromThenOnAndTheRevocationIsKept() throws Exception {
        ClientCertificateRevocation revocation = revocation(true);
        answer.set(Answer.REVOKED);

        assertThat(revocation.isRevoked(chain(issuer)))
                .as("nothing was known against it when the request came").isFalse();
        assertThat(revocation.isRevoked(chain(issuer))).as("the next request").isTrue();

        assertThat(revocation.health()).isEqualTo(new ClientCertificateRevocation.Health(true, 0, 1, 0, null));
        assertThat(logged(Level.ERROR)).containsExactly("The client certificate 'CN=ISSUER-1' (serial "
                + issuer.getSerialNumber().toString(16) + ") is REVOKED by its issuer. Every request made with it "
                + "is refused from now on.");
        String fingerprint = ClientCertificateRevocation.fingerprint(issuer);
        assertThat(fingerprint).matches("[0-9a-f]{64}");
        assertThat(Files.readAllLines(file(), StandardCharsets.UTF_8)).containsExactly(
                "{\"fingerprintSha256\":\"" + fingerprint + "\",\"subject\":\"CN=ISSUER-1\",\"issuer\":"
                        + "\"CN=Client CA\",\"serialHex\":\"" + issuer.getSerialNumber().toString(16)
                        + "\",\"seenRevokedAt\":\"2026-12-24T10:00:00Z\"}");
        // The issuer is not asked about it again, and another certificate is unaffected.
        answer.set(Answer.GOOD);
        revocation.checkAll();
        assertThat(asked).hasSize(1);
        assertThat(revocation.isRevoked(chain(issuer))).isTrue();
        assertThat(revocation.isRevoked(chain(rail))).isFalse();
    }

    @Test
    void aRevocationOnceSeenStaysAfterARestartWhateverTheIssuerThenSays() throws Exception {
        answer.set(Answer.REVOKED);
        revocation(true).isRevoked(chain(issuer));
        asked.clear();
        answer.set(Answer.UNDETERMINED);

        ClientCertificateRevocation restarted = revocation(true);

        assertThat(restarted.isRevoked(chain(issuer))).as("refused at the first request").isTrue();
        assertThat(asked).as("and the issuer is not asked").isEmpty();
        assertThat(restarted.health().certificatesRevoked()).isEqualTo(1);
        assertThat(restarted.isRevoked(chain(rail))).isFalse();
    }

    @Test
    void aCertificateWithoutAStatementIsLetThroughAndShown() throws Exception {
        ClientCertificateRevocation revocation = revocation(true);
        answer.set(Answer.UNDETERMINED);

        assertThat(revocation.isRevoked(chain(issuer))).isFalse();
        assertThat(revocation.isRevoked(chain(issuer))).isFalse();

        assertThat(revocation.health()).isEqualTo(new ClientCertificateRevocation.Health(true, 1, 0, 1, null));
        assertThat(logged(Level.WARN)).containsExactly("No revocation statement could be had for the client "
                + "certificate 'CN=ISSUER-1'. It is let through: only a known revocation stops a certificate.");
        assertThat(file()).doesNotExist();
    }

    @Test
    void anIssuerThatCannotBeAskedAtAllIsNoStatementEither() throws Exception {
        ClientCertificateRevocation revocation = new ClientCertificateRevocation(true, chain -> {
            throw new IllegalStateException("no route to host");
        }, file(), clock, Runnable::run);

        assertThat(revocation.isRevoked(chain(issuer))).isFalse();
        assertThat(revocation.isRevoked(chain(issuer))).isFalse();
        assertThat(revocation.health().certificatesWithoutStatement()).isEqualTo(1);
    }

    @Test
    void theStateFollowsTheLatestAttemptAndKeepsTheTimeOfTheLatestStatement() throws Exception {
        ClientCertificateRevocation revocation = revocation(true);
        revocation.isRevoked(chain(issuer));
        revocation.isRevoked(chain(rail));
        assertThat(revocation.health()).isEqualTo(new ClientCertificateRevocation.Health(true, 2, 0, 0, NOW));

        time.set(NOW.plusSeconds(3600));
        answer.set(Answer.UNDETERMINED);
        revocation.checkAll();
        assertThat(asked).as("each followed certificate is asked about at the interval").hasSize(4);
        assertThat(revocation.health()).isEqualTo(new ClientCertificateRevocation.Health(true, 2, 0, 2, NOW));

        time.set(NOW.plusSeconds(7200));
        answer.set(Answer.GOOD);
        revocation.checkAll();
        assertThat(revocation.health())
                .isEqualTo(new ClientCertificateRevocation.Health(true, 2, 0, 0, NOW.plusSeconds(7200)));

        // Revoked while it is followed: refused from the check that learns of it.
        answer.set(Answer.REVOKED);
        revocation.checkAll();
        assertThat(revocation.isRevoked(chain(issuer))).isTrue();
        assertThat(revocation.isRevoked(chain(rail))).isTrue();
        assertThat(revocation.health()).isEqualTo(new ClientCertificateRevocation.Health(true, 0, 2, 0, null));
        assertThat(Files.readAllLines(file(), StandardCharsets.UTF_8)).hasSize(2);
    }

    @Test
    void theLatestStatementIsTheLatestOverAllFollowedCertificates() throws Exception {
        AtomicReference<X509Certificate> silentAbout = new AtomicReference<>();
        ClientCertificateRevocation revocation = new ClientCertificateRevocation(true,
                chain -> chain.get(0).equals(silentAbout.get()) ? Answer.UNDETERMINED : Answer.GOOD,
                file(), clock, Runnable::run);
        revocation.load();
        revocation.isRevoked(chain(issuer));
        revocation.isRevoked(chain(rail));

        // Each of the two in turn keeps its older statement while the other gets a new one, so the
        // answer does not depend on the order in which the two are read.
        time.set(NOW.plusSeconds(3600));
        silentAbout.set(rail);
        revocation.checkAll();
        assertThat(revocation.health())
                .isEqualTo(new ClientCertificateRevocation.Health(true, 2, 0, 1, NOW.plusSeconds(3600)));

        time.set(NOW.plusSeconds(7200));
        silentAbout.set(issuer);
        revocation.checkAll();
        assertThat(revocation.health())
                .isEqualTo(new ClientCertificateRevocation.Health(true, 2, 0, 1, NOW.plusSeconds(7200)));
    }

    @Test
    void theFirstCheckRunsWhereItIsSentAndNotInTheRequest() throws Exception {
        List<Runnable> later = new ArrayList<>();
        answer.set(Answer.REVOKED);
        ClientCertificateRevocation revocation = new ClientCertificateRevocation(true, chain -> {
            asked.add(chain);
            return answer.get();
        }, file(), clock, later::add);

        assertThat(revocation.isRevoked(chain(issuer))).isFalse();
        assertThat(revocation.isRevoked(chain(issuer))).isFalse();

        assertThat(asked).as("no request has asked the issuer").isEmpty();
        assertThat(later).as("one check is waiting, however many requests came").hasSize(1);
        assertThat(revocation.health()).isEqualTo(new ClientCertificateRevocation.Health(true, 1, 0, 1, null));
        later.get(0).run();
        assertThat(revocation.isRevoked(chain(issuer))).isTrue();
    }

    @Test
    void switchedOffNothingIsAskedAndNothingRefused() throws Exception {
        answer.set(Answer.REVOKED);
        revocation(true).isRevoked(chain(issuer));
        asked.clear();

        ClientCertificateRevocation off = revocation(false);

        assertThat(off.isRevoked(chain(issuer))).as("not even a revocation on file").isFalse();
        assertThat(off.isRevoked(chain(rail))).isFalse();
        assertThat(asked).isEmpty();
        assertThat(off.health()).isEqualTo(new ClientCertificateRevocation.Health(false, 0, 0, 0, null));
    }

    @Test
    void aRequestWithoutACertificateIsNotRevoked() throws Exception {
        ClientCertificateRevocation revocation = revocation(true);

        assertThat(revocation.isRevoked(null)).isFalse();
        assertThat(revocation.isRevoked(new X509Certificate[0])).isFalse();
        assertThat(asked).isEmpty();
    }

    @Test
    void noMoreThanAHundredCertificatesAreFollowed() throws Exception {
        ClientCertificateRevocation revocation = revocation(true);
        KeyPair key = TestPki.newRsaKeyPair(2048);
        for (int i = 0; i < ClientCertificateRevocation.MAX_FOLLOWED; i++) {
            revocation.isRevoked(chain(TestPki.endEntity(key, "PARTY-" + i, ca, caKey.getPrivate())));
        }
        assertThat(ClientCertificateRevocation.MAX_FOLLOWED).isEqualTo(100);
        assertThat(revocation.health().certificatesFollowed()).isEqualTo(100);
        assertThat(logged(Level.WARN)).isEmpty();
        asked.clear();

        assertThat(revocation.isRevoked(chain(issuer))).isFalse();

        assertThat(asked).as("the issuer is not asked about the one too many").isEmpty();
        assertThat(revocation.health().certificatesFollowed()).isEqualTo(100);
        assertThat(logged(Level.WARN)).containsExactly("Revocation of the client certificate 'CN=ISSUER-1' is not "
                + "followed: 100 certificates are followed already");
    }

    @Test
    void aRevocationThatCannotBeWrittenIsStillEnforced() throws Exception {
        Path notADirectory = Files.writeString(dir.resolve("a-file"), "x");
        answer.set(Answer.REVOKED);
        ClientCertificateRevocation revocation = new ClientCertificateRevocation(true, chain -> answer.get(),
                notADirectory.resolve("revoked.jsonl"), clock, Runnable::run);

        revocation.isRevoked(chain(issuer));

        assertThat(revocation.isRevoked(chain(issuer))).isTrue();
        assertThat(logged(Level.ERROR)).hasSize(2);
        assertThat(logged(Level.ERROR).get(1)).startsWith("The revocation of the client certificate 'CN=ISSUER-1' "
                + "could not be written to ").endsWith("It is refused until this process stops and will have to be "
                + "seen again after a restart.");
    }

    @Test
    void whatAnAppendLeftUnfinishedIsIgnoredAndTheRestIsRead() throws Exception {
        String fingerprint = ClientCertificateRevocation.fingerprint(issuer);
        Files.writeString(file(), "{\"fingerprintSha256\":\"" + fingerprint
                + "\",\"seenRevokedAt\":\"2026-12-01T00:00:00Z\"}\n\n{\"fingerprintSha256\":\"ab", StandardCharsets.UTF_8);

        ClientCertificateRevocation revocation = revocation(true);

        assertThat(revocation.isRevoked(chain(issuer))).isTrue();
        assertThat(revocation.health().certificatesRevoked()).isEqualTo(1);
        assertThat(logged(Level.WARN)).singleElement().asString()
                .startsWith("Revoked client certificates: line 3 of ").endsWith("is the remains of an append "
                        + "that did not complete and is ignored");
        // The remains get no newline, which would make them a line that stops the next start;
        // the next revocation that is written replaces them.
        assertThat(Files.readString(file(), StandardCharsets.UTF_8)).endsWith("{\"fingerprintSha256\":\"ab");
        answer.set(Answer.REVOKED);
        revocation.isRevoked(chain(rail));
        assertThat(Files.readAllLines(file(), StandardCharsets.UTF_8)).hasSize(3)
                .last().asString().contains(ClientCertificateRevocation.fingerprint(rail));
        ClientCertificateRevocation restarted = revocation(true);
        assertThat(restarted.isRevoked(chain(issuer))).isTrue();
        assertThat(restarted.isRevoked(chain(rail))).isTrue();
    }

    @Test
    void aLastRecordWithoutItsNewlineIsReadAndGivenOne() throws Exception {
        String fingerprint = ClientCertificateRevocation.fingerprint(issuer);
        Files.writeString(file(), "{\"fingerprintSha256\":\"" + fingerprint
                + "\",\"seenRevokedAt\":\"2026-12-01T00:00:00Z\"}", StandardCharsets.UTF_8);

        ClientCertificateRevocation revocation = revocation(true);

        assertThat(revocation.isRevoked(chain(issuer))).isTrue();
        assertThat(Files.readString(file(), StandardCharsets.UTF_8)).endsWith("\n");
        assertThat(logged(Level.WARN)).singleElement().asString()
                .startsWith("Revoked client certificates: the last record of ");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "not a record",
        "{\"seenRevokedAt\":\"2026-12-01T00:00:00Z\"}",
        "{\"fingerprintSha256\":\"ABCDEF\",\"seenRevokedAt\":\"2026-12-01T00:00:00Z\"}",
        "{\"fingerprintSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
        "{\"fingerprintSha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                + "\"seenRevokedAt\":\"yesterday\"}"})
    void aLineThatIsNotARecordStopsTheStart(String line) throws Exception {
        Files.writeString(file(), line + "\n", StandardCharsets.UTF_8);

        assertThatThrownBy(() -> revocation(true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(": line 1 is not a record (")
                .hasMessageEndingWith("Refusing to start: without the line, the revoked certificate it names "
                        + "would be let through again.");
    }

    @Test
    void theFileOfRevocationsIsHeldForThisProcess() throws Exception {
        revocation(true);

        assertThat(eu.gillstrom.gatekeeper.util.JournalLock.isHeld(file())).isTrue();
        assertThat(file()).as("no file until there is a revocation to keep").doesNotExist();
    }
}
