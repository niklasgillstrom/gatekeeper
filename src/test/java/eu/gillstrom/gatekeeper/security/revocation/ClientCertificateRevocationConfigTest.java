package eu.gillstrom.gatekeeper.security.revocation;

import eu.gillstrom.gatekeeper.testsupport.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** How the revocation check of client certificates is set up from its settings (1.9.0). */
class ClientCertificateRevocationConfigTest {

    @TempDir
    Path dir;

    private final ClientCertificateRevocationConfig config = new ClientCertificateRevocationConfig();

    @AfterEach
    void stop() {
        config.stop();
    }

    private Path trustStore(String type, String password) throws Exception {
        KeyPair key = TestPki.newRsaKeyPair(2048);
        X509Certificate ca = TestPki.selfSignedCa(key, "Client CA");
        X509Certificate second = TestPki.selfSignedCa(TestPki.newRsaKeyPair(2048), "Second client CA");
        KeyStore store = KeyStore.getInstance(type);
        store.load(null, null);
        store.setCertificateEntry("client-ca", ca);
        store.setCertificateEntry("second", second);
        store.setKeyEntry("a-key", key.getPrivate(), password.toCharArray(), new X509Certificate[] {ca});
        Path file = dir.resolve("trust." + type.toLowerCase());
        try (OutputStream out = Files.newOutputStream(file)) {
            store.store(out, password.toCharArray());
        }
        return file;
    }

    @Test
    void theTrustAnchorsAreTheCertificatesOfTheTlsTrustStore() throws Exception {
        Path store = trustStore("PKCS12", "changeit");

        Set<TrustAnchor> anchors = ClientCertificateRevocationConfig.anchors("file:" + store, "changeit", "PKCS12");

        assertThat(anchors).extracting(anchor -> anchor.getTrustedCert().getSubjectX500Principal().getName())
                .containsExactlyInAnyOrder("CN=Client CA", "CN=Second client CA", "CN=Client CA");
        assertThat(ClientCertificateRevocationConfig.anchors("file:" + store, "changeit", ""))
                .as("the JDK's default store type when none is set").hasSize(anchors.size());
    }

    @Test
    void withoutATrustStoreThereAreNoAnchors() throws Exception {
        assertThat(ClientCertificateRevocationConfig.anchors("", "", "")).isEmpty();
        assertThat(ClientCertificateRevocationConfig.anchors(null, null, null)).isEmpty();
        assertThat(ClientCertificateRevocationConfig.anchors("   ", "x", "PKCS12")).isEmpty();
    }

    @Test
    void aTrustStoreThatCannotBeReadGivesNoAnchorsAndDoesNotStopTheStart() throws Exception {
        Path store = trustStore("PKCS12", "changeit");

        assertThat(ClientCertificateRevocationConfig.readableAnchors("file:" + dir.resolve("no-such-store"),
                "changeit", "PKCS12")).isEmpty();
        assertThat(ClientCertificateRevocationConfig.readableAnchors("file:" + store, "wrong", "PKCS12")).isEmpty();
        assertThat(ClientCertificateRevocationConfig.readableAnchors("file:" + store, "changeit", "PKCS12"))
                .hasSize(3);

        ClientCertificateRevocation revocation = config.clientCertificateRevocation(true, 3600,
                dir.resolve("revoked.jsonl").toString(), "file:" + dir.resolve("no-such-store"), "", "PKCS12");
        assertThat(revocation.health().enabled()).isTrue();
    }

    @Test
    void anIntervalUnderAMinuteStopsTheStart() {
        assertThat(ClientCertificateRevocationConfig.MIN_INTERVAL_SECONDS).isEqualTo(60);
        assertThatThrownBy(() -> config.clientCertificateRevocation(true, 59,
                dir.resolve("revoked.jsonl").toString(), "", "", ""))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("gatekeeper.security.mtls.revocation.interval-seconds is 59; it must be at least 60");
    }

    @Test
    void theCheckIsOnAtTheShortestIntervalAndReadsItsFile() throws Exception {
        Path store = trustStore("PKCS12", "changeit");
        Path revoked = dir.resolve("revoked.jsonl");
        Files.writeString(revoked, "{\"fingerprintSha256\":\"" + "ab".repeat(32)
                + "\",\"seenRevokedAt\":\"2026-12-01T00:00:00Z\"}\n");

        ClientCertificateRevocation revocation = config.clientCertificateRevocation(true, 60, revoked.toString(),
                "file:" + store, "changeit", "PKCS12");

        assertThat(revocation.health())
                .isEqualTo(new ClientCertificateRevocation.Health(true, 0, 1, 0, null));
    }

    @Test
    void switchedOffItReadsNoFileAndAsksNoTrustStore() throws Exception {
        Path revoked = dir.resolve("revoked.jsonl");
        Files.writeString(revoked, "not a record\n");

        ClientCertificateRevocation revocation = config.clientCertificateRevocation(false, 3600,
                revoked.toString(), "file:" + dir.resolve("no-such-store"), "", "");

        assertThat(revocation.health())
                .isEqualTo(new ClientCertificateRevocation.Health(false, 0, 0, 0, null));
    }

    @Test
    void stoppingBeforeAnythingWasSetUpDoesNothing() {
        new ClientCertificateRevocationConfig().stop();
    }
}
