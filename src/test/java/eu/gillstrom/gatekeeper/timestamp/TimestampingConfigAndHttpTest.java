package eu.gillstrom.gatekeeper.timestamp;

import com.sun.net.httpserver.HttpServer;
import eu.gillstrom.gatekeeper.audit.AppendOnlyFileAuditLog;
import eu.gillstrom.gatekeeper.audit.AuditAppendRequest;
import eu.gillstrom.gatekeeper.audit.AuditEntry;
import eu.gillstrom.gatekeeper.signing.EphemeralReceiptSigner;
import org.bouncycastle.tsp.TimeStampToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@link HttpTsaClient} against a TSA served over real HTTP
 * ({@link HttpServer} on the loopback interface), the Spring-property
 * constructor of {@link AuditTimestamping}, and its fail-closed checks.
 */
class TimestampingConfigAndHttpTest {

    @TempDir
    Path tempDir;

    private static TestTsa tsa;
    private HttpServer server;
    private String url;
    private final AtomicInteger status = new AtomicInteger(200);
    private final AtomicInteger delayMillis = new AtomicInteger(0);
    private final AtomicReference<String> seenContentType = new AtomicReference<>();

    @BeforeAll
    static void createTsa() throws Exception {
        tsa = new TestTsa();
    }

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/tsa", exchange -> {
            try (InputStream in = exchange.getRequestBody()) {
                byte[] request = in.readAllBytes();
                seenContentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
                if (delayMillis.get() > 0) {
                    Thread.sleep(delayMillis.get());
                }
                byte[] body = status.get() == 200 ? tsa.respond(request) : "no".getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/timestamp-reply");
                exchange.sendResponseHeaders(status.get(), body.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(body);
                }
            } catch (Exception e) {
                exchange.sendResponseHeaders(500, -1);
            } finally {
                exchange.close();
            }
        });
        server.start();
        url = "http://127.0.0.1:" + server.getAddress().getPort() + "/tsa";
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    private static byte[] sha256(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void aTokenIsObtainedOverHttpAndValidates() throws Exception {
        HttpTsaClient client = new HttpTsaClient(url, "1.3.6.1.4.1.99999.7", 2000, 2000);

        byte[] token = client.timestamp(sha256("ab".repeat(32)));

        assertThat(seenContentType.get()).isEqualTo("application/timestamp-query");
        TimestampTokenVerifier.Verification v = tsa.verifier().verify(token,
                "ab".repeat(32).getBytes(StandardCharsets.UTF_8));
        assertThat(v.valid()).isTrue();
        assertThat(v.policyOid()).as("the requested policy").isEqualTo("1.3.6.1.4.1.99999.7");
        assertThat(new TimeStampToken(new org.bouncycastle.cms.CMSSignedData(token)).getCertificates()
                .getMatches(null)).as("certReq=true").isNotEmpty();
    }

    @Test
    void anHttpErrorOrASlowTsaIsAnIOException() throws Exception {
        status.set(503);
        assertThatThrownBy(() -> new HttpTsaClient(url, null, 2000, 2000).timestamp(sha256("x")))
                .isInstanceOf(IOException.class).hasMessageContaining("HTTP 503");

        status.set(200);
        delayMillis.set(1500);
        assertThatThrownBy(() -> new HttpTsaClient(url, null, 2000, 200).timestamp(sha256("x")))
                .isInstanceOf(IOException.class);
    }

    @Test
    void theAuditLogTimestampsEntriesThroughTheConfiguredHttpTsa() throws Exception {
        Path trust = tsa.writeTrustPem(tempDir.resolve("tsa-trust.pem"));
        Path audit = tempDir.resolve("audit.jsonl");
        AuditTimestamping ts = new AuditTimestamping("entry", url, "SHA-256", "", 2000, 5000, trust.toString(), 3600,
                audit + ".tsa-anchors.jsonl", 300);
        AppendOnlyFileAuditLog log = new AppendOnlyFileAuditLog(audit.toString(), new EphemeralReceiptSigner(2048),
                0, null, ts);
        log.initialise();

        AuditEntry e = log.append(new AuditAppendRequest("CN=fe", "VERIFY", "v-1", "cmVx", null, true));

        assertThat(e.timestampTokenBase64()).isNotNull();
        assertThat(tsa.verifier().verify(Base64.getDecoder().decode(e.timestampTokenBase64()),
                e.thisEntryHashHex().getBytes(StandardCharsets.UTF_8)).valid()).isTrue();
        assertThat(log.verifyChainIntegrity()).isTrue();
        assertThat(Files.exists(Path.of(audit + ".tsa-anchors.jsonl"))).as("entry mode writes no anchor file").isFalse();
    }

    private AuditTimestamping configured(String mode, String tsaUrl, String alg, String trust, long interval) {
        return configured(mode, tsaUrl, alg, trust, interval, 300);
    }

    private AuditTimestamping configured(String mode, String tsaUrl, String alg, String trust, long interval,
                                         long entryTokenToleranceSeconds) {
        return new AuditTimestamping(mode, tsaUrl, alg, "", 1000, 1000, trust, interval,
                tempDir.resolve("a.jsonl.tsa-anchors.jsonl").toString(), entryTokenToleranceSeconds);
    }

    @Test
    void offIsTheDefaultAndTouchesNothing() {
        for (String off : new String[] {"off", "OFF", "false", "", " "}) {
            AuditTimestamping ts = configured(off, "", "SHA-256", "", 0);
            assertThat(ts.mode()).isEqualTo(AuditTimestamping.Mode.OFF);
            assertThat(ts.verifier()).isEmpty();
            assertThat(ts.anchorStore()).isEmpty();
            assertThat(ts.timestampHashHex("ab".repeat(32))).isEmpty();
        }
    }

    @Test
    void misconfigurationStopsStartUp() throws Exception {
        String trust = tsa.writeTrustPem(tempDir.resolve("trust.pem")).toString();
        assertThatThrownBy(() -> configured("sometimes", url, "SHA-256", trust, 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("off, entry or anchor");
        assertThatThrownBy(() -> configured("entry", "", "SHA-256", trust, 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("requires gatekeeper.timestamping.tsa-url");
        assertThatThrownBy(() -> configured("anchor", url, "SHA-256", "", 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("trusted-certs-path");
        assertThatThrownBy(() -> configured("entry", url, "SHA-1", trust, 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("must be SHA-256");
        assertThatThrownBy(() -> configured("anchor", url, "SHA-256", trust, 0))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("anchor-interval-seconds");
        assertThatThrownBy(() -> configured("entry", "ftp://tsa.example", "SHA-256", trust, 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("http or https");
        assertThatThrownBy(() -> configured("entry", url, "SHA-256", tempDir.resolve("none.pem").toString(), 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("trusted-certs-path");
        Path empty = tempDir.resolve("empty.pem");
        Files.writeString(empty, "", StandardCharsets.UTF_8);
        assertThatThrownBy(() -> configured("entry", url, "SHA-256", empty.toString(), 60))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("No certificate");
        assertThatThrownBy(() -> new AuditTimestamping("entry", url, "SHA-256", "not-an-oid", 1000, 1000, trust, 60,
                tempDir.resolve("b").toString(), 300))
                .isInstanceOf(IllegalStateException.class);
        // The tolerance is used by the chain check in every mode, so it is checked in every mode.
        for (String mode : new String[] {"off", "entry", "anchor"}) {
            for (long tolerance : new long[] {0, -1}) {
                assertThatThrownBy(() -> configured(mode, url, "SHA-256", trust, 60, tolerance))
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("entry-token-tolerance-seconds must be > 0");
            }
        }
        assertThat(configured("entry", url, "SHA-256", trust, 60, 1).entryTokenTolerance())
                .isEqualTo(java.time.Duration.ofSeconds(1));
        assertThat(configured("off", "", "SHA-256", "", 0).entryTokenTolerance())
                .isEqualTo(java.time.Duration.ofSeconds(AuditTimestamping.DEFAULT_ENTRY_TOKEN_TOLERANCE_SECONDS));
    }

    @Test
    void trustedCertificatesAloneEnableValidationWithoutContactingATsa() throws Exception {
        String trust = tsa.writeTrustPem(tempDir.resolve("trust-only.pem")).toString();

        AuditTimestamping ts = configured("off", "", "SHA-256", trust, 0);

        assertThat(ts.mode()).isEqualTo(AuditTimestamping.Mode.OFF);
        assertThat(ts.verifier()).isPresent();
        assertThat(ts.anchorStore()).as("anchors on disk can be checked").isPresent();
        assertThat(ts.timestampHashHex("ab".repeat(32))).isEmpty();
    }

    /**
     * In {@code entry} mode the TSA is called under the append lock. Until
     * 1.8.0 the read timeout bounded each read, so a TSA that sent a byte now
     * and then held the lock, and every audited request behind it.
     */
    @Test
    void aTsaThatDripsItsAnswerHoldsAnAppendNoLongerThanTheReadTimeout() throws Exception {
        server.createContext("/drip", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, 100_000);
            try {
                for (int i = 0; i < 200; i++) {
                    exchange.getResponseBody().write('x');
                    exchange.getResponseBody().flush();
                    Thread.sleep(50);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Path trust = tsa.writeTrustPem(tempDir.resolve("tsa-trust.pem"));
        Path audit = tempDir.resolve("drip.jsonl");
        AuditTimestamping ts = new AuditTimestamping("entry", url.replace("/tsa", "/drip"), "SHA-256", "", 300, 300,
                trust.toString(), 3600, audit + ".tsa-anchors.jsonl", 300);
        AppendOnlyFileAuditLog log = new AppendOnlyFileAuditLog(audit.toString(), new EphemeralReceiptSigner(2048),
                0, null, ts);
        log.initialise();

        long start = System.nanoTime();
        AuditEntry e = log.append(new AuditAppendRequest("CN=fe", "VERIFY", "v-1", "cmVx", null, true));

        assertThat(java.time.Duration.ofNanos(System.nanoTime() - start)).isLessThan(java.time.Duration.ofSeconds(5));
        assertThat(e.timestampTokenBase64()).as("written without a token").isNull();
        assertThat(log.untimestampedEntryCount()).hasValue(1);
    }
}
