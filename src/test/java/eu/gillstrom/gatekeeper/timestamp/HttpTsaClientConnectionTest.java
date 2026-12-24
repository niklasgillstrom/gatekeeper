package eu.gillstrom.gatekeeper.timestamp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.bouncycastle.asn1.cmp.PKIFreeText;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.tsp.TimeStampResp;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.security.MessageDigest;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * What {@link HttpTsaClient} sends and accepts, against an HTTP server on the
 * loopback interface, and how it reads a {@code TimeStampResp}.
 */
class HttpTsaClientConnectionTest {

    private static TestTsa tsa;
    private static final byte[] IMPRINT = sha256("head");

    @BeforeAll
    static void startTsa() throws Exception {
        tsa = new TestTsa();
    }

    private static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private HttpServer server;
    private final AtomicReference<HttpExchange> seen = new AtomicReference<>();
    private volatile int status = 200;
    private volatile UnaryOperator<byte[]> answer = HttpTsaClientConnectionTest::respond;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.compareAndSet(null, exchange);
            byte[] body = answer.apply(exchange.getRequestBody().readAllBytes());
            exchange.getResponseHeaders().add("Location", "/elsewhere");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    private HttpTsaClient client() {
        return new HttpTsaClient("http://127.0.0.1:" + server.getAddress().getPort() + "/tsr", null, 1000, 20_000);
    }

    private static byte[] respond(byte[] request) {
        try {
            return tsa.respond(request);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void oneFixedLengthPostWithTheRfc3161MediaTypes() throws Exception {
        assertThat(client().timestamp(IMPRINT)).isNotEmpty();

        HttpExchange exchange = seen.get();
        assertThat(exchange.getRequestMethod()).isEqualTo("POST");
        assertThat(exchange.getRequestURI()).hasToString("/tsr");
        assertThat(exchange.getProtocol()).isEqualTo("HTTP/1.1");
        assertThat(exchange.getRequestHeaders().getFirst("Content-Type")).isEqualTo("application/timestamp-query");
        assertThat(exchange.getRequestHeaders().getFirst("Accept")).isEqualTo("application/timestamp-reply");
        assertThat(exchange.getRequestHeaders().getFirst("Content-Length")).as("not chunked").isNotNull();
    }

    @Test
    void theClientIsHttp11FollowsNoRedirectAndHasTheConnectTimeout() {
        HttpClient http = client().http();

        assertThat(http.version()).isEqualTo(HttpClient.Version.HTTP_1_1);
        assertThat(http.followRedirects()).isEqualTo(HttpClient.Redirect.NEVER);
        assertThat(http.connectTimeout()).contains(Duration.ofMillis(1000));
    }

    @Test
    void anotherStatusIsAnIoException() {
        for (int other : new int[] {503, 307, 201}) {
            status = other;
            assertThatThrownBy(() -> client().timestamp(IMPRINT)).isInstanceOf(IOException.class)
                    .hasMessageEndingWith("/tsr answered HTTP " + other);
        }
    }

    @Test
    void aResponseOfExactlyTheLimitIsReadAndOneByteMoreIsRefused() {
        answer = body -> new byte[HttpTsaClient.MAX_RESPONSE_BYTES];
        assertThatThrownBy(() -> client().timestamp(IMPRINT))
                .isInstanceOf(IOException.class).hasMessageNotContaining("exceeds");

        answer = body -> new byte[HttpTsaClient.MAX_RESPONSE_BYTES + 1];
        assertThatThrownBy(() -> client().timestamp(IMPRINT)).isInstanceOf(IOException.class)
                .hasMessage("the answer exceeds " + HttpTsaClient.MAX_RESPONSE_BYTES + " bytes");
    }

    @Test
    void aUrlWithoutAHostOrWithAnotherSchemeIsRefusedAtStartUp() {
        assertThatThrownBy(() -> new HttpTsaClient("https:tsa.test", null, 1, 1))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("TSA URL names no host: https:tsa.test");
        assertThatThrownBy(() -> new HttpTsaClient("ftp://tsa.test", null, 1, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("TSA URL must be http or https: ftp://tsa.test");
        assertThatThrownBy(() -> new HttpTsaClient("https://tsa test", null, 1, 1))
                .isInstanceOf(IllegalArgumentException.class);
        new HttpTsaClient(" HTTP://tsa.test ", " ", 1, 1);
    }

    @Test
    void aResponseToAnotherRequestDoesNotValidate() throws Exception {
        TimeStampRequestGenerator g = new TimeStampRequestGenerator();
        g.setCertReq(true);
        TimeStampRequest mine = g.generate(TSPAlgorithms.SHA256, IMPRINT, BigInteger.ONE);
        TimeStampRequest other = g.generate(TSPAlgorithms.SHA256, IMPRINT, BigInteger.TWO);

        assertThatThrownBy(() -> HttpTsaClient.tokenFrom(mine, tsa.respond(other.getEncoded())))
                .isInstanceOf(IOException.class)
                .hasMessageStartingWith("TSA response did not validate against the request");
    }

    @Test
    void aRefusalIsReportedWithItsStatusAndTextWhenThereIsOne() throws Exception {
        TimeStampRequest request = new TimeStampRequestGenerator().generate(TSPAlgorithms.SHA256, IMPRINT);
        byte[] withText = new TimeStampResp(new PKIStatusInfo(PKIStatus.rejection, new PKIFreeText("unsupported")),
                null).getEncoded();
        byte[] withoutText = new TimeStampResp(new PKIStatusInfo(PKIStatus.rejection), null).getEncoded();

        assertThatThrownBy(() -> HttpTsaClient.tokenFrom(request, withText))
                .isInstanceOf(IOException.class).hasMessage("TSA refused the request: status=2 (unsupported)");
        assertThatThrownBy(() -> HttpTsaClient.tokenFrom(request, withoutText))
                .isInstanceOf(IOException.class).hasMessage("TSA refused the request: status=2");
    }

    @Test
    void bothTimeoutsMustBePositive() {
        assertThatThrownBy(() -> new HttpTsaClient("https://tsa.test", null, 0, 1))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("TSA timeouts must be > 0");
        assertThatThrownBy(() -> new HttpTsaClient("https://tsa.test", null, 1, 0))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("TSA timeouts must be > 0");
        new HttpTsaClient("https://tsa.test", null, 1, 1);
    }
}
