package eu.gillstrom.gatekeeper.util;

import eu.gillstrom.gatekeeper.util.BoundedExchange.LimitedBody;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The bound on the time and the size of a whole answer, against a peer that keeps to neither. */
class BoundedExchangeTest {

    private static final Duration AMPLE = Duration.ofSeconds(20);

    private final HttpClient http = HttpClient.newHttpClient();
    private ServerSocket server;
    /** Counted down when the peer finds its connection closed. */
    private final CountDownLatch hungUp = new CountDownLatch(1);

    @AfterEach
    void close() throws IOException {
        if (server != null) {
            server.close();
        }
    }

    private interface Peer {
        void answer(OutputStream out) throws Exception;
    }

    /** A peer that reads the request and then does what {@code peer} says. */
    private HttpRequest to(Peer peer) throws IOException {
        server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(() -> {
            try (Socket connection = server.accept()) {
                connection.getInputStream().read(new byte[8192]);
                peer.answer(connection.getOutputStream());
            } catch (Exception e) {
                hungUp.countDown();
            }
        });
        thread.setDaemon(true);
        thread.start();
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.getLocalPort() + "/")).build();
    }

    private static void head(OutputStream out, int status, int length) throws IOException {
        out.write(("HTTP/1.1 " + status + " X\r\nContent-Length: " + length + "\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    @Test
    void aCompleteAnswerIsReturnedWithItsStatusAndBody() throws Exception {
        HttpRequest request = to(out -> {
            head(out, 503, 8);
            out.write("12345678".getBytes(StandardCharsets.US_ASCII));
        });

        HttpResponse<byte[]> response = BoundedExchange.send(http, request, 8, AMPLE);

        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(response.body()).as("exactly the limit").asString().isEqualTo("12345678");
    }

    /** The headers arrive at once and then a byte every 50 ms: no single read is slow. */
    @Test
    void aPeerThatDripsItsBodyIsCutOffAndHungUpOn() throws Exception {
        HttpRequest request = to(out -> {
            head(out, 200, 100_000);
            for (int i = 0; i < 100_000; i++) {
                out.write('x');
                out.flush();
                Thread.sleep(50);
            }
        });

        long start = System.nanoTime();
        assertThatThrownBy(() -> BoundedExchange.send(http, request, 1 << 20, Duration.ofMillis(400)))
                .isInstanceOf(HttpTimeoutException.class).hasMessage("no complete answer within 400 ms");

        assertThat(Duration.ofNanos(System.nanoTime() - start))
                .isBetween(Duration.ofMillis(390), Duration.ofSeconds(10));
        assertThat(hungUp.await(20, TimeUnit.SECONDS)).as("the exchange is cancelled, not left running").isTrue();
    }

    @Test
    void aBodyOverTheLimitIsRefused() throws Exception {
        HttpRequest request = to(out -> {
            head(out, 200, 9);
            out.write("123456789".getBytes(StandardCharsets.US_ASCII));
        });

        assertThatThrownBy(() -> BoundedExchange.send(http, request, 8, AMPLE))
                .isInstanceOf(IOException.class).hasMessage("the answer exceeds 8 bytes");
    }

    @Test
    void anExchangeThatFailsIsAnIoExceptionWithItsCause() throws Exception {
        HttpRequest request = to(out -> out.write("not http\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));

        assertThatThrownBy(() -> BoundedExchange.send(http, request, 8, AMPLE))
                .isInstanceOf(IOException.class)
                .satisfies(e -> assertThat(e).hasMessage(e.getCause().toString()));
    }

    @Test
    void anInterruptedCallerStopsWaitingHangsUpAndStaysInterrupted() throws Exception {
        HttpRequest request = to(out -> {
            head(out, 200, 100_000);
            for (int i = 0; i < 100_000; i++) {
                out.write('x');
                out.flush();
                Thread.sleep(50);
            }
        });
        CompletableFuture<Object[]> outcome = new CompletableFuture<>();
        Thread caller = new Thread(() -> {
            try {
                outcome.complete(new Object[] {BoundedExchange.send(http, request, 1 << 20, AMPLE), null});
            } catch (Exception e) {
                outcome.complete(new Object[] {e, Thread.currentThread().isInterrupted()});
            }
        });
        caller.start();
        while (caller.getState() != Thread.State.TIMED_WAITING) {
            Thread.sleep(5);
        }
        Thread.sleep(200);
        caller.interrupt();

        Object[] result = outcome.get(10, TimeUnit.SECONDS);
        assertThat(result[0]).isInstanceOf(InterruptedIOException.class)
                .hasToString("java.io.InterruptedIOException: interrupted while waiting for the answer");
        assertThat(result[1]).isEqualTo(true);
        assertThat(hungUp.await(10, TimeUnit.SECONDS)).as("the exchange is cancelled, not left running").isTrue();
    }

    // ---- the subscriber that collects the body --------------------------------------------------

    private static final class Subscription implements Flow.Subscription {
        long requested;
        boolean cancelled;

        @Override
        public void request(long n) {
            requested = n;
        }

        @Override
        public void cancel() {
            cancelled = true;
        }
    }

    private static ByteBuffer buffer(String text) {
        return ByteBuffer.wrap(text.getBytes(StandardCharsets.US_ASCII));
    }

    @Test
    void aBodyIsCollectedInOrderAcrossDeliveriesAndAbandonedWhereItPassesTheLimit() {
        LimitedBody body = new LimitedBody(8);
        Subscription subscription = new Subscription();
        CompletableFuture<byte[]> result = body.getBody().toCompletableFuture();
        body.onSubscribe(subscription);
        assertThat(subscription.requested).as("everything is asked for at once").isEqualTo(Long.MAX_VALUE);

        body.onNext(List.of(buffer("ab"), buffer("cd")));
        body.onNext(List.of(buffer("efgh")));
        assertThat(result).isNotDone();
        assertThat(subscription.cancelled).isFalse();

        body.onNext(List.of(buffer("i"), buffer("j")));
        assertThat(subscription.cancelled).as("the rest of the body is not received").isTrue();
        assertThat(result).isCompletedWithValue(null);
    }

    @Test
    void aBodyThatFailsOnItsWayFailsTheResult() {
        LimitedBody body = new LimitedBody(8);
        body.onSubscribe(new Subscription());
        IOException reset = new IOException("connection reset");

        body.onError(reset);

        assertThatThrownBy(() -> body.getBody().toCompletableFuture().join()).hasCause(reset);
    }
}
