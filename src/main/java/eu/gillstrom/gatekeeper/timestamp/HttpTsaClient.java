package eu.gillstrom.gatekeeper.timestamp;

import eu.gillstrom.gatekeeper.util.BoundedExchange;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Objects;

/**
 * RFC 3161 client over HTTP (RFC 3161 §3.4): POSTs a DER
 * {@code TimeStampReq} as {@code application/timestamp-query} and expects a
 * DER {@code TimeStampResp} as {@code application/timestamp-reply}.
 *
 * <p>Every request asks for the TSA certificate ({@code certReq=true}) and
 * carries a fresh 64-bit nonce; when a policy OID is configured it is sent
 * as {@code reqPolicy}. The response is checked with BouncyCastle's
 * {@link TimeStampResponse#validate(TimeStampRequest)} — status, nonce,
 * message imprint and, if requested, policy — and anything other than
 * {@code granted} or {@code grantedWithMods} is an {@link IOException}.
 * The token's signature and certificate chain are not checked here; the
 * caller does that with {@link TimestampTokenVerifier}.</p>
 *
 * <p>The read timeout bounds the whole exchange, from connecting to the last
 * byte of the answer ({@link BoundedExchange}). Until 1.8.0 it bounded each
 * read separately, so a TSA that sent one byte at a time could hold the call,
 * and in {@code entry} mode every audited request behind it, for as long as
 * it chose. The response body is read up to {@link #MAX_RESPONSE_BYTES}; a
 * TSA that sends more is treated as failing. Redirects are not followed.</p>
 */
public final class HttpTsaClient implements TsaClient {

    /** Upper bound on the TSA response body. Real responses are a few KiB. */
    static final int MAX_RESPONSE_BYTES = 1 << 20;

    private static final SecureRandom NONCE_RANDOM = new SecureRandom();

    private final URI uri;
    private final ASN1ObjectIdentifier policyOid;
    private final Duration readTimeout;
    private final HttpClient http;

    /**
     * @param tsaUrl {@code http} or {@code https} URL of the TSA
     * @param policyOid requested TSA policy, or {@code null} for the TSA default
     * @param connectTimeoutMillis time to connect, &gt; 0
     * @param readTimeoutMillis time for the whole exchange, connecting included, &gt; 0
     */
    public HttpTsaClient(String tsaUrl, String policyOid, int connectTimeoutMillis, int readTimeoutMillis) {
        Objects.requireNonNull(tsaUrl, "tsaUrl");
        this.uri = URI.create(tsaUrl.trim());
        String scheme = uri.getScheme();
        if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("TSA URL must be http or https: " + tsaUrl);
        }
        if (uri.getHost() == null) {
            throw new IllegalArgumentException("TSA URL names no host: " + tsaUrl);
        }
        this.policyOid = policyOid == null || policyOid.isBlank() ? null : new ASN1ObjectIdentifier(policyOid.trim());
        if (connectTimeoutMillis <= 0 || readTimeoutMillis <= 0) {
            throw new IllegalArgumentException("TSA timeouts must be > 0");
        }
        this.readTimeout = Duration.ofMillis(readTimeoutMillis);
        this.http = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofMillis(connectTimeoutMillis))
                .build();
    }

    /** The client the requests are sent with; for tests. */
    HttpClient http() {
        return http;
    }

    @Override
    public byte[] timestamp(byte[] sha256Imprint) throws IOException {
        if (sha256Imprint == null || sha256Imprint.length != 32) {
            throw new IllegalArgumentException("SHA-256 imprint must be 32 bytes");
        }
        TimeStampRequestGenerator generator = new TimeStampRequestGenerator();
        generator.setCertReq(true);
        if (policyOid != null) {
            generator.setReqPolicy(policyOid);
        }
        BigInteger nonce = new BigInteger(64, NONCE_RANDOM);
        TimeStampRequest request = generator.generate(TSPAlgorithms.SHA256, sha256Imprint, nonce);

        HttpResponse<byte[]> response = BoundedExchange.send(http, HttpRequest.newBuilder(uri)
                .header("Content-Type", "application/timestamp-query")
                .header("Accept", "application/timestamp-reply")
                .POST(HttpRequest.BodyPublishers.ofByteArray(request.getEncoded()))
                .build(), MAX_RESPONSE_BYTES, readTimeout);
        if (response.statusCode() != 200) {
            throw new IOException("TSA " + uri + " answered HTTP " + response.statusCode());
        }
        return tokenFrom(request, response.body());
    }

    /**
     * Parse and check a {@code TimeStampResp} against the request it answers
     * and return the DER token. Package-private for tests.
     */
    static byte[] tokenFrom(TimeStampRequest request, byte[] responseBytes) throws IOException {
        try {
            TimeStampResponse response = new TimeStampResponse(responseBytes);
            response.validate(request);
            int status = response.getStatus();
            if (status != PKIStatus.GRANTED && status != PKIStatus.GRANTED_WITH_MODS) {
                throw new IOException("TSA refused the request: status=" + status
                        + (response.getStatusString() == null ? "" : " (" + response.getStatusString() + ")"));
            }
            TimeStampToken token = response.getTimeStampToken();
            if (token == null) {
                throw new IOException("TSA response carries no token");
            }
            return token.getEncoded();
        } catch (TSPException e) {
            throw new IOException("TSA response did not validate against the request: " + e.getMessage(), e);
        } catch (IllegalArgumentException | ClassCastException e) {
            throw new IOException("TSA response could not be parsed: " + e.getMessage(), e);
        }
    }
}
