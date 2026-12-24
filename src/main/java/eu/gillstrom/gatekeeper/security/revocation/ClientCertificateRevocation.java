package eu.gillstrom.gatekeeper.security.revocation;

import eu.gillstrom.gatekeeper.security.revocation.RevocationSource.Answer;
import eu.gillstrom.gatekeeper.util.JournalAppender;
import eu.gillstrom.gatekeeper.util.JournalLock;
import eu.gillstrom.gatekeeper.util.LogText;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;

/**
 * Whether a client certificate that logs in over mTLS has been revoked by
 * its issuer (1.9.0).
 *
 * <p>Until 1.8.0 nothing asked. A client certificate that had been stolen
 * and then revoked by its issuer kept its role at the gatekeeper until it
 * expired, or until the operator took its name out of the role mapping.</p>
 *
 * <h2>The rule</h2>
 *
 * <ul>
 *   <li><b>Only a known revocation stops a certificate.</b> A certificate
 *       the issuer has stated to be revoked is refused. One about which no
 *       statement could be had, because the issuer could not be reached, the
 *       statement could not be checked, or the certificate names no place to
 *       ask, is let through, and the fact shows in the log and in
 *       {@code GET /v1/gatekeeper/health}. Refusing on a missing statement
 *       would let whoever can keep the gatekeeper from reaching an issuer
 *       stop issuance and settlement without holding any certificate.</li>
 *   <li><b>No request waits for the issuer.</b> A request is compared with
 *       what is already known. The issuer is asked in the background: when a
 *       certificate is first seen, and then at the configured interval.</li>
 *   <li><b>A revocation, once seen, stays.</b> It is written to a file and
 *       read again at start, and no later statement or failure removes it.
 *       What remains possible is a certificate that is revoked while the
 *       issuer cannot be reached: it works until the issuer answers.</li>
 * </ul>
 *
 * <p>Only the certificates of callers that hold a role are followed
 * ({@link ClientCertificateRevocationFilter}), and at most
 * {@value #MAX_FOLLOWED} of them, so that a holder of some other certificate
 * under the trusted client CAs cannot make the gatekeeper ask its issuer
 * about certificates without end.</p>
 */
public class ClientCertificateRevocation {

    private static final Logger log = LoggerFactory.getLogger(ClientCertificateRevocation.class);

    /** The most certificates whose revocation is followed. */
    public static final int MAX_FOLLOWED = 100;

    /** What {@code GET /v1/gatekeeper/health} reports. */
    public record Health(boolean enabled, int certificatesFollowed, int certificatesRevoked,
                         int certificatesWithoutStatement, Instant latestStatementAt) {
    }

    /** A certificate whose revocation is followed. */
    private static final class Followed {
        private final List<X509Certificate> chain;
        private volatile Instant statementAt;
        private volatile boolean withoutStatement = true;

        private Followed(List<X509Certificate> chain) {
            this.chain = chain;
        }
    }

    private final boolean enabled;
    private final RevocationSource source;
    private final Path revokedFile;
    private final JournalAppender journal;
    private final Clock clock;
    private final Executor firstCheck;
    private final JsonMapper json = JsonMapper.builder().build();
    private final Map<String, Followed> followed = new ConcurrentHashMap<>();
    /** Fingerprints of certificates seen revoked, with the time that was seen. */
    private final Map<String, Instant> revoked = new ConcurrentHashMap<>();

    /**
     * @param enabled {@code false} turns the whole check off: nothing is asked and nothing refused
     * @param revokedFile where a revocation, once seen, is kept
     * @param firstCheck runs the first check of a certificate that has just been seen
     */
    public ClientCertificateRevocation(boolean enabled, RevocationSource source, Path revokedFile, Clock clock,
                                       Executor firstCheck) {
        this.enabled = enabled;
        this.source = source;
        this.revokedFile = revokedFile;
        this.journal = new JournalAppender(revokedFile);
        this.clock = clock;
        this.firstCheck = firstCheck;
    }

    /**
     * Read the revocations seen before this start. A line that is not a
     * record stops the start: without it a revoked certificate would be let
     * through again. What follows the last newline is the remains of an
     * append that did not complete and is ignored.
     */
    public void load() throws IOException {
        if (!enabled) {
            return;
        }
        JournalLock.hold(revokedFile, "gatekeeper.security.mtls.revocation.path");
        if (Files.notExists(revokedFile)) {
            return;
        }
        boolean[] remains = new boolean[1];
        journal.forEachLine((number, line, whole) -> {
            if (line.isBlank()) {
                return;
            }
            try {
                JsonNode record = json.readTree(line);
                String fingerprint = record.path("fingerprintSha256").asString("");
                if (!fingerprint.matches("[0-9a-f]{64}")) {
                    throw new IllegalArgumentException("no fingerprintSha256");
                }
                revoked.put(fingerprint, Instant.parse(record.path("seenRevokedAt").asString("")));
            } catch (JacksonException | IllegalArgumentException | java.time.DateTimeException e) {
                if (!whole) {
                    // The next append removes it (JournalAppender).
                    remains[0] = true;
                    log.warn("Revoked client certificates: line {} of {} is the remains of an append that did "
                            + "not complete and is ignored", number, revokedFile);
                    return;
                }
                throw new IllegalStateException("Revoked client certificates " + revokedFile.toAbsolutePath()
                        + ": line " + number + " is not a record (" + e.getMessage() + "). Refusing to start: "
                        + "without the line, the revoked certificate it names would be let through again.", e);
            }
        });
        // A whole last record without its newline was read above; without the
        // newline the next append would take it for such remains and remove it.
        if (!remains[0] && journal.terminateLastLine()) {
            log.warn("Revoked client certificates: the last record of {} was not followed by a newline; one "
                    + "was added", revokedFile);
        }
        log.info("Revoked client certificates: {} read from {}", revoked.size(), revokedFile);
    }

    /**
     * Whether the client certificate at the head of {@code chain} is known
     * to be revoked. A certificate not seen before starts being followed and
     * is answered {@code false}: nothing is known against it yet.
     *
     * @param chain the client's certificates as received in the TLS handshake, its own first
     */
    public boolean isRevoked(X509Certificate[] chain) {
        if (!enabled || chain == null || chain.length == 0) {
            return false;
        }
        String fingerprint = fingerprint(chain[0]);
        if (revoked.containsKey(fingerprint)) {
            return true;
        }
        if (!followed.containsKey(fingerprint)) {
            if (followed.size() >= MAX_FOLLOWED) {
                log.warn("Revocation of the client certificate '{}' is not followed: {} certificates are "
                        + "followed already", LogText.of(chain[0].getSubjectX500Principal().getName()),
                        MAX_FOLLOWED);
                return false;
            }
            Followed entry = new Followed(List.of(chain));
            if (followed.putIfAbsent(fingerprint, entry) == null) {
                firstCheck.execute(() -> check(fingerprint, entry));
            }
        }
        return false;
    }

    /** Ask the issuer about every certificate that is followed. Run at the configured interval. */
    public void checkAll() {
        followed.forEach(this::check);
    }

    private void check(String fingerprint, Followed entry) {
        X509Certificate certificate = entry.chain.get(0);
        String subject = LogText.of(certificate.getSubjectX500Principal().getName());
        Answer answer;
        try {
            answer = source.ask(entry.chain);
        } catch (RuntimeException e) {
            answer = Answer.UNDETERMINED;
        }
        Instant now = clock.instant();
        switch (answer) {
            case REVOKED -> {
                // In memory first: the refusal must not depend on the file.
                revoked.put(fingerprint, now);
                followed.remove(fingerprint);
                log.error("The client certificate '{}' (serial {}) is REVOKED by its issuer. Every request "
                        + "made with it is refused from now on.", subject, certificate.getSerialNumber().toString(16));
                remember(fingerprint, certificate, now);
            }
            case GOOD -> {
                entry.statementAt = now;
                entry.withoutStatement = false;
            }
            default -> {
                entry.withoutStatement = true;
                log.warn("No revocation statement could be had for the client certificate '{}'. It is let "
                        + "through: only a known revocation stops a certificate.", subject);
            }
        }
    }

    private void remember(String fingerprint, X509Certificate certificate, Instant seenRevokedAt) {
        ObjectNode record = json.createObjectNode()
                .put("fingerprintSha256", fingerprint)
                .put("subject", certificate.getSubjectX500Principal().getName())
                .put("issuer", certificate.getIssuerX500Principal().getName())
                .put("serialHex", certificate.getSerialNumber().toString(16))
                .put("seenRevokedAt", seenRevokedAt.toString());
        try {
            journal.appendLine(json.writeValueAsString(record));
        } catch (IOException e) {
            log.error("The revocation of the client certificate '{}' could not be written to {}: {}. It is "
                    + "refused until this process stops and will have to be seen again after a restart.",
                    LogText.of(certificate.getSubjectX500Principal().getName()), revokedFile,
                    LogText.of(e.getMessage()));
        }
    }

    /** What is known now, for the health answer. */
    public Health health() {
        Instant latest = null;
        int withoutStatement = 0;
        for (Followed entry : followed.values()) {
            if (entry.withoutStatement) {
                withoutStatement++;
            }
            Instant at = entry.statementAt;
            if (at != null && (latest == null || at.isAfter(latest))) {
                latest = at;
            }
        }
        return new Health(enabled, followed.size(), revoked.size(), withoutStatement, latest);
    }

    /** SHA-256 of the certificate, lower-case hexadecimal. */
    static String fingerprint(X509Certificate certificate) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
        } catch (CertificateEncodingException | java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("The client certificate cannot be fingerprinted", e);
        }
    }
}
