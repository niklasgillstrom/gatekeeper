package eu.gillstrom.gatekeeper.security.revocation;

import eu.gillstrom.gatekeeper.util.LogText;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.ResourceUtils;

import java.io.InputStream;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Wires the revocation check of client certificates when mTLS is on.
 *
 * <ul>
 *   <li>{@code gatekeeper.security.mtls.revocation.enabled} (default
 *       {@code true}): {@code false} turns the check off.</li>
 *   <li>{@code gatekeeper.security.mtls.revocation.interval-seconds}
 *       (default 3600, at least {@value #MIN_INTERVAL_SECONDS}): how often
 *       the issuer is asked about each certificate that is followed.</li>
 *   <li>{@code gatekeeper.security.mtls.revocation.path}: the file a
 *       revocation, once seen, is kept in; beside the audit log unless
 *       set.</li>
 * </ul>
 *
 * <p>The trust anchors are those of TLS client authentication, read from
 * {@code server.ssl.trust-store}. Without that property, with a trust store
 * given some other way, or with one that cannot be read, no statement can be
 * checked: every certificate is let through and the health answer shows it
 * as without a statement.</p>
 */
@Configuration
@ConditionalOnProperty(name = "gatekeeper.security.mtls.enabled", havingValue = "true")
public class ClientCertificateRevocationConfig {

    private static final Logger log = LoggerFactory.getLogger(ClientCertificateRevocationConfig.class);

    static final long MIN_INTERVAL_SECONDS = 60;

    private ScheduledExecutorService scheduler;

    @Bean
    public ClientCertificateRevocation clientCertificateRevocation(
            @Value("${gatekeeper.security.mtls.revocation.enabled:true}") boolean enabled,
            @Value("${gatekeeper.security.mtls.revocation.interval-seconds:3600}") long intervalSeconds,
            @Value("${gatekeeper.security.mtls.revocation.path:"
                    + "${gatekeeper.audit.path:./audit-log.jsonl}.revoked-client-certificates.jsonl}") String path,
            @Value("${server.ssl.trust-store:}") String trustStore,
            @Value("${server.ssl.trust-store-password:}") String trustStorePassword,
            @Value("${server.ssl.trust-store-type:}") String trustStoreType) throws Exception {
        if (intervalSeconds < MIN_INTERVAL_SECONDS) {
            throw new IllegalStateException("gatekeeper.security.mtls.revocation.interval-seconds is "
                    + intervalSeconds + "; it must be at least " + MIN_INTERVAL_SECONDS);
        }
        scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "client-certificate-revocation");
            thread.setDaemon(true);
            return thread;
        });
        Set<TrustAnchor> anchors = enabled ? readableAnchors(trustStore, trustStorePassword, trustStoreType)
                : Set.of();
        ClientCertificateRevocation revocation = new ClientCertificateRevocation(enabled,
                new PkixRevocationSource(anchors), Paths.get(path), Clock.systemUTC(), scheduler);
        revocation.load();
        if (enabled) {
            scheduler.scheduleWithFixedDelay(revocation::checkAll, intervalSeconds, intervalSeconds, TimeUnit.SECONDS);
            log.info("Revocation of client certificates is checked every {} s against {} trust anchor(s); only a "
                    + "known revocation refuses a certificate.", intervalSeconds, anchors.size());
            if (anchors.isEmpty()) {
                log.warn("Revocation of client certificates: no trust anchors could be read from "
                        + "server.ssl.trust-store, so no statement can be checked and every client certificate is "
                        + "let through.");
            }
        } else {
            log.warn("Revocation of client certificates is NOT checked "
                    + "(gatekeeper.security.mtls.revocation.enabled=false).");
        }
        return revocation;
    }

    /**
     * The trust anchors, or none when the trust store cannot be read. A
     * trust store that cannot be read is not a reason of its own to stop the
     * start: TLS client authentication reads the same store and decides
     * that, and a statement that cannot be checked lets a certificate
     * through like one that cannot be had.
     */
    static Set<TrustAnchor> readableAnchors(String location, String password, String type) {
        try {
            return anchors(location, password, type);
        } catch (Exception e) {
            log.warn("Revocation of client certificates: the trust store server.ssl.trust-store could not be "
                    + "read: {}", LogText.of(e.toString()));
            return Set.of();
        }
    }

    /** The certificates of the trust store that TLS client authentication uses. */
    static Set<TrustAnchor> anchors(String location, String password, String type) throws Exception {
        if (location == null || location.isBlank()) {
            return Set.of();
        }
        KeyStore store = KeyStore.getInstance(type == null || type.isBlank() ? KeyStore.getDefaultType() : type);
        try (InputStream in = ResourceUtils.getURL(location).openStream()) {
            store.load(in, password == null ? null : password.toCharArray());
        }
        Set<TrustAnchor> anchors = new HashSet<>();
        for (String alias : Collections.list(store.aliases())) {
            if (store.getCertificate(alias) instanceof X509Certificate certificate) {
                anchors.add(new TrustAnchor(certificate, null));
            }
        }
        return anchors;
    }

    @PreDestroy
    void stop() {
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}
