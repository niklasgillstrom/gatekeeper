package eu.gillstrom.gatekeeper.security.revocation;

import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Asks the issuer of a client certificate whether the certificate is
 * revoked. Called from the background check of
 * {@link ClientCertificateRevocation} only, never while a request waits.
 */
@FunctionalInterface
public interface RevocationSource {

    /** What the issuer said, or that nothing could be learnt. */
    enum Answer {
        /** The issuer states that the certificate is not revoked. */
        GOOD,
        /** The issuer states that the certificate, or one above it in its chain, is revoked. */
        REVOKED,
        /** No statement could be fetched or checked. */
        UNDETERMINED
    }

    /**
     * @param chain the client certificate first, then the certificates it
     *     was presented with, as received in the TLS handshake
     */
    Answer ask(List<X509Certificate> chain);
}
