package eu.gillstrom.gatekeeper.util;

import java.time.Duration;
import java.time.Instant;

/**
 * Where a certificate stands in its validity period (1.9.0).
 *
 * <p>The gatekeeper's signing certificate is trusted by hsm and railgate
 * by its fingerprint: they pin it, and its dates are not part of that. Until
 * 1.8.0 nothing looked at the dates at all, so a certificate could run out
 * without anyone being told. The gatekeeper now says so in its log at start
 * and in {@code GET /v1/gatekeeper/health} at every request. It does not stop
 * signing: a stop at midnight on the last day would stop issuance and
 * settlement with it.</p>
 */
public enum CertificateValidity {

    /** Within its period, with more than {@link #SOON} left. */
    VALID,
    /** Within its period, with {@link #SOON} or less left. */
    EXPIRES_SOON,
    /** Past its last moment. */
    EXPIRED,
    /** Before its first moment. */
    NOT_YET_VALID;

    /** How long before its end a certificate is reported as expiring soon. */
    public static final Duration SOON = Duration.ofDays(30);

    /**
     * The validity at {@code now} of a certificate valid from {@code notBefore}
     * to {@code notAfter}, both inclusive as in X.509.
     */
    public static CertificateValidity of(Instant notBefore, Instant notAfter, Instant now) {
        if (now.isBefore(notBefore)) {
            return NOT_YET_VALID;
        }
        if (now.isAfter(notAfter)) {
            return EXPIRED;
        }
        return now.plus(SOON).isBefore(notAfter) ? VALID : EXPIRES_SOON;
    }
}
