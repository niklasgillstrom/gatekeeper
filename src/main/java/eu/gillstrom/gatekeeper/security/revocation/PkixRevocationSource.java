package eu.gillstrom.gatekeeper.security.revocation;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import eu.gillstrom.gatekeeper.util.LogText;

import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Asks the issuer through the JDK's own revocation checker: OCSP at the
 * address in the certificate first, then the CRL at its distribution point.
 *
 * <p>The certificate path is the one the client presented, validated to one
 * of the trust anchors that TLS client authentication uses. The checker runs
 * without soft-fail, so a statement that cannot be fetched or checked is
 * told apart from "not revoked": only the reason {@code REVOKED} is answered
 * {@link Answer#REVOKED}, a path that validates is {@link Answer#GOOD}, and
 * everything else is {@link Answer#UNDETERMINED}, as is a client certificate
 * that is itself a trust anchor, which has no issuer to ask.</p>
 *
 * <p>The checker is asked for and added to the validation, not left to the
 * revocation check {@code PKIXParameters} switches on by itself: handed out
 * this way it follows the OCSP address and the CRL distribution point in the
 * certificate with no setting of the JVM (the tests run with neither
 * {@code ocsp.enable} nor {@code com.sun.security.enableCRLDP} set). The JDK's
 * own time limits apply to each fetch ({@code com.sun.security.ocsp.timeout},
 * {@code com.sun.security.crl.timeout}, fifteen seconds unless set), and its
 * proxy settings.</p>
 */
public final class PkixRevocationSource implements RevocationSource {

    private static final Logger log = LoggerFactory.getLogger(PkixRevocationSource.class);

    private final Set<TrustAnchor> anchors;
    private final Supplier<Date> now;

    /** @param anchors the trust anchors of TLS client authentication */
    public PkixRevocationSource(Set<TrustAnchor> anchors) {
        this(anchors, Date::new);
    }

    PkixRevocationSource(Set<TrustAnchor> anchors, Supplier<Date> now) {
        this.anchors = Set.copyOf(anchors);
        this.now = now;
    }

    @Override
    public Answer ask(List<X509Certificate> chain) {
        if (anchors.isEmpty() || chain.isEmpty() || isAnchor(chain.get(0))) {
            // A client certificate that is itself a trust anchor has no issuer to ask.
            return Answer.UNDETERMINED;
        }
        try {
            CertPathValidator validator = CertPathValidator.getInstance("PKIX");
            // The checker is used as the JDK hands it out, with no option set. Without SOFT_FAIL a
            // statement that cannot be had fails the validation, so it never reads as "not revoked".
            PKIXRevocationChecker checker = (PKIXRevocationChecker) validator.getRevocationChecker();
            PKIXParameters parameters = new PKIXParameters(anchors);
            // A checker added here is the one revocation check of the validation.
            parameters.addCertPathChecker(checker);
            parameters.setDate(now.get());
            CertPath path = CertificateFactory.getInstance("X.509").generateCertPath(withoutAnchors(chain));
            validator.validate(path, parameters);
            return Answer.GOOD;
        } catch (CertPathValidatorException e) {
            if (e.getReason() == BasicReason.REVOKED) {
                return Answer.REVOKED;
            }
            log.debug("No revocation statement for '{}': {}",
                    LogText.of(chain.get(0).getSubjectX500Principal().getName()), LogText.of(e.getMessage()));
            return Answer.UNDETERMINED;
        } catch (Exception e) {
            log.debug("No revocation statement for '{}': {}",
                    LogText.of(chain.get(0).getSubjectX500Principal().getName()), LogText.of(e.toString()));
            return Answer.UNDETERMINED;
        }
    }

    /** The chain without any certificate that is itself a trust anchor: a path ends below its anchor. */
    private List<X509Certificate> withoutAnchors(List<X509Certificate> chain) {
        List<X509Certificate> path = new ArrayList<>();
        for (X509Certificate certificate : chain) {
            if (!isAnchor(certificate)) {
                path.add(certificate);
            }
        }
        return path;
    }

    private boolean isAnchor(X509Certificate certificate) {
        return anchors.stream().anyMatch(anchor -> certificate.equals(anchor.getTrustedCert()));
    }
}
