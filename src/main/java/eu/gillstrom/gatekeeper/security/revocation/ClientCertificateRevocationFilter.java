package eu.gillstrom.gatekeeper.security.revocation;

import eu.gillstrom.gatekeeper.util.LogText;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.cert.X509Certificate;

/**
 * Refuses a request made with a client certificate that is known to be
 * revoked (1.9.0), with 403 and before it reaches any endpoint. Runs after
 * the X.509 authentication, and looks only at callers that were given a
 * role: any other caller reaches nothing that a role protects, and its
 * certificate is not followed ({@link ClientCertificateRevocation}).
 */
public class ClientCertificateRevocationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(ClientCertificateRevocationFilter.class);

    /** Where the servlet container puts the client's certificates. */
    static final String CERTIFICATES = "jakarta.servlet.request.X509Certificate";

    static final String REFUSAL = "{\"error\":\"client_certificate_revoked\",\"message\":\"The client certificate "
            + "has been revoked by its issuer.\"}";

    private final ClientCertificateRevocation revocation;

    public ClientCertificateRevocationFilter(ClientCertificateRevocation revocation) {
        this.revocation = revocation;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Authentication caller = SecurityContextHolder.getContext().getAuthentication();
        boolean holdsRole = caller != null && caller.isAuthenticated() && !caller.getAuthorities().isEmpty();
        if (holdsRole && request.getAttribute(CERTIFICATES) instanceof X509Certificate[] certificates
                && revocation.isRevoked(certificates)) {
            log.warn("Refused {} {}: the client certificate of '{}' has been revoked by its issuer.",
                    request.getMethod(), LogText.of(request.getRequestURI()), LogText.of(caller.getName()));
            SecurityContextHolder.clearContext();
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/json;charset=UTF-8");
            response.getWriter().write(REFUSAL);
            return;
        }
        chain.doFilter(request, response);
    }
}
