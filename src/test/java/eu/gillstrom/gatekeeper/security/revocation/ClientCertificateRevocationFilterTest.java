package eu.gillstrom.gatekeeper.security.revocation;

import eu.gillstrom.gatekeeper.testsupport.TestPki;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.security.KeyPair;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * A request made with a client certificate known to be revoked is answered
 * 403 before it reaches an endpoint, and only a caller that holds a role is
 * looked at (1.9.0).
 */
class ClientCertificateRevocationFilterTest {

    private final ClientCertificateRevocation revocation = mock(ClientCertificateRevocation.class);
    private final ClientCertificateRevocationFilter filter = new ClientCertificateRevocationFilter(revocation);
    private final FilterChain chain = mock(FilterChain.class);
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private MockHttpServletRequest request;
    private X509Certificate[] certificates;

    @BeforeEach
    void setUp() throws Exception {
        KeyPair key = TestPki.newRsaKeyPair(2048);
        X509Certificate ca = TestPki.selfSignedCa(key, "Client CA");
        certificates = new X509Certificate[] {TestPki.endEntity(key, "ISSUER-1", ca, key.getPrivate()), ca};
        request = new MockHttpServletRequest("POST", "/v1/attestation/SE/lifecycle");
        request.setAttribute("jakarta.servlet.request.X509Certificate", certificates);
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    private static void as(String principal, String... roles) {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken(principal, "", roles));
    }

    @Test
    void aRevokedCertificateIsAnswered403AndReachesNoEndpoint() throws Exception {
        as("ISSUER-1", "ROLE_FE");
        when(revocation.isRevoked(certificates)).thenReturn(true);

        filter.doFilter(request, response, chain);

        verify(chain, never()).doFilter(any(), any());
        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(response.getContentType()).isEqualTo("application/json;charset=UTF-8");
        assertThat(response.getContentAsString()).isEqualTo("{\"error\":\"client_certificate_revoked\","
                + "\"message\":\"The client certificate has been revoked by its issuer.\"}");
        assertThat(SecurityContextHolder.getContext().getAuthentication())
                .as("the caller is no longer authenticated").isNull();
    }

    @Test
    void aCertificateThatIsNotKnownToBeRevokedGoesOn() throws Exception {
        as("ISSUER-1", "ROLE_FE");
        when(revocation.isRevoked(certificates)).thenReturn(false);

        filter.doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("ISSUER-1");
    }

    @Test
    void aCallerWithoutARoleIsNotLookedAt() throws Exception {
        as("STRANGER");

        filter.doFilter(request, response, chain);

        verifyNoInteractions(revocation);
        verify(chain).doFilter(request, response);
    }

    @Test
    void aCallerThatIsNotAuthenticatedIsNotLookedAt() throws Exception {
        TestingAuthenticationToken token = new TestingAuthenticationToken("ISSUER-1", "", "ROLE_FE");
        token.setAuthenticated(false);
        SecurityContextHolder.getContext().setAuthentication(token);

        filter.doFilter(request, response, chain);

        verifyNoInteractions(revocation);
        verify(chain).doFilter(request, response);
    }

    @Test
    void aRequestWithNoCallerAtAllGoesOn() throws Exception {
        filter.doFilter(request, response, chain);

        verifyNoInteractions(revocation);
        verify(chain).doFilter(request, response);
    }

    @Test
    void aRequestWithoutCertificatesGoesOn() throws Exception {
        as("ISSUER-1", "ROLE_FE");
        request.removeAttribute("jakarta.servlet.request.X509Certificate");

        filter.doFilter(request, response, chain);

        verifyNoInteractions(revocation);
        verify(chain).doFilter(request, response);

        MockHttpServletRequest odd = new MockHttpServletRequest("GET", "/v1/gatekeeper/health");
        odd.setAttribute("jakarta.servlet.request.X509Certificate", "not certificates");
        filter.doFilter(odd, new MockHttpServletResponse(), chain);
        verifyNoInteractions(revocation);
    }
}
