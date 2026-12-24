package eu.gillstrom.gatekeeper.security;

import eu.gillstrom.gatekeeper.security.revocation.ClientCertificateRevocation;
import eu.gillstrom.gatekeeper.security.revocation.ClientCertificateRevocationFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.preauth.x509.X509AuthenticationFilter;

import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Spring Security configuration enforcing mutual TLS (client-certificate
 * authentication) and role-based authorisation on the gatekeeper API.
 *
 * <h2>Authentication</h2>
 *
 * <p>When {@code gatekeeper.security.mtls.enabled=true}, the
 * {@link #mtlsFilterChain(HttpSecurity, RoleMappingProperties, String, String)
 * mtlsFilterChain} bean is active. Every authenticated request is
 * required to present a valid client certificate, validated against the
 * Tomcat-configured truststore (per {@code application-nca.yaml}).
 * The request principal is the exact value of one subject attribute of the
 * client certificate, named by {@code gatekeeper.security.mtls.principal-attribute}
 * (default {@code CN}); see {@link SubjectAttributePrincipalExtractor}.</p>
 *
 * <h2>Authorisation</h2>
 *
 * <p>Roles are assigned to a request principal by
 * {@link RoleMappingProperties}: a list of CN-pattern → role-set
 * mappings, configured via {@code gatekeeper.security.roles}.
 * The three defined roles are:</p>
 *
 * <ul>
 *   <li><strong>{@code SUPERVISOR}</strong> — NCA staff. Full access
 *       including {@code /v1/audit/**} (export, range, witness, entity
 *       queries), {@code /v1/attestation/&#x7b;cc&#x7d;/registry/**}
 *       (statistics, anomalies, awaiting-confirmation listings) and
 *       {@code /v1/triangulation/**} (data triangulation inquiries).</li>
 *   <li><strong>{@code FE}</strong> — financial-entity client. Limited
 *       to the verification protocol endpoints
 *       ({@code /v1/attestation/&#x7b;cc&#x7d;/verify},
 *       {@code /v1/attestation/&#x7b;cc&#x7d;/verify/batch},
 *       {@code /v1/attestation/&#x7b;cc&#x7d;/confirm}) and key-lifecycle
 *       events ({@code POST /v1/attestation/&#x7b;cc&#x7d;/lifecycle}), which
 *       {@code SUPERVISOR} may also post.</li>
 *   <li><strong>{@code SETTLEMENT_RAIL}</strong> — the settlement system
 *       (railgate). Settlement-time signature verification
 *       ({@code POST /api/v1/verify}) only.</li>
 * </ul>
 *
 * <p>{@code SUPERVISOR}-only paths are denied to {@code FE}; the verify/
 * confirm paths accept either role. The public paths are exactly:
 * {@code /v1/attestation/health}, {@code /v1/attestation/supported-vendors},
 * {@code /v1/gatekeeper/keys}, {@code /v1/gatekeeper/anchor},
 * {@code /v1/gatekeeper/anchor/timestamps},
 * {@code /swagger-ui/**}, {@code /swagger-ui.html} and
 * {@code /v3/api-docs/**}. The three gatekeeper endpoints need no role because
 * a relying party must be able to verify retroactive evidence under DORA
 * Article 28(6); under the {@code nca} profile the TLS layer still requires
 * a client certificate from a trusted CA ({@code client-auth: need}). The rest are
 * liveness and documentation. {@code /v1/gatekeeper/health} is
 * <em>not</em> in that set — it reports operational state, not evidence,
 * and requires {@code SUPERVISOR}.</p>
 *
 * <h2>Reference (mTLS-disabled) chain</h2>
 *
 * <p>When {@code gatekeeper.security.mtls.enabled=false} (the default),
 * the open filter chain permits all access and emits a startup WARN —
 * the relaxed stance cannot be deployed to production unnoticed.</p>
 *
 * <h2>Legal basis</h2>
 *
 * <p>Granular access control between NCA staff and FE clients is
 * implied by DORA Article 50 (administrative powers conferred on the
 * supervisor) read with Article 41 (harmonisation of supervisory
 * conditions). Authorising the FE only to the verification endpoints
 * it actually needs to satisfy Article 6(10) is the principle of
 * least privilege applied to the supervisory protocol.</p>
 */
@Configuration
@EnableConfigurationProperties(RoleMappingProperties.class)
public class SecurityConfig {

    private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);

    /**
     * mTLS-enforcing filter chain with role-based path authorisation.
     * Active when {@code gatekeeper.security.mtls.enabled=true}.
     */
    @Bean
    @ConditionalOnProperty(name = "gatekeeper.security.mtls.enabled", havingValue = "true")
    public SecurityFilterChain mtlsFilterChain(HttpSecurity http,
                                               RoleMappingProperties roleMappings,
                                               @Value("${gatekeeper.security.mtls.principal-attribute:CN}")
                                               String principalAttribute,
                                               @Value("${gatekeeper.security.mtls.principal-regex:#{null}}")
                                               String legacyPrincipalRegex,
                                               ClientCertificateRevocation revocation) throws Exception {
        if (legacyPrincipalRegex != null) {
            // Refuse rather than silently ignore: a deployment that set the
            // regex to SERIALNUMBER would otherwise fall back to CN.
            throw new IllegalStateException("gatekeeper.security.mtls.principal-regex was removed in 1.6.0; "
                    + "set gatekeeper.security.mtls.principal-attribute to the subject attribute instead "
                    + "(e.g. CN or SERIALNUMBER)");
        }
        log.info("mTLS SecurityFilterChain enabled; principal attribute='{}'; "
                + "{} role mapping(s) configured; default roles={}",
                principalAttribute,
                roleMappings.getMappings().size(),
                roleMappings.getDefaultRoles());

        http
            .csrf(csrf -> csrf.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            // A client certificate its issuer has revoked is refused here,
            // after it has been authenticated and before any endpoint (1.9.0).
            .addFilterAfter(new ClientCertificateRevocationFilter(revocation), X509AuthenticationFilter.class)
            .authorizeHttpRequests(auth -> auth
                // Public — must remain reachable without a client cert
                // because relying parties (including the FE itself, after
                // receipt verification) need them to validate retroactive
                // evidence under DORA Article 28(6).
                .requestMatchers(
                        "/v1/attestation/health",
                        "/v1/attestation/supported-vendors",
                        "/v1/gatekeeper/keys",
                        "/v1/gatekeeper/anchor",
                        // RFC 3161 anchor records: evidence of the same kind
                        // as /anchor (TSA tokens over chain heads).
                        "/v1/gatekeeper/anchor/timestamps",
                        // The three springdoc paths exist only under the
                        // dev profile (springdoc.*.enabled=false elsewhere);
                        // in every other profile they are 404 before this
                        // rule matters.
                        "/swagger-ui/**",
                        "/swagger-ui.html",
                        "/v3/api-docs/**"
                ).permitAll()

                // Supervisor-only — audit query and registry inspection.
                // These endpoints expose the data triangulation substrate
                // described in SUPERVISORY_OPERATIONS.md §3.5; they must
                // not be reachable by FE clients.
                .requestMatchers("/v1/audit/**").hasRole("SUPERVISOR")

                // Supervisor-only — data triangulation inquiries (bank
                // reports, operator report, discrepancy report). Every
                // method under the path, so that report submission is
                // also the supervisor's act, not the reporting party's.
                .requestMatchers("/v1/triangulation/**").hasRole("SUPERVISOR")

                // /v1/gatekeeper/health was in the permitAll list above.
                // It is not evidence — a relying party verifying a receipt
                // needs /keys and /anchor, not the operator's chain length,
                // head sequence number and signing mode — and answering it
                // costs a chain-integrity result. Supervisor-only, and the
                // integrity result behind it is now cached rather than
                // recomputed per call (see AuditLog.cachedIntegrityStatus).
                // Liveness probes use /v1/attestation/health, which stays
                // public and touches nothing.
                //
                // Both rules cover every method. Until 1.7.0 they named GET
                // only, and Spring MVC answers HEAD from a GET handler: a HEAD
                // under /registry/** fell through to the "authenticated" rule
                // at the end and was answered, without a body, to any client
                // certificate.
                .requestMatchers("/v1/gatekeeper/health").hasRole("SUPERVISOR")
                .requestMatchers("/v1/attestation/*/registry/**").hasRole("SUPERVISOR")

                // FE or supervisor — the verification protocol itself.
                // The supervisor can also call these (useful for sandbox
                // and incident-response scenarios), but the typical caller
                // is an FE satisfying its DORA Article 6(10) duty.
                .requestMatchers(HttpMethod.POST,
                        "/v1/attestation/*/verify",
                        "/v1/attestation/*/verify/batch",
                        "/v1/attestation/*/confirm"
                ).hasAnyRole("FE", "SUPERVISOR")

                // FE or supervisor — key-lifecycle events (SIGNED, ROTATED,
                // REVOKED, DECOMMISSIONED). One path for all four, so the
                // role set is the same for each; KeyLifecycleService further
                // binds a status change by a non-supervisor to the principal
                // that performed the verification.
                .requestMatchers(HttpMethod.POST, "/v1/attestation/*/lifecycle")
                        .hasAnyRole("FE", "SUPERVISOR")

                // Settlement-rail enforcement (railgate or equivalent).
                // The typical caller is a central-bank settlement system
                // calling this endpoint at settlement-time to verify a
                // cryptographic signature against a previously audited
                // certificate. SUPERVISOR role is also accepted for sandbox
                // and incident-response scenarios.
                .requestMatchers(HttpMethod.POST, "/api/v1/verify")
                        .hasAnyRole("SETTLEMENT_RAIL", "SUPERVISOR")

                // Anything else under /v1/attestation that isn't covered
                // by an explicit matcher requires authentication; deny
                // everything outside /v1/* by default.
                .requestMatchers("/v1/attestation/**").authenticated()
                .anyRequest().denyAll()
            )
            .x509(x509 -> x509
                .x509PrincipalExtractor(new SubjectAttributePrincipalExtractor(principalAttribute))
                .userDetailsService(username -> {
                    List<String> bareRoles = roleMappings.resolve(username);
                    String[] authorities = bareRoles.stream()
                            .map(r -> "ROLE_" + r)
                            .toArray(String[]::new);
                    if (authorities.length == 0) {
                        log.warn("mTLS principal '{}' did not match any role mapping; "
                                + "no authorities granted (will be denied by hasRole/hasAnyRole matchers).",
                                username);
                    } else {
                        log.debug("mTLS principal '{}' resolved to authorities {}",
                                username, java.util.Arrays.toString(authorities));
                    }
                    return new User(username, "",
                            authorities.length == 0
                                    ? AuthorityUtils.NO_AUTHORITIES
                                    : AuthorityUtils.createAuthorityList(authorities));
                })
            );

        return http.build();
    }

    /**
     * Development / reference filter chain. Active when
     * {@code gatekeeper.security.mtls.enabled=false} (the default). Allows
     * anonymous access to all endpoints and emits a WARN log at startup so
     * the relaxed stance cannot be deployed to production unnoticed.
     */
    @Bean
    @ConditionalOnProperty(name = "gatekeeper.security.mtls.enabled", havingValue = "false", matchIfMissing = true)
    public SecurityFilterChain openFilterChain(HttpSecurity http) throws Exception {
        log.warn("mTLS SecurityFilterChain is DISABLED (gatekeeper.security.mtls.enabled=false). "
                + "All endpoints permit anonymous access. This is the REFERENCE configuration and "
                + "MUST NOT be deployed to production. Set gatekeeper.security.mtls.enabled=true "
                + "and provide a trust store via server.ssl.trust-store-type/path/password before "
                + "production deployment.");
        http
            .csrf(csrf -> csrf.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .anonymous(a -> a.principal("reference-anonymous")
                    .authorities(AuthorityUtils.createAuthorityList("ROLE_REFERENCE_ANON")));
        return http.build();
    }

    // Suppress the unused-import warning when the project compiles without the
    // AnonymousAuthenticationToken import in some Spring versions.
    @SuppressWarnings("unused")
    private static final Class<?> KEEP_IMPORT = AnonymousAuthenticationToken.class;

    // Keep the X509AuthenticationFilter import referenced so static analysers
    // don't flag it as unused even though only the DSL is visible above.
    @SuppressWarnings("unused")
    private static final Class<?> KEEP_X509_IMPORT = X509AuthenticationFilter.class;
}
