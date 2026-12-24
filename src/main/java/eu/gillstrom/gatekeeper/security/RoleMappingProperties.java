package eu.gillstrom.gatekeeper.security;

import jakarta.annotation.PostConstruct;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Role mappings from client-certificate principals to gatekeeper roles.
 *
 * <p>Each {@link Mapping} declares a regular expression that matches the
 * principal extracted from the X.509 client certificate (typically the
 * Subject CN, but the principal extractor is configurable via
 * {@code gatekeeper.security.mtls.principal-attribute}). When a request comes
 * in, the mappings are tried in order; the first that matches contributes
 * its {@code roles} to the request's set of granted authorities. If no
 * mapping matches, {@link #defaultRoles} applies.</p>
 *
 * <p>Roles are bare names ({@code SUPERVISOR}, {@code FE}); Spring
 * Security's {@code hasRole(...)} matchers match these case-sensitively
 * after prepending {@code ROLE_}.</p>
 *
 * <h2>Defined roles</h2>
 *
 * <ul>
 *   <li><strong>{@code SUPERVISOR}</strong> — full access including audit
 *       export, range queries, registry statistics and anomaly listings.
 *       For NCA staff exercising powers under DORA Article 50.</li>
 *   <li><strong>{@code FE}</strong> — verify, confirm and batch-verify
 *       endpoints only. For financial entities calling the gatekeeper to
 *       satisfy their Article 6(10) verification duty before issuing a
 *       certificate.</li>
 *   <li><strong>{@code SETTLEMENT_RAIL}</strong> — the settlement system
 *       (railgate). Settlement-time signature verification
 *       ({@code POST /api/v1/verify}) only.</li>
 * </ul>
 *
 * <h2>YAML configuration shape</h2>
 *
 * <pre>{@code
 * gatekeeper:
 *   security:
 *     roles:
 *       mappings:
 *         - cn-pattern: "^EXACT-NAME-OF-THE-SUPERVISOR$"
 *           roles: [SUPERVISOR]
 *         - cn-pattern: "^EXACT-NAME-OF-THE-ISSUER$"
 *           roles: [FE]
 *       default-roles: []   # empty = deny by default if no match
 * }</pre>
 *
 * <p>A pattern names one party exactly. The role is decided by the name
 * alone: the first mapping that matches wins and the certificate's issuer is
 * not part of the decision, so a pattern that matches a prefix or a class of
 * names gives the role to every holder of such a name under the trusted
 * client CAs. The patterns of {@code application-nca.yaml} are placeholders
 * that match no real certificate; a deployment sets its own
 * ({@code DEPLOYMENT.md}).</p>
 *
 * <p>Every pattern is compiled when the application starts
 * ({@link #compilePatterns()}), and one that is not a regular expression
 * stops the start. Until 1.8.0 a pattern was compiled when the first request
 * reached it, so a mistake in the configuration showed as a failed request
 * in production instead of a failed start.</p>
 *
 * <p>Legal basis: granular access control for NCA staff vs financial-
 * entity clients is implied by DORA Article 50 (administrative powers
 * conferred on the supervisor) read with Article 41 (harmonisation of
 * supervisory conditions) — only authorised supervisor staff may exercise
 * the audit-query and registry-inspection endpoints, while FE clients
 * are limited to the verification protocol they need to satisfy their
 * own Article 6(10) duty.</p>
 */
@ConfigurationProperties(prefix = "gatekeeper.security.roles")
@Data
public class RoleMappingProperties {

    /** Ordered list of CN-pattern → role-set mappings. First match wins. */
    private List<Mapping> mappings = new ArrayList<>();

    /** Roles assigned when no mapping matches. Empty = deny by default. */
    private List<String> defaultRoles = new ArrayList<>();

    /**
     * Compile every pattern once the properties are bound, and refuse to
     * start on one that is not a regular expression.
     *
     * @throws IllegalStateException naming the mapping and what is wrong with it
     */
    @PostConstruct
    public void compilePatterns() {
        for (int i = 0; i < mappings.size(); i++) {
            try {
                mappings.get(i).compile();
            } catch (PatternSyntaxException e) {
                throw new IllegalStateException("gatekeeper.security.roles.mappings[" + i + "].cn-pattern is not "
                        + "a regular expression: " + e.getDescription() + ". Refusing to start: the mapping "
                        + "decides who gets a role.", e);
            }
        }
    }

    /**
     * Resolve the set of roles that apply to a given client principal
     * (typically the CN extracted from the X.509 client certificate).
     */
    public List<String> resolve(String principal) {
        if (principal == null) {
            return defaultRoles;
        }
        for (Mapping m : mappings) {
            if (m.matches(principal)) {
                return m.getRoles();
            }
        }
        return defaultRoles;
    }

    @Data
    public static class Mapping {
        /** Regex matched against the client principal. */
        private String cnPattern;

        /** Bare role names (no {@code ROLE_} prefix). */
        private List<String> roles = new ArrayList<>();

        private transient Pattern compiled;

        public boolean matches(String principal) {
            if (cnPattern == null || cnPattern.isBlank()) {
                return false;
            }
            compile();
            return compiled.matcher(principal).matches();
        }

        /** Compile the pattern unless that is done or there is none. */
        void compile() {
            if (compiled == null && cnPattern != null && !cnPattern.isBlank()) {
                compiled = Pattern.compile(cnPattern);
            }
        }
    }
}
