package eu.gillstrom.gatekeeper.security;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Registers {@link RateLimitInterceptor} on the gatekeeper endpoints.
 *
 * <p>Pattern coverage:</p>
 * <ul>
 *   <li>{@code /v1/attestation/**} — verify, confirm, batch and registry
 *       endpoints.</li>
 *   <li>{@code /api/v1/**} — the settlement-time verification endpoint that
 *       railgate calls.</li>
 *   <li>{@code /v1/audit/**} — supervisory audit queries, including
 *       {@code /v1/audit/export}, which serialises the entire chain.</li>
 *   <li>{@code /v1/gatekeeper/**} — key directory, chain anchor, the
 *       RFC 3161 anchor list ({@code /anchor/timestamps}) and
 *       health. {@code /anchor} produces a signature per call and
 *       {@code /health} reads the chain's integrity state; neither was
 *       under any limit, and {@code /keys} and {@code /anchor} are
 *       reachable without authentication by design.</li>
 *   <li>{@code /v1/triangulation/**} — data triangulation inquiries,
 *       limited under the {@code audit} bucket.</li>
 * </ul>
 *
 * <p>{@code POST /v1/attestation/&#x7b;cc&#x7d;/lifecycle} is covered by the
 * first pattern and limited under its own {@code lifecycle} bucket.</p>
 *
 * <p>Only the first pattern was registered until an independent review
 * pointed out the gap. {@code /api/v1/verify} sits in the payment path and
 * performs an RSA verification plus an audit-log fsync per call;
 * {@code /v1/audit/export} is O(chain length) per call. Both were reachable
 * without any limit at all, and in the reference configuration (mTLS off)
 * without authentication either.</p>
 *
 * <p>The interceptor performs per-path bucket selection, so adding a pattern
 * here is sufficient — see {@code RateLimitInterceptor.selectStore}.</p>
 *
 * <p>{@link CountryCodeInterceptor} is registered here as well, after the
 * rate limit, on the two path prefixes that carry a country code. The order
 * is deliberate: a request refused for its country code has already drawn on
 * the caller's bucket, so refusals are limited like any other request.</p>
 */
@Configuration
public class RateLimitConfig implements WebMvcConfigurer {

    private final RateLimitInterceptor rateLimitInterceptor;
    private final CountryCodeInterceptor countryCodeInterceptor;

    public RateLimitConfig(RateLimitInterceptor rateLimitInterceptor,
                           CountryCodeInterceptor countryCodeInterceptor) {
        this.rateLimitInterceptor = rateLimitInterceptor;
        this.countryCodeInterceptor = countryCodeInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(rateLimitInterceptor)
                .addPathPatterns("/v1/attestation/**", "/api/v1/**", "/v1/audit/**",
                        "/v1/gatekeeper/**", "/v1/triangulation/**");
        registry.addInterceptor(countryCodeInterceptor)
                .addPathPatterns("/v1/attestation/**", "/v1/triangulation/**");
    }
}
