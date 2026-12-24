package eu.gillstrom.gatekeeper.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;

import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Refuses a request whose path names a country this gatekeeper does not
 * serve.
 *
 * <p>The country code is a segment of the path
 * ({@code /v1/attestation/{countryCode}/...},
 * {@code /v1/triangulation/{countryCode}/...}) and decides the partition of
 * the registry a verification is written to and a supervisory list is read
 * from. Until 1.9.0 it was passed on as written: a client with the issuer
 * role could verify and confirm under any string. The certificate then
 * settled, because the settlement lookup is not per country, while the
 * lists and statistics of the country the gatekeeper is run for did not
 * show it.</p>
 *
 * <p>{@code gatekeeper.country-codes} names the countries served, as
 * ISO 3166-1 alpha-2 codes in capitals, comma-separated. The default is
 * {@code SE}. A request for any other code is answered 400 before its body
 * is read; nothing is registered and no audit entry is written, as for any
 * other request refused as malformed. The code is matched as the
 * controllers read it, without regard to case, and has to be two letters
 * A–Z as written: {@code se} is served where {@code SE} is, and a string
 * that only becomes {@code SE} when put in capitals is not.</p>
 *
 * <p>The application does not start when the setting names no country or
 * holds anything that is not two capitals.</p>
 */
@Component
public class CountryCodeInterceptor implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(CountryCodeInterceptor.class);

    /** Name of the path variable in every mapping that carries a country code. */
    static final String PATH_VARIABLE = "countryCode";

    private static final Pattern CONFIGURED_FORM = Pattern.compile("[A-Z]{2}");
    private static final Pattern REQUESTED_FORM = Pattern.compile("[A-Za-z]{2}");

    private final Set<String> served;

    public CountryCodeInterceptor(@Value("${gatekeeper.country-codes:SE}") List<String> countryCodes) {
        Set<String> codes = new LinkedHashSet<>();
        if (countryCodes != null) {
            for (String configured : countryCodes) {
                String code = configured == null ? "" : configured.trim();
                if (!CONFIGURED_FORM.matcher(code).matches()) {
                    throw new IllegalStateException("gatekeeper.country-codes holds '" + code
                            + "', which is not an ISO 3166-1 alpha-2 code in capitals (for example SE)");
                }
                codes.add(code);
            }
        }
        if (codes.isEmpty()) {
            throw new IllegalStateException("gatekeeper.country-codes names no country. "
                    + "Name the countries this gatekeeper serves, for example SE");
        }
        this.served = Collections.unmodifiableSet(codes);
        log.info("Country codes served: {}", String.join(", ", served));
    }

    /** The country codes served, in the order they were configured. */
    public Set<String> served() {
        return served;
    }

    /** Whether a country code, as written in a path, is one this gatekeeper serves. */
    boolean serves(String countryCode) {
        return countryCode != null
                && REQUESTED_FORM.matcher(countryCode).matches()
                && served.contains(countryCode.toUpperCase(Locale.ROOT));
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws IOException {
        Object variables = request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
        if (!(variables instanceof Map<?, ?> pathVariables) || !pathVariables.containsKey(PATH_VARIABLE)) {
            return true;
        }
        Object countryCode = pathVariables.get(PATH_VARIABLE);
        if (countryCode instanceof String code && serves(code)) {
            return true;
        }

        // The refused code is the caller's own text and is not written to the
        // log or echoed in the answer.
        log.warn("Refused {} request: the country code in its path is not one this gatekeeper serves ({})",
                request.getMethod(), String.join(", ", served));

        response.setStatus(HttpStatus.BAD_REQUEST.value());
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(
                "{\"error\":\"country_code_not_served\","
              + "\"message\":\"This gatekeeper serves the country codes: " + String.join(", ", served) + "\"}");
        return false;
    }
}
