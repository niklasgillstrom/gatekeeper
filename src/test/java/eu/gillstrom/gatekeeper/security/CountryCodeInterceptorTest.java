package eu.gillstrom.gatekeeper.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.servlet.HandlerMapping;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The country code of a path is one the gatekeeper serves, or the request is
 * refused before it reaches a controller. Until 1.9.0 any string was passed
 * on, so a client with the issuer role could register a certificate under a
 * country whose lists nobody reads.
 */
class CountryCodeInterceptorTest {

    private static MockHttpServletRequest request(Object countryCode) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/v1/attestation/x/verify");
        if (countryCode != null) {
            request.setAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE, Map.of("countryCode", countryCode));
        }
        return request;
    }

    private static MockHttpServletResponse answerTo(CountryCodeInterceptor interceptor, Object countryCode)
            throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        boolean passed = interceptor.preHandle(request(countryCode), response, new Object());
        assertThat(passed).as("passed on exactly when nothing was answered").isEqualTo(response.getStatus() == 200);
        return response;
    }

    @Test
    void theDefaultServesSwedenAndNothingElse() throws Exception {
        CountryCodeInterceptor interceptor = new CountryCodeInterceptor(List.of("SE"));
        assertThat(interceptor.served()).containsExactly("SE");
        assertThat(answerTo(interceptor, "SE").getStatus()).isEqualTo(200);
        for (String other : new String[] {"XX", "DK", "NO", "FI", "DE", "S", "SEE", "", " SE", "SE ", "S E",
                "registry", "S1", "..", "%53E", "SE\n"}) {
            MockHttpServletResponse refused = answerTo(interceptor, other);
            assertThat(refused.getStatus()).as("'" + other + "'").isEqualTo(400);
        }
    }

    @Test
    void theCodeIsReadWithoutRegardToCaseAsTheControllersReadIt() throws Exception {
        CountryCodeInterceptor interceptor = new CountryCodeInterceptor(List.of("SE"));
        for (String written : new String[] {"se", "Se", "sE"}) {
            assertThat(answerTo(interceptor, written).getStatus()).as(written).isEqualTo(200);
        }
    }

    @Test
    void aStringThatOnlyBecomesTheCodeInCapitalsIsRefused() throws Exception {
        CountryCodeInterceptor interceptor = new CountryCodeInterceptor(List.of("SE"));
        // U+017F, the long s, is S in capitals; the controllers put the code in capitals.
        String longS = "\u017Fe";
        assertThat(longS.toUpperCase(java.util.Locale.ROOT)).isEqualTo("SE");
        assertThat(answerTo(interceptor, longS).getStatus()).isEqualTo(400);
        assertThat(interceptor.serves(longS)).isFalse();
        assertThat(interceptor.serves(null)).isFalse();
    }

    @Test
    void theAnswerNamesTheCodesServedAndNotTheCodeThatWasSent() throws Exception {
        CountryCodeInterceptor interceptor = new CountryCodeInterceptor(List.of("SE", "DK"));
        MockHttpServletResponse refused = answerTo(interceptor, "QQ\",\"compliant\":true,\"x\":\"");
        assertThat(refused.getStatus()).isEqualTo(400);
        assertThat(refused.getContentType()).isEqualTo("application/json;charset=UTF-8");
        assertThat(refused.getContentAsString()).isEqualTo(
                "{\"error\":\"country_code_not_served\","
                        + "\"message\":\"This gatekeeper serves the country codes: SE, DK\"}");
    }

    @Test
    void everyConfiguredCodeIsServed() throws Exception {
        CountryCodeInterceptor interceptor = new CountryCodeInterceptor(Arrays.asList("SE", " DK ", "SE"));
        assertThat(interceptor.served()).containsExactly("SE", "DK");
        assertThat(answerTo(interceptor, "DK").getStatus()).isEqualTo(200);
        assertThat(answerTo(interceptor, "dk").getStatus()).isEqualTo(200);
        assertThat(answerTo(interceptor, "NO").getStatus()).isEqualTo(400);
        assertThatThrownBy(() -> interceptor.served().add("NO")).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void aPathWithoutACountryCodeIsPassedOn() throws Exception {
        CountryCodeInterceptor interceptor = new CountryCodeInterceptor(List.of("SE"));
        assertThat(answerTo(interceptor, null).getStatus()).isEqualTo(200);

        MockHttpServletRequest otherVariables = new MockHttpServletRequest("GET", "/v1/audit/entity/x");
        otherVariables.setAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE, Map.of("principal", "XX"));
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertThat(interceptor.preHandle(otherVariables, response, new Object())).isTrue();
        assertThat(response.getStatus()).isEqualTo(200);

        MockHttpServletRequest notAMap = new MockHttpServletRequest("GET", "/v1/attestation/health");
        notAMap.setAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE, "countryCode");
        assertThat(interceptor.preHandle(notAMap, new MockHttpServletResponse(), new Object())).isTrue();
    }

    @Test
    void aCountryCodeThatIsNotTextIsRefused() throws Exception {
        CountryCodeInterceptor interceptor = new CountryCodeInterceptor(List.of("SE"));
        assertThat(answerTo(interceptor, 46).getStatus()).isEqualTo(400);
        java.util.Map<String, Object> withNull = new java.util.HashMap<>();
        withNull.put("countryCode", null);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/v1/attestation/x/verify");
        request.setAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE, withNull);
        MockHttpServletResponse response = new MockHttpServletResponse();
        assertThat(interceptor.preHandle(request, response, new Object())).isFalse();
        assertThat(response.getStatus()).isEqualTo(400);
    }

    @Test
    void theApplicationDoesNotStartWithoutACountry() {
        assertThatThrownBy(() -> new CountryCodeInterceptor(List.of()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("gatekeeper.country-codes names no country");
        assertThatThrownBy(() -> new CountryCodeInterceptor(null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("names no country");
    }

    @Test
    void theApplicationDoesNotStartOnACodeThatIsNotTwoCapitals() {
        for (String bad : new String[] {"se", "S", "SWE", "S1", "", " ", "*", "SE;DK", "\u017FE"}) {
            assertThatThrownBy(() -> new CountryCodeInterceptor(List.of("SE", bad)))
                    .as("'" + bad + "'")
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("gatekeeper.country-codes holds '" + bad.trim() + "'")
                    .hasMessageContaining("ISO 3166-1 alpha-2");
        }
        assertThatThrownBy(() -> new CountryCodeInterceptor(Arrays.asList("SE", null)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("gatekeeper.country-codes holds ''");
    }
}
