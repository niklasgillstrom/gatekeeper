package eu.gillstrom.gatekeeper.security;

import eu.gillstrom.gatekeeper.audit.AuditLog;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every endpoint whose path carries a country code refuses a code the
 * gatekeeper does not serve. The endpoints are read from the application's
 * own mappings, so one added later is covered without a change here.
 */
@SpringBootTest(properties = {
        "gatekeeper.audit.path=${java.io.tmpdir}/gatekeeper-country-code-test/${random.uuid}/audit-log.jsonl",
        "gatekeeper.registry.path=${java.io.tmpdir}/gatekeeper-country-code-test/${random.uuid}/approval-registry.jsonl"})
class CountryCodeServedTest {

    private static final String NOT_SERVED =
            "{\"error\":\"country_code_not_served\","
                    + "\"message\":\"This gatekeeper serves the country codes: SE\"}";

    @Autowired
    private WebApplicationContext context;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping mappings;

    @Autowired
    private ApprovalRegistry registry;

    @Autowired
    private AuditLog auditLog;

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(context.getBean("springSecurityFilterChain", Filter.class))
                .build();
    }

    /** Method and path pattern of every mapping with a country code in its path. */
    private List<String[]> endpointsWithACountryCode() {
        List<String[]> endpoints = new ArrayList<>();
        for (RequestMappingInfo info : mappings.getHandlerMethods().keySet()) {
            for (String pattern : info.getPatternValues()) {
                if (!pattern.contains("{countryCode}")) {
                    continue;
                }
                for (RequestMethod method : info.getMethodsCondition().getMethods()) {
                    endpoints.add(new String[] {method.name(), pattern});
                }
            }
        }
        return endpoints;
    }

    private MockHttpServletResponse call(String method, String pattern, String countryCode) throws Exception {
        String path = pattern.replace("{countryCode}", countryCode).replace("{inquiryId}", "no-such-inquiry");
        return mvc.perform(MockMvcRequestBuilders.request(HttpMethod.valueOf(method), URI.create(path))
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andReturn().getResponse();
    }

    @Test
    void theEndpointsWithACountryCodeAreTheOnesTheInterceptorIsRegisteredOn() {
        List<String[]> endpoints = endpointsWithACountryCode();
        assertThat(endpoints).hasSize(12);
        assertThat(endpoints).allSatisfy(e -> assertThat(e[1]).matches(
                "/v1/(attestation|triangulation)/\\{countryCode}/.+"));
    }

    @Test
    void aCountryNotServedIsRefusedOnEveryEndpointAndLeavesNothingBehind() throws Exception {
        long entries = auditLog.size();
        for (String[] endpoint : endpointsWithACountryCode()) {
            for (String code : new String[] {"XX", "DK", "registry", "S%45E"}) {
                MockHttpServletResponse response = call(endpoint[0], endpoint[1], code);
                assertThat(response.getStatus()).as(endpoint[0] + " " + endpoint[1] + " under " + code).isEqualTo(400);
                assertThat(response.getContentAsString()).as(endpoint[1]).isEqualTo(NOT_SERVED);
            }
        }
        assertThat(auditLog.size()).as("no audit entry for a refused country code").isEqualTo(entries);
        for (String code : new String[] {"XX", "DK", "REGISTRY"}) {
            assertThat(registry.getStats(code).total()).as(code).isZero();
        }
    }

    @Test
    void theCountryServedReachesEveryEndpoint() throws Exception {
        for (String[] endpoint : endpointsWithACountryCode()) {
            for (String code : new String[] {"SE", "se", "S%45"}) {
                MockHttpServletResponse response = call(endpoint[0], endpoint[1], code);
                assertThat(response.getContentAsString()).as(endpoint[0] + " " + endpoint[1] + " under " + code)
                        .doesNotContain("country_code_not_served");
            }
        }
    }

    @Test
    void aRefusedCountryCodeStillDrawsOnTheRateLimit() throws Exception {
        MockHttpServletResponse refused = call("POST", "/v1/attestation/{countryCode}/verify", "XX");

        assertThat(refused.getStatus()).isEqualTo(400);
        // The limiter writes this header when it has taken a token for the request, so the
        // refusal was counted. What is left is not compared between two requests: the budget
        // refills with time, and such a comparison fails when a token comes back in between.
        assertThat(refused.getHeader("X-RateLimit-Remaining")).as("counted by the rate limiter").isNotNull();
    }
}
