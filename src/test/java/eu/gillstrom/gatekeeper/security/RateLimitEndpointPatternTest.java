package eu.gillstrom.gatekeeper.security;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.net.URI;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * The bucket follows the endpoint a request reaches and not the way its URI is
 * written. Until 1.8.0 {@code verif%79/batch} drew on the {@code verify}
 * bucket, and a country code of {@code registry} moved a request to the
 * {@code registry} bucket.
 */
@SpringBootTest(properties = {
        "gatekeeper.audit.path=${java.io.tmpdir}/gatekeeper-ratelimit-pattern-test/${random.uuid}/audit-log.jsonl",
        "gatekeeper.registry.path=${java.io.tmpdir}/gatekeeper-ratelimit-pattern-test/${random.uuid}/approval-registry.jsonl",
        "gatekeeper.ratelimit.batch.capacity=2",
        "gatekeeper.ratelimit.verify.capacity=5",
        "gatekeeper.ratelimit.registry.capacity=3",
        "gatekeeper.ratelimit.lifecycle.capacity=4"})
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class RateLimitEndpointPatternTest {

    @Autowired
    private WebApplicationContext context;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context)
                .addFilters(context.getBean("springSecurityFilterChain", Filter.class))
                .build();
    }

    private MockHttpServletResponse call(MockHttpServletRequestBuilder request) throws Exception {
        return mvc.perform(request.contentType(MediaType.APPLICATION_JSON).content("{}")).andReturn().getResponse();
    }

    @Test
    void aBatchIsCountedInTheBatchBucketHoweverItsUriIsWritten() throws Exception {
        assertThat(call(post(URI.create("/v1/attestation/SE/verify/batch"))).getStatus()).isEqualTo(400);
        assertThat(call(post(URI.create("/v1/attestation/SE/verif%79/batch"))).getStatus()).isEqualTo(400);

        MockHttpServletResponse third = call(post(URI.create("/v1/attestation/SE/verify/%62atch")));

        assertThat(third.getStatus()).as("the two before it emptied the batch bucket").isEqualTo(429);
        assertThat(third.getContentAsString()).contains("\"bucket\":\"batch\"");
    }

    @Test
    void theCountryCodeDoesNotChooseTheBucket() throws Exception {
        assertThat(call(post(URI.create("/v1/attestation/registry/verify"))).getHeader("X-RateLimit-Remaining"))
                .as("the verify bucket, of 5").isEqualTo("4");
        assertThat(call(get(URI.create("/v1/attestation/SE/%72egistry/stats"))).getHeader("X-RateLimit-Remaining"))
                .as("the registry bucket, of 3").isEqualTo("2");
        assertThat(call(post(URI.create("/v1/attestation/SE/lifecycl%65"))).getHeader("X-RateLimit-Remaining"))
                .as("the lifecycle bucket, of 4").isEqualTo("3");
    }

    @Test
    void theLivenessEndpointAloneIsExempt() throws Exception {
        assertThat(call(get(URI.create("/v1/attestation/health"))).getHeader("X-RateLimit-Remaining")).isNull();
        assertThat(call(get(URI.create("/v1/gatekeeper/keys"))).getHeader("X-RateLimit-Remaining")).isEqualTo("2");
    }

    /** No handler mapping leaves the pattern out; if one did, the request would still be limited. */
    @Test
    void withoutAPatternTheUriChoosesTheBucket() throws Exception {
        RateLimitInterceptor interceptor = context.getBean(RateLimitInterceptor.class);
        MockHttpServletResponse response = new MockHttpServletResponse();

        interceptor.preHandle(new MockHttpServletRequest("POST", "/v1/attestation/SE/verify/batch"), response,
                new Object());

        assertThat(response.getHeader("X-RateLimit-Remaining")).as("the batch bucket, of 2").isEqualTo("1");
    }
}
