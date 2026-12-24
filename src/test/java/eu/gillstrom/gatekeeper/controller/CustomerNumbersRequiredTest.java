package eu.gillstrom.gatekeeper.controller;

import eu.gillstrom.gatekeeper.model.BatchVerificationResponse;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmation;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.model.VerificationRequest;
import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry;
import eu.gillstrom.gatekeeper.service.VerificationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.Instant;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * A verification and a confirmation name the customer, or are refused with
 * 400 before the service is called.
 *
 * <p>Until 1.8.0 {@code customerOrganisationNumber} and
 * {@code customerSwishNumber} of a verification were optional, so a key could
 * be registered as approved with no customer, and {@code swishNumber} and
 * {@code organisationNumber} of a confirmation were optional and never read.
 * hsm has always sent all four; the gatekeeper did not require them itself.</p>
 *
 * <p>{@link VerificationService} is mocked: the assertion is that the request
 * does not reach it. What the service does with the numbers is
 * {@code CustomerOfAVerificationTest}.</p>
 */
class CustomerNumbersRequiredTest {

    private MockMvc mockMvc;
    private ObjectMapper json;
    private VerificationService verificationService;

    @BeforeEach
    void setUp() {
        verificationService = mock(VerificationService.class);
        mockMvc = MockMvcBuilders
                .standaloneSetup(new VerificationController(verificationService, mock(ApprovalRegistry.class)))
                .build();
        json = new ObjectMapper();
    }

    private ObjectNode verification() {
        VerificationRequest request = new VerificationRequest();
        request.setPublicKey("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----");
        request.setHsmVendor("SECUROSYS");
        request.setCustomerOrganisationNumber("5569743098");
        request.setCustomerSwishNumber("1231015932");
        return (ObjectNode) json.valueToTree(request);
    }

    private ObjectNode confirmation() {
        IssuanceConfirmation confirmation = new IssuanceConfirmation();
        confirmation.setVerificationId("v-1");
        confirmation.setConfirmationNonce("nonce");
        confirmation.setIssued(false);
        confirmation.setNonIssuanceReason("the request was withdrawn");
        confirmation.setTimestamp(Instant.now().toString());
        confirmation.setSwishNumber("1231015932");
        confirmation.setOrganisationNumber("5569743098");
        return (ObjectNode) json.valueToTree(confirmation);
    }

    /** The field left out, set to null, or set to the value given. */
    private static ObjectNode with(ObjectNode body, String field, String value) {
        switch (value) {
            case "ABSENT" -> body.remove(field);
            case "NULL" -> body.putNull(field);
            default -> body.put(field, value);
        }
        return body;
    }

    private void post400(String path, Object body) throws Exception {
        mockMvc.perform(post(path).contentType("application/json").content(json.writeValueAsString(body)))
                .andExpect(status().is(400));
    }

    // ---------------------------------------------------------------- verification

    @Test
    void aVerificationThatNamesItsCustomerReachesTheService() throws Exception {
        when(verificationService.verify(any())).thenReturn(VerificationResponse.builder().build());

        mockMvc.perform(post("/v1/attestation/SE/verify").contentType("application/json")
                        .content(json.writeValueAsString(verification())))
                .andExpect(status().isOk());

        verify(verificationService, times(1)).verify(any());
    }

    @ParameterizedTest
    @CsvSource(ignoreLeadingAndTrailingWhitespace = false, value = {
        "customerOrganisationNumber,ABSENT",
        "customerOrganisationNumber,NULL",
        "customerOrganisationNumber,''",
        "customerOrganisationNumber,' '",
        "customerSwishNumber,ABSENT",
        "customerSwishNumber,NULL",
        "customerSwishNumber,''",
        "customerSwishNumber,' '"})
    void aVerificationWithoutOneOfTheCustomersNumbersIsRefused(String field, String value) throws Exception {
        post400("/v1/attestation/SE/verify", with(verification(), field, value));

        verifyNoInteractions(verificationService);
    }

    @ParameterizedTest
    @CsvSource({
        "customerOrganisationNumber,ABSENT",
        "customerSwishNumber,ABSENT",
        "customerSwishNumber,NULL"})
    void aBatchWithAnElementWithoutOneOfTheCustomersNumbersIsRefused(String field, String value)
            throws Exception {
        post400("/v1/attestation/SE/verify/batch", List.of(verification(), with(verification(), field, value)));

        verifyNoInteractions(verificationService);
    }

    @Test
    void aBatchWhoseElementsNameTheirCustomersReachesTheService() throws Exception {
        when(verificationService.verifyBatch(anyList())).thenReturn(BatchVerificationResponse.builder()
                .verificationTimestamp(Instant.now()).totalEntities(2).results(List.of()).build());

        mockMvc.perform(post("/v1/attestation/SE/verify/batch").contentType("application/json")
                        .content(json.writeValueAsString(List.of(verification(), verification()))))
                .andExpect(status().isOk());

        verify(verificationService, times(1)).verifyBatch(anyList());
    }

    // ---------------------------------------------------------------- confirmation

    @Test
    void aConfirmationThatNamesItsCustomerReachesTheService() throws Exception {
        when(verificationService.confirmIssuance(any(), any())).thenReturn(IssuanceConfirmationResponse.builder()
                .verificationId("v-1").loopClosed(true).registryStatus(RegistryStatus.VERIFIED_NOT_ISSUED).build());

        mockMvc.perform(post("/v1/attestation/SE/confirm").contentType("application/json")
                        .content(json.writeValueAsString(confirmation())))
                .andExpect(status().isOk());

        verify(verificationService, times(1)).confirmIssuance(any(), any());
    }

    @ParameterizedTest
    @CsvSource(ignoreLeadingAndTrailingWhitespace = false, value = {
        "swishNumber,ABSENT",
        "swishNumber,NULL",
        "swishNumber,''",
        "swishNumber,' '",
        "organisationNumber,ABSENT",
        "organisationNumber,NULL",
        "organisationNumber,''",
        "organisationNumber,' '",
        // the formats of a verification's customerSwishNumber and customerOrganisationNumber
        "swishNumber,9871234567",
        "swishNumber,123101593",
        "swishNumber,12310159321",
        "organisationNumber,556974-3098",
        "organisationNumber,556974309",
        "organisationNumber,55697430981"})
    void aConfirmationWithoutOneOfTheCustomersNumbersIsRefused(String field, String value) throws Exception {
        post400("/v1/attestation/SE/confirm", with(confirmation(), field, value));

        verifyNoInteractions(verificationService);
    }

    @ParameterizedTest
    @CsvSource({"5569743098", "165569743098"})
    void aConfirmationMayGiveTheOrganisationNumberWithTenOrTwelveDigits(String organisationNumber)
            throws Exception {
        when(verificationService.confirmIssuance(any(), any())).thenReturn(IssuanceConfirmationResponse.builder()
                .verificationId("v-1").loopClosed(true).registryStatus(RegistryStatus.VERIFIED_NOT_ISSUED).build());

        mockMvc.perform(post("/v1/attestation/SE/confirm").contentType("application/json")
                        .content(json.writeValueAsString(
                                with(confirmation(), "organisationNumber", organisationNumber))))
                .andExpect(status().isOk());
    }
}
