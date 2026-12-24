package eu.gillstrom.gatekeeper.controller;

import eu.gillstrom.gatekeeper.service.KeyLifecycleService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import static org.assertj.core.api.Assertions.assertThat;

/** The HTTP status of each answer to a key-lifecycle event, the 403 of 1.9.0 included. */
class KeyLifecycleStatusCodeTest {

    @Test
    void eachReasonHasItsStatus() {
        assertThat(KeyLifecycleController.httpStatus(KeyLifecycleService.REASON_OK)).isEqualTo(HttpStatus.OK);
        assertThat(KeyLifecycleController.httpStatus(KeyLifecycleService.REASON_CERT_NOT_FOUND))
                .isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(KeyLifecycleController.httpStatus(KeyLifecycleService.REASON_MALFORMED_INPUT))
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(KeyLifecycleController.httpStatus(KeyLifecycleService.REASON_SUPERVISOR_REQUIRED))
                .as("a REINSTATED event from a caller that is not the supervisor").isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(KeyLifecycleController.httpStatus(KeyLifecycleService.REASON_TRANSITION_NOT_ALLOWED))
                .isEqualTo(HttpStatus.CONFLICT);
        assertThat(KeyLifecycleController.httpStatus(KeyLifecycleService.REASON_SUCCESSOR_NOT_FOUND))
                .isEqualTo(HttpStatus.CONFLICT);
        assertThat(KeyLifecycleService.REASON_SUPERVISOR_REQUIRED).isEqualTo("SUPERVISOR_REQUIRED");
    }
}
