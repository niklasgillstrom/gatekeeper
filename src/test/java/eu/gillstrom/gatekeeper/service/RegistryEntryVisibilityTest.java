package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.Modifier;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What a confirmation, a key-lifecycle event or a reinstatement changes on a
 * registry entry is written under the registry's lock and read without it,
 * by settlement among others. Since 1.9.0 those fields are {@code volatile},
 * so that a revocation is seen by the next reader whichever thread it runs
 * on; until 1.8.0 they were plain fields, for which Java gives no such
 * guarantee.
 */
class RegistryEntryVisibilityTest {

    @ParameterizedTest
    @ValueSource(strings = {"confirmationNonce", "actualPublicKeyFingerprint", "confirmationTimestamp",
        "issuerTimestamp", "nonIssuanceReason", "status", "certificateReceived", "issuedCertificatePem",
        "issuedCertificateSerial", "issuedCertificateIssuerDn", "statusChangedAt", "statusChangeReason",
        "successorVerificationId", "statusBeforeRevocation"})
    void aFieldThatChangesAfterRegistrationIsVolatile(String field) throws Exception {
        assertThat(Modifier.isVolatile(RegistryEntry.class.getDeclaredField(field).getModifiers()))
                .as(field).isTrue();
    }

    @Test
    void theEntryStillBuildsAndCopiesWithItsNewFields() {
        RegistryEntry entry = RegistryEntry.builder().verificationId("id-1").issuerTimestamp("t")
                .nonIssuanceReason("why").build();

        RegistryEntry copy = entry.toBuilder().confirmationNonce(null).build();

        assertThat(copy.getIssuerTimestamp()).isEqualTo("t");
        assertThat(copy.getNonIssuanceReason()).isEqualTo("why");
        assertThat(copy).isEqualTo(entry);
    }
}
