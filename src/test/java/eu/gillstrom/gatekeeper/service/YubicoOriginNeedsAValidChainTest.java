package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.model.VerificationResponse;
import eu.gillstrom.gatekeeper.testsupport.ServiceFixture;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A receipt states that a YubiHSM key was generated on the device only when
 * the attestation chain validated (1.9.0), as it already did for Securosys.
 * Until 1.8.0 a signed receipt with {@code compliant=false} could still say
 * {@code generatedOnDevice=true} for an attestation certificate nobody had
 * vouched for.
 */
class YubicoOriginNeedsAValidChainTest {

    @TempDir
    Path dir;

    @Test
    void anOriginFromAChainThatDidNotValidateIsNotReported() throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, new InMemoryApprovalRegistry());
        fixture.yubicoAnswers(false, "generated");

        VerificationResponse receipt = fixture.service.verify(fixture.request(TestPki.newRsaKeyPair(2048)));

        assertThat(receipt.isCompliant()).isFalse();
        assertThat(receipt.getKeyProperties().isAttestationChainValid()).isFalse();
        assertThat(receipt.getKeyProperties().isGeneratedOnDevice()).isFalse();
    }

    @Test
    void anOriginFromAValidChainIsReportedAsItIs() throws Exception {
        ServiceFixture fixture = new ServiceFixture(dir, new InMemoryApprovalRegistry());

        fixture.yubicoAnswers(true, "generated");
        VerificationResponse generated = fixture.service.verify(fixture.request(TestPki.newRsaKeyPair(2048)));
        assertThat(generated.isCompliant()).isTrue();
        assertThat(generated.getKeyProperties().isGeneratedOnDevice()).isTrue();

        fixture.yubicoAnswers(true, "imported");
        VerificationResponse imported = fixture.service.verify(fixture.request(TestPki.newRsaKeyPair(2048)));
        assertThat(imported.getKeyProperties().isGeneratedOnDevice()).isFalse();
    }
}
