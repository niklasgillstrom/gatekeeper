package eu.gillstrom.gatekeeper.controller;

import eu.gillstrom.gatekeeper.audit.AppendOnlyFileAuditLog;
import eu.gillstrom.gatekeeper.security.revocation.ClientCertificateRevocation;
import eu.gillstrom.gatekeeper.security.revocation.RevocationSource.Answer;
import eu.gillstrom.gatekeeper.service.GatekeeperKeyDirectory;
import eu.gillstrom.gatekeeper.signing.EphemeralReceiptSigner;
import eu.gillstrom.gatekeeper.testsupport.TestPki;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.nio.file.Path;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * {@code GET /v1/gatekeeper/health} shows the revocation check of client
 * certificates when mTLS is on (1.9.0): a certificate without a statement
 * from its issuer is let through, and this is where that shows.
 */
class ClientCertificateRevocationHealthTest {

    @TempDir
    Path dir;

    private final ObjectMapper json = new ObjectMapper();
    private EphemeralReceiptSigner signer;
    private AppendOnlyFileAuditLog auditLog;
    private GatekeeperKeyDirectory directory;

    @BeforeEach
    void setUp() {
        signer = new EphemeralReceiptSigner(2048);
        auditLog = new AppendOnlyFileAuditLog(dir.resolve("audit.jsonl").toString(), signer);
        auditLog.initialise();
        directory = new GatekeeperKeyDirectory(signer, "");
        directory.initialise();
    }

    private JsonNode health(GatekeeperController controller) throws Exception {
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        return json.readTree(mvc.perform(get("/v1/gatekeeper/health")).andReturn().getResponse()
                .getContentAsString());
    }

    @Test
    void withMtlsOffTheHealthAnswerSaysNothingOfRevocation() throws Exception {
        JsonNode body = health(new GatekeeperController(directory, auditLog, signer, "ephemeral", null, null, null,
                (ClientCertificateRevocation) null));

        assertThat(body.has("clientCertificateRevocation")).isFalse();
        assertThat(body.has("signingCertificateValidity")).as("the rest of the answer is there").isTrue();
    }

    @Test
    void withMtlsOnItShowsWhatIsFollowedRevokedAndWithoutAStatement() throws Exception {
        KeyPair caKey = TestPki.newRsaKeyPair(2048);
        X509Certificate ca = TestPki.selfSignedCa(caKey, "Client CA");
        AtomicReference<Answer> answer = new AtomicReference<>(Answer.GOOD);
        ClientCertificateRevocation revocation = new ClientCertificateRevocation(true, chain -> answer.get(),
                dir.resolve("revoked.jsonl"), Clock.fixed(Instant.parse("2026-12-24T10:00:00Z"), ZoneOffset.UTC),
                Runnable::run);
        revocation.isRevoked(chain("ISSUER-1", ca, caKey));
        answer.set(Answer.UNDETERMINED);
        revocation.isRevoked(chain("RAIL-1", ca, caKey));
        revocation.isRevoked(chain("RAIL-2", ca, caKey));
        answer.set(Answer.REVOKED);
        revocation.isRevoked(chain("STOLEN-1", ca, caKey));

        JsonNode body = health(new GatekeeperController(directory, auditLog, signer, "ephemeral", null, null, null,
                revocation)).get("clientCertificateRevocation");

        assertThat(body.get("enabled").asBoolean()).isTrue();
        assertThat(body.get("certificatesFollowed").asInt()).isEqualTo(3);
        assertThat(body.get("certificatesRevoked").asInt()).isEqualTo(1);
        assertThat(body.get("certificatesWithoutStatement").asInt()).isEqualTo(2);
        assertThat(Instant.parse(body.get("latestStatementAt").asString()))
                .isEqualTo(Instant.parse("2026-12-24T10:00:00Z"));
        assertThat(body.propertyNames()).containsExactlyInAnyOrder("enabled", "certificatesFollowed",
                "certificatesRevoked", "certificatesWithoutStatement", "latestStatementAt");
    }

    @Test
    @SuppressWarnings("unchecked")
    void springGivesTheControllerTheCheckOnlyWhenThereIsOne() throws Exception {
        ObjectProvider<ClientCertificateRevocation> none = mock(ObjectProvider.class);
        when(none.getIfAvailable()).thenReturn(null);
        assertThat(health(new GatekeeperController(directory, auditLog, signer, "ephemeral", null, null, null,
                none)).has("clientCertificateRevocation")).isFalse();

        ClientCertificateRevocation off = new ClientCertificateRevocation(false, chain -> Answer.GOOD,
                dir.resolve("revoked.jsonl"), Clock.systemUTC(), Runnable::run);
        ObjectProvider<ClientCertificateRevocation> one = mock(ObjectProvider.class);
        when(one.getIfAvailable()).thenReturn(off);
        JsonNode body = health(new GatekeeperController(directory, auditLog, signer, "ephemeral", null, null, null,
                one)).get("clientCertificateRevocation");
        assertThat(body.get("enabled").asBoolean()).as("mTLS on, the check switched off").isFalse();
        assertThat(body.has("latestStatementAt")).isTrue();
    }

    private static X509Certificate[] chain(String name, X509Certificate ca, KeyPair caKey) throws Exception {
        return new X509Certificate[] {
            TestPki.endEntity(TestPki.newRsaKeyPair(2048), name, ca, caKey.getPrivate()), ca};
    }
}
