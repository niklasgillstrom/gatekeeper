package eu.gillstrom.gatekeeper.security.revocation;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import eu.gillstrom.gatekeeper.security.revocation.RevocationSource.Answer;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the issuer's statement is read as (1.9.0), against a certificate
 * authority that publishes a CRL and answers OCSP over HTTP on this machine.
 * Only a statement that names the certificate as revoked is {@code REVOKED};
 * a statement that cannot be had or checked is {@code UNDETERMINED}, never
 * {@code GOOD}.
 */
class PkixRevocationSourceTest {

    private static final AtomicInteger SERIAL = new AtomicInteger(1000);

    private static HttpServer server;
    private static final Map<String, byte[]> CRLS = new ConcurrentHashMap<>();
    private static final Set<BigInteger> REVOKED_AT_THE_RESPONDER = ConcurrentHashMap.newKeySet();
    private static KeyPair caKey;
    private static X509Certificate ca;
    private static KeyPair otherKey;
    private static PkixRevocationSource source;

    @BeforeAll
    static void start() throws Exception {
        caKey = key();
        otherKey = key();
        ca = authority("Client CA", caKey);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte[] crl = CRLS.get(exchange.getRequestURI().getPath());
            if (crl == null) {
                exchange.sendResponseHeaders(404, -1);
            } else {
                exchange.sendResponseHeaders(200, crl.length);
                exchange.getResponseBody().write(crl);
            }
            exchange.close();
        });
        // The CA's own OCSP responder, and one that signs with a key that is not the CA's.
        server.createContext("/ocsp", exchange -> answerOcsp(exchange, caKey, null));
        server.createContext("/forged-ocsp", exchange -> answerOcsp(exchange, otherKey, null));
        // A responder the CA has delegated to: its certificate is for OCSP signing and comes with the answer.
        KeyPair responderKey = key();
        X509Certificate responder = issued("OCSP Responder", responderKey, builder -> {
            builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning));
            builder.addExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nocheck, false, DERNull.INSTANCE);
        });
        server.createContext("/delegated-ocsp", exchange -> answerOcsp(exchange, responderKey, responder));
        // The holder of some other certificate of the same CA, answering as if it were the responder.
        KeyPair holderKey = key();
        X509Certificate holder = issued("ANOTHER-HOLDER", holderKey, builder -> { });
        server.createContext("/holder-ocsp", exchange -> answerOcsp(exchange, holderKey, holder));
        server.start();
        source = new PkixRevocationSource(Set.of(new TrustAnchor(ca, null)));
    }

    /**
     * An OCSP answer signed with {@code signer}: revoked for the serial numbers in
     * {@link #REVOKED_AT_THE_RESPONDER}, good for every other. The JDK asks with GET, the request
     * in the path, when that fits in 255 characters, and with POST otherwise.
     */
    private static void answerOcsp(HttpExchange exchange, KeyPair signer, X509Certificate sentAlong)
            throws IOException {
        try {
            byte[] request;
            if ("GET".equals(exchange.getRequestMethod())) {
                String path = exchange.getRequestURI().getPath();
                request = Base64.getDecoder().decode(path.substring(exchange.getHttpContext().getPath().length() + 1));
            } else {
                request = exchange.getRequestBody().readAllBytes();
            }
            Instant now = Instant.now();
            BasicOCSPRespBuilder answer = new JcaBasicOCSPRespBuilder(signer.getPublic(),
                    new JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1));
            for (Req asked : new OCSPReq(request).getRequestList()) {
                CertificateID id = asked.getCertID();
                CertificateStatus status = REVOKED_AT_THE_RESPONDER.contains(id.getSerialNumber())
                        ? new RevokedStatus(Date.from(now.minus(2, ChronoUnit.HOURS)), CRLReason.keyCompromise)
                        : CertificateStatus.GOOD;
                answer.addResponse(id, status, Date.from(now.minus(1, ChronoUnit.MINUTES)),
                        Date.from(now.plus(1, ChronoUnit.HOURS)));
            }
            X509CertificateHolder[] certificates = sentAlong == null ? null
                    : new X509CertificateHolder[] {new X509CertificateHolder(sentAlong.getEncoded())};
            byte[] body = new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, answer.build(
                    new JcaContentSignerBuilder("SHA256withRSA").build(signer.getPrivate()), certificates,
                    Date.from(now))).getEncoded();
            exchange.getResponseHeaders().add("Content-Type", "application/ocsp-response");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
        } catch (Exception e) {
            exchange.sendResponseHeaders(500, -1);
        } finally {
            exchange.close();
        }
    }

    @AfterAll
    static void stop() {
        server.stop(0);
    }

    private static KeyPair key() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static X509Certificate authority(String name, KeyPair key) throws Exception {
        Instant now = Instant.now();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name("CN=" + name),
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(365, ChronoUnit.DAYS)), new X500Name("CN=" + name), key.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(key.getPrivate())));
    }

    @FunctionalInterface
    private interface Extensions {
        void addTo(X509v3CertificateBuilder builder) throws Exception;
    }

    /** A certificate under the CA for {@code key}, with the extensions {@code extensions} adds. */
    private static X509Certificate issued(String name, KeyPair key, Extensions extensions) throws Exception {
        Instant now = Instant.now();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name("CN=Client CA"),
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(30, ChronoUnit.DAYS)), new X500Name("CN=" + name), key.getPublic());
        extensions.addTo(builder);
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(caKey.getPrivate())));
    }

    /** A client certificate under the CA; {@code crlUrl} is where it says its CRL is, or {@code null}. */
    private static X509Certificate client(String name, String crlUrl) throws Exception {
        return client(name, crlUrl, null);
    }

    /** As {@link #client(String, String)}; {@code ocspUrl} is where it says OCSP is answered, or {@code null}. */
    private static X509Certificate client(String name, String crlUrl, String ocspUrl) throws Exception {
        Instant now = Instant.now();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name("CN=Client CA"),
                BigInteger.valueOf(SERIAL.incrementAndGet()), Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(30, ChronoUnit.DAYS)), new X500Name("CN=" + name), key().getPublic());
        if (crlUrl != null) {
            builder.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(new DistributionPoint[] {
                new DistributionPoint(new DistributionPointName(new GeneralNames(
                        new GeneralName(GeneralName.uniformResourceIdentifier, crlUrl))), null, null)}));
        }
        if (ocspUrl != null) {
            builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(
                    AccessDescription.id_ad_ocsp, new GeneralName(GeneralName.uniformResourceIdentifier, ocspUrl)));
        }
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(caKey.getPrivate())));
    }

    /** Publish a CRL at {@code path}, signed with {@code signer}, that revokes {@code revoked}. */
    private static String publish(String path, KeyPair signer, X509Certificate... revoked) throws Exception {
        Instant now = Instant.now();
        X509v2CRLBuilder builder = new X509v2CRLBuilder(new X500Name("CN=Client CA"),
                Date.from(now.minus(1, ChronoUnit.HOURS)));
        builder.setNextUpdate(Date.from(now.plus(1, ChronoUnit.DAYS)));
        for (X509Certificate certificate : revoked) {
            builder.addCRLEntry(certificate.getSerialNumber(), Date.from(now.minus(2, ChronoUnit.HOURS)),
                    CRLReason.keyCompromise);
        }
        CRLS.put(path, new JcaX509CRLConverter().getCRL(
                builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(signer.getPrivate()))).getEncoded());
        return url(path);
    }

    private static String url(String path) {
        return "http://127.0.0.1:" + server.getAddress().getPort() + path;
    }

    @Test
    void aCertificateTheCrlDoesNotNameIsGood() throws Exception {
        X509Certificate certificate = client("ISSUER-1", url("/good.crl"));
        publish("/good.crl", caKey, client("SOMEONE-ELSE", null));

        assertThat(source.ask(List.of(certificate))).isEqualTo(Answer.GOOD);
        assertThat(source.ask(List.of(certificate, ca)))
                .as("with the trust anchor in the chain the client presented").isEqualTo(Answer.GOOD);
    }

    @Test
    void aCertificateTheCrlNamesIsRevoked() throws Exception {
        X509Certificate certificate = client("ISSUER-2", url("/revoked.crl"));
        publish("/revoked.crl", caKey, certificate);

        assertThat(source.ask(List.of(certificate, ca))).isEqualTo(Answer.REVOKED);
    }

    @Test
    void aCertificateThatNamesNoPlaceToAskIsUndetermined() throws Exception {
        assertThat(source.ask(List.of(client("ISSUER-3", null), ca))).isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void aCrlThatIsNotThereIsUndetermined() throws Exception {
        assertThat(source.ask(List.of(client("ISSUER-4", url("/missing.crl")), ca))).isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void anIssuerThatCannotBeReachedIsUndetermined() throws Exception {
        // Port 1 on this machine: nothing listens there.
        X509Certificate certificate = client("ISSUER-5", "http://127.0.0.1:1/unreachable.crl");

        assertThat(source.ask(List.of(certificate, ca))).isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void aCrlSomeoneElseSignedIsUndeterminedEvenWhenItNamesTheCertificate() throws Exception {
        X509Certificate certificate = client("ISSUER-6", url("/forged.crl"));
        publish("/forged.crl", otherKey, certificate);

        assertThat(source.ask(List.of(certificate, ca)))
                .as("a list that is not the issuer's is no statement in either direction")
                .isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void aCertificateTheOcspResponderVouchesForIsGood() throws Exception {
        X509Certificate certificate = client("ISSUER-11", null, url("/ocsp"));

        assertThat(source.ask(List.of(certificate, ca))).isEqualTo(Answer.GOOD);
        assertThat(System.getProperty("com.sun.security.enableCRLDP"))
                .as("the checker needs no setting of the JVM, and none is made").isNull();
        assertThat(java.security.Security.getProperty("ocsp.enable")).isNotEqualTo("true");
    }

    @Test
    void aCertificateTheOcspResponderNamesAsRevokedIsRevoked() throws Exception {
        X509Certificate certificate = client("ISSUER-12", null, url("/ocsp"));
        REVOKED_AT_THE_RESPONDER.add(certificate.getSerialNumber());

        assertThat(source.ask(List.of(certificate, ca))).isEqualTo(Answer.REVOKED);
    }

    @Test
    void anOcspAnswerSomeoneElseSignedIsUndeterminedEvenWhenItSaysRevoked() throws Exception {
        X509Certificate certificate = client("ISSUER-13", null, url("/forged-ocsp"));
        REVOKED_AT_THE_RESPONDER.add(certificate.getSerialNumber());

        assertThat(source.ask(List.of(certificate, ca)))
                .as("an answer that is not the issuer's is no statement: nobody else can have a certificate refused")
                .isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void aResponderTheCaHasDelegatedToIsBelieved() throws Exception {
        X509Certificate good = client("ISSUER-17", null, url("/delegated-ocsp"));
        X509Certificate revoked = client("ISSUER-18", null, url("/delegated-ocsp"));
        REVOKED_AT_THE_RESPONDER.add(revoked.getSerialNumber());

        assertThat(source.ask(List.of(good, ca))).isEqualTo(Answer.GOOD);
        assertThat(source.ask(List.of(revoked, ca))).isEqualTo(Answer.REVOKED);
    }

    @Test
    void anotherCertificateOfTheSameCaCannotAnswerForTheResponder() throws Exception {
        X509Certificate certificate = client("ISSUER-19", null, url("/holder-ocsp"));
        REVOKED_AT_THE_RESPONDER.add(certificate.getSerialNumber());

        assertThat(source.ask(List.of(certificate, ca)))
                .as("a certificate the CA issued for something else than OCSP signing does not speak for the CA: "
                        + "another customer of the same issuer cannot have a certificate refused")
                .isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void ocspIsAskedBeforeTheCrlIsRead() throws Exception {
        X509Certificate certificate = client("ISSUER-14", url("/silent.crl"), url("/ocsp"));
        publish("/silent.crl", caKey);
        REVOKED_AT_THE_RESPONDER.add(certificate.getSerialNumber());

        assertThat(source.ask(List.of(certificate, ca)))
                .as("revoked at the responder, not yet on the list").isEqualTo(Answer.REVOKED);
    }

    @Test
    void withoutAnOcspAnswerTheCrlIsRead() throws Exception {
        // Port 1 on this machine: nothing listens there.
        X509Certificate revoked = client("ISSUER-15", url("/fallback-revoked.crl"), "http://127.0.0.1:1/ocsp");
        publish("/fallback-revoked.crl", caKey, revoked);
        X509Certificate good = client("ISSUER-16", url("/fallback-good.crl"), "http://127.0.0.1:1/ocsp");
        publish("/fallback-good.crl", caKey);

        assertThat(source.ask(List.of(revoked, ca))).isEqualTo(Answer.REVOKED);
        assertThat(source.ask(List.of(good, ca))).isEqualTo(Answer.GOOD);
    }

    @Test
    void aCertificateUnderAnotherAuthorityIsUndetermined() throws Exception {
        X509Certificate certificate = client("ISSUER-7", url("/other.crl"));
        publish("/other.crl", caKey);
        PkixRevocationSource elsewhere =
                new PkixRevocationSource(Set.of(new TrustAnchor(authority("Another CA", otherKey), null)));

        assertThat(elsewhere.ask(List.of(certificate, ca))).isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void withoutTrustAnchorsOrWithoutACertificateNothingIsAsked() throws Exception {
        X509Certificate certificate = client("ISSUER-8", url("/unasked.crl"));
        publish("/unasked.crl", caKey, certificate);

        assertThat(new PkixRevocationSource(Set.of()).ask(List.of(certificate, ca))).isEqualTo(Answer.UNDETERMINED);
        assertThat(source.ask(List.of())).isEqualTo(Answer.UNDETERMINED);
        assertThat(source.ask(List.of(ca))).as("the trust anchor alone is no client certificate")
                .isEqualTo(Answer.UNDETERMINED);
    }

    @Test
    void theStatementIsReadAtTheTimeTheSourceIsGiven() throws Exception {
        X509Certificate certificate = client("ISSUER-9", url("/later.crl"));
        publish("/later.crl", caKey);
        Date afterTheCertificateExpired = Date.from(Instant.now().plus(60, ChronoUnit.DAYS));
        PkixRevocationSource later = new PkixRevocationSource(Set.of(new TrustAnchor(ca, null)),
                () -> afterTheCertificateExpired);

        assertThat(later.ask(List.of(certificate, ca)))
                .as("an expired certificate has no statement that counts").isEqualTo(Answer.UNDETERMINED);
        assertThat(source.ask(List.of(certificate, ca))).isEqualTo(Answer.GOOD);
    }

    @Test
    void aFailureThatIsNotAValidationFailureIsUndeterminedToo() throws Exception {
        X509Certificate certificate = client("ISSUER-10", url("/unasked.crl"));
        publish("/unasked.crl", caKey);
        PkixRevocationSource failing = new PkixRevocationSource(Set.of(new TrustAnchor(ca, null)), () -> {
            throw new IllegalStateException("no time to validate at");
        });

        assertThat(failing.ask(List.of(certificate, ca))).isEqualTo(Answer.UNDETERMINED);
    }
}
