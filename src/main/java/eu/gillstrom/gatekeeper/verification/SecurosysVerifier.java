package eu.gillstrom.gatekeeper.verification;

import eu.gillstrom.gatekeeper.util.LogText;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import eu.gillstrom.gatekeeper.model.HsmVendor;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPath;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class SecurosysVerifier implements HsmAttestationVerifier {

    private static final Logger log = LoggerFactory.getLogger(SecurosysVerifier.class);

    /** Deepest element nesting accepted in an attestation; see {@link #parseXmlSafely}. */
    static final int MAX_ELEMENT_DEPTH = 64;

    // Securosys Primus HSM Root CA (production)
    //
    // Pinned trust anchor
    //   Subject:  ST=ZH,O=Securosys,L=Zurich,C=CH,CN=PRIMUS_HSM_ROOTKEY
    //             (RFC 2253; self-signed)
    //   SHA-256:  D2:C9:3D:8F:69:BC:8D:62:4E:37:F2:5B:9E:6E:7B:EC:
    //             41:76:1A:AB:86:4C:94:F3:79:36:1B:9B:78:A9:DB:97
    //             (SHA-256 of the DER certificate)
    //   Validity: 2024-08-21T12:33:45Z to 2054-08-14T12:33:45Z
    //   Source:   Securosys, https://support.securosys.com/external/knowledge-base/article/147
    //             (file hsm_rsa_root.crt). The link is given in
    //             https://docs.securosys.com/primus-hsm/tutorials/key_attestation_verify,
    //             which also warns: "Always download the root certificate
    //             directly from Securosys. Do not accept it from an auditee."
    //   Confirmed: the attestation from the reference Primus HSM
    //             (serial 18386101; the real fixture in these repositories)
    //             validates under it.
    //   Operators: download the root from that URL and compare its SHA-256
    //             with the value above before relying on it.
    //   Pinned as: the PKIX trust anchor (whole certificate).
    //   Checked by TrustAnchorPinningTest; changing the constant fails the build.
    static final String SECUROSYS_ROOT_CA = """
            -----BEGIN CERTIFICATE-----
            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
            4WzEkJhoDVG+m/ScmyguyvqBkkYBEuX0Yg==
            -----END CERTIFICATE-----""";

    private final X509Certificate rootCa;

    public SecurosysVerifier() {
        this(pinnedRoot());
    }

    /**
     * Anchored at the Securosys root in {@code anchors}: the pinned one, or
     * the operator's replacement ({@link TrustAnchors#SECUROSYS}).
     */
    @Autowired
    public SecurosysVerifier(TrustAnchors anchors) {
        this(anchors.securosysRoot());
    }

    /** For tests: another root. */
    SecurosysVerifier(X509Certificate rootCa) {
        this.rootCa = rootCa;
    }

    /** The root this verifier anchors its chains at. */
    X509Certificate rootCa() {
        return rootCa;
    }

    /** The pinned root, parsed from {@link #SECUROSYS_ROOT_CA}. */
    static X509Certificate pinnedRoot() {
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(SECUROSYS_ROOT_CA.trim().getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to load Securosys root CA — SecurosysVerifier cannot be constructed", e);
        }
    }

    /** The root CA attestation chains are validated against. */
    public X509Certificate getRootCertificate() {
        return rootCa;
    }

    @Override
    public HsmVendor getVendor() {
        return HsmVendor.SECUROSYS;
    }

    @Override
    public boolean verifyAttestation(X509Certificate attestationCert, PublicKey csrPublicKey) {
        // Securosys uses a vendor-specific XML+signature flow; call
        // verifySecurosysAttestation directly instead of this generic entry
        // point. Throwing here is a safeguard against accidental misuse.
        throw new UnsupportedOperationException(
                "Use verifySecurosysAttestation(xml, sig, chain, csrPublicKey) for Securosys");
    }

    /**
     * Verify a Securosys Primus HSM key attestation.
     *
     * <ol>
     *   <li>Parse the attestation-certificate chain and validate it with PKIX
     *       against the pinned Securosys root CA.</li>
     *   <li>Verify the SHA-256/RSA signature over the raw attestation XML bytes
     *       with the public key from the leaf attestation certificate.</li>
     *   <li>Parse the attestation XML safely (XXE-protected {@link DocumentBuilder}).
     *       Extract the attested public key and compare it to the CSR key.</li>
     *   <li>Check that the attested key has the required attributes:
     *       {@code extractable=false}, {@code never_extractable=true},
     *       {@code sensitive=true}, {@code always_sensitive=true}.</li>
     * </ol>
     */
    public SecurosysAttestationResult verifySecurosysAttestation(
            String xmlBase64,
            String signatureBase64,
            List<String> certChainPem,
            PublicKey csrPublicKey) {

        SecurosysAttestationResult result = new SecurosysAttestationResult();

        try {
            X509Certificate[] chain = parseCertChain(certChainPem);
            if (chain.length == 0) {
                result.addError("No certificates in chain");
                return result;
            }

            if (!verifyCertChain(chain)) {
                result.addError("Certificate chain verification failed");
            } else {
                result.setChainValid(true);
            }

            // XML bytes (decoded, not re-encoded) are what the signature is
            // computed over. UTF-8 is asserted for string views of this data.
            byte[] xmlBytes = Base64.getDecoder().decode(xmlBase64);

            byte[] sigBytes = Base64.getDecoder().decode(signatureBase64);
            PublicKey attestPubKey = chain[0].getPublicKey();

            // Securosys Primus attestation signatures use SHA256withRSA per the
            // vendor specification. If Securosys ever changes the algorithm,
            // this constant must be updated and the change considered against
            // the verification contract.
            Signature sig = Signature.getInstance("SHA256withRSA");
            sig.initVerify(attestPubKey);
            sig.update(xmlBytes);

            if (!sig.verify(sigBytes)) {
                result.addError("XML signature verification failed");
            } else {
                result.setSignatureValid(true);
            }

            // Parse XML with XXE protection and extract the relevant fields
            // through the DOM rather than regex.
            Document doc = parseXmlSafely(xmlBytes);
            Element root = doc.getDocumentElement();

            byte[] xmlPubKeyBytes = extractPublicKey(doc, root);
            if (xmlPubKeyBytes == null) {
                // Missing, repeated, not a child of the root, or not Base64.
                result.addError("Could not extract public_key from XML");
            } else {
                byte[] csrPubKeyBytes = csrPublicKey.getEncoded();
                if (MessageDigest.isEqual(xmlPubKeyBytes, csrPubKeyBytes)) {
                    result.setPublicKeyMatch(true);
                } else {
                    result.addError("Public key mismatch: CSR key does not match attested key");
                }
            }

            // Each of the four is read from the one place the HSM writes it, as
            // "true" or "false". An attribute that is missing, repeated or
            // somewhere else counts as the unsafe value: until 1.7.0 the first
            // element of that name anywhere in the document was read, and an
            // attestation without <extractable> passed as extractable=false.
            Node attributes = onlyElement(doc, root, "attributes");
            boolean extractable = !"false".equals(onlyLeafText(doc, attributes, "extractable"));
            boolean neverExtractable = "true".equals(onlyLeafText(doc, attributes, "never_extractable"));
            boolean sensitive = "true".equals(onlyLeafText(doc, attributes, "sensitive"));
            boolean alwaysSensitive = "true".equals(onlyLeafText(doc, attributes, "always_sensitive"));

            if (extractable) result.addError("Key attribute extractable must be false");
            if (!neverExtractable) result.addError("Key attribute never_extractable must be true");
            if (!sensitive) result.addError("Key attribute sensitive must be true");
            if (!alwaysSensitive) result.addError("Key attribute always_sensitive must be true");

            result.setExtractable(extractable);
            result.setNeverExtractable(neverExtractable);
            result.setSensitive(sensitive);
            result.setAlwaysSensitive(alwaysSensitive);

            // Key origin. The attestation states it explicitly in the root
            // element: <private_key creation="generated">. never_extractable
            // and always_sensitive are not origin attributes (PKCS#11 keeps
            // origin in CKA_LOCAL), so a key created outside the HSM and
            // imported with extractable=false is not excluded by them.
            String creation = "private_key".equals(root.getTagName()) ? root.getAttribute("creation") : "";
            result.setKeyOrigin(creation.isEmpty() ? null : creation);
            boolean generated = "generated".equals(creation);
            if (!generated) {
                result.addError("SECUROSYS_KEY_NOT_GENERATED: the attestation does not state "
                        + "<private_key creation=\"generated\"> (creation="
                        + (creation.isEmpty() ? "<missing>" : creation) + ")");
            }

            result.setKeyLabel(firstElementText(doc, "label"));
            result.setAlgorithm(firstElementText(doc, "algorithm"));
            result.setKeySize(firstElementText(doc, "key_size"));
            result.setCreateTime(firstElementText(doc, "create_time"));

            if (chain.length > 1) {
                String cn = chain[1].getSubjectX500Principal().getName();
                Pattern p = Pattern.compile("SN:\\s*(\\d+)");
                Matcher m = p.matcher(cn);
                if (m.find()) {
                    result.setHsmSerialNumber(m.group(1));
                }
            }

            result.setValid(result.isChainValid() && result.isSignatureValid()
                    && result.isPublicKeyMatch() && !extractable && neverExtractable
                    && sensitive && alwaysSensitive && generated);

        } catch (Exception e) {
            // One line and no stack trace: the exception comes from the caller's own input,
            // and until 1.8.0 every malformed attestation wrote a trace of some forty lines.
            log.warn("Securosys attestation verification threw: {}", LogText.of(e.getMessage()));
            result.addError("Verification error: " + e.getMessage());
        }

        return result;
    }

    /**
     * Parse XML with XXE and external-entity protection.
     *
     * <p>Any DOCTYPE is a fatal error ({@code disallow-doctype-decl}; a parser
     * that does not support the feature makes {@code setFeature} throw, so the
     * attestation is refused). Without a DOCTYPE there is no DTD, no external
     * DTD to load, no general or parameter entity to declare or expand, and no
     * entity reference other than the five predefined ones, so the separate
     * entity and external-DTD switches have nothing left to act on. XInclude is
     * off by default ({@link DocumentBuilderFactory#isXIncludeAware()}).</p>
     *
     * <p>Elements nested deeper than {@value #MAX_ELEMENT_DEPTH} are a fatal
     * error as well. JDK 21 sets no such limit itself, and the DOM methods
     * this class reads the document with recurse once per level: an
     * attestation of 49 kB nested 7 000 deep ended in a
     * {@code StackOverflowError} instead of a refusal. A Primus attestation
     * is three levels deep.</p>
     */
    static Document parseXmlSafely(byte[] xmlBytes) throws Exception {
        // newDefaultInstance() is always the JDK's built-in parser, whatever else
        // is on the classpath; it applies the jdk.xml.* resource limits by default.
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newDefaultInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.setAttribute("jdk.xml.maxElementDepth", MAX_ELEMENT_DEPTH);
        DocumentBuilder db = dbf.newDocumentBuilder();
        return db.parse(new ByteArrayInputStream(xmlBytes));
    }

    private X509Certificate[] parseCertChain(List<String> pemCerts) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate[] chain = new X509Certificate[pemCerts.size()];
        for (int i = 0; i < pemCerts.size(); i++) {
            String pem = pemCerts.get(i).trim();
            if (!pem.startsWith("-----BEGIN")) {
                pem = "-----BEGIN CERTIFICATE-----\n" + pem + "\n-----END CERTIFICATE-----";
            }
            chain[i] = (X509Certificate) cf.generateCertificate(
                    new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
        }
        return chain;
    }

    /**
     * Validate the attestation certificate chain with the standard PKIX
     * algorithm, anchored at the pinned Securosys root CA. BasicConstraints,
     * key usage, path length and issuer/subject linkage are all enforced by
     * {@link CertPathValidator}.
     *
     * <p>Revocation checking (OCSP/CRL) is disabled; Securosys attestation
     * certificates come from a closed vendor PKI and the attestation itself is
     * a point-in-time assertion about key generation, so ongoing revocation
     * does not apply in the same way as for public-web PKI. Chain time
     * validity (notBefore/notAfter) is still enforced by PKIX.</p>
     */
    private boolean verifyCertChain(X509Certificate[] chain) {
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            List<X509Certificate> path = new ArrayList<>();
            for (X509Certificate c : chain) {
                // Do not include the trust anchor in the CertPath itself.
                if (!c.equals(rootCa)) {
                    path.add(c);
                }
            }
            if (path.isEmpty()) {
                return false;
            }
            CertPath certPath = cf.generateCertPath(path);
            Set<TrustAnchor> anchors = Collections.singleton(new TrustAnchor(rootCa, null));
            PKIXParameters params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false);
            CertPathValidator validator = CertPathValidator.getInstance("PKIX");
            validator.validate(certPath, params);
            return true;
        } catch (Exception e) {
            log.warn("Securosys certificate chain validation failed: {}", e.getMessage());
            return false;
        }
    }

    private byte[] extractPublicKey(Document doc, Element root) {
        String pubKeyB64 = onlyLeafText(doc, root, "public_key");
        if (pubKeyB64 == null) {
            return null;
        }
        try {
            return Base64.getDecoder().decode(pubKeyB64);
        } catch (IllegalArgumentException e) {
            log.warn("Securosys attestation public_key is not valid Base64: {}", e.getMessage());
            return null;
        }
    }

    /**
     * The element named {@code tagName}, if the document has exactly one and
     * it is a child of {@code parent}; otherwise {@code null}.
     *
     * <p>The key's label is chosen by whoever creates the key and stands
     * before {@code public_key} and {@code attributes} in the attestation. If
     * a label could carry markup into the document, a second
     * {@code public_key} or {@code attributes} element would come first in
     * document order. Whether a Primus HSM escapes the label has not been
     * established; with this rule the answer does not matter, because a
     * document in which a name the verdict depends on occurs twice, or
     * elsewhere than where the HSM writes it, is not read at all.</p>
     */
    private static Node onlyElement(Document doc, Node parent, String tagName) {
        NodeList nl = doc.getElementsByTagName(tagName);
        if (nl.getLength() != 1 || nl.item(0).getParentNode() != parent) {
            return null;
        }
        return nl.item(0);
    }

    /**
     * The trimmed text of {@link #onlyElement}, if that element contains no
     * element of its own; otherwise {@code null}.
     */
    private static String onlyLeafText(Document doc, Node parent, String tagName) {
        Node node = onlyElement(doc, parent, tagName);
        if (node == null || ((Element) node).getElementsByTagName("*").getLength() != 0) {
            return null;
        }
        return node.getTextContent().trim();
    }

    private String firstElementText(Document doc, String tagName) {
        NodeList nl = doc.getElementsByTagName(tagName);
        if (nl.getLength() == 0) {
            return null;
        }
        Node node = nl.item(0);
        String text = node.getTextContent();
        return text == null ? null : text.trim();
    }

    @Override
    public boolean verifyChain(X509Certificate attestationCert, X509Certificate[] chain) {
        // The same PKIX validation verifySecurosysAttestation runs. This entry
        // point returned true for any input until 1.6.0.
        if (attestationCert == null) {
            return false;
        }
        List<X509Certificate> all = new ArrayList<>();
        all.add(attestationCert);
        if (chain != null) {
            all.addAll(java.util.Arrays.asList(chain));
        }
        return verifyCertChain(all.toArray(new X509Certificate[0]));
    }

    @Override
    public String extractSerialNumber(X509Certificate attestationCert) {
        return attestationCert.getSerialNumber().toString(16);
    }

    @Override
    public String extractModel(X509Certificate attestationCert) {
        return "Primus HSM";
    }

    public static class SecurosysAttestationResult {
        private boolean valid;
        private boolean chainValid;
        private boolean signatureValid;
        private boolean publicKeyMatch;
        private boolean extractable;
        private boolean neverExtractable;
        private boolean sensitive;
        private boolean alwaysSensitive;
        private String keyLabel;
        private String algorithm;
        private String keySize;
        private String createTime;
        private String keyOrigin;
        private String hsmSerialNumber;
        private final List<String> errors = new ArrayList<>();

        public void addError(String error) { errors.add(error); }

        public boolean isValid() { return valid; }
        public void setValid(boolean valid) { this.valid = valid; }

        public boolean isChainValid() { return chainValid; }
        public void setChainValid(boolean chainValid) { this.chainValid = chainValid; }

        public boolean isSignatureValid() { return signatureValid; }
        public void setSignatureValid(boolean signatureValid) { this.signatureValid = signatureValid; }

        public boolean isPublicKeyMatch() { return publicKeyMatch; }
        public void setPublicKeyMatch(boolean publicKeyMatch) { this.publicKeyMatch = publicKeyMatch; }

        public boolean isExtractable() { return extractable; }
        public void setExtractable(boolean extractable) { this.extractable = extractable; }

        public boolean isNeverExtractable() { return neverExtractable; }
        public void setNeverExtractable(boolean neverExtractable) { this.neverExtractable = neverExtractable; }

        public boolean isSensitive() { return sensitive; }
        public void setSensitive(boolean sensitive) { this.sensitive = sensitive; }

        public boolean isAlwaysSensitive() { return alwaysSensitive; }
        public void setAlwaysSensitive(boolean alwaysSensitive) { this.alwaysSensitive = alwaysSensitive; }

        public String getKeyLabel() { return keyLabel; }
        public void setKeyLabel(String keyLabel) { this.keyLabel = keyLabel; }

        public String getAlgorithm() { return algorithm; }
        public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }

        public String getKeySize() { return keySize; }
        public void setKeySize(String keySize) { this.keySize = keySize; }

        /** The {@code creation} attribute of the attestation, e.g. {@code generated}; null if absent. */
        public String getKeyOrigin() { return keyOrigin; }
        public void setKeyOrigin(String keyOrigin) { this.keyOrigin = keyOrigin; }

        public String getCreateTime() { return createTime; }
        public void setCreateTime(String createTime) { this.createTime = createTime; }

        public String getHsmSerialNumber() { return hsmSerialNumber; }
        public void setHsmSerialNumber(String hsmSerialNumber) { this.hsmSerialNumber = hsmSerialNumber; }

        public List<String> getErrors() { return errors; }
    }
}
