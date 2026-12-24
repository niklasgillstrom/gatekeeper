package eu.gillstrom.gatekeeper.service;

import eu.gillstrom.gatekeeper.service.ApprovalRegistry.IssuedCertificate;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link CertificateIndex}: the entries that hold a certificate are found by
 * serial number and by key and Swish number, and nothing else is.
 */
class CertificateIndexTest {

    private static RegistryEntry entry(String id, String serialHex, String fingerprint, String swishNumber) {
        return RegistryEntry.builder()
                .verificationId(id)
                .issuedCertificatePem("-----BEGIN CERTIFICATE-----")
                .issuedCertificateSerial(serialHex)
                .issuedCertificateIssuerDn("CN=Issuer")
                .publicKeyFingerprint(fingerprint)
                .customerSwishNumber(swishNumber)
                .build();
    }

    @Test
    void anEntryIsFoundByItsSerialNumberAsANumber() {
        CertificateIndex index = new CertificateIndex();
        RegistryEntry entry = entry("a", "4c3a9f0e12d7", "aa:bb", "1231015932");
        index.add(entry);

        assertThat(index.withSerial(new BigInteger("4c3a9f0e12d7", 16))).containsExactly(entry);
        assertThat(index.withSerialOf(new IssuedCertificate("pem", "4C3A9F0E12D7", "CN=Issuer")))
                .as("the serial is compared as a number, so its case does not matter").containsExactly(entry);
        assertThat(index.withSerial(new BigInteger("4c3a9f0e12d8", 16))).isEmpty();
        assertThat(index.withSerial(null)).isEmpty();
    }

    @Test
    void twoIssuersCanUseTheSameSerialNumber() {
        CertificateIndex index = new CertificateIndex();
        RegistryEntry first = entry("a", "10", "aa", "1231015932");
        RegistryEntry second = entry("b", "10", "bb", "1231015932");
        index.add(first);
        index.add(second);

        assertThat(index.withSerial(BigInteger.valueOf(16))).containsExactly(first, second);
    }

    @Test
    void anEntryIsFoundByItsKeyAndSwishNumberTogether() {
        CertificateIndex index = new CertificateIndex();
        RegistryEntry entry = entry("a", "10", "aa:bb", "1231015932");
        index.add(entry);

        assertThat(index.withKeyAndNumber("aa:bb", "1231015932")).containsExactly(entry);
        assertThat(index.withKeyAndNumber("aa:bb", "1239999999")).as("another Swish number").isEmpty();
        assertThat(index.withKeyAndNumber("aa:cc", "1231015932")).as("another key").isEmpty();
        assertThat(index.withKeyAndNumber(null, "1231015932")).isEmpty();
        assertThat(index.withKeyAndNumber("aa:bb", null)).isEmpty();
    }

    @Test
    void theKeyAndTheNumberAreNotRunTogether() {
        CertificateIndex index = new CertificateIndex();
        index.add(entry("a", "10", "32|aa", "12310159"));

        assertThat(index.withKeyAndNumber("aa", "12310159|32"))
                .as("the number ends where the key begins").isEmpty();
    }

    @Test
    void anEntryWithoutACertificateIsNotAdded() {
        CertificateIndex index = new CertificateIndex();
        RegistryEntry entry = entry("a", "10", "aa", "1231015932");
        entry.setIssuedCertificatePem(null);
        index.add(entry);

        assertThat(index.withSerial(BigInteger.valueOf(16))).isEmpty();
        assertThat(index.withKeyAndNumber("aa", "1231015932")).isEmpty();
    }

    @Test
    void aSerialThatIsNotHexadecimalLeavesTheEntryOutOfTheSerialIndexOnly() {
        CertificateIndex index = new CertificateIndex();
        RegistryEntry unreadable = entry("a", "not hexadecimal", "aa", "1231015932");
        RegistryEntry absent = entry("b", null, "bb", "1231015932");
        index.add(unreadable);
        index.add(absent);

        assertThat(CertificateIndex.serial("not hexadecimal")).isNull();
        assertThat(CertificateIndex.serial(null)).isNull();
        assertThat(index.withSerialOf(new IssuedCertificate("pem", "not hexadecimal", "CN=Issuer"))).isEmpty();
        assertThat(index.withSerialOf(new IssuedCertificate("pem", null, "CN=Issuer"))).isEmpty();
        assertThat(index.withKeyAndNumber("aa", "1231015932")).containsExactly(unreadable);
        assertThat(index.withKeyAndNumber("bb", "1231015932")).containsExactly(absent);
    }

    @Test
    void anEntryWithoutAKeyOrANumberIsFoundBySerialOnly() {
        CertificateIndex index = new CertificateIndex();
        RegistryEntry noKey = entry("a", "10", null, "1231015932");
        RegistryEntry noNumber = entry("b", "11", "bb", null);
        index.add(noKey);
        index.add(noNumber);

        assertThat(index.withSerial(BigInteger.valueOf(16))).containsExactly(noKey);
        assertThat(index.withSerial(BigInteger.valueOf(17))).containsExactly(noNumber);
        assertThat(index.withKeyAndNumber("bb", "1231015932")).isEmpty();
    }
}
