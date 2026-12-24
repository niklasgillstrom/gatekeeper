package eu.gillstrom.gatekeeper.service;

import java.math.BigInteger;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import eu.gillstrom.gatekeeper.service.ApprovalRegistry.IssuedCertificate;
import eu.gillstrom.gatekeeper.service.ApprovalRegistry.RegistryEntry;

/**
 * Finds the registry entries that hold a certificate without reading every
 * entry: by the certificate's serial number, and by the key and Swish number
 * the certificate was issued for (1.9.0).
 *
 * <p>Until 1.8.0 both registries answered
 * {@code findByIssuedCertificate} by going through every entry, parsing each
 * stored serial and issuer on the way. Settlement asks that question once for
 * every payment, so the time of a settlement answer grew with the registry,
 * and the registry never shrinks: 0.6 ms at 1 000 certificates, 12 ms at
 * 100 000 (measured on two cores). The confirmation's check that a
 * certificate is not already registered went the same way under the write
 * lock.</p>
 *
 * <p>An entry is added once, when its certificate has been stored, and never
 * removed: an entry keeps its certificate through every later status. A
 * serial number is unique only for one issuer, so the entries under a serial
 * are candidates: the caller still compares the issuer
 * ({@link ApprovalRegistry#issuedCertificateMatches}). A key and a number are
 * looked up exactly, and neither changes once an entry has been added, so the
 * entries under them are the holders and need no second comparison.</p>
 *
 * <p>The lists are read by settlement threads while a confirmation adds to
 * them, hence the concurrent collections. Adding happens under the registry's
 * own lock.</p>
 */
final class CertificateIndex {

    private final ConcurrentHashMap<BigInteger, List<RegistryEntry>> bySerial = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<KeyAndNumber, List<RegistryEntry>> byKeyAndNumber = new ConcurrentHashMap<>();

    /** A key fingerprint and a Swish number as one map key; the two cannot run together. */
    private record KeyAndNumber(String publicKeyFingerprint, String customerSwishNumber) {
    }

    /**
     * Add an entry whose certificate has just been stored. An entry without
     * a certificate is not added. One whose stored serial does not parse is
     * left out of the serial index, where no lookup could match it; one
     * without a key fingerprint or a Swish number is left out of the other.
     */
    void add(RegistryEntry entry) {
        if (entry.getIssuedCertificatePem() == null) {
            return;
        }
        BigInteger serial = serial(entry.getIssuedCertificateSerial());
        if (serial != null) {
            bySerial.computeIfAbsent(serial, k -> new CopyOnWriteArrayList<>()).add(entry);
        }
        KeyAndNumber key = keyAndNumber(entry.getPublicKeyFingerprint(), entry.getCustomerSwishNumber());
        if (key != null) {
            byKeyAndNumber.computeIfAbsent(key, k -> new CopyOnWriteArrayList<>()).add(entry);
        }
    }

    /** The entries whose certificate has this serial number, from whichever issuer. */
    List<RegistryEntry> withSerial(BigInteger serial) {
        return serial == null ? List.of() : bySerial.getOrDefault(serial, List.of());
    }

    /** The entries whose certificate has the serial number of {@code certificate}. */
    List<RegistryEntry> withSerialOf(IssuedCertificate certificate) {
        return withSerial(serial(certificate.serialHex()));
    }

    /** The entries that hold a certificate for this key and this Swish number. */
    List<RegistryEntry> withKeyAndNumber(String publicKeyFingerprint, String customerSwishNumber) {
        KeyAndNumber key = keyAndNumber(publicKeyFingerprint, customerSwishNumber);
        return key == null ? List.of() : byKeyAndNumber.getOrDefault(key, List.of());
    }

    /** A stored serial as a number, or {@code null} when it is absent or not hexadecimal. */
    static BigInteger serial(String serialHex) {
        if (serialHex == null) {
            return null;
        }
        try {
            return new BigInteger(serialHex, 16);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static KeyAndNumber keyAndNumber(String publicKeyFingerprint, String customerSwishNumber) {
        return publicKeyFingerprint == null || customerSwishNumber == null
                ? null
                : new KeyAndNumber(publicKeyFingerprint, customerSwishNumber);
    }
}
