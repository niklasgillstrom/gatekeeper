package eu.gillstrom.gatekeeper.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * In-memory implementation of {@link ApprovalRegistry}, backed by a
 * {@link ConcurrentHashMap}.
 *
 * <p>Activated when {@code gatekeeper.registry.mode=in-memory} (the
 * default if the property is unset). Suitable for development, CI, and
 * the reference flow. <strong>Not suitable for production</strong>:
 * pending {@code verificationId}s are lost on every restart, so any
 * Step 7 confirmation that arrives after a gatekeeper restart will fail
 * to find its corresponding {@code verify} record. The
 * {@code application-nca.yaml} profile selects
 * {@link AppendOnlyFileApprovalRegistry} instead.</p>
 */
@Component
@ConditionalOnProperty(name = "gatekeeper.registry.mode", havingValue = "in-memory", matchIfMissing = true)
public class InMemoryApprovalRegistry implements ApprovalRegistry {

    private static final Logger log = LoggerFactory.getLogger(InMemoryApprovalRegistry.class);

    private final ConcurrentHashMap<String, RegistryEntry> entries = new ConcurrentHashMap<>();

    /**
     * Serialises {@link #confirm}. The nonce check and the nonce
     * consumption have to be one atomic step: read-then-clear across two
     * unsynchronised statements let two concurrent confirmations carrying
     * the same nonce both read a non-null value and both succeed, which is
     * exactly the single-use property the nonce exists to provide. One
     * process-wide lock is enough — confirm is a once-per-issuance call,
     * not a hot path.
     */
    private final Object confirmLock = new Object();

    /** The entries that hold a certificate, by serial and by key and Swish number. */
    private final CertificateIndex certificates = new CertificateIndex();

    public InMemoryApprovalRegistry() {
        log.info("InMemoryApprovalRegistry initialised (gatekeeper.registry.mode=in-memory). "
                + "State is lost on restart; do not deploy to production. Set "
                + "gatekeeper.registry.mode=file to use AppendOnlyFileApprovalRegistry.");
    }

    @Override
    public RegistryEntry register(String verificationId,
                                  String confirmationNonce,
                                  boolean compliant,
                                  String publicKeyFingerprint,
                                  String supplierIdentifier,
                                  String supplierName,
                                  String hsmVendor,
                                  String hsmModel,
                                  String countryCode,
                                  String verificationPrincipal) {
        return register(verificationId, confirmationNonce, compliant, publicKeyFingerprint,
                Parties.supplierOnly(supplierIdentifier, supplierName), hsmVendor, hsmModel,
                countryCode, verificationPrincipal);
    }

    @Override
    public RegistryEntry register(String verificationId,
                                  String confirmationNonce,
                                  boolean compliant,
                                  String publicKeyFingerprint,
                                  Parties parties,
                                  String hsmVendor,
                                  String hsmModel,
                                  String countryCode,
                                  String verificationPrincipal) {
        return register(verificationId, confirmationNonce, compliant, publicKeyFingerprint, parties, null,
                hsmVendor, hsmModel, countryCode, verificationPrincipal);
    }

    @Override
    public RegistryEntry register(String verificationId,
                                  String confirmationNonce,
                                  boolean compliant,
                                  String publicKeyFingerprint,
                                  Parties parties,
                                  eu.gillstrom.gatekeeper.model.VerificationRequest submission,
                                  String hsmVendor,
                                  String hsmModel,
                                  String countryCode,
                                  String verificationPrincipal) {
        RegistryEntry entry = RegistryEntry.builder()
                .submission(submission)
                .verificationId(verificationId)
                .confirmationNonce(confirmationNonce)
                .compliant(compliant)
                .publicKeyFingerprint(publicKeyFingerprint)
                .customerOrganisationNumber(parties.customerOrganisationNumber())
                .customerSwishNumber(parties.customerSwishNumber())
                .supplierIdentifier(parties.supplierIdentifier())
                .supplierNumber(parties.supplierNumber())
                .supplierName(parties.supplierName())
                .hsmVendor(hsmVendor)
                .hsmModel(hsmModel)
                .countryCode(countryCode)
                .verificationPrincipal(verificationPrincipal)
                .verificationTimestamp(Instant.now().toString())
                .status(compliant ? RegistryStatus.VERIFIED_AND_ISSUED : RegistryStatus.REJECTED_NOT_ISSUED)
                .certificateReceived(false)
                .build();

        // For compliant entries, status is provisional until Step 7 confirms issuance
        if (compliant) {
            entry.setStatus(null); // Awaiting confirmation
        }

        // A verificationId is registered once. A second registration would
        // put the entry back as it was first written, without what followed.
        if (entries.putIfAbsent(verificationId, entry) != null) {
            throw new IllegalStateException("verificationId '" + verificationId + "' is already registered");
        }
        return entry;
    }

    @Override
    public Optional<RegistryEntry> confirm(String verificationId,
                                           String submittedNonce,
                                           boolean issued,
                                           String actualPublicKeyFingerprint,
                                           boolean publicKeyMatch,
                                           IssuedCertificate issuedCertificate) {
        return confirm(verificationId, submittedNonce, issued, actualPublicKeyFingerprint, publicKeyMatch,
                issuedCertificate, IssuerStatement.NONE);
    }

    @Override
    public Optional<RegistryEntry> confirm(String verificationId,
                                           String submittedNonce,
                                           boolean issued,
                                           String actualPublicKeyFingerprint,
                                           boolean publicKeyMatch,
                                           IssuedCertificate issuedCertificate,
                                           IssuerStatement statement) {
        synchronized (confirmLock) {
            return confirmLocked(verificationId, submittedNonce, issued,
                    actualPublicKeyFingerprint, publicKeyMatch, issuedCertificate, statement);
        }
    }

    private Optional<RegistryEntry> confirmLocked(String verificationId,
                                                  String submittedNonce,
                                                  boolean issued,
                                                  String actualPublicKeyFingerprint,
                                                  boolean publicKeyMatch,
                                                  IssuedCertificate issuedCertificate,
                                                  IssuerStatement statement) {
        RegistryEntry entry = entries.get(verificationId);
        if (entry == null) {
            return Optional.empty();
        }

        // Constant-time nonce comparison. Mismatch is a Step-7 replay attempt.
        String expectedNonce = entry.getConfirmationNonce();
        if (expectedNonce == null
                || submittedNonce == null
                || !java.security.MessageDigest.isEqual(
                        expectedNonce.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                        submittedNonce.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            log.warn("Nonce mismatch on confirm for verificationId={} — possible Step-7 replay attempt", eu.gillstrom.gatekeeper.util.LogText.of(verificationId));
            throw new NonceMismatchException(verificationId);
        }

        // An issued certificate is stored on one entry only, and a key has
        // one certificate for a Swish number. Checked before the nonce is
        // spent: a refused confirmation changes nothing.
        if (issuedCertificate != null && entry.isCompliant() && issued && publicKeyMatch) {
            ApprovalRegistry.requireCertificateNotRegistered(
                    certificates.withSerialOf(issuedCertificate), verificationId, issuedCertificate);
            ApprovalRegistry.requireKeyWithoutCertificate(
                    certificates.withKeyAndNumber(entry.getPublicKeyFingerprint(), entry.getCustomerSwishNumber()),
                    entry);
        }

        // The nonce has now been spent. Clearing it makes confirm single-use:
        // a replayed request finds a null expectedNonce and is rejected above.
        // Safe to clear here because there is nothing left that can fail:
        // this implementation has no journal write to lose the transition to.
        entry.setConfirmationNonce(null);

        entry.setConfirmationTimestamp(Instant.now().toString());
        entry.setCertificateReceived(issued);
        ApprovalRegistry.applyIssuerStatement(entry, issued, statement);

        if (entry.isCompliant() && issued && publicKeyMatch) {
            entry.setStatus(RegistryStatus.VERIFIED_AND_ISSUED);
            entry.setActualPublicKeyFingerprint(actualPublicKeyFingerprint);
            if (issuedCertificate != null) {
                entry.setIssuedCertificatePem(issuedCertificate.pem());
                entry.setIssuedCertificateSerial(issuedCertificate.serialHex());
                entry.setIssuedCertificateIssuerDn(issuedCertificate.issuerDn());
                // Last: a lookup finds the entry once everything it reads is set.
                certificates.add(entry);
            }
        } else if (entry.isCompliant() && issued && !publicKeyMatch) {
            entry.setStatus(RegistryStatus.ANOMALY_PUBLIC_KEY_MISMATCH);
            entry.setActualPublicKeyFingerprint(actualPublicKeyFingerprint);
        } else if (entry.isCompliant() && !issued) {
            entry.setStatus(RegistryStatus.VERIFIED_NOT_ISSUED);
        } else if (!entry.isCompliant() && issued) {
            entry.setStatus(RegistryStatus.ANOMALY_ISSUED_DESPITE_REJECTION);
            entry.setActualPublicKeyFingerprint(actualPublicKeyFingerprint);
        }
        // Neither compliant nor issued: the entry keeps the REJECTED_NOT_ISSUED
        // it was registered with, and confirm is single-use, so nothing changed it.

        return Optional.of(entry);
    }

    /**
     * {@inheritDoc}
     *
     * <p>Runs under the same lock as {@link #confirm}, so the transition
     * check and the change are one step.</p>
     */
    @Override
    public StatusChange changeStatus(String verificationId, RegistryStatus target, String reason,
                                     String successorVerificationId) {
        if (!ApprovalRegistry.isLifecycleStatus(target)) {
            throw new IllegalArgumentException("Not a lifecycle status: " + target);
        }
        synchronized (confirmLock) {
            RegistryEntry entry = entries.get(verificationId);
            if (entry == null) {
                return StatusChange.notFound();
            }
            RegistryStatus current = entry.getStatus();
            if (!ApprovalRegistry.isAllowedStatusChange(current, target)) {
                return StatusChange.refused(current);
            }
            String changedAt = Instant.now().toString();
            ApprovalRegistry.applyStatusChange(entry, target, changedAt, reason, successorVerificationId);
            return StatusChange.applied(current, target, changedAt);
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>Runs under the same lock as {@link #confirm} and
     * {@link #changeStatus}.</p>
     */
    @Override
    public StatusChange reinstate(String verificationId, String reason) {
        synchronized (confirmLock) {
            RegistryEntry entry = entries.get(verificationId);
            if (entry == null) {
                return StatusChange.notFound();
            }
            RegistryStatus current = entry.getStatus();
            if (current != RegistryStatus.REVOKED) {
                return StatusChange.refused(current);
            }
            RegistryStatus restored = ApprovalRegistry.statusAfterReinstatement(entry);
            String changedAt = Instant.now().toString();
            ApprovalRegistry.applyReinstatement(entry, restored, changedAt, reason);
            return StatusChange.applied(current, restored, changedAt);
        }
    }

    @Override
    public Optional<RegistryEntry> lookup(String verificationId) {
        return Optional.ofNullable(entries.get(verificationId));
    }

    @Override
    public List<RegistryEntry> findByCountry(String countryCode) {
        return entries.values().stream()
                .filter(e -> inCountry(e, countryCode))
                .collect(Collectors.toList());
    }

    @Override
    public List<RegistryEntry> findAnomalies(String countryCode) {
        return entries.values().stream()
                .filter(e -> inCountry(e, countryCode))
                .filter(e -> e.getStatus() != null && e.getStatus().name().startsWith("ANOMALY"))
                .collect(Collectors.toList());
    }

    @Override
    public List<RegistryEntry> findAwaitingConfirmation(String countryCode) {
        return entries.values().stream()
                .filter(e -> inCountry(e, countryCode))
                .filter(e -> e.getStatus() == null)
                .collect(Collectors.toList());
    }

    /**
     * Jurisdiction predicate shared by every country-scoped query, so the
     * three cannot drift apart. A {@code null} argument matches nothing
     * rather than everything: the caller has failed to say which
     * jurisdiction it is asking about, and "all of them" is not a safe
     * reading of that.
     */
    private static boolean inCountry(RegistryEntry entry, String countryCode) {
        return countryCode != null && countryCode.equals(entry.getCountryCode());
    }

    @Override
    public Optional<RegistryEntry> findByPublicKeyFingerprint(String fingerprint) {
        if (fingerprint == null || fingerprint.isBlank()) {
            return Optional.empty();
        }
        // Prefer compliant entries; fall back to most recent non-compliant.
        Optional<RegistryEntry> compliantMatch = entries.values().stream()
                .filter(e -> fingerprint.equals(e.getPublicKeyFingerprint())
                        || fingerprint.equals(e.getActualPublicKeyFingerprint()))
                .filter(RegistryEntry::isCompliant)
                .max(ApprovalRegistry.recency());
        if (compliantMatch.isPresent()) {
            return compliantMatch;
        }
        return entries.values().stream()
                .filter(e -> fingerprint.equals(e.getPublicKeyFingerprint())
                        || fingerprint.equals(e.getActualPublicKeyFingerprint()))
                .max(ApprovalRegistry.recency());
    }

    @Override
    public Optional<RegistryEntry> findByIssuedCertificate(BigInteger serial, X500Principal issuer) {
        return certificates.withSerial(serial).stream()
                .filter(e -> ApprovalRegistry.issuedCertificateMatches(e, serial, issuer))
                .max(ApprovalRegistry.certificatePrecedence());
    }

    @Override
    public Optional<RegistryEntry> findCertificateHolder(String publicKeyFingerprint, String customerSwishNumber) {
        // The index holds an entry under a key and a number only once it stores a certificate for them.
        return certificates.withKeyAndNumber(publicKeyFingerprint, customerSwishNumber).stream().findFirst();
    }

    @Override
    public ComplianceStats getStats(String countryCode) {
        List<RegistryEntry> countryEntries = findByCountry(countryCode);
        long total = countryEntries.size();
        long compliant = countryEntries.stream()
                .filter(e -> ApprovalRegistry.wasVerifiedAndIssued(e.getStatus()))
                .count();
        long anomalies = countryEntries.stream()
                .filter(e -> e.getStatus() != null && e.getStatus().name().startsWith("ANOMALY"))
                .count();
        return new ComplianceStats(total, compliant, anomalies,
                total > 0 ? (double) compliant / total * 100.0 : 0.0);
    }
}
