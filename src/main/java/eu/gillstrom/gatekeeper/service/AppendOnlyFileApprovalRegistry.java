package eu.gillstrom.gatekeeper.service;

import com.fasterxml.jackson.annotation.JsonInclude;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import eu.gillstrom.gatekeeper.model.IssuanceConfirmationResponse.RegistryStatus;
import eu.gillstrom.gatekeeper.util.JournalAppender;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

/**
 * File-backed implementation of {@link ApprovalRegistry}.
 *
 * <p>Activated when {@code gatekeeper.registry.mode=file}. Maintains an
 * in-memory index for fast queries (same shape as
 * {@link InMemoryApprovalRegistry}) plus an append-only JSONL journal at
 * {@code gatekeeper.registry.path} that records every {@code register}
 * and {@code confirm} operation. The journal is fsynced before each
 * write returns, so a crash after a successful return cannot lose the
 * record. A write that fails leaves no part of its line in the file, and
 * what a stopped process left after the last newline is removed by the
 * next write ({@link JournalAppender}); until 1.7.0 the next write
 * continued on that line, and the record it acknowledged was skipped as
 * malformed at the next start.</p>
 *
 * <h2>Journal format</h2>
 *
 * <p>One operation per line, UTF-8 JSON. Four operation types:</p>
 *
 * <ul>
 *   <li><strong>{@code REGISTER}</strong> — emitted by
 *       {@code register(...)}. Carries the full initial entry payload.</li>
 *   <li><strong>{@code CONFIRM}</strong> — emitted by
 *       {@code confirm(...)}. Carries the confirmation outcome plus the
 *       {@code verificationId} key needed to apply it, the
 *       {@code confirmationTimestamp}, and — when the
 *       outcome is {@code VERIFIED_AND_ISSUED} — the issued certificate as
 *       {@code issuedCertificatePem}, {@code issuedCertificateSerial} and
 *       {@code issuedCertificateIssuerDn}. Lines written before 1.5.0 lack
 *       those four fields and replay without a stored certificate and with
 *       a {@code null} {@code confirmationTimestamp}. Since 1.9.0 the line
 *       also carries what the issuer stated: {@code issuerTimestamp} and, for
 *       a refusal, {@code nonIssuanceReason}. Earlier lines lack both and
 *       replay without them.</li>
 *   <li><strong>{@code STATUS_CHANGE}</strong> — emitted by
 *       {@code changeStatus(...)} for an applied key-lifecycle event. Carries
 *       {@code verificationId}, {@code status} (the new status:
 *       {@code SUPERSEDED}, {@code REVOKED} or {@code DECOMMISSIONED}),
 *       {@code previousStatus}, {@code statusChangedAt}, and, when given,
 *       {@code reason} and {@code successorVerificationId}. Journals written
 *       before this operation existed contain none and replay unchanged. A
 *       build that predates it skips such lines as an unknown op type, so
 *       downgrading to one loses the status changes.</li>
 *   <li><strong>{@code REINSTATE}</strong> (1.9.0) — emitted by
 *       {@code reinstate(...)} when a revocation is lifted. Carries
 *       {@code verificationId}, {@code status} (the status the entry returns
 *       to: {@code VERIFIED_AND_ISSUED} or {@code SUPERSEDED}),
 *       {@code previousStatus} ({@code REVOKED}), {@code statusChangedAt}
 *       and {@code reason}. 1.8.0 refuses to start on a journal that holds
 *       one, as on any operation it does not know.</li>
 * </ul>
 *
 * <p>On startup the journal is replayed in order: each {@code REGISTER}
 * creates an entry, each {@code CONFIRM} applies the confirmation outcome to
 * the existing entry, each {@code STATUS_CHANGE} moves the entry when the
 * change is allowed from its replayed status
 * ({@link ApprovalRegistry#isAllowedStatusChange}), and each {@code REINSTATE}
 * returns a revoked entry to the status it was revoked from. A line that is not a
 * record, that names an unknown operation or {@code verificationId}, that
 * registers or confirms a {@code verificationId} a second time, or that
 * records a change or a reinstatement that is not allowed is not one this
 * registry wrote there,
 * and the registry refuses to start, as the audit log does on a damaged
 * chain. The one exception is the last line when it has no newline: it is the
 * remains of an append that did not complete, was never acknowledged, and is
 * ignored. Until 1.8.0 such a line was logged at WARN and skipped, so a
 * damaged {@code STATUS_CHANGE} made a revoked certificate valid again at the
 * next start; a repeated {@code REGISTER} or {@code CONFIRM} was applied, with
 * the same result.</p>
 *
 * <p>Permissions: at every start, for a new journal and for an existing
 * one, the implementation attempts to set POSIX permissions to
 * {@code 0640}. On non-POSIX filesystems this step is logged at WARN and
 * execution continues.</p>
 *
 * <p>Concurrency: writes are serialised under a {@link ReentrantLock};
 * reads return snapshots from the in-memory index. Since 1.9.0 the journal
 * is held for this process with a file lock
 * ({@link eu.gillstrom.gatekeeper.util.JournalLock}), so a second gatekeeper
 * process started on the same file refuses to start.</p>
 *
 * <p>Legal basis: see {@link ApprovalRegistry} javadoc.</p>
 */
@Component
@ConditionalOnProperty(name = "gatekeeper.registry.mode", havingValue = "file")
public class AppendOnlyFileApprovalRegistry implements ApprovalRegistry {

    private static final Logger log = LoggerFactory.getLogger(AppendOnlyFileApprovalRegistry.class);

    private static final String OP_REGISTER = "REGISTER";
    private static final String OP_CONFIRM = "CONFIRM";
    private static final String OP_STATUS_CHANGE = "STATUS_CHANGE";
    private static final String OP_REINSTATE = "REINSTATE";

    private final Path journalPath;
    private final JournalAppender journal;
    private final JsonMapper json;
    private final ConcurrentHashMap<String, RegistryEntry> entries = new ConcurrentHashMap<>();
    private final ReentrantLock writeLock = new ReentrantLock();
    /** The entries that hold a certificate, by serial and by key and Swish number. */
    private final CertificateIndex certificates = new CertificateIndex();

    public AppendOnlyFileApprovalRegistry(
            @Value("${gatekeeper.registry.path:/var/lib/gatekeeper/approval-registry.jsonl}") String path) {
        this.journalPath = Paths.get(path);
        this.journal = new JournalAppender(journalPath);
        // Fields in declaration order and without nulls, as in journals written
        // before 1.9.0 (Jackson 3 sorts them alphabetically unless told not to).
        this.json = JsonMapper.builder()
                .disable(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY)
                .changeDefaultPropertyInclusion(v -> v.withValueInclusion(JsonInclude.Include.NON_NULL))
                .build();
    }

    @PostConstruct
    void initialise() throws IOException {
        // Before the journal is read or created: a second process stops here.
        eu.gillstrom.gatekeeper.util.JournalLock.hold(journalPath, "gatekeeper.registry.path");
        if (Files.notExists(journalPath)) {
            // JournalLock.hold above has created the directory.
            Files.createFile(journalPath);
            applyPosixPermissions(journalPath);
            log.info("AppendOnlyFileApprovalRegistry initialised: created new empty journal at {}", journalPath);
            return;
        }

        // As for a new journal, and as the audit log does at every start:
        // until 1.7.0 the permissions were set only when the file was created.
        applyPosixPermissions(journalPath);

        // Replay the journal to rebuild the in-memory index.
        Replay replay = new Replay();
        journal.forEachLine(replay);
        if (replay.lastRecordLacksNewline) {
            // It was read and applied. It gets its newline now: the next append
            // removes whatever follows the last newline (JournalAppender).
            journal.terminateLastLine();
            log.warn("Replay: the last record of {} was not followed by a newline; one was added", journalPath);
        }
        log.info("AppendOnlyFileApprovalRegistry initialised: replayed {} REGISTER + {} CONFIRM ops "
                + "+ {} STATUS_CHANGE ops + {} REINSTATE ops from {} ({} entries in index)",
                replay.registers, replay.confirms, replay.statusChanges, replay.reinstatements, journalPath,
                entries.size());
    }

    /** Applies the journal's lines to {@link #entries}, in order, and counts them. */
    private final class Replay implements JournalAppender.LineReader {

        private int registers;
        private int confirms;
        private int statusChanges;
        private int reinstatements;
        private boolean lastRecordLacksNewline;
        /** The entries a {@code CONFIRM} has been replayed for. */
        private final java.util.Set<String> confirmed = new java.util.HashSet<>();

        @Override
        public void line(int number, String line, boolean whole) {
            if (line.isBlank()) {
                return;
            }
            JsonNode op;
            try {
                op = json.readTree(line);
            } catch (JacksonException e) {
                if (whole) {
                    throw damaged(number, "is not a record", e);
                }
                // An append that did not complete: nothing it held was
                // acknowledged. The next append removes it (JournalAppender).
                log.warn("Replay: line {} of {} is the remains of an append that did not complete and is ignored",
                        number, journalPath);
                return;
            }
            String opType = op.path("op").asString("");
            try {
                switch (opType) {
                    case OP_REGISTER -> {
                        replayRegister(op);
                        registers++;
                    }
                    case OP_CONFIRM -> {
                        replayConfirm(op, confirmed);
                        confirms++;
                    }
                    case OP_STATUS_CHANGE -> {
                        replayStatusChange(op);
                        statusChanges++;
                    }
                    case OP_REINSTATE -> {
                        replayReinstate(op);
                        reinstatements++;
                    }
                    default -> throw new IllegalArgumentException("unknown op type '" + opType + "'");
                }
            } catch (JacksonException | IllegalArgumentException e) {
                throw damaged(number, "cannot be applied", e);
            }
            lastRecordLacksNewline = !whole;
        }
    }

    /**
     * The refusal to start on a journal with a line that this registry cannot
     * have written there. Until 1.8.0 such a line was logged at WARN and
     * skipped, and when it recorded a revocation, the revoked certificate was
     * answered as valid again after the restart.
     */
    private IllegalStateException damaged(int lineNumber, String problem, Exception cause) {
        return new IllegalStateException("Approval-registry journal " + journalPath.toAbsolutePath() + ": line "
                + lineNumber + " " + problem + " (" + cause.getMessage() + "). Refusing to start: without the line, "
                + "what it recorded would be missing from the registry, a revocation for instance. Restore the "
                + "journal from a backup, or correct the line after comparing it with the audit log.", cause);
    }

    private void replayRegister(JsonNode op) {
        RegistryEntry entry = json.treeToValue(op.path("entry"), RegistryEntry.class);
        if (entry == null || entry.getVerificationId() == null) {
            throw new IllegalArgumentException("REGISTER without an entry or its verificationId");
        }
        // A verificationId is registered once. A second REGISTER would put the
        // entry back as it was first written, without what followed.
        if (entries.putIfAbsent(entry.getVerificationId(), entry) != null) {
            throw new IllegalArgumentException("a second REGISTER for verificationId '"
                    + entry.getVerificationId() + "'");
        }
    }

    /**
     * Applies one journalled {@code CONFIRM}. A confirmation spends the
     * entry's nonce, so the journal holds at most one for an entry, and it
     * comes before any {@code STATUS_CHANGE} (a change is allowed only from a
     * confirmed status). A second one would set the status again and so
     * undo a revocation.
     */
    private void replayConfirm(JsonNode op, java.util.Set<String> confirmed) {
        RegistryEntry existing = replayedEntry(op);
        if (!confirmed.add(existing.getVerificationId())) {
            throw new IllegalArgumentException("a second CONFIRM for verificationId '"
                    + existing.getVerificationId() + "'");
        }
        applyConfirmation(existing,
                op.path("confirmationTimestamp").asString(null),
                flag(op, "issued"),
                op.path("actualPublicKeyFingerprint").asString(null),
                flag(op, "publicKeyMatch"),
                issuedCertificateFrom(op),
                // Absent from a journal written by 1.8.0 or earlier.
                new IssuerStatement(op.path("issuerTimestamp").asString(null),
                        op.path("nonIssuanceReason").asString(null)));
        // A journalled CONFIRM is proof the nonce was spent, so replay must
        // consume it too — otherwise a restart would make an already-used
        // nonce valid again.
        existing.setConfirmationNonce(null);
    }

    /**
     * Applies one journalled {@code STATUS_CHANGE}. The journal only ever
     * records allowed changes, so a status that is not a lifecycle status, or
     * a change that is not allowed from the entry's replayed status, means
     * that the line is not one this registry wrote in that order.
     */
    private void replayStatusChange(JsonNode op) {
        RegistryEntry existing = replayedEntry(op);
        RegistryStatus target = RegistryStatus.valueOf(op.path("status").asString(""));
        if (!ApprovalRegistry.isLifecycleStatus(target)
                || !ApprovalRegistry.isAllowedStatusChange(existing.getStatus(), target)) {
            throw new IllegalArgumentException("STATUS_CHANGE " + existing.getStatus() + " -> " + target
                    + " is not an allowed transition");
        }
        ApprovalRegistry.applyStatusChange(existing, target,
                op.path("statusChangedAt").asString(null),
                op.path("reason").asString(null),
                op.path("successorVerificationId").asString(null));
    }

    /**
     * Applies one journalled {@code REINSTATE}. The journal only ever records
     * a reinstatement of a revoked entry, to the status that entry was
     * revoked from, so anything else means that the line is not one this
     * registry wrote in that order.
     */
    private void replayReinstate(JsonNode op) {
        RegistryEntry existing = replayedEntry(op);
        RegistryStatus restored = RegistryStatus.valueOf(op.path("status").asString(""));
        if (existing.getStatus() != RegistryStatus.REVOKED
                || restored != ApprovalRegistry.statusAfterReinstatement(existing)) {
            throw new IllegalArgumentException("REINSTATE " + existing.getStatus() + " -> " + restored
                    + " is not the reinstatement of a revoked entry");
        }
        ApprovalRegistry.applyReinstatement(existing, restored,
                op.path("statusChangedAt").asString(null),
                op.path("reason").asString(null));
    }

    private static boolean flag(JsonNode op, String property) {
        JsonNode value = op.path(property);
        if (!value.isBoolean()) {
            throw new IllegalArgumentException("'" + property + "' is missing or not true or false");
        }
        return value.booleanValue();
    }

    private RegistryEntry replayedEntry(JsonNode op) {
        String verificationId = op.path("verificationId").asString("");
        RegistryEntry existing = entries.get(verificationId);
        if (existing == null) {
            throw new IllegalArgumentException("no earlier REGISTER for verificationId '" + verificationId + "'");
        }
        return existing;
    }

    private void applyPosixPermissions(Path path) {
        try {
            Set<PosixFilePermission> perms = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.GROUP_READ);
            Files.setPosixFilePermissions(path, PosixFilePermissions.asFileAttribute(perms).value());
        } catch (UnsupportedOperationException | IOException e) {
            log.warn("Could not set POSIX permissions on {}: {}", path, e.getMessage());
        }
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

        if (compliant) {
            entry.setStatus(null); // Awaiting confirmation
        }

        writeLock.lock();
        try {
            // A verificationId is registered once, as replay requires of the
            // journal. Checked before the append: nothing is journalled for a
            // registration that is refused.
            if (entries.containsKey(verificationId)) {
                throw new IllegalStateException("verificationId '" + verificationId + "' is already registered");
            }
            appendOp(OP_REGISTER, verificationId, mapper -> mapper
                    .createObjectNode()
                    .put("op", OP_REGISTER)
                    .set("entry", json.valueToTree(entry)));

            entries.put(verificationId, entry);
            return entry;
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>The whole operation runs under {@link #writeLock}, not just the
     * journal append. The nonce check and the nonce consumption are one
     * atomic step: with them apart, two concurrent confirmations carrying
     * the same nonce both read a non-null value and both succeed, which
     * defeats the single-use property. {@code appendOp} re-enters the same
     * lock.</p>
     *
     * <p>The in-memory transition is applied and the nonce cleared only
     * <em>after</em> the journal append has returned. Clearing the nonce
     * first meant that an I/O failure on the journal burned the nonce: the
     * transition was never recorded, the caller got a 5xx and was told to
     * retry, and the retry then failed the nonce check against a null
     * expected value — the FE could never close the loop for that
     * verificationId again.</p>
     */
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

    /**
     * {@inheritDoc}
     *
     * <p>The statement is journalled with the {@code CONFIRM} line, as
     * {@code issuerTimestamp} and, for a refusal, {@code nonIssuanceReason};
     * a line without them, as 1.8.0 and earlier wrote it, replays as before.</p>
     */
    @Override
    public Optional<RegistryEntry> confirm(String verificationId,
                                           String submittedNonce,
                                           boolean issued,
                                           String actualPublicKeyFingerprint,
                                           boolean publicKeyMatch,
                                           IssuedCertificate issuedCertificate,
                                           IssuerStatement statement) {
        writeLock.lock();
        try {
            RegistryEntry entry = entries.get(verificationId);
            if (entry == null) {
                return Optional.empty();
            }

            // Constant-time nonce comparison. Mismatch is a Step-7 replay
            // attempt and must NOT be journalled (no state transition occurs).
            String expectedNonce = entry.getConfirmationNonce();
            if (expectedNonce == null
                    || submittedNonce == null
                    || !java.security.MessageDigest.isEqual(
                            expectedNonce.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                            submittedNonce.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
                log.warn("Nonce mismatch on confirm for verificationId={} — possible Step-7 replay attempt",
                        eu.gillstrom.gatekeeper.util.LogText.of(verificationId));
                throw new NonceMismatchException(verificationId);
            }

            // Journal the state transition first; then apply it to the
            // in-memory entry. If journalling fails we let the exception
            // propagate and the caller surfaces it as a 5xx so the FE
            // retries — with the entry untouched and the nonce still intact.
            String confirmationTimestamp = Instant.now().toString();
            boolean storesCertificate = issuedCertificate != null
                    && entry.isCompliant() && issued && publicKeyMatch;
            if (storesCertificate) {
                // Before the journal append: a refused confirmation is no
                // state transition, exactly like a nonce mismatch.
                ApprovalRegistry.requireCertificateNotRegistered(
                        certificates.withSerialOf(issuedCertificate), verificationId, issuedCertificate);
                ApprovalRegistry.requireKeyWithoutCertificate(
                        certificates.withKeyAndNumber(entry.getPublicKeyFingerprint(),
                                entry.getCustomerSwishNumber()),
                        entry);
            }
            String nonIssuanceReason = issued ? null : statement.nonIssuanceReason();
            appendOp(OP_CONFIRM, verificationId, mapper -> {
                ObjectNode op = mapper
                        .createObjectNode()
                        .put("op", OP_CONFIRM)
                        .put("verificationId", verificationId)
                        .put("issued", issued)
                        .put("actualPublicKeyFingerprint", actualPublicKeyFingerprint)
                        .put("publicKeyMatch", publicKeyMatch)
                        .put("confirmationTimestamp", confirmationTimestamp);
                if (storesCertificate) {
                    op.put("issuedCertificatePem", issuedCertificate.pem());
                    op.put("issuedCertificateSerial", issuedCertificate.serialHex());
                    op.put("issuedCertificateIssuerDn", issuedCertificate.issuerDn());
                }
                if (statement.timestamp() != null) {
                    op.put("issuerTimestamp", statement.timestamp());
                }
                if (nonIssuanceReason != null) {
                    op.put("nonIssuanceReason", nonIssuanceReason);
                }
                return op;
            });

            // Durable now. The nonce is spent: a replay finds null and is
            // rejected by the check above.
            applyConfirmation(entry, confirmationTimestamp, issued, actualPublicKeyFingerprint,
                    publicKeyMatch, issuedCertificate, statement);
            entry.setConfirmationNonce(null);

            return Optional.of(entry);
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * Apply a confirmation outcome to an entry. Does not touch the nonce —
     * see {@link #confirm} for why consumption is ordered after the journal
     * append, and {@link #initialise()} for the replay path, which clears
     * the nonce because the journal proves the confirmation happened.
     */
    private void applyConfirmation(RegistryEntry entry,
                                   String confirmationTimestamp,
                                   boolean issued,
                                   String actualPublicKeyFingerprint,
                                   boolean publicKeyMatch,
                                   IssuedCertificate issuedCertificate,
                                   IssuerStatement statement) {
        entry.setConfirmationTimestamp(confirmationTimestamp);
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
    }

    /**
     * {@inheritDoc}
     *
     * <p>Runs under {@link #writeLock}, like {@link #confirm}: the check
     * against the current status, the journal append and the in-memory change
     * are one step. The {@code STATUS_CHANGE} line is fsynced before the
     * in-memory entry changes, so a journal failure leaves the entry as it
     * was and propagates as {@link IllegalStateException}.</p>
     */
    @Override
    public StatusChange changeStatus(String verificationId, RegistryStatus target, String reason,
                                     String successorVerificationId) {
        if (!ApprovalRegistry.isLifecycleStatus(target)) {
            throw new IllegalArgumentException("Not a lifecycle status: " + target);
        }
        writeLock.lock();
        try {
            RegistryEntry entry = entries.get(verificationId);
            if (entry == null) {
                return StatusChange.notFound();
            }
            RegistryStatus current = entry.getStatus();
            if (!ApprovalRegistry.isAllowedStatusChange(current, target)) {
                return StatusChange.refused(current);
            }
            String changedAt = Instant.now().toString();
            String successor = target == RegistryStatus.SUPERSEDED ? successorVerificationId : null;
            appendOp(OP_STATUS_CHANGE, verificationId, mapper -> {
                ObjectNode op = mapper
                        .createObjectNode()
                        .put("op", OP_STATUS_CHANGE)
                        .put("verificationId", verificationId)
                        .put("status", target.name())
                        .put("previousStatus", current.name())
                        .put("statusChangedAt", changedAt);
                if (reason != null) {
                    op.put("reason", reason);
                }
                if (successor != null) {
                    op.put("successorVerificationId", successor);
                }
                return op;
            });
            ApprovalRegistry.applyStatusChange(entry, target, changedAt, reason, successor);
            return StatusChange.applied(current, target, changedAt);
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>Runs under {@link #writeLock}, like {@link #changeStatus}: the check,
     * the {@code REINSTATE} journal line and the in-memory change are one
     * step, and a journal failure leaves the entry revoked.</p>
     */
    @Override
    public StatusChange reinstate(String verificationId, String reason) {
        writeLock.lock();
        try {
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
            appendOp(OP_REINSTATE, verificationId, mapper -> {
                ObjectNode op = mapper
                        .createObjectNode()
                        .put("op", OP_REINSTATE)
                        .put("verificationId", verificationId)
                        .put("status", restored.name())
                        .put("previousStatus", current.name())
                        .put("statusChangedAt", changedAt);
                if (reason != null) {
                    op.put("reason", reason);
                }
                return op;
            });
            ApprovalRegistry.applyReinstatement(entry, restored, changedAt, reason);
            return StatusChange.applied(current, restored, changedAt);
        } finally {
            writeLock.unlock();
        }
    }

    private static IssuedCertificate issuedCertificateFrom(JsonNode op) {
        String pem = op.path("issuedCertificatePem").asString(null);
        String serialHex = op.path("issuedCertificateSerial").asString(null);
        String issuerDn = op.path("issuedCertificateIssuerDn").asString(null);
        if (pem == null || serialHex == null || issuerDn == null) {
            return null;
        }
        return new IssuedCertificate(pem, serialHex, issuerDn);
    }

    @FunctionalInterface
    private interface OpBuilder {
        JsonNode build(JsonMapper mapper);
    }

    private void appendOp(String opType, String verificationId, OpBuilder builder) {
        writeLock.lock();
        try {
            JsonNode op = builder.build(json);
            journal.appendLine(json.writeValueAsString(op));
            log.debug("Registry append: op={} verificationId={}", opType, verificationId);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "Failed to append " + opType + " to approval-registry journal", e);
        } finally {
            writeLock.unlock();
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
     * Jurisdiction predicate shared by every country-scoped query. Mirrors
     * {@link InMemoryApprovalRegistry} exactly — the two implementations
     * answering the same supervisory question differently would be a defect
     * in itself. A {@code null} argument matches nothing.
     */
    private static boolean inCountry(RegistryEntry entry, String countryCode) {
        return countryCode != null && countryCode.equals(entry.getCountryCode());
    }

    @Override
    public Optional<RegistryEntry> findByPublicKeyFingerprint(String fingerprint) {
        if (fingerprint == null || fingerprint.isBlank()) {
            return Optional.empty();
        }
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
