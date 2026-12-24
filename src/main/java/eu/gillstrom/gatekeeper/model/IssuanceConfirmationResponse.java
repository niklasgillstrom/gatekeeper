package eu.gillstrom.gatekeeper.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Response to an issuance confirmation (Step 7).
 *
 * EBA returns this after receiving the confirmation from GetSwish AB,
 * indicating whether the issued certificate matches the approved
 * attestation evidence, and updating the approval registry accordingly.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class IssuanceConfirmationResponse {

    /**
     * The EBA verification ID linking to the original verification.
     */
    private String verificationId;

    /**
     * Whether the loop was closed successfully.
     */
    private boolean loopClosed;

    /**
     * If a certificate was submitted: whether the public key in the
     * certificate matches the public key from the approved attestation.
     * Null if the confirmation was a non-issuance notice.
     */
    private Boolean publicKeyMatch;

    /**
     * The public key fingerprint from the original attestation verification.
     */
    private String expectedPublicKeyFingerprint;

    /**
     * The public key fingerprint extracted from the submitted certificate.
     * Null if the confirmation was a non-issuance notice.
     */
    private String actualPublicKeyFingerprint;

    /**
     * Final status in the approval registry after this confirmation.
     */
    private RegistryStatus registryStatus;

    /**
     * ISO 8601 timestamp of when EBA processed this confirmation.
     */
    private String processedTimestamp;

    /**
     * Any anomalies detected during the confirmation.
     * E.g. public key mismatch, confirmation for unknown verification ID,
     * certificate issued despite NON-COMPLIANT status.
     */
    private java.util.List<String> anomalies;

    /**
     * Base64 signature over {@link eu.gillstrom.gatekeeper.signing.ConfirmationCanonicalizer#canonicalize},
     * made with the same key as the verification receipt. Added in 1.6.0;
     * before that the response was unsigned.
     */
    private String signature;

    /** PEM-encoded signing certificate, as on the verification receipt. */
    private String signingCertificate;

    public enum RegistryStatus {
        /** Attestation approved, certificate issued, public key matches. */
        VERIFIED_AND_ISSUED,
        /** Attestation approved, certificate not issued (TL withdrew etc). */
        VERIFIED_NOT_ISSUED,
        /** Attestation rejected, certificate correctly not issued. */
        REJECTED_NOT_ISSUED,
        /** ANOMALY: Certificate issued despite rejection. */
        ANOMALY_ISSUED_DESPITE_REJECTION,
        /** ANOMALY: Public key in certificate does not match attestation. */
        ANOMALY_PUBLIC_KEY_MISMATCH,
        /** ANOMALY: Confirmation received for unknown verification ID. */
        ANOMALY_UNKNOWN_VERIFICATION,
        ANOMALY_NONCE_MISMATCH,
        /**
         * ANOMALY: the submitted certificate, or another certificate for the
         * same key and Swish number, is already stored on another registry
         * entry. Appears only in the {@code 409} answer and on the
         * {@code CONFIRM} audit entry; the entry confirmed is left unchanged.
         */
        ANOMALY_CERTIFICATE_ALREADY_REGISTERED,
        /**
         * ANOMALY: the confirmation, or the subject of the submitted
         * certificate ({@code O} and {@code CN}), names another customer
         * (organisation number or Swish number) than the verification it
         * refers to, or the verification names none. Appears only in the
         * {@code 409} answer and on the {@code CONFIRM} audit entry; the entry
         * is left unchanged and its nonce unspent. Added in 1.9.0.
         */
        ANOMALY_CUSTOMER_MISMATCH,
        /**
         * Key lifecycle (since the lifecycle endpoint): the issued
         * certificate was rotated out by a {@code ROTATED} event. Reached only
         * from {@link #VERIFIED_AND_ISSUED}. A confirmation never produces it.
         */
        SUPERSEDED,
        /**
         * Key lifecycle: the issued certificate was revoked by a
         * {@code REVOKED} event. Reached from {@link #VERIFIED_AND_ISSUED} or
         * {@link #SUPERSEDED}. Final for the issuer; the supervisor, and only
         * the supervisor, can lift it with a {@code REINSTATED} event, which
         * puts back the status the entry had before (1.9.0).
         */
        REVOKED,
        /**
         * Key lifecycle: the key was taken out of service by a
         * {@code DECOMMISSIONED} event. Reached from
         * {@link #VERIFIED_AND_ISSUED} or {@link #SUPERSEDED}; final.
         */
        DECOMMISSIONED
    }
}
