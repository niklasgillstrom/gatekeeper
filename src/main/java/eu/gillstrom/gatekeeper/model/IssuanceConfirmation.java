package eu.gillstrom.gatekeeper.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

/**
 * Issuance Confirmation — Step 7 of the verification flow.
 * 
 * Sent by GetSwish AB (or the issuing bank) back to EBA after
 * the certificate issuance decision. Closes the verification loop
 * by allowing EBA to independently verify that the issued certificate
 * matches the attestation evidence approved in Step 3.
 * 
 * This confirmation is cryptographic, not contractual: EBA extracts
 * the public key from the submitted certificate and verifies that
 * it matches the attestation evidence — it does not rely on
 * GetSwish AB's assertion.
 */
@Data
public class IssuanceConfirmation {

    /**
     * Size limits, added after an independent review found none on any
     * request model. A verificationId is a UUID (36 characters), the nonce
     * is 32 random bytes in unpadded base64url (43 characters), and a PEM
     * certificate is 1–3 KB — every ceiling here is an order of magnitude
     * above the artefact it bounds, so it can only be tripped by a request
     * that is malformed or hostile.
     */
    public static final int MAX_CERT_PEM_LENGTH = 16 * 1024;

    /**
     * The EBA verification ID from the signed receipt (Step 5).
     * Links this confirmation to the original verification request. The
     * gatekeeper issues UUIDs; since 1.9.0 anything but letters, digits,
     * {@code .}, {@code _} and {@code -} is refused, because the value goes
     * into the log and until 1.8.0 could carry a line break there.
     */
    @NotBlank(message = "Verification ID is required")
    @Size(max = 64, message = "verificationId exceeds the maximum accepted length")
    @Pattern(regexp = "^[A-Za-z0-9._-]*$",
             message = "verificationId holds a character other than a letter, a digit, '.', '_' or '-'")
    private String verificationId;

    /**
     * Server-issued single-use nonce returned by the gatekeeper in the
     * verify response (`VerificationResponse.confirmationNonce`).
     * The financial entity must echo this exact value back when calling
     * confirm; the gatekeeper rejects the confirm with HTTP 400 if the
     * submitted nonce does not match the one bound to the
     * verificationId at verify time. This binds the confirm call to the
     * original verify call and prevents replay by an attacker who has
     * obtained a valid issuer-CA-chained certificate and learned a
     * verificationId out of band.
     */
    @NotBlank(message = "Confirmation nonce is required")
    @Size(max = 128, message = "confirmationNonce exceeds the maximum accepted length")
    private String confirmationNonce;

    /**
     * Whether the certificate was issued or refused. Required since 1.9.0.
     * Until 1.8.0 the field was a primitive: a confirmation that left it out
     * was read as {@code issued=false}, recorded as
     * {@code VERIFIED_NOT_ISSUED} and spent the nonce, whether or not a
     * certificate existed.
     */
    @NotNull(message = "issued is required")
    private Boolean issued;

    /**
     * If issued: the full signing certificate in PEM format, optionally
     * followed by the intermediate CA certificates that issued it.
     * EBA extracts the public key and verifies it matches the
     * attestation evidence approved in Step 3.
     * Null if not issued; null or blank with {@code issued=true} is an
     * anomaly.
     */
    @Size(max = MAX_CERT_PEM_LENGTH, message = "signingCertificatePem exceeds the maximum accepted length")
    private String signingCertificatePem;

    /**
     * ISO 8601 timestamp of the issuance or refusal, as the issuer states it.
     * Kept on the registry entry as {@code issuerTimestamp} since 1.9.0; until
     * 1.8.0 it was required and never read. The gatekeeper's own clock gives
     * {@code confirmationTimestamp}.
     */
    @NotBlank(message = "Timestamp is required")
    @Size(max = 64, message = "timestamp exceeds the maximum accepted length")
    private String timestamp;

    /**
     * If not issued: reason for non-issuance.
     * E.g. "NON-COMPLIANT attestation", "Technical supplier withdrew request".
     * Required with {@code issued=false} since 1.9.0, and kept on the registry
     * entry, so that the supervisor can read why an approved key got no
     * certificate. Until 1.8.0 it was optional and never read. Not kept with
     * {@code issued=true}.
     */
    @Size(max = 1024, message = "nonIssuanceReason exceeds the maximum accepted length")
    private String nonIssuanceReason;

    /**
     * The customer's Swish number (123 followed by 7 digits): the number the
     * certificate was issued, or refused, for. Required since 1.9.0, and it
     * must be the {@code customerSwishNumber} of the verification this
     * confirmation refers to; a confirmation that names another one is
     * refused ({@code ANOMALY_CUSTOMER_MISMATCH}). Until 1.8.0 the field was
     * accepted and never read.
     */
    @NotBlank(message = "swishNumber is required")
    @Pattern(regexp = "^123\\d{7}$", message = "swishNumber must be 123 followed by 7 digits")
    private String swishNumber;

    /**
     * Organisation number of the customer (10 or 12 digits). Required since
     * 1.9.0, and it must be the {@code customerOrganisationNumber} of the
     * verification, as {@link #swishNumber}; "16" followed by the ten digits
     * is the same number.
     */
    @NotBlank(message = "organisationNumber is required")
    @Pattern(regexp = "^\\d{10}(\\d{2})?$", message = "organisationNumber must be 10 or 12 digits")
    private String organisationNumber;

    /** Whether the certificate was issued: {@code true} only when the field says so. */
    public boolean wasIssued() {
        return Boolean.TRUE.equals(issued);
    }

    /** A confirmation that no certificate was issued says why. */
    @JsonIgnore
    @AssertTrue(message = "nonIssuanceReason is required when issued is false")
    public boolean isNonIssuanceReasonGiven() {
        return !Boolean.FALSE.equals(issued) || (nonIssuanceReason != null && !nonIssuanceReason.isBlank());
    }
}
