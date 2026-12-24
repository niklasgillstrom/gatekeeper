package eu.gillstrom.gatekeeper.service;

/**
 * A verification of a key that already has its certificate for the Swish
 * number named (1.9.0). Refused before anything is written: no registry
 * entry, no receipt, no nonce. A key has one certificate for a Swish number,
 * and a renewal takes a new key
 * ({@link ApprovalRegistry#findCertificateHolder}).
 *
 * <p>The message names neither the key nor the holder: the caller sent the
 * key and the number itself, and the holding entry may be another client's.</p>
 */
public class KeyAlreadyRegisteredException extends RuntimeException {

    /** The reason code of the 409 answer. */
    public static final String REASON = "KEY_ALREADY_REGISTERED";

    public KeyAlreadyRegisteredException() {
        super("A certificate is already registered for this key and this Swish number. "
                + "A key has one certificate for a Swish number; a renewal takes a new key.");
    }
}
