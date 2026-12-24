package eu.gillstrom.gatekeeper.signing;

import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;

/**
 * The signature algorithms the gatekeeper signs with and checks its own
 * signatures with (1.9.0): the seven JCA names that hsm accepts on a
 * receipt and railgate on a verdict.
 *
 * <p>Until 1.8.0 {@code gatekeeper.signing.algorithm} was any name the JCA
 * knew. A gatekeeper configured with {@code SHA1withRSA} or
 * {@code NONEwithRSA} started and signed, and its receipts and verdicts were
 * then refused by both verifiers, or would have been accepted by a verifier
 * without a list of its own. SHA-1, MD5 and unhashed schemes are not on the
 * list, and neither is any name given as an OID. RSASSA-PSS is not listed
 * because its parameters are not part of what is signed.</p>
 */
public final class SigningAlgorithms {

    /** The allowed JCA names, by exact, case-sensitive match. */
    public static final List<String> ALLOWED = List.of(
            "SHA256withRSA",
            "SHA384withRSA",
            "SHA512withRSA",
            "SHA256withECDSA",
            "SHA384withECDSA",
            "SHA512withECDSA",
            "Ed25519");

    private SigningAlgorithms() {
    }

    /** Whether {@code algorithm} is one of {@link #ALLOWED}. */
    public static boolean isAllowed(String algorithm) {
        return algorithm != null && ALLOWED.contains(algorithm);
    }

    /**
     * The allowed algorithms a key of this kind can have signed with,
     * {@code preferred} first when it is one of them.
     *
     * <p>An audit entry does not say which algorithm signed it. Until 1.8.0
     * every entry was checked with the active signer's algorithm, whichever
     * key had signed it, so after a rotation to another kind of key, RSA to
     * EC for instance, no earlier entry verified and the chain was reported
     * as broken for good although nothing had been changed. The audit log now
     * checks an entry with the algorithms of the key it is checked under.</p>
     *
     * @return empty for a key of a kind no allowed algorithm signs with
     */
    public static List<String> forKey(PublicKey key, String preferred) {
        String ending = switch (key.getAlgorithm()) {
            case "RSA" -> "withRSA";
            case "EC" -> "withECDSA";
            // The JDK names the key EdDSA, Bouncy Castle Ed25519.
            case "EdDSA", "Ed25519" -> "Ed25519";
            default -> null;
        };
        List<String> fitting = new ArrayList<>();
        if (ending != null) {
            if (isAllowed(preferred) && preferred.endsWith(ending)) {
                fitting.add(preferred);
            }
            for (String algorithm : ALLOWED) {
                if (algorithm.endsWith(ending) && !fitting.contains(algorithm)) {
                    fitting.add(algorithm);
                }
            }
        }
        return fitting;
    }
}
