package eu.gillstrom.gatekeeper.util;

/**
 * Text from a request or a certificate, made safe to write on one log line
 * (1.9.0).
 *
 * <p>Until 1.8.0 the gatekeeper wrote such values to its log as they came: a
 * {@code verificationId} could be any 64 characters, and a line break in it
 * ended the log line and started another that read as a record of the
 * gatekeeper's own (measured against a running 1.8.0 on 23 December 2026).
 * The subject of a submitted certificate went into the log the same way, and
 * a self-signed certificate is enough to choose it.</p>
 *
 * <p>Every control character becomes an underscore: C0 and C1, which include
 * carriage return, line feed and NEL, and the Unicode line and paragraph
 * separators. Other characters are kept, so a name with letters outside
 * ASCII stays readable. The result is at most {@value #MAX_LENGTH}
 * characters; what follows is dropped.</p>
 */
public final class LogText {

    /** The most characters of a value that are written. */
    public static final int MAX_LENGTH = 512;

    private LogText() {
    }

    /** {@code value} without control characters and at most {@link #MAX_LENGTH} long; {@code "null"} for none. */
    public static String of(String value) {
        if (value == null) {
            return "null";
        }
        int length = Math.min(value.length(), MAX_LENGTH);
        StringBuilder out = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            out.append(breaksLine(c) ? '_' : c);
        }
        return out.toString();
    }

    private static boolean breaksLine(char c) {
        return Character.isISOControl(c) || c == '\u2028' || c == '\u2029';
    }
}
