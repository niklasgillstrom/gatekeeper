package eu.gillstrom.gatekeeper.timestamp;

import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.json.JsonMapper;
import eu.gillstrom.gatekeeper.util.JournalAppender;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;

/**
 * Append-only JSON-Lines file of {@link TimestampAnchorRecord}s, kept beside
 * the audit log.
 *
 * <p>Each append is written and forced to the device before returning, as
 * the audit log is, and through the same {@link JournalAppender}: a record
 * that fails part-way leaves no part of its line in the file. The file is
 * created with POSIX permissions {@code 0640} where the filesystem supports
 * them.</p>
 *
 * <p>At start-up what follows the last newline is removed when it does not
 * parse (an append cut off by a crash). A line that ends in a newline and does
 * not parse is corruption: it stops the start and makes
 * {@link #readFromDisk()} throw, which the audit chain check reports as a
 * broken chain. The in-memory list serves the endpoints; the chain check
 * reads the file back from disk.</p>
 */
public final class TimestampAnchorStore {

    private static final Logger log = LoggerFactory.getLogger(TimestampAnchorStore.class);

    private final Path path;
    private final JournalAppender journal;
    private final JsonMapper json;
    private final List<TimestampAnchorRecord> records = new ArrayList<>();

    public TimestampAnchorStore(Path path) {
        this.path = path;
        this.journal = new JournalAppender(path);
        // Fields in declaration order, as in files written before 1.9.0
        // (Jackson 3 sorts them alphabetically unless told not to). ISO 8601
        // dates, null fields written and unknown fields ignored are defaults.
        this.json = JsonMapper.builder()
                .disable(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY)
                .build();
    }

    public Path path() {
        return path;
    }

    /**
     * Load the file if it exists. What follows the last newline is the
     * remains of an append that did not complete and is removed. A file that
     * does not exist yet is not created here; the first append creates it.
     *
     * @throws IOException if a line that ends in a newline does not parse:
     *     such a line is a record whose append was acknowledged. Until 1.9.0
     *     an unreadable last line was removed with its newline as well.
     */
    public synchronized void load() throws IOException {
        // Held for this process (1.9.0), like the registry journal and the audit log.
        eu.gillstrom.gatekeeper.util.JournalLock.hold(path, "gatekeeper.timestamping.anchor-path");
        records.clear();
        if (!Files.exists(path)) {
            return;
        }
        String[] torn = new String[2];
        read(records, torn, " of " + path.toAbsolutePath());
        if (torn[0] != null) {
            log.warn("TimestampAnchorStore: trailing line {} of {} does not parse and is removed "
                    + "(aborted append). cause={}", torn[0], path.toAbsolutePath(), torn[1]);
            StringBuilder sb = new StringBuilder();
            for (TimestampAnchorRecord r : records) {
                sb.append(json.writeValueAsString(r)).append('\n');
            }
            journal.replaceWith(sb.toString());
        } else if (journal.terminateLastLine()) {
            // A whole last record without its newline was loaded above; the
            // next append would otherwise remove it (JournalAppender).
            log.warn("TimestampAnchorStore: the last record of {} was not followed by a newline; one was added",
                    path.toAbsolutePath());
        }
        applyRestrictivePermissions(path);
    }

    /**
     * Reads the records of the file into {@code out}.
     *
     * @param torn receives the line number and the cause when the file ends in
     *     the remains of an append that did not complete: a last line without
     *     a newline that is not a record
     * @param where appended to the message of the exception after the line number
     * @throws IOException when any other line is not a record
     */
    private void read(List<TimestampAnchorRecord> out, String[] torn, String where) throws IOException {
        journal.forEachLine((number, line, whole) -> {
            if (line.isBlank()) {
                return;
            }
            try {
                out.add(json.readValue(line, TimestampAnchorRecord.class));
            } catch (Exception e) {
                if (whole) {
                    throw new IOException("Timestamp anchor file corruption at line " + number + where, e);
                }
                torn[0] = String.valueOf(number);
                torn[1] = e.toString();
            }
        });
    }

    /** Append and fsync one record, then add it to the in-memory list. */
    public synchronized void append(TimestampAnchorRecord record) throws IOException {
        String line = json.writeValueAsString(record);
        boolean created = false;
        if (!Files.exists(path)) {
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.createFile(path);
            created = true;
        }
        if (created) {
            applyRestrictivePermissions(path);
        }
        journal.appendLine(line);
        records.add(record);
    }

    /** Records appended or loaded by this process, oldest first. */
    public synchronized List<TimestampAnchorRecord> records() {
        return Collections.unmodifiableList(new ArrayList<>(records));
    }

    public synchronized Optional<TimestampAnchorRecord> latest() {
        return records.isEmpty() ? Optional.empty() : Optional.of(records.get(records.size() - 1));
    }

    /**
     * Read the file back from disk, for the chain check. A missing file is an
     * empty list; what follows the last newline is ignored when it is not a
     * record (it is removed at the next start-up); any other unparseable line
     * throws.
     */
    public List<TimestampAnchorRecord> readFromDisk() throws IOException {
        if (!Files.exists(path)) {
            return List.of();
        }
        List<TimestampAnchorRecord> out = new ArrayList<>();
        read(out, new String[2], "");
        return out;
    }

    private static void applyRestrictivePermissions(Path p) {
        try {
            Set640.apply(p);
        } catch (UnsupportedOperationException nonPosix) {
            log.warn("TimestampAnchorStore: non-POSIX filesystem at {}; cannot enforce 0640 permissions.",
                    p.toAbsolutePath());
        } catch (IOException ioe) {
            log.warn("TimestampAnchorStore: failed to set 0640 permissions on {}: {}", p.toAbsolutePath(),
                    ioe.toString());
        }
    }

    private static final class Set640 {
        static void apply(Path p) throws IOException {
            EnumSet<PosixFilePermission> perms = EnumSet.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.GROUP_READ);
            Files.setPosixFilePermissions(p, PosixFilePermissions.asFileAttribute(perms).value());
        }
    }
}
