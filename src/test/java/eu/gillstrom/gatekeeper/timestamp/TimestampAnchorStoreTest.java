package eu.gillstrom.gatekeeper.timestamp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** {@link TimestampAnchorStore}: loading, appending and reading back the anchor file. */
class TimestampAnchorStoreTest {

    @TempDir
    Path tempDir;

    private static TimestampAnchorRecord record(long sequence) {
        return new TimestampAnchorRecord(sequence, "ab".repeat(32), "dG9rZW4=", Instant.parse("2026-10-30T12:00:00Z"));
    }

    private static String permissions(Path p) throws IOException {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(p));
    }

    @Test
    void theFirstAppendCreatesTheDirectoryAndAFileReadableOnlyByOwnerAndGroup() throws Exception {
        Path file = tempDir.resolve("a").resolve("b").resolve("anchors.jsonl");
        TimestampAnchorStore store = new TimestampAnchorStore(file);
        assertThat(store.path()).isEqualTo(file);

        store.append(record(1));
        assertThat(permissions(file)).isEqualTo("rw-r-----");
        assertThat(store.records()).containsExactly(record(1));
    }

    @Test
    void loadingTwiceDoesNotDuplicateAndRestoresThePermissions() throws Exception {
        Path file = tempDir.resolve("anchors.jsonl");
        TimestampAnchorStore writer = new TimestampAnchorStore(file);
        writer.append(record(1));
        writer.append(record(2));
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));

        TimestampAnchorStore store = new TimestampAnchorStore(file);
        store.load();
        store.load();
        assertThat(store.records()).containsExactly(record(1), record(2));
        assertThat(permissions(file)).isEqualTo("rw-r-----");
    }

    @Test
    void anUnparseableLineBeforeTheLastIsCorruptionNamedByItsLineNumber() throws Exception {
        Path file = tempDir.resolve("anchors.jsonl");
        TimestampAnchorStore writer = new TimestampAnchorStore(file);
        writer.append(record(1));
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        Files.write(file, List.of(lines.get(0), "{not json", lines.get(0)), StandardCharsets.UTF_8);

        assertThatThrownBy(() -> new TimestampAnchorStore(file).load())
                .isInstanceOf(IOException.class)
                .hasMessageStartingWith("Timestamp anchor file corruption at line 2 of ");
        assertThatThrownBy(() -> new TimestampAnchorStore(file).readFromDisk())
                .isInstanceOf(IOException.class)
                .hasMessage("Timestamp anchor file corruption at line 2");
    }

    /**
     * A last line that ends in a newline is a record whose append was
     * acknowledged. Until 1.9.0 it was removed at start-up, and ignored by the
     * chain check, when it could not be read.
     */
    @Test
    void aLastLineWithItsNewlineThatCannotBeReadIsCorruption() throws Exception {
        Path file = tempDir.resolve("anchors.jsonl");
        TimestampAnchorStore writer = new TimestampAnchorStore(file);
        writer.append(record(1));
        String damaged = Files.readString(file, StandardCharsets.UTF_8) + "{\"headSequenceNumber\":2,\n";
        Files.writeString(file, damaged, StandardCharsets.UTF_8);

        assertThatThrownBy(() -> new TimestampAnchorStore(file).load())
                .isInstanceOf(IOException.class)
                .hasMessageStartingWith("Timestamp anchor file corruption at line 2 of ");
        assertThatThrownBy(() -> new TimestampAnchorStore(file).readFromDisk())
                .isInstanceOf(IOException.class)
                .hasMessage("Timestamp anchor file corruption at line 2");
        assertThat(Files.readString(file, StandardCharsets.UTF_8)).as("the file is left as it was").isEqualTo(damaged);
    }

    @Test
    void readingBackIgnoresATornLastLine() throws Exception {
        Path file = tempDir.resolve("anchors.jsonl");
        TimestampAnchorStore writer = new TimestampAnchorStore(file);
        writer.append(record(1));
        Files.writeString(file, Files.readString(file) + "{\"headSequenceNumber\":2,", StandardCharsets.UTF_8);

        assertThat(new TimestampAnchorStore(file).readFromDisk()).containsExactly(record(1));
    }

    /**
     * The anchor file is appended to as the audit log is. Until 1.7.0 a record
     * appended after a torn one continued on its line; once another record
     * followed, the file was corrupt, the chain check failed and the store
     * did not load.
     */
    @Test
    void aRecordAppendedAfterATornOneStartsItsOwnLine() throws Exception {
        Path file = tempDir.resolve("anchors.jsonl");
        TimestampAnchorStore store = new TimestampAnchorStore(file);
        store.append(record(1));
        Files.writeString(file, Files.readString(file) + "{\"headSequenceNumber\":2,", StandardCharsets.UTF_8);

        store.append(record(3));
        store.append(record(4));

        assertThat(Files.readAllLines(file, StandardCharsets.UTF_8)).hasSize(3);
        assertThat(store.readFromDisk()).containsExactly(record(1), record(3), record(4));
        TimestampAnchorStore reloaded = new TimestampAnchorStore(file);
        reloaded.load();
        assertThat(reloaded.records()).containsExactly(record(1), record(3), record(4));
    }

    @Test
    void aWholeLastRecordWithoutItsNewlineIsKeptAndGivenOne() throws Exception {
        Path file = tempDir.resolve("anchors.jsonl");
        TimestampAnchorStore writer = new TimestampAnchorStore(file);
        writer.append(record(1));
        writer.append(record(2));
        String content = Files.readString(file);
        Files.writeString(file, content.substring(0, content.length() - 1), StandardCharsets.UTF_8);

        TimestampAnchorStore store = new TimestampAnchorStore(file);
        store.load();

        assertThat(store.records()).containsExactly(record(1), record(2));
        assertThat(Files.readString(file)).isEqualTo(content);
        store.append(record(3));
        assertThat(store.readFromDisk()).containsExactly(record(1), record(2), record(3));
    }

    @Test
    void aFileThatEndsInANewlineIsLoadedWithoutBeingWritten() throws Exception {
        Path file = tempDir.resolve("anchors.jsonl");
        new TimestampAnchorStore(file).append(record(1));
        byte[] before = Files.readAllBytes(file);
        ch.qos.logback.classic.Logger logger = (ch.qos.logback.classic.Logger)
                org.slf4j.LoggerFactory.getLogger(TimestampAnchorStore.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> logs =
                new ch.qos.logback.core.read.ListAppender<>();
        logs.start();
        logger.addAppender(logs);
        try {
            new TimestampAnchorStore(file).load();
        } finally {
            logger.detachAppender(logs);
        }

        assertThat(Files.readAllBytes(file)).isEqualTo(before);
        assertThat(logs.list).isEmpty();
    }
}
