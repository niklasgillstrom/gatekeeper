package eu.gillstrom.gatekeeper.util;

import eu.gillstrom.gatekeeper.audit.AppendOnlyFileAuditLog;
import eu.gillstrom.gatekeeper.signing.EphemeralReceiptSigner;
import eu.gillstrom.gatekeeper.timestamp.TimestampAnchorStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A journal is held for the process that opened it (1.9.0), so a second
 * gatekeeper process on the same file refuses to start. Until 1.8.0 two
 * processes could append to the same registry journal, audit log or anchor
 * file, each from its own state.
 */
class JournalLockTest {

    @TempDir
    Path dir;

    @Test
    void theLockIsAnOperatingSystemLockOnAFileBesideTheJournal() throws Exception {
        Path journal = dir.resolve("registry.jsonl");
        assertThat(JournalLock.isHeld(journal)).isFalse();

        JournalLock.hold(journal, "gatekeeper.registry.path");

        Path lockFile = dir.resolve("registry.jsonl.lock");
        assertThat(JournalLock.lockFileOf(journal)).isEqualTo(lockFile.toAbsolutePath().normalize());
        assertThat(lockFile).exists();
        assertThat(journal).as("the journal itself is not created by the lock").doesNotExist();
        assertThat(JournalLock.isHeld(journal)).isTrue();
        try (FileChannel other = FileChannel.open(lockFile, StandardOpenOption.WRITE)) {
            assertThatThrownBy(other::tryLock).as("the file really is locked")
                    .isInstanceOf(OverlappingFileLockException.class);
        }
    }

    @Test
    void theSameProcessHoldsAJournalAgainWithoutAsking() throws Exception {
        Path journal = dir.resolve("audit.jsonl");
        JournalLock.hold(journal, "gatekeeper.audit.path");
        JournalLock.ChannelOpener never = mock(JournalLock.ChannelOpener.class);

        assertThatCode(() -> JournalLock.hold(journal, "gatekeeper.audit.path", never)).doesNotThrowAnyException();
        assertThatCode(() -> JournalLock.hold(dir.resolve("sub/../audit.jsonl"), "gatekeeper.audit.path", never))
                .as("the same file by another spelling").doesNotThrowAnyException();

        org.mockito.Mockito.verifyNoInteractions(never);
    }

    @Test
    void aJournalAnotherProcessHoldsStopsTheStart() throws Exception {
        Path journal = dir.resolve("held-elsewhere.jsonl");
        FileChannel channel = mock(FileChannel.class);
        // What the operating system answers when another process holds the lock.
        when(channel.tryLock()).thenReturn(null);

        assertThatThrownBy(() -> JournalLock.hold(journal, "gatekeeper.registry.path", (path, options) -> channel))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("gatekeeper.registry.path " + journal.toAbsolutePath() + " is held by another process "
                        + "(held-elsewhere.jsonl.lock is locked). Refusing to start: two gatekeeper processes "
                        + "cannot write to the same journal.");
        assertThat(JournalLock.isHeld(journal)).isFalse();
        verify(channel).close();
    }

    @Test
    void aLockFileThatCannotBeOpenedStopsTheStart() {
        Path journal = dir.resolve("unopenable.jsonl");

        assertThatThrownBy(() -> JournalLock.hold(journal, "gatekeeper.audit.path", (path, options) -> {
            throw new IOException("read-only file system");
        })).isInstanceOf(IllegalStateException.class)
                .hasMessage("gatekeeper.audit.path " + journal.toAbsolutePath() + ": the lock file "
                        + "unopenable.jsonl.lock could not be opened or locked: read-only file system");
        assertThat(JournalLock.isHeld(journal)).isFalse();
    }

    @Test
    void aLockThatCannotBeTakenStopsTheStartAndTheChannelIsClosed() throws Exception {
        Path journal = dir.resolve("unlockable.jsonl");
        FileChannel channel = mock(FileChannel.class);
        when(channel.tryLock()).thenThrow(new IOException("no locks available"));

        assertThatThrownBy(() -> JournalLock.hold(journal, "gatekeeper.audit.path", (path, options) -> channel))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("gatekeeper.audit.path " + journal.toAbsolutePath() + ": the lock file "
                        + "unlockable.jsonl.lock could not be opened or locked: no locks available");
        assertThat(JournalLock.isHeld(journal)).isFalse();
        verify(channel).close();
    }

    @Test
    void aLockTakenOutsideIsReportedAndTheChannelClosed() throws Exception {
        Path journal = dir.resolve("overlap.jsonl");
        FileChannel channel = mock(FileChannel.class);
        when(channel.tryLock()).thenThrow(new OverlappingFileLockException());

        assertThatThrownBy(() -> JournalLock.hold(journal, "gatekeeper.audit.path", (path, options) -> channel))
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("gatekeeper.audit.path " + journal.toAbsolutePath()
                        + " is locked by this process outside JournalLock");
        verify(channel).close();
    }

    @Test
    void theDirectoryOfANewJournalIsCreatedForTheLock() {
        Path journal = dir.resolve("not/yet/there/registry.jsonl");

        JournalLock.hold(journal, "gatekeeper.registry.path");

        assertThat(dir.resolve("not/yet/there/registry.jsonl.lock")).exists();
    }

    @Test
    void theAuditLogAndTheAnchorFileAreHeldWhenTheyAreOpened() throws Exception {
        Path audit = dir.resolve("audit-log.jsonl");
        AppendOnlyFileAuditLog log = new AppendOnlyFileAuditLog(audit.toString(), new EphemeralReceiptSigner(2048));
        assertThat(JournalLock.isHeld(audit)).isFalse();
        log.initialise();
        assertThat(JournalLock.isHeld(audit)).isTrue();

        Path anchors = dir.resolve("anchors.jsonl");
        new TimestampAnchorStore(anchors).load();
        assertThat(JournalLock.isHeld(anchors)).isTrue();
        assertThat(Files.exists(anchors)).as("loading does not create the anchor file").isFalse();
    }
}
