package eu.gillstrom.gatekeeper.util;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.Map;

/**
 * Holds a journal for this process, so that a second gatekeeper process
 * cannot write to the same file (1.9.0).
 *
 * <p>Until 1.8.0 nothing stopped two gatekeeper processes from being started
 * on the same registry journal, audit log or anchor file. Each kept its own
 * state in memory and appended to the file without seeing what the other had
 * written: two audit chains interleaved in one file, and a registry whose
 * replay then stopped the next start. railgate has held its replay journal
 * with a file lock since 1.7.0.</p>
 *
 * <p>The lock is an exclusive {@link FileLock} on a file of its own beside
 * the journal, {@code <journal>.lock}, held until the process ends. It is not
 * taken on the journal itself, because the journal is opened for each append
 * and is replaced by a rename when a damaged tail is removed
 * ({@link JournalAppender}), and a lock does not follow a file across a
 * rename. The lock file is empty and is left in place.</p>
 *
 * <p>Within one process the lock is shared: a journal that this process
 * already holds is held again without asking the operating system, which
 * would refuse its own process. Tests open a journal a second time to read
 * what a restart would read.</p>
 */
public final class JournalLock {

    /** Opens the lock file; a seam for tests. */
    @FunctionalInterface
    public interface ChannelOpener {
        FileChannel open(Path path, OpenOption... options) throws IOException;
    }

    /** The journals this process holds, by lock file. */
    private static final Map<Path, FileLock> HELD = new HashMap<>();

    private JournalLock() {
    }

    /**
     * Hold {@code journal} for this process.
     *
     * @param setting the configuration property that names the journal, for the message
     * @throws IllegalStateException if another process holds it, or the lock file cannot be opened
     */
    public static void hold(Path journal, String setting) {
        hold(journal, setting, FileChannel::open);
    }

    /** As {@link #hold(Path, String)}, with the opener of the lock file given. */
    public static void hold(Path journal, String setting, ChannelOpener opener) {
        Path lockFile = lockFileOf(journal);
        synchronized (HELD) {
            if (HELD.containsKey(lockFile)) {
                return;
            }
            FileChannel channel = null;
            try {
                Path parent = lockFile.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                channel = opener.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                FileLock lock = channel.tryLock();
                if (lock == null) {
                    channel.close();
                    throw new IllegalStateException(setting + " " + journal.toAbsolutePath() + " is held by "
                            + "another process (" + lockFile.getFileName() + " is locked). Refusing to start: two "
                            + "gatekeeper processes cannot write to the same journal.");
                }
                HELD.put(lockFile, lock);
            } catch (OverlappingFileLockException e) {
                closeQuietly(channel);
                throw new IllegalStateException(setting + " " + journal.toAbsolutePath()
                        + " is locked by this process outside JournalLock", e);
            } catch (IOException e) {
                closeQuietly(channel);
                throw new IllegalStateException(setting + " " + journal.toAbsolutePath()
                        + ": the lock file " + lockFile.getFileName() + " could not be opened or locked: "
                        + e.getMessage(), e);
            }
        }
    }

    /** Whether this process holds {@code journal}. */
    public static boolean isHeld(Path journal) {
        synchronized (HELD) {
            FileLock lock = HELD.get(lockFileOf(journal));
            return lock != null && lock.isValid();
        }
    }

    /** {@code <journal>.lock}, beside the journal. */
    static Path lockFileOf(Path journal) {
        Path absolute = journal.toAbsolutePath().normalize();
        return absolute.resolveSibling(absolute.getFileName() + ".lock");
    }

    private static void closeQuietly(FileChannel channel) {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
                // The refusal that follows is what matters.
            }
        }
    }
}
