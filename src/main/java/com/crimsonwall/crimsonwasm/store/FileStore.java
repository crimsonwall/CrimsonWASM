/*
 * CrimsonWasm - WebAssembly analysis for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonwasm.store;

import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The module files in one folder. Each file name is the SHA-256 value plus {@code .wasm}. The store
 * moves and deletes a file only when the content matches that name. So it never touches other files.
 * The folder keeps client data after the session closes.
 */
public final class FileStore {

    private static final Logger LOGGER = LogManager.getLogger(FileStore.class);
    private static final Pattern NAME = Pattern.compile("[0-9a-f]{64}\\.wasm");

    private volatile Path folder;
    private volatile long limit;
    private volatile String problem;

    /**
     * Creates the store. A folder that is not usable turns file storage off.
     *
     * @param folder the module folder
     * @param limit the size limit in bytes
     * @param create true to create the folder, used for the default folder only
     */
    public FileStore(Path folder, long limit, boolean create) {
        this.folder = folder;
        this.limit = limit;
        if (create && !Files.exists(folder)) {
            try {
                createPrivate(folder);
            } catch (IOException e) {
                LOGGER.warn("Cannot create the module folder {}", folder, e);
            }
        }
        this.problem = check(folder);
        if (problem != null) {
            LOGGER.warn("Crimson Wasm does not store module files: {}", problem);
        }
    }

    private static boolean posix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    private static void createPrivate(Path dir) throws IOException {
        if (posix()) {
            Files.createDirectories(
                    dir,
                    PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rwx------")));
        } else {
            Files.createDirectories(dir);
        }
    }

    /**
     * Checks a folder.
     *
     * @return null when the folder is usable, or the reason why it is not
     */
    public static String check(Path dir) {
        if (dir == null || !Files.isDirectory(dir)) {
            return "The folder does not exist: " + dir;
        }
        if (!Files.isWritable(dir)) {
            return "ZAP cannot write to the folder: " + dir;
        }
        return null;
    }

    public Path folder() {
        return folder;
    }

    /** Returns the reason why file storage is off, or null. */
    public String problem() {
        return problem;
    }

    public void setLimit(long value) {
        limit = value;
    }

    private Path path(String sha) {
        if (sha == null || !NAME.matcher(sha + ".wasm").matches()) {
            throw new IllegalArgumentException("Not a SHA-256 value");
        }
        return folder.resolve(sha + ".wasm");
    }

    /**
     * Writes one module.
     *
     * @return true when the file is on disk
     */
    public synchronized boolean write(String sha, byte[] data) {
        if (problem != null) {
            return false;
        }
        Path target = path(sha);
        if (Files.isRegularFile(target)) {
            return true;
        }
        if (usedBytes() + data.length > limit) {
            LOGGER.warn("The module store is full. Crimson Wasm did not save {}", sha);
            return false;
        }
        Path temp = null;
        try {
            temp = Files.createTempFile(folder, "crimsonwasm-", ".tmp");
            Files.write(temp, data);
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target);
            }
            return true;
        } catch (IOException e) {
            LOGGER.warn("Cannot write module {}", sha, e);
            return false;
        } finally {
            if (temp != null) {
                try {
                    Files.deleteIfExists(temp);
                } catch (IOException e) {
                    LOGGER.debug("Cannot delete the temporary file", e);
                }
            }
        }
    }

    /** Returns the module bytes, or null when the file is missing or damaged. */
    public byte[] read(String sha) {
        try {
            Path file = path(sha);
            if (!Files.isRegularFile(file)) {
                return null;
            }
            byte[] data = Files.readAllBytes(file);
            return WasmEngine.sha256(data).equals(sha) ? data : null;
        } catch (IOException | IllegalArgumentException e) {
            LOGGER.debug("Cannot read module {}", sha, e);
            return null;
        }
    }

    private List<Path> moduleFiles(Path dir) {
        List<Path> result = new ArrayList<>();
        if (!Files.isDirectory(dir)) {
            return result;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir)) {
            for (Path file : stream) {
                if (NAME.matcher(String.valueOf(file.getFileName())).matches()
                        && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    result.add(file);
                }
            }
        } catch (IOException e) {
            LOGGER.warn("Cannot list {}", dir, e);
        }
        return result;
    }

    /** Returns true when the file content matches the file name. */
    private static boolean isOurs(Path file) {
        try {
            String name = String.valueOf(file.getFileName());
            return WasmEngine.sha256(Files.readAllBytes(file)).equals(name.substring(0, 64));
        } catch (IOException e) {
            return false;
        }
    }

    /** Returns the size of all module files. */
    public synchronized long usedBytes() {
        long total = 0;
        for (Path file : moduleFiles(folder)) {
            try {
                total += Files.size(file);
            } catch (IOException e) {
                LOGGER.debug("Cannot read the size of {}", file, e);
            }
        }
        return total;
    }

    /**
     * Deletes module files that the inventory does not use.
     *
     * @param used the ids in use
     * @return the number of deleted files
     */
    public synchronized int deleteUnused(Set<String> used) {
        int count = 0;
        for (Path file : moduleFiles(folder)) {
            String sha = String.valueOf(file.getFileName()).substring(0, 64);
            if (!used.contains(sha) && isOurs(file)) {
                try {
                    Files.delete(file);
                    count++;
                } catch (IOException e) {
                    LOGGER.warn("Cannot delete {}", file, e);
                }
            }
        }
        return count;
    }

    /**
     * Changes the folder. The old folder stays when the new folder is not usable.
     *
     * @param newFolder the new folder, which must exist
     * @param move true to move the existing module files
     * @return the number of moved files
     * @throws IOException when the new folder is not usable
     */
    public synchronized int changeFolder(Path newFolder, boolean move) throws IOException {
        String reason = check(newFolder);
        if (reason != null) {
            throw new IOException(reason);
        }
        Path old = folder;
        int count = 0;
        if (move && !Files.isSameFile(newFolder, Files.isDirectory(old) ? old : newFolder)) {
            for (Path file : moduleFiles(old)) {
                if (!isOurs(file)) {
                    continue;
                }
                Path target = newFolder.resolve(file.getFileName());
                if (Files.exists(target)) {
                    continue;
                }
                try {
                    Files.move(file, target);
                    count++;
                } catch (IOException e) {
                    LOGGER.warn("Cannot move {}", file, e);
                }
            }
        }
        folder = newFolder;
        problem = null;
        return count;
    }
}
