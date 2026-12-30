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

import static com.crimsonwall.crimsonwasm.Fixtures.wasm;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FileStoreTest {

    @TempDir Path dir;

    private final byte[] data = wasm("crimson-file");
    private final String sha = WasmEngine.sha256(data);

    private FileStore store() {
        return new FileStore(dir.resolve("modules"), 1_000_000, true);
    }

    @Test
    void writesAndReads() {
        FileStore store = store();
        assertTrue(store.write(sha, data));
        assertArrayEquals(data, store.read(sha));
        assertNull(store.read("../../etc/passwd"));
    }

    @Test
    void respectsTheSizeLimit() {
        FileStore store = store();
        store.setLimit(5);
        assertFalse(store.write(sha, data));
    }

    @Test
    void deletesOnlyUnusedFilesOfItsOwn() throws IOException {
        FileStore store = store();
        store.write(sha, data);
        Path other = store.folder().resolve("crimson-notes.txt");
        Files.writeString(other, "CW-keep");
        Path fake = store.folder().resolve("b".repeat(64) + ".wasm");
        Files.writeString(fake, "CW-not-ours");
        assertEquals(0, store.deleteUnused(Set.of(sha)));
        assertEquals(1, store.deleteUnused(Set.of()));
        assertTrue(Files.exists(other));
        assertTrue(Files.exists(fake));
    }

    @Test
    void movesItsOwnFilesOnly() throws IOException {
        FileStore store = store();
        store.write(sha, data);
        Path old = store.folder();
        Files.writeString(old.resolve("crimson-notes.txt"), "CW-keep");
        Path target = Files.createDirectory(dir.resolve("crimson-new"));
        assertEquals(1, store.changeFolder(target, true));
        assertNotNull(store.read(sha));
        assertTrue(Files.exists(old.resolve("crimson-notes.txt")));
        assertThrows(
                IOException.class, () -> store.changeFolder(dir.resolve("missing"), true));
        assertEquals(target, store.folder());
    }

    @Test
    void turnsStorageOffForAMissingFolder() {
        FileStore store = new FileStore(dir.resolve("missing"), 100, false);
        assertNotNull(store.problem());
        assertFalse(store.write(sha, data));
        assertFalse(Files.exists(dir.resolve("missing")));
    }
}
