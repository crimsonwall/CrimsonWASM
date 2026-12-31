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
package com.crimsonwall.crimsonwasm.db;

import static com.crimsonwall.crimsonwasm.Fixtures.SECRET;
import static com.crimsonwall.crimsonwasm.Fixtures.secret;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import com.crimsonwall.crimsonwasm.store.ModuleState;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import org.junit.jupiter.api.Test;

class TableCrimsonWasmTest {

    @Test
    void savesAndLoadsWithoutSecretValues() throws Exception {
        Class.forName("org.hsqldb.jdbc.JDBCDriver");
        try (Connection conn = DriverManager.getConnection("jdbc:hsqldb:mem:crimson", "sa", "")) {
            TableCrimsonWasm table = new TableCrimsonWasm();
            table.reconnect(conn);
            // A second connect must not fail on the existing tables.
            table.reconnect(conn);

            Inventory inventory = new Inventory();
            inventory.setStore(table);
            ModuleEntry entry = new ModuleEntry("c".repeat(64));
            entry.setName("crimson-app.wasm");
            entry.setKind(ModuleKind.WASM);
            entry.setState(ModuleState.ANALYSED);
            entry.setSize(10);
            entry.setFunctionCount(3);
            entry.setVersions(List.of(new VersionInfo("crimson-lib", "1.2.3", "p", "high", 5)));
            entry.setWarnings(List.of("CW-warning"));
            entry.setFindings(List.of(secret(4, 8)));
            inventory.addLocation(
                    entry,
                    new Location(
                            "https://crimsonwall.com/a.wasm", "GET", 200, "application/wasm", "",
                            7, "proxy", 1, 2, 1));
            inventory.update(entry.id(), m -> m.setNotes("CW-note"));

            Inventory loaded = new Inventory();
            loaded.setStore(table);
            loaded.load();
            ModuleEntry read = loaded.get(entry.id());
            assertEquals("CW-note", read.notes());
            assertEquals(3, read.functionCount());
            assertEquals("1.2.3", read.versions().get(0).version());
            assertEquals(List.of("CW-warning"), read.warnings());
            assertEquals(1, read.locations().size());
            assertEquals(7, read.locations().get(0).historyId());
            assertEquals("", read.findings().get(0).detail());

            try (Statement st = conn.createStatement();
                    ResultSet rs = st.executeQuery("SELECT * FROM CRIMSONWASM_FINDING")) {
                assertTrue(rs.next());
                for (int i = 1; i <= rs.getMetaData().getColumnCount(); i++) {
                    assertTrue(!String.valueOf(rs.getString(i)).contains(SECRET));
                }
            }
            // A module without findings and locations must save too.
            ModuleEntry empty = new ModuleEntry("e".repeat(64));
            table.save(empty);
            assertEquals(2, table.load().size());
            loaded.clear();
            assertEquals(0, table.load().size());
        }
    }

    @Test
    void savesEachSightingAndLimitsTheLocations() throws Exception {
        Class.forName("org.hsqldb.jdbc.JDBCDriver");
        try (Connection conn =
                DriverManager.getConnection("jdbc:hsqldb:mem:crimson-limit", "sa", "")) {
            TableCrimsonWasm table = new TableCrimsonWasm();
            table.reconnect(conn);
            Inventory inventory = new Inventory();
            inventory.setStore(table);
            ModuleEntry entry = new ModuleEntry("d".repeat(64));
            Inventory.Added last = null;
            for (int i = 1; i <= 200; i++) {
                last =
                        inventory.addLocation(
                                entry,
                                new Location(
                                        "https://crimsonwall.com/a.wasm", "GET", 200, "", "", i,
                                        "proxy", i, i, 1));
            }
            assertEquals(Inventory.Added.CAPPED, last);
            assertEquals(50, inventory.get(entry.id()).locations().size());
            ModuleEntry read = table.load().get(0);
            assertEquals(50, read.locations().size());
            assertEquals(200, read.hitCount());
            assertEquals(200, read.lastSeen());
            assertTrue(conn.getAutoCommit());
        }
    }

    @Test
    void replacesTheStoredRowAtTheModuleLimit() throws Exception {
        Class.forName("org.hsqldb.jdbc.JDBCDriver");
        try (Connection conn =
                DriverManager.getConnection("jdbc:hsqldb:mem:crimson-replace", "sa", "")) {
            TableCrimsonWasm table = new TableCrimsonWasm();
            table.reconnect(conn);
            Inventory inventory = new Inventory();
            inventory.setStore(table);
            ModuleEntry entry = new ModuleEntry("b".repeat(64));
            for (int i = 1; i <= 2_001; i++) {
                inventory.addLocation(
                        entry,
                        new Location(
                                "https://crimsonwall.com/a.wasm?v=" + i, "GET", 200, "", "", i,
                                "proxy", i, i, 1));
            }
            List<Location> read = table.load().get(0).locations();
            assertEquals(2_000, read.size());
            assertTrue(read.stream().anyMatch(l -> l.url().endsWith("v=2001")));
            assertTrue(read.stream().noneMatch(l -> l.url().endsWith("v=1")));
        }
    }
}
