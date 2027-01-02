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

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.store.InventoryStore;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import com.crimsonwall.crimsonwasm.store.ModuleState;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.function.Supplier;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.db.DatabaseException;
import org.parosproxy.paros.db.DatabaseServer;
import org.parosproxy.paros.db.DatabaseUnsupportedException;
import org.parosproxy.paros.db.DbUtils;
import org.parosproxy.paros.db.paros.ParosAbstractTable;

/**
 * The session database tables of CrimsonWasm. A finding row holds the rule, the range and masked
 * evidence. It never holds the secret value.
 */
public class TableCrimsonWasm extends ParosAbstractTable implements InventoryStore {

    private static final Logger LOGGER = LogManager.getLogger(TableCrimsonWasm.class);

    // Use upper case. DbUtils.hasTable compares the case, and HSQLDB saves names in upper case.
    static final String MODULE = "CRIMSONWASM_MODULE";
    static final String LOCATION = "CRIMSONWASM_LOCATION";
    static final String FINDING = "CRIMSONWASM_FINDING";

    private Connection conn;

    /** Gives the database server that ZAP uses now. It is null until {@link #follow}. */
    private Supplier<DatabaseServer> current;

    /** The database server that the table was connected to, or tried to connect to. */
    private DatabaseServer connected;

    /**
     * Makes the table connect again when ZAP has a new database server. ZAP removes all database
     * listeners when it closes a database. After a snapshot it tells no extension.
     */
    public synchronized void follow(Supplier<DatabaseServer> server) {
        current = server;
    }

    @Override
    public synchronized void databaseOpen(DatabaseServer server)
            throws DatabaseException, DatabaseUnsupportedException {
        // One try for each server. A failure must not repeat at each call.
        connected = server;
        super.databaseOpen(server);
    }

    /** Connects to the present database when it is not the one of the connection. */
    private void reconnectWhenReplaced() {
        DatabaseServer now = current == null ? null : current.get();
        if (now == null || now == connected) {
            return;
        }
        try {
            databaseOpen(now);
        } catch (DatabaseException | DatabaseUnsupportedException e) {
            LOGGER.warn("Cannot connect the Crimson Wasm tables to the new database", e);
        }
    }

    @Override
    protected synchronized void reconnect(Connection connection) throws DatabaseException {
        try {
            createTables(connection);
            conn = connection;
        } catch (SQLException e) {
            conn = null;
            throw new DatabaseException(e);
        }
    }

    private static void createTables(Connection c) throws SQLException {
        // HSQLDB needs DEFAULT before NOT NULL.
        if (!DbUtils.hasTable(c, MODULE)) {
            DbUtils.execute(
                    c,
                    "CREATE CACHED TABLE "
                            + MODULE
                            + " (ID VARCHAR(80) PRIMARY KEY, MODSIZE BIGINT DEFAULT 0 NOT NULL,"
                            + " KIND VARCHAR(32) NOT NULL, STATE VARCHAR(32) NOT NULL,"
                            + " NAME VARCHAR(512), TOOLCHAIN VARCHAR(512),"
                            + " TOOLCHAINREASON VARCHAR(2048), PARTIAL BOOLEAN DEFAULT FALSE NOT NULL,"
                            + " FIRSTSEEN BIGINT, LASTSEEN BIGINT, NOTES VARCHAR(4096),"
                            + " DERIVEDID INTEGER DEFAULT 0 NOT NULL, SUMMARY LONGVARCHAR)");
        }
        if (!DbUtils.hasTable(c, LOCATION)) {
            DbUtils.execute(
                    c,
                    "CREATE CACHED TABLE "
                            + LOCATION
                            + " (ROWID INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,"
                            + " MODULEID VARCHAR(80) NOT NULL, URL VARCHAR(8192),"
                            + " METHOD VARCHAR(32), STATUS INTEGER, CONTENTTYPE VARCHAR(512),"
                            + " REFERER VARCHAR(8192), HISTORYID INTEGER, SOURCE VARCHAR(64),"
                            + " FIRSTTIME BIGINT, LASTTIME BIGINT, HITS INTEGER)");
        }
        if (!DbUtils.hasTable(c, FINDING)) {
            DbUtils.execute(
                    c,
                    "CREATE CACHED TABLE "
                            + FINDING
                            + " (ROWID INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,"
                            + " MODULEID VARCHAR(80) NOT NULL, RULEID VARCHAR(256),"
                            + " CATEGORY VARCHAR(32), SEVERITY VARCHAR(16), TITLE VARCHAR(512),"
                            + " EVIDENCE VARCHAR(1024), FOFFSET BIGINT, FLENGTH INTEGER,"
                            + " DETAIL VARCHAR(4096))");
        }
    }

    /** Returns true after the table connects and before {@link #close()}. */
    public synchronized boolean isConnected() {
        reconnectWhenReplaced();
        return conn != null;
    }

    public synchronized void close() {
        conn = null;
        current = null;
    }

    private static String cut(String value, int max) {
        if (value == null) {
            return "";
        }
        return value.length() > max ? value.substring(0, max) : value;
    }

    /** Some statements that succeed or fail as one. */
    private interface Work {
        void run() throws SQLException;
    }

    /** Runs the work in one transaction. A failure keeps the old rows. */
    private void transaction(Work work) throws SQLException {
        conn.setAutoCommit(false);
        boolean done = false;
        try {
            work.run();
            conn.commit();
            done = true;
        } finally {
            if (!done) {
                conn.rollback();
            }
            conn.setAutoCommit(true);
        }
    }

    @Override
    public synchronized void save(ModuleEntry e) {
        reconnectWhenReplaced();
        if (conn == null) {
            return;
        }
        try {
            transaction(() -> writeAll(e));
        } catch (SQLException | RuntimeException ex) {
            LOGGER.warn("Cannot save module {}", e.id(), ex);
        }
    }

    @Override
    public synchronized void saveSighting(ModuleEntry e, Location l, boolean added) {
        reconnectWhenReplaced();
        if (conn == null) {
            return;
        }
        try {
            transaction(() -> writeSighting(e, l, added));
        } catch (SQLException | RuntimeException ex) {
            LOGGER.warn("Cannot save a location of module {}", e.id(), ex);
        }
    }

    @Override
    public synchronized void replaceLocation(ModuleEntry e, Location removed, Location added) {
        reconnectWhenReplaced();
        if (conn == null) {
            return;
        }
        try {
            transaction(
                    () -> {
                        // Delete one row. The columns are the same ones that identify a sighting.
                        try (PreparedStatement ps =
                                conn.prepareStatement(
                                        "DELETE FROM "
                                                + LOCATION
                                                + " WHERE MODULEID = ? AND URL = ?"
                                                + " AND HISTORYID = ? AND SOURCE = ?"
                                                + " AND STATUS = ?")) {
                            ps.setString(1, e.id());
                            ps.setString(2, cut(removed.url(), 8192));
                            ps.setInt(3, removed.historyId());
                            ps.setString(4, cut(removed.source(), 64));
                            ps.setInt(5, removed.status());
                            ps.executeUpdate();
                        }
                        writeSighting(e, added, true);
                    });
        } catch (SQLException | RuntimeException ex) {
            LOGGER.warn("Cannot save a location of module {}", e.id(), ex);
        }
    }

    /** Changes the last seen time and one location row. */
    private void writeSighting(ModuleEntry e, Location l, boolean added) throws SQLException {
        try (PreparedStatement ps =
                conn.prepareStatement("UPDATE " + MODULE + " SET LASTSEEN = ? WHERE ID = ?")) {
            ps.setLong(1, e.lastSeen());
            ps.setString(2, e.id());
            if (ps.executeUpdate() == 0) {
                // The module is not saved yet, so write all of it.
                writeAll(e);
                return;
            }
        }
        if (!added) {
            try (PreparedStatement ps =
                    conn.prepareStatement(
                            "UPDATE "
                                    + LOCATION
                                    + " SET LASTTIME = ?, HITS = ? WHERE MODULEID = ? AND URL = ?"
                                    + " AND HISTORYID = ? AND SOURCE = ? AND STATUS = ?")) {
                ps.setLong(1, l.lastTime());
                ps.setInt(2, l.hits());
                ps.setString(3, e.id());
                ps.setString(4, cut(l.url(), 8192));
                ps.setInt(5, l.historyId());
                ps.setString(6, cut(l.source(), 64));
                ps.setInt(7, l.status());
                if (ps.executeUpdate() > 0) {
                    return;
                }
            }
        }
        writeLocations(e.id(), List.of(l));
    }

    /** Inserts location rows. */
    private void writeLocations(String id, List<Location> locations) throws SQLException {
        // HSQLDB rejects an empty batch.
        if (locations.isEmpty()) {
            return;
        }
        try (PreparedStatement ps =
                conn.prepareStatement(
                        "INSERT INTO "
                                + LOCATION
                                + " (MODULEID,URL,METHOD,STATUS,CONTENTTYPE,REFERER,HISTORYID,"
                                + "SOURCE,FIRSTTIME,LASTTIME,HITS) VALUES (?,?,?,?,?,?,?,?,?,?,?)")) {
            for (Location l : locations) {
                int i = 1;
                ps.setString(i++, id);
                ps.setString(i++, cut(l.url(), 8192));
                ps.setString(i++, cut(l.method(), 32));
                ps.setInt(i++, l.status());
                ps.setString(i++, cut(l.contentType(), 512));
                ps.setString(i++, cut(l.referer(), 8192));
                ps.setInt(i++, l.historyId());
                ps.setString(i++, cut(l.source(), 64));
                ps.setLong(i++, l.firstTime());
                ps.setLong(i++, l.lastTime());
                ps.setInt(i, l.hits());
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    /** Replaces all rows of one module. */
    private void writeAll(ModuleEntry e) throws SQLException {
        deleteRows(e.id());
        try (PreparedStatement ps =
                conn.prepareStatement(
                        "INSERT INTO " + MODULE + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")) {
            int i = 1;
            ps.setString(i++, e.id());
            ps.setLong(i++, e.size());
            ps.setString(i++, e.kind().name());
            ps.setString(i++, e.state().name());
            ps.setString(i++, cut(e.name(), 512));
            ps.setString(i++, cut(e.toolchain(), 512));
            ps.setString(i++, cut(e.toolchainReason(), 2048));
            ps.setBoolean(i++, e.partial());
            ps.setLong(i++, e.firstSeen());
            ps.setLong(i++, e.lastSeen());
            ps.setString(i++, cut(e.notes(), 4096));
            ps.setInt(i++, e.derivedHistoryId());
            ps.setString(i, summary(e));
            ps.executeUpdate();
        }
        writeLocations(e.id(), e.locations());
        try (PreparedStatement ps =
                conn.prepareStatement(
                        "INSERT INTO "
                                + FINDING
                                + " (MODULEID,RULEID,CATEGORY,SEVERITY,TITLE,EVIDENCE,FOFFSET,"
                                + "FLENGTH,DETAIL) VALUES (?,?,?,?,?,?,?,?,?)")) {
            for (Finding f : e.findings()) {
                int i = 1;
                ps.setString(i++, e.id());
                ps.setString(i++, cut(f.ruleId(), 256));
                ps.setString(i++, f.category().name());
                ps.setString(i++, f.severity().name());
                ps.setString(i++, cut(f.title(), 512));
                ps.setString(i++, cut(f.maskedEvidence(), 1024));
                ps.setLong(i++, f.offset());
                ps.setInt(i++, f.length());
                // The detail of a secret can quote the value, so it is not saved.
                ps.setString(
                        i,
                        f.category() == FindingCategory.SECRET ? "" : cut(f.detail(), 4096));
                ps.addBatch();
            }
            if (!e.findings().isEmpty()) {
                ps.executeBatch();
            }
        }
}

    private static String summary(ModuleEntry e) {
        JSONObject o = new JSONObject();
        o.put("assembly", e.assemblyName());
        o.put("assemblyVersion", e.assemblyVersion());
        o.put("functions", e.functionCount());
        JSONArray warnings = new JSONArray();
        e.warnings().stream().limit(100).forEach(w -> warnings.add(JSONObject.fromObject(Map.of("w", w))));
        o.put("warnings", warnings);
        JSONArray versions = new JSONArray();
        for (VersionInfo v : e.versions().stream().limit(500).toList()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("c", v.component());
            m.put("v", v.version());
            m.put("s", v.source());
            m.put("k", v.confidence());
            m.put("o", v.offset());
            versions.add(JSONObject.fromObject(m));
        }
        o.put("versions", versions);
        return o.toString();
    }

    private static void readSummary(String text, ModuleEntry e) {
        if (text == null || text.isEmpty()) {
            return;
        }
        JSONObject o = JSONObject.fromObject(text);
        e.setAssemblyName(o.optString("assembly"));
        e.setAssemblyVersion(o.optString("assemblyVersion"));
        e.setFunctionCount(o.optInt("functions"));
        List<String> warnings = new ArrayList<>();
        for (Object w : o.getJSONArray("warnings")) {
            warnings.add(((JSONObject) w).optString("w"));
        }
        e.setWarnings(warnings);
        List<VersionInfo> versions = new ArrayList<>();
        for (Object item : o.getJSONArray("versions")) {
            JSONObject v = (JSONObject) item;
            versions.add(
                    new VersionInfo(
                            v.optString("c"),
                            v.optString("v"),
                            v.optString("s"),
                            v.optString("k"),
                            v.optLong("o")));
        }
        e.setVersions(versions);
    }

    @Override
    public synchronized List<ModuleEntry> load() {
        reconnectWhenReplaced();
        Map<String, ModuleEntry> modules = new LinkedHashMap<>();
        if (conn == null) {
            return new ArrayList<>();
        }
        try (Statement st = conn.createStatement()) {
            try (ResultSet rs =
                    st.executeQuery("SELECT * FROM " + MODULE + " ORDER BY FIRSTSEEN, ID")) {
                while (rs.next()) {
                    try {
                        ModuleEntry e = new ModuleEntry(rs.getString("ID"));
                        e.setSize(rs.getLong("MODSIZE"));
                        e.setKind(ModuleKind.valueOf(rs.getString("KIND")));
                        e.setState(ModuleState.valueOf(rs.getString("STATE")));
                        e.setName(rs.getString("NAME"));
                        e.setToolchain(rs.getString("TOOLCHAIN"));
                        e.setToolchainReason(rs.getString("TOOLCHAINREASON"));
                        e.setPartial(rs.getBoolean("PARTIAL"));
                        e.setFirstSeen(rs.getLong("FIRSTSEEN"));
                        e.setLastSeen(rs.getLong("LASTSEEN"));
                        e.setNotes(rs.getString("NOTES"));
                        e.setDerivedHistoryId(rs.getInt("DERIVEDID"));
                        readSummary(rs.getString("SUMMARY"), e);
                        modules.put(e.id(), e);
                    } catch (RuntimeException ex) {
                        LOGGER.warn("Skipped a damaged module row", ex);
                    }
                }
            }
            try (ResultSet rs = st.executeQuery("SELECT * FROM " + LOCATION + " ORDER BY ROWID")) {
                while (rs.next()) {
                    ModuleEntry e = modules.get(rs.getString("MODULEID"));
                    if (e != null) {
                        e.locations()
                                .add(
                                        new Location(
                                                rs.getString("URL"),
                                                rs.getString("METHOD"),
                                                rs.getInt("STATUS"),
                                                rs.getString("CONTENTTYPE"),
                                                rs.getString("REFERER"),
                                                rs.getInt("HISTORYID"),
                                                rs.getString("SOURCE"),
                                                rs.getLong("FIRSTTIME"),
                                                rs.getLong("LASTTIME"),
                                                rs.getInt("HITS")));
                    }
                }
            }
            try (ResultSet rs = st.executeQuery("SELECT * FROM " + FINDING + " ORDER BY ROWID")) {
                while (rs.next()) {
                    ModuleEntry e = modules.get(rs.getString("MODULEID"));
                    if (e == null) {
                        continue;
                    }
                    try {
                        e.findings()
                                .add(
                                        new Finding(
                                                rs.getString("RULEID"),
                                                FindingCategory.valueOf(rs.getString("CATEGORY")),
                                                Severity.valueOf(rs.getString("SEVERITY")),
                                                rs.getString("TITLE"),
                                                rs.getString("EVIDENCE"),
                                                rs.getLong("FOFFSET"),
                                                rs.getInt("FLENGTH"),
                                                rs.getString("DETAIL")));
                    } catch (IllegalArgumentException ex) {
                        LOGGER.warn("Skipped a damaged finding row", ex);
                    }
                }
            }
        } catch (SQLException ex) {
            LOGGER.warn("Cannot read the Crimson Wasm tables", ex);
        }
        return new ArrayList<>(modules.values());
    }

    @Override
    public synchronized void delete(String id) {
        reconnectWhenReplaced();
        if (conn == null) {
            return;
        }
        try {
            transaction(() -> deleteRows(id));
        } catch (SQLException ex) {
            LOGGER.warn("Cannot delete module {}", id, ex);
        }
    }

    /** Deletes the rows of one module. */
    private void deleteRows(String id) throws SQLException {
        for (String sql :
                new String[] {
                    "DELETE FROM " + LOCATION + " WHERE MODULEID = ?",
                    "DELETE FROM " + FINDING + " WHERE MODULEID = ?",
                    "DELETE FROM " + MODULE + " WHERE ID = ?"
                }) {
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, id);
                ps.executeUpdate();
            }
        }
    }

    @Override
    public synchronized void deleteAll() {
        reconnectWhenReplaced();
        if (conn == null) {
            return;
        }
        try (Statement st = conn.createStatement()) {
            st.executeUpdate("DELETE FROM " + LOCATION);
            st.executeUpdate("DELETE FROM " + FINDING);
            st.executeUpdate("DELETE FROM " + MODULE);
        } catch (SQLException ex) {
            LOGGER.warn("Cannot clear the Crimson Wasm tables", ex);
        }
    }
}
