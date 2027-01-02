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
package com.crimsonwall.crimsonwasm;

import org.zaproxy.zap.utils.DisplayUtils;
import javax.swing.ImageIcon;
import com.crimsonwall.crimsonwasm.api.CrimsonWasmApi;
import com.crimsonwall.crimsonwasm.capture.HistoryScanner;
import com.crimsonwall.crimsonwasm.capture.Intake;
import com.crimsonwall.crimsonwasm.capture.WasmProxyListener;
import com.crimsonwall.crimsonwasm.capture.WasmSenderListener;
import com.crimsonwall.crimsonwasm.db.TableCrimsonWasm;
import com.crimsonwall.crimsonwasm.integration.CrimsonWasmEventPublisher;
import com.crimsonwall.crimsonwasm.integration.HistoryMessages;
import com.crimsonwall.crimsonwasm.integration.WasmHttpSearcher;
import com.crimsonwall.crimsonwasm.integration.ZapEffects;
import com.crimsonwall.crimsonwasm.ui.OptionsWasmPanel;
import com.crimsonwall.crimsonwasm.ui.PopupMenuOpenInWasm;
import com.crimsonwall.crimsonwasm.ui.WasmPanel;
import java.net.URI;
import java.net.URL;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import javax.swing.SwingUtilities;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.db.Database;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.search.ExtensionSearch;

/**
 * The CrimsonWasm extension. It connects the core to ZAP. It also holds the Java API for other
 * add-ons. The Java API returns JDK types only.
 */
public class ExtensionCrimsonWasm extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonWasm";

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonWasm.class);

    private final CrimsonWasmEventPublisher events = new CrimsonWasmEventPublisher();
    private volatile WasmCore core;
    private TableCrimsonWasm table;
    private Database database;
    private HistoryScanner historyScanner;
    private WasmHttpSearcher searcher;
    private WasmPanel panel;

    public ExtensionCrimsonWasm() {
        super(NAME);
        setI18nPrefix("crimsonwasm");
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);

        Path home = Path.of(Constant.getZapHome(), "crimsonwasm");
        core = new WasmCore(home, new ZapEffects(() -> core, events), HistoryMessages::body);
        if (table != null) {
            core.inventory().setStore(table);
        }
        historyScanner = new HistoryScanner(core);
        events.register();

        extensionHook.addProxyListener(new WasmProxyListener(core));
        extensionHook.addHttpSenderListener(
                new WasmSenderListener(
                        core,
                        () ->
                                Model.getSingleton()
                                        .getOptionsParam()
                                        .getDatabaseParam()
                                        .getResponseBodySize()));
        extensionHook.addApiImplementor(
                new CrimsonWasmApi(
                        core,
                        historyScanner::start,
                        historyScanner::isRunning,
                        events::cleared));
        extensionHook.addSessionListener(new SessionListener());

        ExtensionSearch search =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionSearch.class);
        if (search != null) {
            searcher = new WasmHttpSearcher(core);
            search.addCustomHttpSearcher(searcher);
        }

        if (hasView()) {
            panel = new WasmPanel(this);
            extensionHook.getHookView().addWorkPanel(panel);
            extensionHook.getHookView().addOptionPanel(new OptionsWasmPanel(this));
            extensionHook.getHookMenu().addPopupMenuItem(new PopupMenuOpenInWasm(this));
        }
    }

    /**
     * Connects the tables. ZAP calls this method before {@link #hook(ExtensionHook)}, and again for
     * each new database. A database close removes all listeners, so this method adds ours again.
     */
    @Override
    public void databaseOpen(Database db) {
        if (table == null) {
            table = new TableCrimsonWasm();
        }
        // Remove first. The database keeps the listener when ZAP only saves the session file.
        db.removeDatabaseListener(table);
        db.addDatabaseListener(table);
        database = db;
        try {
            table.databaseOpen(db.getDatabaseServer());
            // A snapshot closes the database and opens it again, with no call to this method.
            table.follow(db::getDatabaseServer);
        } catch (Exception e) {
            LOGGER.warn("Cannot connect the Crimson Wasm tables. The inventory is not saved.", e);
            table.close();
        }
        if (core != null) {
            core.inventory().setStore(table);
        }
    }

    @Override
    public void postInit() {
        core.load();
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        super.unload();
        if (searcher != null) {
            ExtensionSearch search =
                    Control.getSingleton().getExtensionLoader().getExtension(ExtensionSearch.class);
            if (search != null) {
                search.removeCustomHttpSearcher(searcher);
            }
        }
        if (historyScanner != null) {
            historyScanner.stop();
        }
        if (panel != null) {
            panel.cleanup();
        }
        if (core != null) {
            core.shutdown();
        }
        events.unregister();
        if (table != null) {
            if (database != null) {
                database.removeDatabaseListener(table);
            }
            table.close();
        }
        database = null;
        table = null;
        panel = null;
        searcher = null;
        historyScanner = null;
        core = null;
    }

    @Override
    public String getAuthor() {
        return "Renico Koen / crimsonwall.com";
    }

    @Override
    public String getUIName() {
        return "Crimson Wasm";
    }

    @Override
    public String getDescription() {
        return Msg.get("desc");
    }

    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/CrimsonWASM").toURL();
        } catch (java.net.MalformedURLException e) {
            return null;
        }
    }

    public WasmCore core() {
        return core;
    }

    public HistoryScanner historyScanner() {
        return historyScanner;
    }

    /** Applies saved options to the open panel. */
    public void optionsSaved() {
        if (panel != null) {
            panel.settingsChanged();
        }
    }

    /** Deletes the inventory of the session and publishes the event. */
    public void clearInventory() {
        core.clear();
        events.cleared();
    }

    /** Called by the passive scan rule. */
    public void passiveIntake(HttpMessage msg, int historyId) {
        WasmCore c = core;
        if (c != null) {
            c.offer(Intake.probe(msg, historyId, "passive scan", c::knowsUrl));
        }
    }

    /**
     * Shows the module of a message. It captures the message when the inventory does not have it.
     */
    public void openMessage(HttpMessage msg) {
        WasmCore c = core;
        WasmPanel p = panel;
        if (c == null || p == null) {
            return;
        }
        HistoryReference ref = msg.getHistoryRef();
        String url = msg.getRequestHeader().getURI().toString();
        Thread t =
                new Thread(
                        () -> {
                            try {
                                c.offerAndWait(
                                        Intake.probe(
                                                msg,
                                                ref == null ? 0 : ref.getHistoryId(),
                                                "menu",
                                                c::knowsUrl));
                                c.worker().awaitIdle(60_000);
                            } catch (InterruptedException e) {
                                return;
                            }
                            String id = c.inventory().moduleIdForUrl(url);
                            SwingUtilities.invokeLater(() -> p.open(id, url));
                        },
                        "ZAP-CrimsonWasm-open");
        t.setDaemon(true);
        t.start();
    }

    // Java API for other add-ons and scripts. All values are copies.

    public List<Map<String, Object>> listModules() {
        return core.listModules();
    }

    public Map<String, Object> getModule(String sha256) {
        return core.getModule(sha256);
    }

    public byte[] getModuleBytes(String sha256) {
        return core.bytes(sha256);
    }

    public String getDecodedText(String sha256) {
        return core.decodedText(sha256, false);
    }

    public List<Map<String, Object>> getStrings(String sha256, int start, int count) {
        return core.getStrings(sha256, start, count, false);
    }

    public List<Map<String, Object>> getFindings(String sha256) {
        return core.getFindings(sha256, false);
    }

    public String submit(byte[] data, String sourceUrl) {
        return core.submit(data, sourceUrl);
    }

    private final class SessionListener implements SessionChangedListener {
        @Override
        public void sessionAboutToChange(Session session) {
            historyScanner.stop();
            core.sessionClosing();
        }

        @Override
        public void sessionChanged(Session session) {
            core.load();
        }

        @Override
        public void sessionScopeChanged(Session session) {
            // No action.
        }

        @Override
        public void sessionModeChanged(Control.Mode mode) {
            // Refetch reads the mode when the user starts it.
        }
    }

    /** Returns the icon of the add-on, for the work tab and the menu item. */
    public static ImageIcon getIcon() {
        return new ImageIcon(
                DisplayUtils.getScaledIcon(
                                ExtensionCrimsonWasm.class.getResource(
                                        "resources/crimsonwasm-icon.png"))
                        .getImage());
    }
}
