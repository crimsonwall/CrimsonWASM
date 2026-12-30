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
package com.crimsonwall.crimsonwasm.capture;

import com.crimsonwall.crimsonwasm.WasmCore;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.db.TableHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;

/** Reads the history of the session on a background thread. The user starts it. */
public final class HistoryScanner {

    private static final Logger LOGGER = LogManager.getLogger(HistoryScanner.class);

    private final WasmCore core;
    private Thread thread;
    private volatile int done;
    private volatile int total;

    public HistoryScanner(WasmCore core) {
        this.core = core;
    }

    /**
     * Starts a scan.
     *
     * @return false when a scan runs already
     */
    public synchronized boolean start() {
        if (isRunning()) {
            return false;
        }
        done = 0;
        total = 0;
        thread = new Thread(this::run, "ZAP-CrimsonWasm-history");
        thread.setDaemon(true);
        thread.start();
        return true;
    }

    public synchronized boolean isRunning() {
        return thread != null && thread.isAlive();
    }

    /** Returns the number of records that the scan read. */
    public int done() {
        return done;
    }

    public int total() {
        return total;
    }

    /** Stops a running scan and waits for it. */
    public void stop() {
        Thread t;
        synchronized (this) {
            t = thread;
        }
        if (t != null) {
            t.interrupt();
            try {
                t.join(5_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void run() {
        try {
            TableHistory table = Model.getSingleton().getDb().getTableHistory();
            List<Integer> ids =
                    table.getHistoryIds(Model.getSingleton().getSession().getSessionId());
            total = ids.size();
            for (int id : ids) {
                if (Thread.currentThread().isInterrupted()) {
                    return;
                }
                try {
                    var record = table.read(id);
                    if (record != null
                            && !HistoryReference.getTemporaryTypes()
                                    .contains(record.getHistoryType())) {
                        core.offerAndWait(
                                Intake.probe(
                                        record.getHttpMessage(),
                                        id,
                                        "history scan",
                                        core::knowsUrl));
                    }
                } catch (InterruptedException e) {
                    return;
                } catch (Exception e) {
                    LOGGER.debug("Cannot scan history record {}", id, e);
                }
                done++;
            }
        } catch (Exception e) {
            LOGGER.warn("The history scan failed", e);
        }
    }
}
