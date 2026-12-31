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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * One background thread with a queue that has a memory limit. When the queue is full, the worker
 * keeps the location of a likely module without the body, so the module shows as not analysed.
 */
public final class CaptureWorker {

    private static final Logger LOGGER = LogManager.getLogger(CaptureWorker.class);
    private static final int MAX_JOBS = 2_000;
    private static final int MAX_STUBS = 5_000;

    private final Deque<CaptureJob> queue = new ArrayDeque<>();
    private final Consumer<CaptureJob> processor;
    private final LongSupplier memoryLimit;
    private Thread thread;
    private long queuedBytes;
    private boolean busy;
    private boolean stopped;

    public CaptureWorker(Consumer<CaptureJob> processor, LongSupplier memoryLimit) {
        this.processor = processor;
        this.memoryLimit = memoryLimit;
    }

    private void startThread() {
        if (thread == null) {
            thread = new Thread(this::run, "ZAP-CrimsonWasm-worker");
            thread.setDaemon(true);
            thread.start();
        }
    }

    private boolean fits(CaptureJob job) {
        // One job always fits into an empty queue.
        return queue.size() < MAX_JOBS
                && (queuedBytes == 0 || queuedBytes + job.bytes() <= memoryLimit.getAsLong());
    }

    /**
     * Adds a job without a wait.
     *
     * @return false when the queue did not accept the body
     */
    public synchronized boolean offer(CaptureJob job) {
        if (stopped) {
            return false;
        }
        boolean accepted = job.body() == null || fits(job);
        // A full queue must not turn other binary data into module entries.
        if (!accepted && !Intake.likelyModule(job)) {
            return false;
        }
        CaptureJob item = accepted ? job : job.withoutBody();
        if (item.body() != null || queue.size() < MAX_STUBS) {
            add(item);
        }
        return accepted;
    }

    /** Adds a job and waits for free space. Use this from background threads only. */
    public synchronized void put(CaptureJob job) throws InterruptedException {
        while (!stopped && job.body() != null && !fits(job)) {
            wait(500);
        }
        if (!stopped) {
            add(job);
        }
    }

    private void add(CaptureJob job) {
        queue.add(job);
        queuedBytes += job.bytes();
        startThread();
        notifyAll();
    }

    private void run() {
        while (true) {
            CaptureJob job;
            synchronized (this) {
                while (!stopped && queue.isEmpty()) {
                    try {
                        wait();
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                if (stopped) {
                    return;
                }
                job = queue.poll();
                queuedBytes -= job.bytes();
                busy = true;
                notifyAll();
            }
            try {
                processor.accept(job);
            } catch (Throwable t) {
                // One bad module must not stop the worker.
                LOGGER.warn("Crimson Wasm cannot process {}", job.url(), t);
            } finally {
                synchronized (this) {
                    busy = false;
                    notifyAll();
                }
            }
        }
    }

    /** Returns the number of jobs that wait or run. */
    public synchronized int pending() {
        return queue.size() + (busy ? 1 : 0);
    }

    /** Waits until the queue is empty. Returns false after the time limit. */
    public synchronized boolean awaitIdle(long millis) throws InterruptedException {
        long end = System.currentTimeMillis() + millis;
        while (pending() > 0) {
            long left = end - System.currentTimeMillis();
            if (left <= 0) {
                return false;
            }
            wait(left);
        }
        return true;
    }

    public synchronized void clear() {
        queue.clear();
        queuedBytes = 0;
        notifyAll();
    }

    /** Stops the thread. */
    public void stop() {
        Thread t;
        synchronized (this) {
            stopped = true;
            queue.clear();
            queuedBytes = 0;
            t = thread;
            notifyAll();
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
}
