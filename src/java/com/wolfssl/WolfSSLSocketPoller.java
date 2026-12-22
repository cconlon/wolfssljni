/* WolfSSLSocketPoller.java
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

package com.wolfssl;

import java.io.FileDescriptor;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.channels.CancelledKeyException;
import java.nio.channels.IllegalSelectorException;
import java.nio.channels.SelectableChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.spi.SelectorProvider;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Consumer;

/**
 * Wait for socket I/O on a shared Selector. The calling thread still
 * does all socket I/O and TLS processing.
 */
final class WolfSSLSocketPoller {

    /* Start each selector on first use. */
    private static final Group[] groups =
        new Group[WolfSSLSession.IO_PARALLELISM];

    /* A 100 ms interval keeps the average delay in detecting Socket.close()
     * near 50 ms while limiting the CPU cost of scanning retained sockets. */
    private static final long OWNER_CHECK_MS = 100;
    private static final long IDLE_NANOS = TimeUnit.SECONDS.toNanos(1);
    private static int next;

    /* Look up newer JDK methods before taking any handshake locks. */
    private static final class Adapter {

        final Method select;
        final Method wrap;
        final Constructor<?> closer;
        final Constructor<Thread> thread;

        @SuppressWarnings("deprecation")
        Adapter() throws ReflectiveOperationException {

            this.select = Selector.class.getMethod("select", Consumer.class,
                long.class);

            Class<?> type = Class.forName(
                "jdk.nio.Channels$SelectableChannelCloser");
            this.wrap = Class.forName("jdk.nio.Channels").getMethod(
                "readWriteSelectableChannel", FileDescriptor.class, type);
            this.closer = Proxy.getProxyClass(type.getClassLoader(), type)
                .getConstructor(InvocationHandler.class);
            this.thread = Thread.class.getConstructor(ThreadGroup.class,
                Runnable.class, String.class, long.class, boolean.class);
        }
    }

    private static final Adapter adapter;

    static {
        Adapter jdk = null;

        try {
            /* jdk.nio.Channels rejects custom selector providers. */
            Class<?> prov = SelectorProvider.provider().getClass();
            if (prov.getClassLoader() == null) {
                jdk = new Adapter();
            } else {
                logUnavailable("custom selector provider " + prov.getName());
            }
        } catch (ClassNotFoundException e) {
            logUnavailable("jdk.net is missing or not resolved");
        } catch (ReflectiveOperationException | SecurityException e) {
            logUnavailable(e.toString());
        }

        adapter = jdk;
    }

    /* Report selector failures once when both debug options are enabled. */
    private static WolfSSLDebug.Component debugComponent() {
        if (WolfSSLDebug.DEBUG) {
            return WolfSSLDebug.Component.JSSE;
        }

        return WolfSSLDebug.Component.JNI;
    }

    private static void logUnavailable(String reason) {
        WolfSSLDebug.log(WolfSSLSocketPoller.class, debugComponent(),
            WolfSSLDebug.INFO, () -> "Java polling unavailable: " + reason);
    }

    /* Check JDK support. Registration can still fail for a given socket. */
    static boolean isAvailable() {
        return adapter != null;
    }

    /* Keep one Waiter per concurrent operation. Both read() and write()
     * can wait for the same event during a TLS key update. */
    private static final class Waiter {
        Thread thread;
        volatile int op;
        Waiter next;
    }

    private final Waiter waiters = new Waiter();
    private final SelectionKey key;
    private final Socket owner;
    private final Runnable onClose;
    private final Group group;
    private final CompletableFuture<Void> released = new CompletableFuture<>();
    private volatile boolean closed;

    /* Release the set of retained sockets when the selector exits. */
    private static final class Group {

        final Set<WolfSSLSocketPoller> retained = ConcurrentHashMap.newKeySet();
        final Selector selector;
        private Thread watcher;

        Group() throws IOException {
            this.selector = Selector.open();
        }

        /* Caller holds WolfSSLSocketPoller.class, also held when the watcher
         * exits. Start it before register() so a failure affects one socket. */
        private void retain(WolfSSLSocketPoller socket) {
            retained.add(socket);
            if (watcher == null) {
                startWatcher();
            }
        }

        /* Share one watcher across all retained sockets in this group. */
        private void startWatcher() {

            Thread thread = newWorker(this::watchOwners,
                "wolfJSSE socket watcher");
            thread.start();
            this.watcher = thread;
        }

        /* Closing the original Socket may not wake the selector waiting
         * on its duplicate file descriptor. */
        void watchOwners() {

            try {
                while (!retained.isEmpty()) {
                    try {
                        Thread.sleep(OWNER_CHECK_MS);
                    } catch (InterruptedException e) {
                        /* Keep watching while there are retained sockets. */
                    }

                    for (WolfSSLSocketPoller socket : retained) {
                        if (socket.owner.isClosed()) {
                            socket.ownerClosed();
                        }
                    }
                }
            } finally {
                synchronized (WolfSSLSocketPoller.class) {
                    this.watcher = null;

                    /* Restart if a scan failed or retain() added a socket. */
                    if (!retained.isEmpty()) {
                        startWatcher();
                    }
                }
            }
        }
    }

    /* Use platform threads so a reader pinning the only carrier cannot
     * block the selector or socket cleanup. */
    private static Thread newWorker(Runnable task, String name) {

        try {
            /* Never inherit thread locals from the first connection. */
            Thread thread = adapter.thread.newInstance(null, task, name,
                0L, false);
            thread.setDaemon(true);
            thread.setContextClassLoader(null);

            return thread;

        } catch (ReflectiveOperationException | SecurityException e) {
            /* Restricted runtimes can still use socket streams. */
            throw new UnsupportedOperationException(e);
        }
    }

    /* Start the selector thread before making the group available
     * to other sockets. Close the selector if startup fails. */
    private static Group startSelector(int slot) throws IOException {

        Group group = new Group();

        try {
            newWorker(() -> run(group, slot), "wolfJSSE socket selector")
                .start();
            return group;
        } catch (RuntimeException | Error e) {
            group.selector.close();
            throw e;
        }
    }

    /* Register the descriptor with a shared selector. When polling a
     * duplicate, watch the original Socket and run onClose if it closes. */
    WolfSSLSocketPoller(FileDescriptor fd, Socket socket, Runnable onClose)
        throws IOException {

        this.owner = (onClose == null) ? null : socket;
        this.onClose = onClose;

        try {
            /* Release the descriptor only after deregistration. */
            Object handler = adapter.closer.newInstance(
                (InvocationHandler)(proxy, method, args) -> {
                    switch (method.getName()) {
                        case "implReleaseChannel":
                            channelReleased();
                            break;
                        case "equals":
                            return proxy == args[0];
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "toString":
                            return "wolfJSSE channel closer";
                    }
                    return null;
                });

            SelectableChannel channel =
                (SelectableChannel)adapter.wrap.invoke(null, fd, handler);
            channel.configureBlocking(false);

            synchronized (WolfSSLSocketPoller.class) {
                /* Reuse the last selector for sequential connections. */
                if (groups[next] != null &&
                    !groups[next].selector.keys().isEmpty()) {
                    next = (next + 1) % groups.length;
                }

                int slot = next;
                if (groups[slot] == null) {
                    groups[slot] = startSelector(slot);
                }
                this.group = groups[slot];

                /* The watcher must wait for register() to finish before
                 * it can cancel this socket. */
                synchronized (this) {
                    try {
                        if (this.owner != null) {
                            this.group.retain(this);
                        }
                        this.key = channel.register(this.group.selector, 0,
                            this);

                    } catch (IOException | RuntimeException | Error e) {
                        this.closed = true;
                        if (this.owner != null) {
                            this.group.retained.remove(this);
                        }
                        throw e;
                    }
                }
            }

        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof UnsupportedOperationException ||
                cause instanceof SecurityException) {
                /* Socket streams may be allowed without descriptor access. */
                throw new UnsupportedOperationException(cause);
            }
            throw new IOException("Cannot register socket", cause);

        } catch (ReflectiveOperationException | IllegalSelectorException e) {
            throw new UnsupportedOperationException(e);
        }
    }

    /* The JDK calls this after deregistration. Signal close() that it
     * can now release the file descriptor. */
    private void channelReleased() {

        this.released.complete(null);

        /* select() may have already returned from the wakeup in cancel().
         * Wake it again to start the idle timer after the last key is gone. */
        Selector selector = this.group.selector;
        if (selector.isOpen() && selector.keys().isEmpty()) {
            selector.wakeup();
        }
    }

    /* Dispatch each ready key to the socket that registered it. */
    private static void onReady(SelectionKey key) {
        try {
            ((WolfSSLSocketPoller)key.attachment()).ready(key.readyOps());
        } catch (CancelledKeyException e) {
            /* A concurrent close() already woke the waiters. */
        }
    }

    /* Wait for socket events until the group has been idle long enough
     * to close its selector. Cancel outstanding waits if select() fails. */
    private static void run(Group group, int slot) {

        Selector selector = group.selector;

        try {
            /* Avoid allocating an entry in the selected key set for each
             * socket ready for I/O. */
            Consumer<SelectionKey> handler = WolfSSLSocketPoller::onReady;
            Object[] args = { handler, 0L };
            long idleUntil = 0;

            while (true) {
                /* Keep the same idle timeout across wakeups. */
                if (!selector.keys().isEmpty()) {
                    idleUntil = 0;
                    args[1] = 0L;
                } else {
                    long now = System.nanoTime();
                    if (idleUntil == 0) {
                        idleUntil = now + IDLE_NANOS;
                    }
                    args[1] = Math.max(1L, TimeUnit.NANOSECONDS.toMillis(
                        idleUntil - now));
                }

                adapter.select.invoke(selector, args);

                /* Clear any interrupt so the next select() can block. */
                Thread.interrupted();

                if (idleUntil != 0 && System.nanoTime() - idleUntil >= 0) {
                    synchronized (WolfSSLSocketPoller.class) {
                        if (selector.keys().isEmpty()) {
                            groups[slot] = null;
                            return;
                        }
                    }
                }
            }

        } catch (ReflectiveOperationException e) {
            /* invoke() wraps failures from select() and onReady(). */
            Throwable cause = (e.getCause() != null) ? e.getCause() : e;
            WolfSSLDebug.log(WolfSSLSocketPoller.class, debugComponent(),
                WolfSSLDebug.ERROR, () -> "Socket selector stopped: " + cause);

        } finally {
            /* Stop new registrations even if select() threw an Error. */
            synchronized (WolfSSLSocketPoller.class) {
                if (groups[slot] == group) {
                    groups[slot] = null;
                }
            }

            try {
                for (SelectionKey key : selector.keys()) {
                    try {
                        ((WolfSSLSocketPoller)key.attachment()).cancel();
                    } catch (RuntimeException e) {
                        /* Continue cancelling the remaining keys. */
                    }
                }
            } finally {
                try {
                    selector.close();
                } catch (IOException ignored) {
                    /* Selector is no longer in use. */
                }
            }
        }
    }

    /* Stop watching the ready events until a caller requests them again.
     * Wake every thread waiting for one of those events. */
    private synchronized void ready(int ops) {

        if (!closed) {
            key.interestOps(key.interestOps() & ~ops);
        }

        for (Waiter waiter = waiters; waiter != null; waiter = waiter.next) {
            if ((ops & waiter.op) != 0) {
                waiter.op = 0;
                LockSupport.unpark(waiter.thread);
            }
        }
    }

    /* Wait for read or write readiness as requested by wolfSSL.
     * The timeout is in milliseconds, or zero to wait indefinitely. */
    void await(int error, int timeout) throws IOException {

        int op = (error == WolfSSL.SSL_ERROR_WANT_READ) ?
            SelectionKey.OP_READ : SelectionKey.OP_WRITE;
        Waiter waiter = this.waiters;

        synchronized (this) {
            if (closed || (owner != null && owner.isClosed())) {
                throw new SocketException("Socket is closed");
            }

            while (waiter.thread != null) {
                if (waiter.next == null) {
                    waiter.next = new Waiter();
                }
                waiter = waiter.next;
            }

            key.interestOps(key.interestOps() | op);
            waiter.thread = Thread.currentThread();
            waiter.op = op;
            key.selector().wakeup();
        }

        boolean interrupted = false;
        try {
            long deadline = System.nanoTime() +
                TimeUnit.MILLISECONDS.toNanos(timeout);

            while (waiter.op != 0) {
                /* Platform socket I/O keeps waiting across interrupts.
                 * Clear the flag while parked to avoid spinning. */
                if (Thread.interrupted()) {
                    interrupted = true;
                    if (WolfSSLSession.isVirtualThread()) {
                        throw new SocketException("Socket I/O interrupted");
                    }
                }

                if (timeout == 0) {
                    LockSupport.park(this);
                } else {
                    long remaining = deadline - System.nanoTime();
                    if (remaining <= 0) {
                        throw new SocketTimeoutException(
                            "Socket I/O timed out");
                    }
                    LockSupport.parkNanos(this, remaining);
                }
            }

            if (closed || (owner != null && owner.isClosed())) {
                throw new SocketException("Socket is closed");
            }

        } finally {
            synchronized (this) {
                boolean pending = (waiter.op != 0);
                waiter.op = 0;
                waiter.thread = null;

                /* On timeout or interrupt, keep only the events that
                 * other threads are still waiting for. */
                if (pending && !closed) {
                    int ops = 0;
                    for (Waiter other = waiters; other != null;
                         other = other.next) {
                        ops |= other.op;
                    }
                    key.interestOps(ops);
                }
            }

            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /* If all workers are busy, the watcher runs the close callback. */
    private static final ThreadPoolExecutor closers = new ThreadPoolExecutor(
        0, WolfSSLSession.IO_PARALLELISM, IDLE_NANOS, TimeUnit.NANOSECONDS,
        new SynchronousQueue<>(), task -> {
            try {
                return newWorker(task, "wolfJSSE socket closer");
            } catch (UnsupportedOperationException e) {
                return null;
            }
        }, new ThreadPoolExecutor.CallerRunsPolicy());

    /* Cancel waits on the duplicate before notifying the owner. Run the
     * callback outside the lock since it may call close(). */
    private void ownerClosed() {

        synchronized (this) {
            if (closed) {
                return;
            }
            cancel();
        }

        closers.execute(this.onClose);
    }

    /* Wake all waiters and request deregistration without waiting for
     * the selector thread, which may itself be calling cancel(). */
    synchronized void cancel() {

        if (!this.closed) {
            this.closed = true;
            if (this.owner != null) {
                this.group.retained.remove(this);
            }

            ready(SelectionKey.OP_READ | SelectionKey.OP_WRITE);
            try {
                key.channel().close();
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            key.selector().wakeup();
        }
    }

    /* Wait for deregistration before the caller can close or reuse the fd. */
    void close() {
        cancel();
        this.released.join();
    }
}
