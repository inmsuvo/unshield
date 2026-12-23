package unshield.suvo.app.mitm;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.OsConstants;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure-Java user-space IPv4 TCP/UDP TUN router for Unshield Deep MITM Capture.
 * Captures apps that ignore Android's advisory VPN HTTP ProxyInfo (Flutter, Cronet/QUIC,
 * Proxy.NO_PROXY, native libcurl/Go/Rust/C++ sockets) and bridges TCP streams transparently
 * into MitmProxyEngine's internal loopback listener with pre-parsed TLS SNI and app UID.
 */
public final class MitmTunBridge {

    public static final int PROTO_RAW = 0;
    public static final int PROTO_HTTP = 1;
    public static final int PROTO_TLS = 2;

    private static final int MTU = 1500;
    private static final int TCP_MSS = 1360;
    private static final int TCP_RECV_WINDOW = 65535;
    private static final long UDP_IDLE_TIMEOUT_MS = 30_000L;
    private static final long TCP_IDLE_TIMEOUT_MS = 120_000L;
    private static final int MAX_INITIAL_TLS_BUFFER = 4096;

    private static final int FLAG_FIN = 0x01;
    private static final int FLAG_SYN = 0x02;
    private static final int FLAG_RST = 0x04;
    private static final int FLAG_PSH = 0x08;
    private static final int FLAG_ACK = 0x10;

    private final VpnService vpnService;
    private final MitmProxyEngine engine;
    private final ParcelFileDescriptor tunFd;
    private final FileInputStream tunIn;
    private final FileOutputStream tunOut;
    private final Object tunWriteLock = new Object();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ConcurrentHashMap<String, TcpSession> tcpSessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, UdpSession> udpSessions = new ConcurrentHashMap<>();
    private final Random seqRandom = new Random();

    private volatile ExecutorService ioPool;
    private volatile Thread tunReadThread;
    private volatile Thread udpSelectThread;
    private volatile Selector udpSelector;

    public MitmTunBridge(VpnService vpnService, MitmProxyEngine engine, ParcelFileDescriptor tunFd) {
        this.vpnService = vpnService;
        this.engine = engine;
        this.tunFd = tunFd;
        this.tunIn = new FileInputStream(tunFd.getFileDescriptor());
        this.tunOut = new FileOutputStream(tunFd.getFileDescriptor());
    }

    public void start() throws IOException {
        if (!running.compareAndSet(false, true)) return;
        this.ioPool = Executors.newCachedThreadPool();
        this.udpSelector = Selector.open();

        Thread uThread = new Thread(this::udpSelectLoop, "Unshield-TUN-UDP");
        uThread.setDaemon(true);
        this.udpSelectThread = uThread;
        uThread.start();

        Thread rThread = new Thread(this::tunReadLoop, "Unshield-TUN-Read");
        rThread.setDaemon(true);
        this.tunReadThread = rThread;
        rThread.start();
    }

    public void stop() {
        if (!running.compareAndSet(false, false)) return;
        for (TcpSession s : tcpSessions.values()) {
            s.closeQuietly(false);
        }
        tcpSessions.clear();

        for (UdpSession u : udpSessions.values()) {
            u.closeQuietly();
        }
        udpSessions.clear();

        Selector sel = this.udpSelector;
        this.udpSelector = null;
        if (sel != null) {
            try {
                sel.wakeup();
                sel.close();
            } catch (Throwable ignored) {}
        }

        ExecutorService pool = this.ioPool;
        this.ioPool = null;
        if (pool != null) {
            pool.shutdownNow();
        }

        try {
            tunIn.close();
        } catch (Throwable ignored) {}
        try {
            tunOut.close();
        } catch (Throwable ignored) {}
    }

    private void tunReadLoop() {
        byte[] packet = new byte[32768];
        long lastSweepMs = System.currentTimeMillis();
        while (running.get()) {
            try {
                int len = tunIn.read(packet);
                if (len < 0) break;
                if (len < 20) continue;

                int version = (packet[0] >>> 4) & 0x0F;
                if (version == 4) {
                    handleIpv4Packet(packet, len);
                } else if (version == 6) {
                    handleIpv6Fallback(packet, len);
                }

                long now = System.currentTimeMillis();
                if (now - lastSweepMs > 15_000L) {
                    lastSweepMs = now;
                    sweepIdleTcpSessions(now);
                }
            } catch (Throwable t) {
                if (!running.get()) break;
            }
        }
    }

    private void handleIpv4Packet(byte[] pkt, int readLen) {
        int ihl = (pkt[0] & 0x0F) * 4;
        if (ihl < 20 || readLen < ihl) return;
        int totalLen = readU16(pkt, 2);
        if (totalLen < ihl) return;
        int len = Math.min(readLen, totalLen);

        int proto = pkt[9] & 0xFF;
        int srcIp = readI32(pkt, 12);
        int dstIp = readI32(pkt, 16);

        if (proto == 6) {
            handleIpv4Tcp(pkt, ihl, len, srcIp, dstIp);
        } else if (proto == 17) {
            handleIpv4Udp(pkt, ihl, len, srcIp, dstIp);
        }
    }

    /**
     * For dual-stack apps attempting IPv6 directly over TUN, reply with immediate TCP RST
     * or ICMPv6 Port Unreachable so Happy Eyeballs falls back to inspectable IPv4 in <5ms.
     */
    private void handleIpv6Fallback(byte[] pkt, int len) {
        if (len < 40) return;
        int nextHdr = pkt[6] & 0xFF;
        if (nextHdr == 6 && len >= 60) {
            int flags = pkt[40 + 13] & 0xFF;
            if ((flags & FLAG_RST) != 0) return;
            byte[] rst = buildIpv6TcpRst(pkt, len);
            if (rst != null) writeTunPacket(rst, rst.length);
        } else if (nextHdr == 17 && len >= 48) {
            byte[] unreach = buildIpv6PortUnreachable(pkt, len);
            if (unreach != null) writeTunPacket(unreach, unreach.length);
        }
    }

    // ---- IPv4 UDP Forwarding + QUIC Blocking + DNS Sniffing ----

    private void handleIpv4Udp(byte[] pkt, int ihl, int totalLen, int srcIp, int dstIp) {
        if (totalLen < ihl + 8) return;
        int srcPort = readU16(pkt, ihl);
        int dstPort = readU16(pkt, ihl + 2);
        int udpLen = readU16(pkt, ihl + 4);
        int payloadOff = ihl + 8;
        int payloadLen = Math.min(totalLen - payloadOff, Math.max(0, udpLen - 8));
        if (payloadLen <= 0) return;

        // Block QUIC / HTTP3 (UDP 443) with fast ICMP Port Unreachable -> forces TCP 443 fallback
        if (dstPort == 443 && engine.isBlockQuic()) {
            byte[] icmp = buildIpv4PortUnreachable(pkt, ihl, totalLen);
            if (icmp != null) writeTunPacket(icmp, icmp.length);
            return;
        }

        String key = srcIp + ":" + srcPort + "->" + dstIp + ":" + dstPort;
        UdpSession session = udpSessions.get(key);
        if (session == null) {
            try {
                DatagramChannel ch = DatagramChannel.open();
                ch.configureBlocking(false);
                vpnService.protect(ch.socket());
                InetAddress dstAddr = intToInet4(dstIp);
                ch.connect(new InetSocketAddress(dstAddr, dstPort));
                session = new UdpSession(key, srcIp, srcPort, dstIp, dstPort, ch);
                udpSessions.put(key, session);
                Selector sel = this.udpSelector;
                if (sel != null && sel.isOpen()) {
                    synchronized (sel) {
                        sel.wakeup();
                        ch.register(sel, SelectionKey.OP_READ, session);
                    }
                }
            } catch (Throwable ignored) {
                return;
            }
        }

        session.lastActiveMs = System.currentTimeMillis();
        try {
            ByteBuffer bb = ByteBuffer.wrap(pkt, payloadOff, payloadLen);
            session.channel.write(bb);
        } catch (Throwable ignored) {
            udpSessions.remove(key);
            session.closeQuietly();
        }
    }

    private void udpSelectLoop() {
        ByteBuffer rxBuf = ByteBuffer.allocate(4096);
        long lastSweep = System.currentTimeMillis();
        while (running.get()) {
            Selector sel = this.udpSelector;
            if (sel == null || !sel.isOpen()) break;
            try {
                int ready = sel.select(1000L);
                if (ready > 0) {
                    Iterator<SelectionKey> it = sel.selectedKeys().iterator();
                    while (it.hasNext()) {
                        SelectionKey key = it.next();
                        it.remove();
                        if (!key.isValid() || !key.isReadable()) continue;
                        UdpSession s = (UdpSession) key.attachment();
                        if (s == null) continue;
                        rxBuf.clear();
                        int n = s.channel.read(rxBuf);
                        if (n > 0) {
                            s.lastActiveMs = System.currentTimeMillis();
                            byte[] payload = new byte[n];
                            rxBuf.flip();
                            rxBuf.get(payload);
                            if (s.dstPort == 53) {
                                parseDnsResponseAndCache(payload, n, engine);
                            }
                            byte[] respPkt = buildIpv4UdpPacket(s.dstIp, s.dstPort, s.srcIp, s.srcPort, payload, n);
                            writeTunPacket(respPkt, respPkt.length);
                        }
                    }
                }
                long now = System.currentTimeMillis();
                if (now - lastSweep > 10_000L) {
                    lastSweep = now;
                    for (Map.Entry<String, UdpSession> e : udpSessions.entrySet()) {
                        if (now - e.getValue().lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                            udpSessions.remove(e.getKey());
                            e.getValue().closeQuietly();
                        }
                    }
                }
            } catch (Throwable t) {
                if (!running.get()) break;
            }
        }
    }

    // ---- IPv4 TCP State Machine -> MitmProxyEngine Transparent Listener ----

    private void handleIpv4Tcp(byte[] pkt, int ihl, int totalLen, int srcIp, int dstIp) {
        if (totalLen < ihl + 20) return;
        int srcPort = readU16(pkt, ihl);
        int dstPort = readU16(pkt, ihl + 2);
        long seq = readU32(pkt, ihl + 4);
        long ack = readU32(pkt, ihl + 8);
        int dataOff = ((pkt[ihl + 12] & 0xF0) >>> 4) * 4;
        if (dataOff < 20 || ihl + dataOff > totalLen) return;
        int flags = pkt[ihl + 13] & 0xFF;
        int clientWindow = readU16(pkt, ihl + 14);
        int payloadOff = ihl + dataOff;
        int payloadLen = totalLen - payloadOff;

        String key = srcIp + ":" + srcPort + "->" + dstIp + ":" + dstPort;
        TcpSession session = tcpSessions.get(key);

        if ((flags & FLAG_RST) != 0) {
            if (session != null) {
                tcpSessions.remove(key);
                session.closeQuietly(false);
            }
            return;
        }

        if ((flags & FLAG_SYN) != 0 && (flags & FLAG_ACK) == 0) {
            if (session != null) {
                tcpSessions.remove(key);
                session.closeQuietly(false);
            }
            int clientUid = resolveTunConnectionUid(srcIp, srcPort, dstIp, dstPort);
            long initServerSeq = (seqRandom.nextInt() & 0x7FFFFFFFL) + 1000L;
            TcpSession fresh = new TcpSession(key, srcIp, srcPort, dstIp, dstPort, seq, initServerSeq, clientUid);
            fresh.clientWindow = Math.max(clientWindow, 4096);
            tcpSessions.put(key, fresh);
            fresh.sendSynAck();
            return;
        }

        if (session == null) {
            // Unknown active flow: politely RST so the app retries cleanly
            byte[] rst = buildIpv4TcpPacket(dstIp, dstPort, srcIp, srcPort,
                    (flags & FLAG_ACK) != 0 ? ack : 0L,
                    (seq + Math.max(1, payloadLen)) & 0xFFFFFFFFL,
                    FLAG_RST | FLAG_ACK, 0, null, 0, 0, false);
            writeTunPacket(rst, rst.length);
            return;
        }

        session.onClientPacket(seq, ack, flags, clientWindow, pkt, payloadOff, payloadLen);
    }

    private int resolveTunConnectionUid(int srcIp, int srcPort, int dstIp, int dstPort) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1;
        try {
            ConnectivityManager cm = (ConnectivityManager) vpnService.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return -1;
            InetSocketAddress local = new InetSocketAddress(intToInet4(srcIp), srcPort);
            InetSocketAddress remote = new InetSocketAddress(intToInet4(dstIp), dstPort);
            int uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_TCP, local, remote);
            if (uid >= 0 && uid != Process.INVALID_UID) return uid;
        } catch (Throwable ignored) {}
        return -1;
    }

    private void sweepIdleTcpSessions(long now) {
        for (Map.Entry<String, TcpSession> e : tcpSessions.entrySet()) {
            TcpSession s = e.getValue();
            if (now - s.lastActiveMs > TCP_IDLE_TIMEOUT_MS) {
                tcpSessions.remove(e.getKey());
                s.closeQuietly(true);
            }
        }
    }

    private void writeTunPacket(byte[] pkt, int len) {
        if (!running.get()) return;
        synchronized (tunWriteLock) {
            try {
                tunOut.write(pkt, 0, len);
                tunOut.flush();
            } catch (Throwable ignored) {}
        }
    }

    private final class UdpSession {
        final String key;
        final int srcIp;
        final int srcPort;
        final int dstIp;
        final int dstPort;
        final DatagramChannel channel;
        volatile long lastActiveMs = System.currentTimeMillis();

        UdpSession(String key, int srcIp, int srcPort, int dstIp, int dstPort, DatagramChannel channel) {
            this.key = key;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.channel = channel;
        }

        void closeQuietly() {
            try {
                channel.close();
            } catch (Throwable ignored) {}
        }
    }

    private final class TcpSession {
        final String key;
        final int srcIp;
        final int srcPort;
        final int dstIp;
        final int dstPort;
        final String dstIpStr;
        final int clientUid;

        final Object lock = new Object();
        long clientNextSeq;
        long serverSeq;
        long serverAckedSeq;
        volatile int clientWindow = 32768;
        volatile long lastActiveMs = System.currentTimeMillis();

        boolean handshakeComplete = false;
        boolean clientFinReceived = false;
        boolean serverFinSent = false;
        boolean closed = false;
        boolean bridgeStarted = false;

        final ByteArrayOutputStream initialBuffer = new ByteArrayOutputStream(1536);
        final Deque<byte[]> pendingWrites = new ArrayDeque<>();
        boolean writeDrainRunning = false;
        int expectedTlsRecordLen = -1;

        volatile Socket bridgeSocket;
        volatile OutputStream bridgeOut;

        TcpSession(String key, int srcIp, int srcPort, int dstIp, int dstPort,
                   long clientSynSeq, long initServerSeq, int clientUid) {
            this.key = key;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.dstIpStr = intToIpv4String(dstIp);
            this.clientNextSeq = (clientSynSeq + 1L) & 0xFFFFFFFFL;
            this.serverSeq = initServerSeq & 0xFFFFFFFFL;
            this.serverAckedSeq = this.serverSeq;
            this.clientUid = clientUid;
        }

        void sendSynAck() {
            byte[] synAck;
            synchronized (lock) {
                synAck = buildIpv4TcpPacket(dstIp, dstPort, srcIp, srcPort,
                        serverSeq, clientNextSeq, FLAG_SYN | FLAG_ACK, TCP_RECV_WINDOW,
                        null, 0, 0, true);
                serverSeq = (serverSeq + 1L) & 0xFFFFFFFFL;
            }
            writeTunPacket(synAck, synAck.length);
        }

        void onClientPacket(long seq, long ack, int flags, int win, byte[] pkt, int payloadOff, int payloadLen) {
            lastActiveMs = System.currentTimeMillis();
            boolean shouldConnectNow = false;
            byte[] dataToForward = null;
            boolean shutdownOutNow = false;
            boolean needAck = false;

            synchronized (lock) {
                if (closed) return;
                if (win > 0) clientWindow = win;
                if ((flags & FLAG_ACK) != 0) {
                    if (seqDiff(ack, serverAckedSeq) > 0 && seqDiff(ack, serverSeq) <= 0) {
                        serverAckedSeq = ack & 0xFFFFFFFFL;
                        lock.notifyAll();
                    }
                    if (!handshakeComplete && ack == serverSeq) {
                        handshakeComplete = true;
                        scheduleServerSpeaksFirstFallback();
                    }
                }

                if (payloadLen > 0) {
                    long diff = seqDiff(seq, clientNextSeq);
                    if (diff == 0) {
                        clientNextSeq = (clientNextSeq + payloadLen) & 0xFFFFFFFFL;
                        needAck = true;
                        if (!bridgeStarted) {
                            initialBuffer.write(pkt, payloadOff, payloadLen);
                            if (isInitialBufferReadyForConnect()) {
                                bridgeStarted = true;
                                shouldConnectNow = true;
                            }
                        } else {
                            dataToForward = new byte[payloadLen];
                            System.arraycopy(pkt, payloadOff, dataToForward, 0, payloadLen);
                        }
                    } else if (diff < 0) {
                        // Duplicate or partial overlap retransmission
                        int skip = (int) Math.min(payloadLen, -diff);
                        int freshLen = payloadLen - skip;
                        needAck = true;
                        if (freshLen > 0) {
                            clientNextSeq = (clientNextSeq + freshLen) & 0xFFFFFFFFL;
                            if (!bridgeStarted) {
                                initialBuffer.write(pkt, payloadOff + skip, freshLen);
                                if (isInitialBufferReadyForConnect()) {
                                    bridgeStarted = true;
                                    shouldConnectNow = true;
                                }
                            } else {
                                dataToForward = new byte[freshLen];
                                System.arraycopy(pkt, payloadOff + skip, dataToForward, 0, freshLen);
                            }
                        }
                    } else {
                        // Out-of-order future segment: re-ACK expected seq to trigger fast retransmit
                        needAck = true;
                    }
                }

                if ((flags & FLAG_FIN) != 0 && !clientFinReceived) {
                    long finSeq = (seq + payloadLen) & 0xFFFFFFFFL;
                    if (seqDiff(finSeq, clientNextSeq) == 0) {
                        clientNextSeq = (clientNextSeq + 1L) & 0xFFFFFFFFL;
                        clientFinReceived = true;
                        needAck = true;
                        shutdownOutNow = true;
                        if (!bridgeStarted && initialBuffer.size() > 0) {
                            bridgeStarted = true;
                            shouldConnectNow = true;
                        }
                    }
                }
            }

            if (needAck) {
                sendAck();
            }

            if (shouldConnectNow) {
                launchBridgeAsync();
            } else if (dataToForward != null) {
                enqueueBridgeWrite(dataToForward);
            }

            if (shutdownOutNow) {
                scheduleWriteDrainIfNeeded();
                if (serverFinSent) {
                    tcpSessions.remove(key);
                    closeQuietly(false);
                }
            }
        }

        private boolean isInitialBufferReadyForConnect() {
            int size = initialBuffer.size();
            if (size == 0) return false;
            if (size >= MAX_INITIAL_TLS_BUFFER) return true;
            byte[] raw = initialBuffer.toByteArray();
            // If it starts with TLS Handshake (0x16 0x03), wait until full ClientHello record arrives (up to 4KB)
            if (size >= 5 && (raw[0] & 0xFF) == 0x16 && (raw[1] & 0xFF) == 0x03) {
                if (expectedTlsRecordLen < 0) {
                    int recLen = ((raw[3] & 0xFF) << 8) | (raw[4] & 0xFF);
                    expectedTlsRecordLen = Math.min(MAX_INITIAL_TLS_BUFFER, recLen + 5);
                }
                return size >= expectedTlsRecordLen;
            }
            return true;
        }

        private void scheduleServerSpeaksFirstFallback() {
            ExecutorService pool = MitmTunBridge.this.ioPool;
            if (pool == null || pool.isShutdown()) return;
            pool.execute(() -> {
                try {
                    Thread.sleep(350L);
                } catch (InterruptedException ignored) {
                    return;
                }
                boolean trigger = false;
                synchronized (lock) {
                    if (!closed && !bridgeStarted) {
                        bridgeStarted = true;
                        trigger = true;
                    }
                }
                if (trigger) {
                    launchBridgeAsync();
                }
            });
        }

        private void launchBridgeAsync() {
            ExecutorService pool = MitmTunBridge.this.ioPool;
            if (pool == null || pool.isShutdown()) {
                closeQuietly(true);
                return;
            }
            pool.execute(this::runBridge);
        }

        private void runBridge() {
            byte[] firstBytes;
            synchronized (lock) {
                firstBytes = initialBuffer.toByteArray();
                initialBuffer.reset();
            }

            int proto = detectProtocol(firstBytes);
            String sni = (proto == PROTO_TLS) ? extractTlsSni(firstBytes) : "";

            int transparentPort = engine.getTransparentPort();
            if (transparentPort <= 0) {
                tcpSessions.remove(key);
                closeQuietly(true);
                return;
            }

            Socket sock = null;
            try {
                sock = new Socket(Proxy.NO_PROXY);
                sock.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0));
                int localBridgePort = sock.getLocalPort();
                engine.registerTunMeta(localBridgePort, dstIpStr, dstPort, sni, proto, clientUid);
                sock.connect(new InetSocketAddress("127.0.0.1", transparentPort), 10_000);
                sock.setTcpNoDelay(true);

                OutputStream out = sock.getOutputStream();
                synchronized (lock) {
                    if (closed) {
                        try { sock.close(); } catch (Throwable ignored) {}
                        return;
                    }
                    if (firstBytes.length > 0) {
                        pendingWrites.addFirst(firstBytes);
                    }
                    this.bridgeSocket = sock;
                    this.bridgeOut = out;
                }
                scheduleWriteDrainIfNeeded();

                InputStream in = sock.getInputStream();
                byte[] buf = new byte[TCP_MSS];
                int n;
                while (running.get() && !closed && (n = in.read(buf)) > 0) {
                    lastActiveMs = System.currentTimeMillis();
                    sendServerData(buf, n);
                }

                if (!closed) {
                    sendServerFin();
                }
            } catch (Throwable ignored) {
                if (!closed) {
                    sendRst();
                }
            } finally {
                tcpSessions.remove(key);
                closeQuietly(false);
            }
        }

        private void enqueueBridgeWrite(byte[] data) {
            synchronized (lock) {
                if (closed) return;
                pendingWrites.addLast(data);
            }
            scheduleWriteDrainIfNeeded();
        }

        private void scheduleWriteDrainIfNeeded() {
            synchronized (lock) {
                if (closed || writeDrainRunning || bridgeOut == null) return;
                if (pendingWrites.isEmpty() && !clientFinReceived) return;
                writeDrainRunning = true;
            }
            ExecutorService pool = MitmTunBridge.this.ioPool;
            if (pool == null || pool.isShutdown()) {
                synchronized (lock) { writeDrainRunning = false; }
                return;
            }
            pool.execute(() -> {
                while (true) {
                    byte[] next;
                    boolean doShutdown = false;
                    OutputStream out;
                    Socket sock;
                    synchronized (lock) {
                        out = this.bridgeOut;
                        sock = this.bridgeSocket;
                        if (closed || out == null) {
                            writeDrainRunning = false;
                            return;
                        }
                        next = pendingWrites.pollFirst();
                        if (next == null) {
                            doShutdown = clientFinReceived;
                            writeDrainRunning = false;
                        }
                    }
                    if (next != null) {
                        try {
                            out.write(next);
                            out.flush();
                        } catch (Throwable ignored) {
                            synchronized (lock) { writeDrainRunning = false; }
                            tcpSessions.remove(key);
                            closeQuietly(true);
                            return;
                        }
                    } else {
                        if (doShutdown && sock != null && !sock.isClosed()) {
                            try { sock.shutdownOutput(); } catch (Throwable ignored) {}
                        }
                        return;
                    }
                }
            });
        }

        private void sendServerData(byte[] data, int len) {
            int offset = 0;
            while (offset < len && running.get() && !closed) {
                int chunk = Math.min(TCP_MSS, len - offset);
                byte[] seg;
                synchronized (lock) {
                    if (closed) return;
                    // Lightweight sliding-window pacing to avoid overflowing Android TUN receive buffer
                    long waitStart = System.currentTimeMillis();
                    while (!closed && running.get()
                            && seqDiff(serverSeq, serverAckedSeq) > Math.max(8192, clientWindow)
                            && (System.currentTimeMillis() - waitStart) < 250L) {
                        try {
                            lock.wait(25L);
                        } catch (InterruptedException ignored) {
                            break;
                        }
                    }
                    seg = buildIpv4TcpPacket(dstIp, dstPort, srcIp, srcPort,
                            serverSeq, clientNextSeq, FLAG_PSH | FLAG_ACK, TCP_RECV_WINDOW,
                            data, offset, chunk, false);
                    serverSeq = (serverSeq + chunk) & 0xFFFFFFFFL;
                }
                writeTunPacket(seg, seg.length);
                offset += chunk;
            }
        }

        private void sendAck() {
            byte[] ackPkt;
            synchronized (lock) {
                if (closed) return;
                ackPkt = buildIpv4TcpPacket(dstIp, dstPort, srcIp, srcPort,
                        serverSeq, clientNextSeq, FLAG_ACK, TCP_RECV_WINDOW,
                        null, 0, 0, false);
            }
            writeTunPacket(ackPkt, ackPkt.length);
        }

        private void sendServerFin() {
            byte[] finPkt;
            synchronized (lock) {
                if (closed || serverFinSent) return;
                serverFinSent = true;
                finPkt = buildIpv4TcpPacket(dstIp, dstPort, srcIp, srcPort,
                        serverSeq, clientNextSeq, FLAG_FIN | FLAG_ACK, TCP_RECV_WINDOW,
                        null, 0, 0, false);
                serverSeq = (serverSeq + 1L) & 0xFFFFFFFFL;
            }
            writeTunPacket(finPkt, finPkt.length);
        }

        private void sendRst() {
            byte[] rstPkt;
            synchronized (lock) {
                rstPkt = buildIpv4TcpPacket(dstIp, dstPort, srcIp, srcPort,
                        serverSeq, clientNextSeq, FLAG_RST | FLAG_ACK, 0,
                        null, 0, 0, false);
            }
            writeTunPacket(rstPkt, rstPkt.length);
        }

        void closeQuietly(boolean sendReset) {
            synchronized (lock) {
                if (closed) return;
                closed = true;
                lock.notifyAll();
            }
            if (sendReset) {
                sendRst();
            }
            Socket s = this.bridgeSocket;
            this.bridgeSocket = null;
            this.bridgeOut = null;
            if (s != null) {
                try {
                    s.close();
                } catch (Throwable ignored) {}
            }
        }
    }

    // ---- Protocol Detection, TLS SNI Extraction & DNS A-Record Sniffing ----

    public static int detectProtocol(byte[] data) {
        if (data == null || data.length < 4) return PROTO_RAW;
        // TLS Record: ContentType=0x16 (Handshake), MajorVersion=0x03 (TLS 1.0..1.3)
        if ((data[0] & 0xFF) == 0x16 && (data[1] & 0xFF) == 0x03) {
            return PROTO_TLS;
        }
        // Plain HTTP/1.x request method prefix
        String head = new String(data, 0, Math.min(data.length, 12), StandardCharsets.US_ASCII);
        if (head.startsWith("GET ") || head.startsWith("POST ") || head.startsWith("PUT ")
                || head.startsWith("DELETE ") || head.startsWith("HEAD ")
                || head.startsWith("PATCH ") || head.startsWith("OPTIONS ")
                || head.startsWith("CONNECT ") || head.startsWith("TRACE ")) {
            return PROTO_HTTP;
        }
        return PROTO_RAW;
    }

    /**
     * Parses Server Name Indication (SNI, extension 0x0000) from a raw TLS ClientHello record.
     */
    public static String extractTlsSni(byte[] data) {
        if (data == null || data.length < 43) return "";
        if ((data[0] & 0xFF) != 0x16 || (data[1] & 0xFF) != 0x03) return "";
        int pos = 5; // Skip 5-byte TLS record header
        if (pos + 4 > data.length || (data[pos] & 0xFF) != 0x01) return ""; // HandshakeType = ClientHello (1)
        pos += 4; // Handshake header (1 type + 3 length)
        pos += 2; // Client version
        pos += 32; // Client random
        if (pos >= data.length) return "";

        int sessionIdLen = data[pos] & 0xFF;
        pos += 1 + sessionIdLen;
        if (pos + 2 > data.length) return "";

        int cipherSuitesLen = readU16(data, pos);
        pos += 2 + cipherSuitesLen;
        if (pos >= data.length) return "";

        int compMethodsLen = data[pos] & 0xFF;
        pos += 1 + compMethodsLen;
        if (pos + 2 > data.length) return "";

        int extTotalLen = readU16(data, pos);
        pos += 2;
        int extEnd = Math.min(data.length, pos + extTotalLen);

        while (pos + 4 <= extEnd) {
            int extType = readU16(data, pos);
            int extLen = readU16(data, pos + 2);
            pos += 4;
            if (pos + extLen > extEnd) break;
            if (extType == 0x0000) {
                int sniPos = pos + 2; // Skip ServerNameList length
                int sniEnd = pos + extLen;
                while (sniPos + 3 <= sniEnd) {
                    int nameType = data[sniPos] & 0xFF;
                    int nameLen = readU16(data, sniPos + 1);
                    sniPos += 3;
                    if (sniPos + nameLen > sniEnd) break;
                    if (nameType == 0x00 && nameLen > 0) {
                        return new String(data, sniPos, nameLen, StandardCharsets.US_ASCII)
                                .trim().toLowerCase(Locale.US);
                    }
                    sniPos += nameLen;
                }
            }
            pos += extLen;
        }
        return "";
    }

    /**
     * Extracts IPv4 A-record mappings from a DNS response packet so IP-only flows still show hostnames.
     */
    public static void parseDnsResponseAndCache(byte[] dns, int len, MitmProxyEngine targetEngine) {
        if (dns == null || len < 12 || targetEngine == null) return;
        int flags = readU16(dns, 2);
        if ((flags & 0x8000) == 0) return; // Not a DNS response
        int qdCount = readU16(dns, 4);
        int anCount = readU16(dns, 6);
        if (anCount <= 0) return;

        int pos = 12;
        StringBuilder qName = new StringBuilder();
        for (int i = 0; i < qdCount; i++) {
            qName.setLength(0);
            pos = readDnsName(dns, len, pos, qName, 0);
            if (pos < 0 || pos + 4 > len) return;
            pos += 4; // QTYPE + QCLASS
        }
        String queryHost = qName.toString().toLowerCase(Locale.US);

        for (int i = 0; i < anCount; i++) {
            StringBuilder ansName = new StringBuilder();
            pos = readDnsName(dns, len, pos, ansName, 0);
            if (pos < 0 || pos + 10 > len) return;
            int type = readU16(dns, pos);
            int rdLen = readU16(dns, pos + 8);
            pos += 10;
            if (pos + rdLen > len) return;
            if (type == 1 && rdLen == 4) { // IPv4 A record
                String ip = (dns[pos] & 0xFF) + "." + (dns[pos + 1] & 0xFF) + "."
                        + (dns[pos + 2] & 0xFF) + "." + (dns[pos + 3] & 0xFF);
                String host = !queryHost.isEmpty() ? queryHost : ansName.toString().toLowerCase(Locale.US);
                if (!host.isEmpty()) {
                    targetEngine.recordDnsMapping(ip, host);
                }
            }
            pos += rdLen;
        }
    }

    private static int readDnsName(byte[] buf, int len, int offset, StringBuilder out, int depth) {
        if (depth > 8 || offset < 0 || offset >= len) return -1;
        int pos = offset;
        while (pos < len) {
            int labelLen = buf[pos] & 0xFF;
            if (labelLen == 0) {
                return pos + 1;
            }
            if ((labelLen & 0xC0) == 0xC0) {
                if (pos + 1 >= len) return -1;
                int ptr = ((labelLen & 0x3F) << 8) | (buf[pos + 1] & 0xFF);
                readDnsName(buf, len, ptr, out, depth + 1);
                return pos + 2;
            }
            pos++;
            if (pos + labelLen > len) return -1;
            if (out.length() > 0) out.append('.');
            out.append(new String(buf, pos, labelLen, StandardCharsets.US_ASCII));
            pos += labelLen;
        }
        return -1;
    }

    // ---- Packet Builders & RFC 1071 Checksums ----

    public static byte[] buildIpv4TcpPacket(
            int srcIp, int srcPort, int dstIp, int dstPort,
            long seq, long ack, int flags, int window,
            byte[] payload, int payloadOff, int payloadLen,
            boolean includeMssOption
    ) {
        int tcpHdrLen = includeMssOption ? 24 : 20;
        int totalLen = 20 + tcpHdrLen + payloadLen;
        byte[] pkt = new byte[totalLen];

        // IPv4 Header
        pkt[0] = 0x45;
        pkt[1] = 0x00;
        writeU16(pkt, 2, totalLen);
        writeU16(pkt, 4, 0);
        writeU16(pkt, 6, 0x4000); // Don't Fragment
        pkt[8] = 64; // TTL
        pkt[9] = 6;  // TCP
        writeI32(pkt, 12, srcIp);
        writeI32(pkt, 16, dstIp);
        writeU16(pkt, 10, computeChecksum(pkt, 0, 20));

        // TCP Header
        int t = 20;
        writeU16(pkt, t, srcPort);
        writeU16(pkt, t + 2, dstPort);
        writeU32(pkt, t + 4, seq);
        writeU32(pkt, t + 8, ack);
        pkt[t + 12] = (byte) ((tcpHdrLen / 4) << 4);
        pkt[t + 13] = (byte) (flags & 0xFF);
        writeU16(pkt, t + 14, window);
        if (includeMssOption) {
            pkt[t + 20] = 0x02; // MSS kind
            pkt[t + 21] = 0x04; // MSS len
            writeU16(pkt, t + 22, TCP_MSS);
        }
        if (payload != null && payloadLen > 0) {
            System.arraycopy(payload, payloadOff, pkt, t + tcpHdrLen, payloadLen);
        }

        int tcpCsum = computeIpv4TransportChecksum(srcIp, dstIp, 6, pkt, t, tcpHdrLen + payloadLen);
        writeU16(pkt, t + 16, tcpCsum);
        return pkt;
    }

    public static byte[] buildIpv4UdpPacket(
            int srcIp, int srcPort, int dstIp, int dstPort,
            byte[] payload, int payloadLen
    ) {
        int udpLen = 8 + payloadLen;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];

        pkt[0] = 0x45;
        writeU16(pkt, 2, totalLen);
        writeU16(pkt, 6, 0x4000);
        pkt[8] = 64;
        pkt[9] = 17; // UDP
        writeI32(pkt, 12, srcIp);
        writeI32(pkt, 16, dstIp);
        writeU16(pkt, 10, computeChecksum(pkt, 0, 20));

        int u = 20;
        writeU16(pkt, u, srcPort);
        writeU16(pkt, u + 2, dstPort);
        writeU16(pkt, u + 4, udpLen);
        if (payload != null && payloadLen > 0) {
            System.arraycopy(payload, 0, pkt, u + 8, payloadLen);
        }
        int udpCsum = computeIpv4TransportChecksum(srcIp, dstIp, 17, pkt, u, udpLen);
        writeU16(pkt, u + 6, udpCsum == 0 ? 0xFFFF : udpCsum);
        return pkt;
    }

    public static byte[] buildIpv4PortUnreachable(byte[] origPkt, int origIhl, int origLen) {
        int quoteLen = Math.min(origLen, origIhl + 8);
        int icmpLen = 8 + quoteLen;
        int totalLen = 20 + icmpLen;
        byte[] pkt = new byte[totalLen];

        pkt[0] = 0x45;
        writeU16(pkt, 2, totalLen);
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        // Swap src/dst IP
        System.arraycopy(origPkt, 16, pkt, 12, 4);
        System.arraycopy(origPkt, 12, pkt, 16, 4);
        writeU16(pkt, 10, computeChecksum(pkt, 0, 20));

        int ic = 20;
        pkt[ic] = 3; // Destination Unreachable
        pkt[ic + 1] = 3; // Port Unreachable
        System.arraycopy(origPkt, 0, pkt, ic + 8, quoteLen);
        writeU16(pkt, ic + 2, computeChecksum(pkt, ic, icmpLen));
        return pkt;
    }

    private static byte[] buildIpv6TcpRst(byte[] origPkt, int len) {
        if (len < 60) return null;
        int srcPort = readU16(origPkt, 40);
        int dstPort = readU16(origPkt, 42);
        long seq = readU32(origPkt, 44);
        long ack = readU32(origPkt, 48);
        int flags = origPkt[53] & 0xFF;

        byte[] pkt = new byte[60];
        pkt[0] = 0x60; // IPv6
        writeU16(pkt, 4, 20); // TCP payload length
        pkt[6] = 6; // Next Header: TCP
        pkt[7] = 64; // Hop Limit
        System.arraycopy(origPkt, 24, pkt, 8, 16);  // new src = orig dst
        System.arraycopy(origPkt, 8, pkt, 24, 16);  // new dst = orig src

        int t = 40;
        writeU16(pkt, t, dstPort);
        writeU16(pkt, t + 2, srcPort);
        writeU32(pkt, t + 4, (flags & FLAG_ACK) != 0 ? ack : 0L);
        writeU32(pkt, t + 8, (seq + 1L) & 0xFFFFFFFFL);
        pkt[t + 12] = 0x50; // 20 bytes
        pkt[t + 13] = (byte) (FLAG_RST | FLAG_ACK);
        writeU16(pkt, t + 16, computeIpv6TransportChecksum(pkt, 6, pkt, t, 20));
        return pkt;
    }

    private static byte[] buildIpv6PortUnreachable(byte[] origPkt, int len) {
        int quoteLen = Math.min(len, 1232);
        int icmpLen = 8 + quoteLen;
        byte[] pkt = new byte[40 + icmpLen];
        pkt[0] = 0x60;
        writeU16(pkt, 4, icmpLen);
        pkt[6] = 58; // ICMPv6
        pkt[7] = 64;
        System.arraycopy(origPkt, 24, pkt, 8, 16);
        System.arraycopy(origPkt, 8, pkt, 24, 16);

        int ic = 40;
        pkt[ic] = 1; // Destination Unreachable
        pkt[ic + 1] = 4; // Port Unreachable
        System.arraycopy(origPkt, 0, pkt, ic + 8, quoteLen);
        writeU16(pkt, ic + 2, computeIpv6TransportChecksum(pkt, 58, pkt, ic, icmpLen));
        return pkt;
    }

    public static int computeChecksum(byte[] data, int off, int len) {
        long sum = 0;
        int i = off;
        int end = off + len;
        while (i + 1 < end) {
            sum += ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += (data[i] & 0xFF) << 8;
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    public static int computeIpv4TransportChecksum(int srcIp, int dstIp, int proto, byte[] seg, int off, int len) {
        long sum = 0;
        sum += (srcIp >>> 16) & 0xFFFF;
        sum += srcIp & 0xFFFF;
        sum += (dstIp >>> 16) & 0xFFFF;
        sum += dstIp & 0xFFFF;
        sum += proto & 0xFF;
        sum += len & 0xFFFF;
        int i = off;
        int end = off + len;
        while (i + 1 < end) {
            sum += ((seg[i] & 0xFF) << 8) | (seg[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += (seg[i] & 0xFF) << 8;
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    private static int computeIpv6TransportChecksum(byte[] ipv6Pkt, int nextHdr, byte[] seg, int off, int len) {
        long sum = 0;
        for (int i = 8; i < 40; i += 2) {
            sum += ((ipv6Pkt[i] & 0xFF) << 8) | (ipv6Pkt[i + 1] & 0xFF);
        }
        sum += (len >>> 16) & 0xFFFF;
        sum += len & 0xFFFF;
        sum += nextHdr & 0xFF;
        int i = off;
        int end = off + len;
        while (i + 1 < end) {
            sum += ((seg[i] & 0xFF) << 8) | (seg[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += (seg[i] & 0xFF) << 8;
        }
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    private static long seqDiff(long a, long b) {
        return (int) ((a - b) & 0xFFFFFFFFL);
    }

    private static int readU16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static int readI32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static long readU32(byte[] b, int off) {
        return readI32(b, off) & 0xFFFFFFFFL;
    }

    private static void writeU16(byte[] b, int off, int v) {
        b[off] = (byte) ((v >>> 8) & 0xFF);
        b[off + 1] = (byte) (v & 0xFF);
    }

    private static void writeI32(byte[] b, int off, int v) {
        b[off] = (byte) ((v >>> 24) & 0xFF);
        b[off + 1] = (byte) ((v >>> 16) & 0xFF);
        b[off + 2] = (byte) ((v >>> 8) & 0xFF);
        b[off + 3] = (byte) (v & 0xFF);
    }

    private static void writeU32(byte[] b, int off, long v) {
        writeI32(b, off, (int) (v & 0xFFFFFFFFL));
    }

    private static InetAddress intToInet4(int ip) throws IOException {
        byte[] raw = new byte[]{
                (byte) ((ip >>> 24) & 0xFF),
                (byte) ((ip >>> 16) & 0xFF),
                (byte) ((ip >>> 8) & 0xFF),
                (byte) (ip & 0xFF)
        };
        return InetAddress.getByAddress(raw);
    }

    private static String intToIpv4String(int ip) {
        return ((ip >>> 24) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "."
                + (ip & 0xFF);
    }
}
