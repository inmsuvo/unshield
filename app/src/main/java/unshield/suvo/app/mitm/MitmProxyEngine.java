package unshield.suvo.app.mitm;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.os.Build;
import android.os.Process;
import android.system.OsConstants;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.GZIPInputStream;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Local loopback (127.0.0.1) HTTP/HTTPS Debugging Proxy & Network Inspector.
 * Supports plain HTTP capture, HTTPS MITM decryption using the local Fortify Debug CA,
 * and raw CONNECT tunnel fallback mode.
 */
public final class MitmProxyEngine {

    public static final int DEFAULT_PORT = 8888;
    private static final int MAX_FLOWS = 400;
    private static final int MAX_HEADER_BYTES = 65_536;
    private static final int MAX_BODY_CAPTURE = 262_144; // 256 KB preview cap per flow
    private static final long MAX_IN_MEMORY_BODY = 8L * 1024L * 1024L; // 8 MB safety cap against OOM
    private static final int SOCKET_TIMEOUT_MS = 25_000;
    private static final long HELD_RESPONSE_TIMEOUT_MS = 5L * 60L * 1000L;

    private static volatile MitmProxyEngine instance;

    private final Context appContext;
    private final MitmCertAuthority certAuthority;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicInteger activeConnections = new AtomicInteger(0);
    private final AtomicLong flowIdSeq = new AtomicLong(1);
    private final AtomicLong revision = new AtomicLong(0);
    private final AtomicLong totalCaptured = new AtomicLong(0);

    private final Object flowsLock = new Object();
    private final Deque<HttpFlow> flows = new ArrayDeque<>(MAX_FLOWS);
    private final Object heldLock = new Object();
    private final LinkedHashMap<Long, HeldResponse> heldResponses = new LinkedHashMap<>();
    private final Object rulesLock = new Object();
    private final List<ResponseRule> responseRules = new ArrayList<>();

    public interface SocketProtector {
        boolean protect(Socket socket);
    }

    private static final String ACTIVE_PROXY_STATE_FILE = "mitm_active_proxy.txt";
    private static final String RESPONSE_RULES_FILE = "mitm_response_rules.json";

    private static final class TunMeta {
        final String dstIp;
        final int dstPort;
        final String sniHost;
        final int protocol;
        final int clientUid;
        final long createdMs;

        TunMeta(String dstIp, int dstPort, String sniHost, int protocol, int clientUid) {
            this.dstIp = dstIp != null ? dstIp : "";
            this.dstPort = dstPort;
            this.sniHost = sniHost != null ? sniHost : "";
            this.protocol = protocol;
            this.clientUid = clientUid;
            this.createdMs = System.currentTimeMillis();
        }
    }

    private volatile ServerSocket serverSocket;
    private volatile ServerSocket transparentServerSocket;
    private volatile int transparentPort = -1;
    private volatile ExecutorService pool;
    private volatile Thread acceptThread;
    private volatile Thread transparentAcceptThread;
    private volatile int listenPort = DEFAULT_PORT;
    private volatile boolean decryptHttps = true;
    private volatile boolean autoBypassPinned = true;
    private volatile boolean deepTunCapture = true;
    private volatile boolean blockQuic = true;
    private volatile boolean holdResponses = false;
    private volatile SocketProtector socketProtector;
    private final java.util.Set<String> bypassedHosts = java.util.Collections.newSetFromMap(new java.util.concurrent.ConcurrentHashMap<>());
    private final java.util.concurrent.ConcurrentHashMap<Integer, TunMeta> tunMetaByLocalPort = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.concurrent.ConcurrentHashMap<String, String> dnsHostByIp = new java.util.concurrent.ConcurrentHashMap<>();
    private volatile String lastError = "";

    private static final class AppIdentity {
        static final AppIdentity UNKNOWN = new AppIdentity("", "", -1);
        final String name;
        final String pkg;
        final int uid;
        AppIdentity(String name, String pkg, int uid) {
            this.name = name != null ? name : "";
            this.pkg = pkg != null ? pkg : "";
            this.uid = uid;
        }
    }

    private static final ThreadLocal<AppIdentity> CURRENT_CLIENT_APP = new ThreadLocal<>();
    private final java.util.concurrent.ConcurrentHashMap<Integer, AppIdentity> uidAppCache =
            new java.util.concurrent.ConcurrentHashMap<>();

    public static final class HttpFlow {
        public final long id;
        public final String appName;
        public final String appPackage;
        public final int appUid;
        public final long timestampMs;
        public final String scheme; // "https", "http", "tunnel"
        public final String method;
        public final String host;
        public final int port;
        public final String path;
        public final String url;
        public final int statusCode;
        public final String statusMessage;
        public final String contentType;
        public final long durationMs;
        public final long requestBytes;
        public final long responseBytes;
        public final boolean decrypted;
        public final String error;
        public final Map<String, String> requestHeaders;
        public final Map<String, String> responseHeaders;
        public final String requestBody;
        public final String responseBody;
        public final boolean held;
        public final boolean modified;

        public HttpFlow(
                long id, long timestampMs, String scheme, String method,
                String host, int port, String path, String url,
                int statusCode, String statusMessage, String contentType,
                long durationMs, long requestBytes, long responseBytes,
                boolean decrypted, String error,
                Map<String, String> requestHeaders, Map<String, String> responseHeaders,
                String requestBody, String responseBody
        ) {
            this(id, timestampMs, scheme, method, host, port, path, url,
                    statusCode, statusMessage, contentType, durationMs,
                    requestBytes, responseBytes, decrypted, error,
                    requestHeaders, responseHeaders, requestBody, responseBody,
                    false, false);
        }

        public HttpFlow(
                long id, long timestampMs, String scheme, String method,
                String host, int port, String path, String url,
                int statusCode, String statusMessage, String contentType,
                long durationMs, long requestBytes, long responseBytes,
                boolean decrypted, String error,
                Map<String, String> requestHeaders, Map<String, String> responseHeaders,
                String requestBody, String responseBody,
                boolean held, boolean modified
        ) {
            this.id = id;
            AppIdentity owner = CURRENT_CLIENT_APP.get();
            if (owner == null) owner = AppIdentity.UNKNOWN;
            this.appName = owner.name;
            this.appPackage = owner.pkg;
            this.appUid = owner.uid;
            this.timestampMs = timestampMs;
            this.scheme = scheme;
            this.method = method;
            this.host = host;
            this.port = port;
            this.path = path;
            this.url = url;
            this.statusCode = statusCode;
            this.statusMessage = statusMessage;
            this.contentType = contentType;
            this.durationMs = durationMs;
            this.requestBytes = requestBytes;
            this.responseBytes = responseBytes;
            this.decrypted = decrypted;
            this.error = error;
            this.requestHeaders = requestHeaders;
            this.responseHeaders = responseHeaders;
            this.requestBody = requestBody;
            this.responseBody = responseBody;
            this.held = held;
            this.modified = modified;
        }
    }

    public static final class HeldResponse {
        public final long id;
        public final String appName;
        public final String appPackage;
        public final int appUid;
        public final long timestampMs;
        public final String scheme;
        public final String method;
        public final String host;
        public final int port;
        public final String path;
        public final String url;
        public final String httpVersion;
        public final int originalStatusCode;
        public final String originalStatusMessage;
        public final Map<String, String> requestHeaders;
        public final String requestBody;
        public final Map<String, String> originalResponseHeaders;
        public final String editableResponseBody;
        public final boolean binaryBody;
        public final long originalResponseBytes;

        final byte[] originalHeadRawBytes;
        final byte[] originalBodyWireBytes;
        final CountDownLatch latch = new CountDownLatch(1);
        volatile boolean resolved = false;
        volatile boolean modified = false;
        volatile int editedStatusCode;
        volatile String editedStatusMessage;
        volatile Map<String, String> editedResponseHeaders;
        volatile String editedResponseBody;

        HeldResponse(
                long id, long timestampMs, String scheme, String method,
                String host, int port, String path, String url,
                String httpVersion, int statusCode, String statusMessage,
                Map<String, String> requestHeaders, String requestBody,
                Map<String, String> responseHeaders,
                byte[] originalHeadRawBytes, byte[] originalBodyWireBytes,
                String editableResponseBody, boolean binaryBody
        ) {
            this.id = id;
            AppIdentity owner = CURRENT_CLIENT_APP.get();
            if (owner == null) owner = AppIdentity.UNKNOWN;
            this.appName = owner.name;
            this.appPackage = owner.pkg;
            this.appUid = owner.uid;
            this.timestampMs = timestampMs;
            this.scheme = scheme;
            this.method = method;
            this.host = host;
            this.port = port;
            this.path = path;
            this.url = url;
            this.httpVersion = (httpVersion == null || httpVersion.isEmpty()) ? "HTTP/1.1" : httpVersion;
            this.originalStatusCode = statusCode;
            this.originalStatusMessage = statusMessage != null ? statusMessage : "";
            this.requestHeaders = requestHeaders != null
                    ? Collections.unmodifiableMap(new LinkedHashMap<>(requestHeaders))
                    : Collections.emptyMap();
            this.requestBody = requestBody != null ? requestBody : "";
            this.originalResponseHeaders = responseHeaders != null
                    ? Collections.unmodifiableMap(new LinkedHashMap<>(responseHeaders))
                    : Collections.emptyMap();
            this.originalHeadRawBytes = originalHeadRawBytes != null ? originalHeadRawBytes : new byte[0];
            this.originalBodyWireBytes = originalBodyWireBytes != null ? originalBodyWireBytes : new byte[0];
            this.originalResponseBytes = this.originalHeadRawBytes.length + this.originalBodyWireBytes.length;
            this.editableResponseBody = editableResponseBody != null ? editableResponseBody : "";
            this.binaryBody = binaryBody;
            this.editedStatusCode = this.originalStatusCode;
            this.editedStatusMessage = this.originalStatusMessage;
            this.editedResponseHeaders = new LinkedHashMap<>(this.originalResponseHeaders);
            this.editedResponseBody = this.editableResponseBody;
        }
    }


    public static final class ResponseRule {
        public final String id;
        public final String name;
        public final String urlPattern;
        public final String method;
        public final boolean enabled;
        public final boolean skipServer;
        public final int statusCode;
        public final String statusMessage;
        public final String responseHeaders;
        public final String responseBody;

        public ResponseRule(
                String id,
                String name,
                String urlPattern,
                String method,
                boolean enabled,
                boolean skipServer,
                int statusCode,
                String statusMessage,
                String responseHeaders,
                String responseBody
        ) {
            this.id = (id == null || id.trim().isEmpty()) ? UUID.randomUUID().toString() : id.trim();
            this.urlPattern = urlPattern != null ? urlPattern.trim() : "";
            this.name = (name == null || name.trim().isEmpty()) ? this.urlPattern : name.trim();
            this.method = (method == null || method.trim().isEmpty()) ? "ANY" : method.trim().toUpperCase(Locale.US);
            this.enabled = enabled;
            this.skipServer = skipServer;
            this.statusCode = (statusCode >= 100 && statusCode <= 599) ? statusCode : 200;
            this.statusMessage = statusMessage != null ? statusMessage.trim() : "OK";
            this.responseHeaders = responseHeaders != null ? responseHeaders : "";
            this.responseBody = responseBody != null ? responseBody : "";
        }

        public boolean matches(String reqMethod, String fullUrl) {
            if (!enabled) return false;
            if (urlPattern.isEmpty()) return false;
            if (!"ANY".equalsIgnoreCase(method)) {
                if (reqMethod == null || !method.equalsIgnoreCase(reqMethod.trim())) return false;
            }
            String target = fullUrl != null ? fullUrl.trim() : "";
            if (target.isEmpty()) return false;
            String pat = urlPattern;
            if (target.equalsIgnoreCase(pat)) return true;
            if (pat.contains("*")) {
                String[] parts = pat.split("\\*", -1);
                StringBuilder regex = new StringBuilder("(?i)^");
                for (int i = 0; i < parts.length; i++) {
                    if (i > 0) regex.append(".*");
                    regex.append(Pattern.quote(parts[i]));
                }
                regex.append("$");
                try {
                    if (Pattern.compile(regex.toString()).matcher(target).matches()) return true;
                } catch (Throwable ignored) {}
            }
            return target.toLowerCase(Locale.US).contains(pat.toLowerCase(Locale.US));
        }
    }

    private MitmProxyEngine(Context context) {
        this.appContext = context.getApplicationContext();
        this.certAuthority = MitmCertAuthority.getInstance(this.appContext);
        loadResponseRules();
    }

    public static MitmProxyEngine getInstance(Context context) {
        if (instance == null) {
            synchronized (MitmProxyEngine.class) {
                if (instance == null) {
                    instance = new MitmProxyEngine(context.getApplicationContext());
                }
            }
        }
        return instance;
    }

    public MitmCertAuthority getCertAuthority() {
        return certAuthority;
    }

    public boolean isRunning() {
        return running.get();
    }

    public int getPort() {
        return listenPort;
    }

    public boolean isDecryptHttps() {
        return decryptHttps;
    }

    public void setDecryptHttps(boolean enabled) {
        this.decryptHttps = enabled;
        revision.incrementAndGet();
    }

    public boolean isAutoBypassPinned() {
        return autoBypassPinned;
    }

    public void setAutoBypassPinned(boolean enabled) {
        this.autoBypassPinned = enabled;
        revision.incrementAndGet();
    }

    public boolean isDeepTunCapture() {
        return deepTunCapture;
    }

    public void setDeepTunCapture(boolean enabled) {
        this.deepTunCapture = enabled;
        revision.incrementAndGet();
    }

    public boolean isBlockQuic() {
        return blockQuic;
    }

    public void setBlockQuic(boolean enabled) {
        this.blockQuic = enabled;
        revision.incrementAndGet();
    }

    public boolean isHoldResponses() {
        return holdResponses;
    }

    public void setHoldResponses(boolean enabled) {
        this.holdResponses = enabled;
        if (!enabled) {
            releaseAllHeldResponses();
        }
        revision.incrementAndGet();
    }

    public List<HeldResponse> getHeldResponsesSnapshot() {
        synchronized (heldLock) {
            List<HeldResponse> list = new ArrayList<>(heldResponses.values());
            Collections.reverse(list);
            return list;
        }
    }

    public HeldResponse getHeldResponseById(long id) {
        synchronized (heldLock) {
            return heldResponses.get(id);
        }
    }

    public int getHeldResponseCount() {
        synchronized (heldLock) {
            return heldResponses.size();
        }
    }

    public boolean sendHeldResponse(
            long id,
            int statusCode,
            String statusMessage,
            String headersText,
            String bodyText,
            boolean bodyEdited
    ) {
        HeldResponse hr;
        synchronized (heldLock) {
            hr = heldResponses.remove(id);
        }
        if (hr == null) return false;

        int safeCode = (statusCode >= 100 && statusCode <= 599) ? statusCode : hr.originalStatusCode;
        String safeMsg = statusMessage != null ? statusMessage.trim() : hr.originalStatusMessage;
        Map<String, String> parsedHeaders = parseHeadersText(headersText);
        String safeBody = bodyText != null ? bodyText : "";

        boolean changed = safeCode != hr.originalStatusCode
                || !safeMsg.equals(hr.originalStatusMessage)
                || !parsedHeaders.equals(hr.originalResponseHeaders)
                || (!hr.binaryBody && (bodyEdited || !safeBody.equals(hr.editableResponseBody)));

        hr.editedStatusCode = safeCode;
        hr.editedStatusMessage = safeMsg;
        hr.editedResponseHeaders = parsedHeaders;
        hr.editedResponseBody = safeBody;
        hr.modified = changed;
        hr.resolved = true;
        hr.latch.countDown();
        revision.incrementAndGet();
        return true;
    }

    public boolean releaseHeldResponseOriginal(long id) {
        HeldResponse hr;
        synchronized (heldLock) {
            hr = heldResponses.remove(id);
        }
        if (hr == null) return false;
        hr.modified = false;
        hr.resolved = true;
        hr.latch.countDown();
        revision.incrementAndGet();
        return true;
    }

    public void releaseAllHeldResponses() {
        List<HeldResponse> pending;
        synchronized (heldLock) {
            if (heldResponses.isEmpty()) return;
            pending = new ArrayList<>(heldResponses.values());
            heldResponses.clear();
        }
        for (HeldResponse hr : pending) {
            hr.modified = false;
            hr.resolved = true;
            hr.latch.countDown();
        }
        revision.incrementAndGet();
    }

    public List<ResponseRule> getResponseRulesSnapshot() {
        synchronized (rulesLock) {
            return new ArrayList<>(responseRules);
        }
    }

    public ResponseRule upsertResponseRule(
            String id,
            String name,
            String urlPattern,
            String method,
            boolean enabled,
            boolean skipServer,
            int statusCode,
            String statusMessage,
            String responseHeaders,
            String responseBody
    ) {
        ResponseRule rule = new ResponseRule(
                id, name, urlPattern, method, enabled, skipServer,
                statusCode, statusMessage, responseHeaders, responseBody
        );
        synchronized (rulesLock) {
            boolean replaced = false;
            for (int i = 0; i < responseRules.size(); i++) {
                if (responseRules.get(i).id.equals(rule.id)) {
                    responseRules.set(i, rule);
                    replaced = true;
                    break;
                }
            }
            if (!replaced) {
                responseRules.add(0, rule);
            }
        }
        saveResponseRules();
        revision.incrementAndGet();
        return rule;
    }

    public boolean setResponseRuleEnabled(String id, boolean enabled) {
        if (id == null || id.isEmpty()) return false;
        boolean changed = false;
        synchronized (rulesLock) {
            for (int i = 0; i < responseRules.size(); i++) {
                ResponseRule cur = responseRules.get(i);
                if (cur.id.equals(id)) {
                    responseRules.set(i, new ResponseRule(
                            cur.id, cur.name, cur.urlPattern, cur.method, enabled, cur.skipServer,
                            cur.statusCode, cur.statusMessage, cur.responseHeaders, cur.responseBody
                    ));
                    changed = true;
                    break;
                }
            }
        }
        if (changed) {
            saveResponseRules();
            revision.incrementAndGet();
        }
        return changed;
    }

    public boolean deleteResponseRule(String id) {
        if (id == null || id.isEmpty()) return false;
        boolean removed;
        synchronized (rulesLock) {
            removed = responseRules.removeIf(r -> r.id.equals(id));
        }
        if (removed) {
            saveResponseRules();
            revision.incrementAndGet();
        }
        return removed;
    }

    public ResponseRule findMatchingRule(String method, String fullUrl) {
        synchronized (rulesLock) {
            for (ResponseRule r : responseRules) {
                if (r.matches(method, fullUrl)) {
                    return r;
                }
            }
        }
        return null;
    }

    private void loadResponseRules() {
        if (appContext == null) return;
        File f = new File(appContext.getFilesDir(), RESPONSE_RULES_FILE);
        if (!f.exists() || f.length() == 0) return;
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            JSONArray arr = new JSONArray(new String(bos.toByteArray(), StandardCharsets.UTF_8));
            List<ResponseRule> loaded = new ArrayList<>();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                String pat = o.optString("urlPattern", "");
                if (pat.trim().isEmpty()) continue;
                loaded.add(new ResponseRule(
                        o.optString("id", ""),
                        o.optString("name", pat),
                        pat,
                        o.optString("method", "ANY"),
                        o.optBoolean("enabled", true),
                        o.optBoolean("skipServer", false),
                        o.optInt("statusCode", 200),
                        o.optString("statusMessage", "OK"),
                        o.optString("responseHeaders", ""),
                        o.optString("responseBody", "")
                ));
            }
            synchronized (rulesLock) {
                responseRules.clear();
                responseRules.addAll(loaded);
            }
        } catch (Throwable ignored) {}
    }

    private void saveResponseRules() {
        if (appContext == null) return;
        List<ResponseRule> copy = getResponseRulesSnapshot();
        JSONArray arr = new JSONArray();
        for (ResponseRule r : copy) {
            try {
                JSONObject o = new JSONObject();
                o.put("id", r.id);
                o.put("name", r.name);
                o.put("urlPattern", r.urlPattern);
                o.put("method", r.method);
                o.put("enabled", r.enabled);
                o.put("skipServer", r.skipServer);
                o.put("statusCode", r.statusCode);
                o.put("statusMessage", r.statusMessage);
                o.put("responseHeaders", r.responseHeaders);
                o.put("responseBody", r.responseBody);
                arr.put(o);
            } catch (Throwable ignored) {}
        }
        try {
            File f = new File(appContext.getFilesDir(), RESPONSE_RULES_FILE);
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write(arr.toString().getBytes(StandardCharsets.UTF_8));
                fos.flush();
            }
        } catch (Throwable ignored) {}
    }

    public int getTransparentPort() {
        return transparentPort;
    }

    public void setSocketProtector(SocketProtector protector) {
        this.socketProtector = protector;
    }

    private void protectSocket(Socket s) {
        SocketProtector p = this.socketProtector;
        if (p != null && s != null) {
            try {
                p.protect(s);
            } catch (Throwable ignored) {}
        }
    }

    public void registerTunMeta(int localBridgePort, String dstIp, int dstPort, String sniHost, int protocol, int clientUid) {
        if (tunMetaByLocalPort.size() > 512) {
            long cutoff = System.currentTimeMillis() - 30_000L;
            tunMetaByLocalPort.entrySet().removeIf(e -> e.getValue().createdMs < cutoff);
        }
        tunMetaByLocalPort.put(localBridgePort, new TunMeta(dstIp, dstPort, sniHost, protocol, clientUid));
    }

    public void recordDnsMapping(String ip, String host) {
        if (ip == null || ip.isEmpty() || host == null || host.isEmpty()) return;
        if (dnsHostByIp.size() > 512) dnsHostByIp.clear();
        dnsHostByIp.put(ip.trim(), host.trim().toLowerCase(Locale.US));
    }

    public String lookupDnsHost(String ip) {
        if (ip == null || ip.isEmpty()) return "";
        String h = dnsHostByIp.get(ip.trim());
        return h != null ? h : "";
    }

    private void writeActiveProxyState(int port) {
        if (appContext == null) return;
        try {
            File f = new File(appContext.getFilesDir(), ACTIVE_PROXY_STATE_FILE);
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write(("127.0.0.1:" + port).getBytes(StandardCharsets.US_ASCII));
            }
        } catch (Throwable ignored) {}
    }

    private void clearActiveProxyState() {
        if (appContext == null) return;
        try {
            File f = new File(appContext.getFilesDir(), ACTIVE_PROXY_STATE_FILE);
            if (f.exists()) f.delete();
        } catch (Throwable ignored) {}
    }

    public static int readActiveProxyPort(Context ctx) {
        if (ctx == null) return -1;
        try {
            File f = new File(ctx.getFilesDir(), ACTIVE_PROXY_STATE_FILE);
            if (!f.exists() || f.length() == 0 || f.length() > 64) return -1;
            byte[] buf = new byte[(int) f.length()];
            try (FileInputStream fis = new FileInputStream(f)) {
                int n = fis.read(buf);
                if (n <= 0) return -1;
                String s = new String(buf, 0, n, StandardCharsets.US_ASCII).trim();
                int idx = s.lastIndexOf(':');
                String portStr = idx >= 0 ? s.substring(idx + 1) : s;
                int p = Integer.parseInt(portStr.trim());
                return (p >= 1024 && p <= 65535) ? p : -1;
            }
        } catch (Throwable ignored) {
            return -1;
        }
    }

    public void addBypassedHost(String host) {
        if (host == null || host.trim().isEmpty()) return;
        bypassedHosts.add(host.trim().toLowerCase(Locale.US));
        revision.incrementAndGet();
    }

    public void removeBypassedHost(String host) {
        if (host == null) return;
        bypassedHosts.remove(host.trim().toLowerCase(Locale.US));
        revision.incrementAndGet();
    }

    public void clearBypassedHosts() {
        bypassedHosts.clear();
        revision.incrementAndGet();
    }

    public boolean isHostBypassed(String host) {
        return host != null && bypassedHosts.contains(host.trim().toLowerCase(Locale.US));
    }

    public int getBypassedHostCount() {
        return bypassedHosts.size();
    }

    public String getLastError() {
        return lastError;
    }

    public int getActiveConnectionCount() {
        return activeConnections.get();
    }

    public long getTotalCapturedCount() {
        return totalCaptured.get();
    }

    public long getRevision() {
        return revision.get();
    }

    public synchronized String start(int port, boolean decryptHttps) {
        if (running.get()) {
            this.decryptHttps = decryptHttps;
            return null;
        }
        int clampedPort = (port >= 1024 && port <= 65535) ? port : DEFAULT_PORT;
        this.listenPort = clampedPort;
        this.decryptHttps = decryptHttps;
        this.lastError = "";

        try {
            if (decryptHttps) {
                certAuthority.ensureLoaded();
            }
            InetAddress loopback = InetAddress.getByName("127.0.0.1");
            ServerSocket ss = new ServerSocket();
            ss.setReuseAddress(true);
            ss.bind(new InetSocketAddress(loopback, clampedPort), 64);

            ServerSocket tss = new ServerSocket();
            tss.setReuseAddress(true);
            tss.bind(new InetSocketAddress(loopback, 0), 64);

            this.serverSocket = ss;
            this.transparentServerSocket = tss;
            this.transparentPort = tss.getLocalPort();
            this.pool = Executors.newCachedThreadPool();
            running.set(true);
            writeActiveProxyState(clampedPort);
            revision.incrementAndGet();

            Thread t = new Thread(() -> acceptLoop(ss), "Fortify-MITM-Accept");
            t.setDaemon(true);
            this.acceptThread = t;
            t.start();

            Thread tt = new Thread(() -> transparentAcceptLoop(tss), "Fortify-MITM-TunAccept");
            tt.setDaemon(true);
            this.transparentAcceptThread = tt;
            tt.start();
            return null;
        } catch (Throwable e) {
            lastError = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            running.set(false);
            revision.incrementAndGet();
            return lastError;
        }
    }

    public synchronized void stop() {
        running.set(false);
        releaseAllHeldResponses();
        clearActiveProxyState();
        ServerSocket ss = this.serverSocket;
        this.serverSocket = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (Throwable ignored) {
            }
        }
        ServerSocket tss = this.transparentServerSocket;
        this.transparentServerSocket = null;
        this.transparentPort = -1;
        if (tss != null) {
            try {
                tss.close();
            } catch (Throwable ignored) {
            }
        }
        tunMetaByLocalPort.clear();
        ExecutorService p = this.pool;
        this.pool = null;
        if (p != null) {
            p.shutdownNow();
        }
        acceptThread = null;
        transparentAcceptThread = null;
        revision.incrementAndGet();
    }

    public List<HttpFlow> getFlowsSnapshot() {
        synchronized (flowsLock) {
            return new ArrayList<>(flows);
        }
    }

    public void clearFlows() {
        synchronized (flowsLock) {
            flows.clear();
        }
        revision.incrementAndGet();
    }

    private void addFlow(HttpFlow flow) {
        synchronized (flowsLock) {
            if (flows.size() >= MAX_FLOWS) {
                flows.removeLast();
            }
            flows.addFirst(flow);
        }
        totalCaptured.incrementAndGet();
        revision.incrementAndGet();
    }

    private void updateFlowById(long targetId, HttpFlow updated) {
        synchronized (flowsLock) {
            if (flows.isEmpty()) return;
            List<HttpFlow> copy = new ArrayList<>(flows);
            boolean replaced = false;
            for (int i = 0; i < copy.size(); i++) {
                if (copy.get(i).id == targetId) {
                    copy.set(i, updated);
                    replaced = true;
                    break;
                }
            }
            if (replaced) {
                flows.clear();
                flows.addAll(copy);
            }
        }
        revision.incrementAndGet();
    }

    private void acceptLoop(ServerSocket ss) {
        while (running.get() && !ss.isClosed()) {
            try {
                Socket client = ss.accept();
                ExecutorService p = this.pool;
                if (p != null && !p.isShutdown()) {
                    p.execute(() -> handleClient(client));
                } else {
                    closeQuietly(client);
                }
            } catch (Throwable e) {
                if (running.get()) {
                    lastError = e.getMessage() != null ? e.getMessage() : "Accept error";
                    revision.incrementAndGet();
                }
            }
        }
    }

    private void transparentAcceptLoop(ServerSocket tss) {
        while (running.get() && !tss.isClosed()) {
            try {
                Socket client = tss.accept();
                ExecutorService p = this.pool;
                if (p != null && !p.isShutdown()) {
                    p.execute(() -> handleTransparentClient(client));
                } else {
                    closeQuietly(client);
                }
            } catch (Throwable ignored) {
                if (!running.get()) break;
            }
        }
    }

    private void handleTransparentClient(Socket client) {
        activeConnections.incrementAndGet();
        TunMeta meta = tunMetaByLocalPort.remove(client.getPort());
        if (meta == null) {
            closeQuietly(client);
            activeConnections.decrementAndGet();
            return;
        }
        if (meta.clientUid >= 0) {
            CURRENT_CLIENT_APP.set(resolveUidIdentity(meta.clientUid));
        } else {
            CURRENT_CLIENT_APP.set(AppIdentity.UNKNOWN);
        }
        try {
            client.setSoTimeout(SOCKET_TIMEOUT_MS);
            long startMs = System.currentTimeMillis();
            String resolvedHost = !meta.sniHost.isEmpty() ? meta.sniHost : lookupDnsHost(meta.dstIp);
            String displayHost = !resolvedHost.isEmpty() ? resolvedHost : meta.dstIp;
            String connectHost = !meta.dstIp.isEmpty() ? meta.dstIp : displayHost;

            if (isSelfLoopTarget(connectHost, meta.dstPort) || isSelfLoopTarget(displayHost, meta.dstPort)) {
                return;
            }

            if (meta.protocol == MitmTunBridge.PROTO_TLS) {
                if (!decryptHttps || isHostBypassed(displayHost)) {
                    handleRawTunnel(client, displayHost, connectHost, meta.dstPort, startMs);
                } else {
                    handleTlsMitm(client, displayHost, connectHost, meta.dstPort, startMs);
                }
            } else if (meta.protocol == MitmTunBridge.PROTO_HTTP) {
                InputStream rawIn = client.getInputStream();
                OutputStream clientOut = client.getOutputStream();
                HeaderBlock first = readHeaderBlock(rawIn);
                if (first == null || first.startLine.isEmpty()) return;
                String[] parts = first.startLine.split(" ");
                if (parts.length < 2) return;
                String method = parts[0].trim().toUpperCase(Locale.US);
                String target = parts[1].trim();
                String httpVer = parts.length >= 3 ? parts[2].trim() : "HTTP/1.1";
                handlePlainHttp(new BufferedInputStream(rawIn, 16384), clientOut, method, target, httpVer, first, displayHost, connectHost, meta.dstPort);
            } else {
                handleRawTunnel(client, displayHost, connectHost, meta.dstPort, startMs);
            }
        } catch (Throwable ignored) {
        } finally {
            CURRENT_CLIENT_APP.remove();
            closeQuietly(client);
            activeConnections.decrementAndGet();
        }
    }

    private void handleClient(Socket client) {
        activeConnections.incrementAndGet();
        CURRENT_CLIENT_APP.set(resolveClientApp(client));
        try {
            client.setSoTimeout(SOCKET_TIMEOUT_MS);
            InputStream rawIn = client.getInputStream();
            OutputStream clientOut = client.getOutputStream();

            HeaderBlock first = readHeaderBlock(rawIn);
            if (first == null || first.startLine.isEmpty()) {
                return;
            }

            String[] parts = first.startLine.split(" ");
            if (parts.length < 2) return;
            String method = parts[0].trim().toUpperCase(Locale.US);
            String target = parts[1].trim();
            String httpVer = parts.length >= 3 ? parts[2].trim() : "HTTP/1.1";

            if ("CONNECT".equals(method)) {
                handleConnect(client, clientOut, target);
            } else {
                handlePlainHttp(new BufferedInputStream(rawIn, 16384), clientOut, method, target, httpVer, first, "", "", 80);
            }
        } catch (Throwable ignored) {
            // Normal client disconnect or timeout
        } finally {
            CURRENT_CLIENT_APP.remove();
            closeQuietly(client);
            activeConnections.decrementAndGet();
        }
    }

    private AppIdentity resolveClientApp(Socket client) {
        if (client == null || appContext == null) return AppIdentity.UNKNOWN;
        try {
            int uid = -1;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ConnectivityManager cm = (ConnectivityManager) appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null && client.getInetAddress() != null && client.getLocalAddress() != null) {
                    InetSocketAddress clientAddr = new InetSocketAddress(client.getInetAddress(), client.getPort());
                    InetSocketAddress proxyAddr = new InetSocketAddress(client.getLocalAddress(), client.getLocalPort());
                    try {
                        uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_TCP, clientAddr, proxyAddr);
                    } catch (Throwable ignored) {}
                    if (uid < 0 || uid == Process.INVALID_UID) {
                        try {
                            uid = cm.getConnectionOwnerUid(OsConstants.IPPROTO_TCP, proxyAddr, clientAddr);
                        } catch (Throwable ignored) {}
                    }
                }
            }
            if (uid < 0 || uid == Process.INVALID_UID) {
                uid = lookupUidFromProcNet(client.getPort());
            }
            if (uid < 0 || uid == Process.INVALID_UID) return AppIdentity.UNKNOWN;
            return resolveUidIdentity(uid);
        } catch (Throwable ignored) {
            return AppIdentity.UNKNOWN;
        }
    }

    private int lookupUidFromProcNet(int clientPort) {
        if (clientPort <= 0) return -1;
        String hexPort = String.format(Locale.US, ":%04X", clientPort);
        String[] files = new String[]{"/proc/net/tcp6", "/proc/net/tcp"};
        for (String path : files) {
            try (java.io.BufferedReader br = new java.io.BufferedReader(new java.io.FileReader(path))) {
                String line = br.readLine(); // header
                while ((line = br.readLine()) != null) {
                    String trimmed = line.trim();
                    if (!trimmed.contains(hexPort)) continue;
                    String[] cols = trimmed.split("\\s+");
                    if (cols.length >= 8 && cols[1].endsWith(hexPort)) {
                        return Integer.parseInt(cols[7]);
                    }
                }
            } catch (Throwable ignored) {}
        }
        return -1;
    }

    private AppIdentity resolveUidIdentity(int uid) {
        AppIdentity cached = uidAppCache.get(uid);
        if (cached != null) return cached;
        AppIdentity res;
        if (uid == 0) {
            res = new AppIdentity("System (root)", "root", uid);
        } else if (uid == 1000) {
            res = new AppIdentity("Android System", "android", uid);
        } else {
            String pkg = "";
            String label = "";
            try {
                PackageManager pm = appContext.getPackageManager();
                String[] pkgs = pm.getPackagesForUid(uid);
                if (pkgs != null && pkgs.length > 0) {
                    pkg = pkgs[0];
                    ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                    CharSequence cs = pm.getApplicationLabel(ai);
                    label = cs != null && cs.length() > 0 ? cs.toString() : pkg;
                }
            } catch (Throwable ignored) {}
            if (label.isEmpty() && pkg.isEmpty()) {
                label = "UID " + uid;
            } else if (label.isEmpty()) {
                label = pkg;
            }
            res = new AppIdentity(label, pkg, uid);
        }
        if (uidAppCache.size() > 256) uidAppCache.clear();
        uidAppCache.put(uid, res);
        return res;
    }

    private boolean isSelfLoopTarget(String host, int port) {
        if (port != listenPort || host == null) return false;
        String h = host.trim().toLowerCase(Locale.US);
        return "127.0.0.1".equals(h) || "localhost".equals(h)
                || "::1".equals(h) || "0.0.0.0".equals(h) || "::".equals(h);
    }

    private static void pipeRawStreams(InputStream in, OutputStream out) {
        byte[] buf = new byte[16384];
        try {
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                out.flush();
            }
        } catch (Throwable ignored) {}
    }

    private void handleConnect(Socket client, OutputStream clientOut, String authority) {
        long startMs = System.currentTimeMillis();
        String host = authority;
        int port = 443;
        int colon = authority.lastIndexOf(':');
        if (colon > 0 && !authority.endsWith("]")) {
            host = authority.substring(0, colon);
            try {
                port = Integer.parseInt(authority.substring(colon + 1));
            } catch (NumberFormatException ignored) {
                port = 443;
            }
        }
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }

        if (isSelfLoopTarget(host, port)) {
            try {
                clientOut.write("HTTP/1.1 508 Loop Detected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                clientOut.flush();
            } catch (IOException ignored) {}
            return;
        }

        try {
            clientOut.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: Fortify-Local-Proxy\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            clientOut.flush();
        } catch (IOException e) {
            return;
        }

        if (!decryptHttps || isHostBypassed(host)) {
            handleRawTunnel(client, host, host, port, startMs);
            return;
        }
        handleTlsMitm(client, host, host, port, startMs);
    }

    private void handleTlsMitm(Socket client, String host, String connectHost, int port, long startMs) {
        SSLSocket mitmClient = null;
        SSLSocket upstreamSsl = null;
        boolean handshakeDone = false;
        try {
            SSLContext hostCtx = certAuthority.getSslContextForHost(host);
            mitmClient = (SSLSocket) hostCtx.getSocketFactory()
                    .createSocket(client, host, port, true);
            mitmClient.setUseClientMode(false);
            mitmClient.setSoTimeout(SOCKET_TIMEOUT_MS);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                try {
                    SSLParameters cParams = mitmClient.getSSLParameters();
                    cParams.setApplicationProtocols(new String[]{"http/1.1"});
                    mitmClient.setSSLParameters(cParams);
                } catch (Throwable ignored) {}
            }
            mitmClient.startHandshake();

            Socket rawUpstream = new Socket(Proxy.NO_PROXY);
            protectSocket(rawUpstream);
            String dialHost = (connectHost != null && !connectHost.isEmpty()) ? connectHost : host;
            rawUpstream.connect(new InetSocketAddress(dialHost, port), 15_000);
            rawUpstream.setSoTimeout(SOCKET_TIMEOUT_MS);
            SSLSocketFactory upstreamFactory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            upstreamSsl = (SSLSocket) upstreamFactory.createSocket(rawUpstream, host, port, true);
            upstreamSsl.setSoTimeout(SOCKET_TIMEOUT_MS);
            try {
                SSLParameters params = upstreamSsl.getSSLParameters();
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N && !MitmCertAuthority.isIpLiteral(host)) {
                    params.setServerNames(Collections.singletonList(new SNIHostName(host)));
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    params.setApplicationProtocols(new String[]{"http/1.1"});
                }
                upstreamSsl.setSSLParameters(params);
            } catch (Throwable ignored) {}
            upstreamSsl.startHandshake();
            handshakeDone = true;

            BufferedInputStream decIn = new BufferedInputStream(mitmClient.getInputStream(), 16384);
            OutputStream decOut = mitmClient.getOutputStream();
            BufferedInputStream upIn = new BufferedInputStream(upstreamSsl.getInputStream(), 16384);
            OutputStream upOut = upstreamSsl.getOutputStream();

            // Persistent HTTP/1.1 loop over decrypted TLS connection
            while (running.get() && !mitmClient.isClosed() && !upstreamSsl.isClosed()) {
                HeaderBlock reqHead = readHeaderBlock(decIn);
                if (reqHead == null || reqHead.startLine.isEmpty()) break;

                long reqStart = System.currentTimeMillis();
                String[] reqParts = reqHead.startLine.split(" ");
                if (reqParts.length < 2) break;
                String method = reqParts[0].trim().toUpperCase(Locale.US);
                String path = reqParts[1].trim();
                String version = reqParts.length >= 3 ? reqParts[2].trim() : "HTTP/1.1";

                BodyData reqBody = readBody(decIn, reqHead.headers, false);
                byte[] reqWire = buildRequestBytes(method, path, version, reqHead.headers, reqBody.wireBytes);
                String tlsFullUrl = buildUrl("https", host, port, path);
                ResponseRule skipRule = findMatchingRule(method, tlsFullUrl);
                if (skipRule != null && skipRule.skipServer) {
                    deliverMockRuleResponse(decOut, "https", method, host, port, path, reqStart, reqWire.length, reqHead, reqBody, skipRule);
                    String reqConnMock = getHeader(reqHead.headers, "connection").toLowerCase(Locale.US);
                    if (reqConnMock.contains("close")) break;
                    continue;
                }
                upOut.write(reqWire);
                upOut.flush();

                HeaderBlock respHead = readHeaderBlock(upIn);
                if (respHead == null || respHead.startLine.isEmpty()) {
                    recordErrorFlow("https", method, host, port, path, reqStart, reqHead.headers,
                            formatBodyPreview(reqBody.decodedBytes, getHeader(reqHead.headers, "content-type"),
                                    getHeader(reqHead.headers, "content-encoding")),
                            "Upstream closed connection without response");
                    break;
                }

                int statusCode = parseStatusCode(respHead.startLine);
                String statusMsg = parseStatusMessage(respHead.startLine);
                boolean bodyless = "HEAD".equals(method) || statusCode == 204 || statusCode == 304
                        || (statusCode >= 100 && statusCode < 200);
                BodyData respBody = bodyless
                        ? BodyData.empty()
                        : readBody(upIn, respHead.headers, true);

                boolean delivered = deliverResponseAndRecord(
                        decOut,
                        "https",
                        method,
                        host,
                        port,
                        path,
                        reqStart,
                        reqWire.length,
                        reqHead,
                        reqBody,
                        respHead,
                        respBody,
                        statusCode,
                        statusMsg
                );
                if (!delivered) {
                    break;
                }

                if (statusCode == 101) {
                    Thread wsUp = new Thread(() -> pipeRawStreams(decIn, upOut), "Fortify-WS-Up");
                    wsUp.setDaemon(true);
                    wsUp.start();
                    pipeRawStreams(upIn, decOut);
                    try { wsUp.join(3000); } catch (InterruptedException ignored) {}
                    break;
                }

                String reqConn = getHeader(reqHead.headers, "connection").toLowerCase(Locale.US);
                String respConn = getHeader(respHead.headers, "connection").toLowerCase(Locale.US);
                if (reqConn.contains("close") || respConn.contains("close") || respBody.readUntilEof) {
                    break;
                }
            }
        } catch (Throwable e) {
            // Once TLS handshake succeeded, idle keep-alive timeout / EOF / peer close is normal, NOT a TLS error
            if (handshakeDone) {
                return;
            }
            String msg = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            boolean isTimeout = (e instanceof java.net.SocketTimeoutException)
                    || (msg != null && msg.toLowerCase(Locale.US).contains("timed out"));
            boolean autoBypassedNow = false;
            if (autoBypassPinned && !isTimeout && host != null && !host.isEmpty()) {
                addBypassedHost(host);
                autoBypassedNow = true;
            }
            addFlow(new HttpFlow(
                    flowIdSeq.getAndIncrement(),
                    startMs,
                    "https",
                    "CONNECT",
                    host,
                    port,
                    "/",
                    buildUrl("https", host, port, "/"),
                    0,
                    isTimeout ? "Timeout" : "TLS Error",
                    "",
                    Math.max(1L, System.currentTimeMillis() - startMs),
                    0,
                    0,
                    false,
                    isTimeout
                            ? ("Connection timed out before TLS handshake (" + msg + ").")
                            : ("TLS handshake failed (" + msg + ")." + (autoBypassedNow ? " Host auto-added to Tunnel Bypass — retry will pass through cleanly." : " Install Fortify Debug CA or bypass this host.")),
                    Collections.emptyMap(),
                    Collections.emptyMap(),
                    "",
                    ""
            ));
        } finally {
            closeQuietly(upstreamSsl);
            closeQuietly(mitmClient);
        }
    }

    private void handleRawTunnel(Socket client, String host, String connectHost, int port, long startMs) {
        Socket upstream = null;
        long tunnelFlowId = -1L;
        try {
            upstream = new Socket(Proxy.NO_PROXY);
            protectSocket(upstream);
            String dialHost = (connectHost != null && !connectHost.isEmpty()) ? connectHost : host;
            upstream.connect(new InetSocketAddress(dialHost, port), 15_000);
            upstream.setSoTimeout(SOCKET_TIMEOUT_MS);

            tunnelFlowId = flowIdSeq.getAndIncrement();
            addFlow(new HttpFlow(
                    tunnelFlowId,
                    startMs,
                    "tunnel",
                    "CONNECT",
                    host,
                    port,
                    "/",
                    buildUrl("https", host, port, "/"),
                    200,
                    "Tunnel (Live)",
                    "application/octet-stream",
                    Math.max(1L, System.currentTimeMillis() - startMs),
                    0L,
                    0L,
                    false,
                    "",
                    Collections.emptyMap(),
                    Collections.emptyMap(),
                    "[Active encrypted/raw tunnel — live connection]",
                    "[Streaming data through tunnel...]"
            ));

            Socket finalUpstream = upstream;
            AtomicLong upBytes = new AtomicLong(0);
            AtomicLong downBytes = new AtomicLong(0);

            Thread c2s = new Thread(() -> pipeStream(client, finalUpstream, upBytes), "Fortify-Tunnel-Up");
            c2s.setDaemon(true);
            c2s.start();
            pipeStream(finalUpstream, client, downBytes);
            try {
                c2s.join(3000);
            } catch (InterruptedException ignored) {
            }

            updateFlowById(tunnelFlowId, new HttpFlow(
                    tunnelFlowId,
                    startMs,
                    "tunnel",
                    "CONNECT",
                    host,
                    port,
                    "/",
                    buildUrl("https", host, port, "/"),
                    200,
                    "Tunnelled",
                    "application/octet-stream",
                    Math.max(1L, System.currentTimeMillis() - startMs),
                    upBytes.get(),
                    downBytes.get(),
                    false,
                    "",
                    Collections.emptyMap(),
                    Collections.emptyMap(),
                    "[Encrypted TLS tunnel — enable Decrypt HTTPS to inspect]",
                    "[Encrypted TLS tunnel — " + formatBytes(downBytes.get()) + " transferred]"
            ));
        } catch (Throwable e) {
            addFlow(new HttpFlow(
                    flowIdSeq.getAndIncrement(),
                    startMs,
                    "tunnel",
                    "CONNECT",
                    host,
                    port,
                    "/",
                    buildUrl("https", host, port, "/"),
                    502,
                    "Tunnel Failed",
                    "",
                    Math.max(1L, System.currentTimeMillis() - startMs),
                    0,
                    0,
                    false,
                    e.getMessage() != null ? e.getMessage() : "Connect failed",
                    Collections.emptyMap(),
                    Collections.emptyMap(),
                    "",
                    ""
            ));
        } finally {
            closeQuietly(upstream);
        }
    }

    private void handlePlainHttp(
            BufferedInputStream clientIn,
            OutputStream clientOut,
            String method,
            String target,
            String version,
            HeaderBlock reqHead,
            String fallbackDisplayHost,
            String fallbackConnectHost,
            int fallbackPort
    ) {
        long reqStart = System.currentTimeMillis();
        String host = "";
        int port = fallbackPort > 0 ? fallbackPort : 80;
        String path = target;

        try {
            if (target.startsWith("http://") || target.startsWith("https://")) {
                URI uri = URI.create(target);
                host = uri.getHost() != null ? uri.getHost() : "";
                port = uri.getPort() > 0 ? uri.getPort() : 80;
                String rawPath = uri.getRawPath();
                String rawQuery = uri.getRawQuery();
                path = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
                if (rawQuery != null && !rawQuery.isEmpty()) {
                    path = path + "?" + rawQuery;
                }
            }
            if (host.isEmpty()) {
                String hostHdr = getHeader(reqHead.headers, "host");
                int colon = hostHdr.lastIndexOf(':');
                if (colon > 0 && !hostHdr.endsWith("]")) {
                    host = hostHdr.substring(0, colon);
                    try {
                        port = Integer.parseInt(hostHdr.substring(colon + 1));
                    } catch (NumberFormatException ignored) {
                        port = 80;
                    }
                } else {
                    host = hostHdr;
                }
            }
        } catch (Throwable ignored) {
        }

        if (host.isEmpty() && fallbackDisplayHost != null && !fallbackDisplayHost.isEmpty()) {
            host = fallbackDisplayHost;
        }
        if (host.isEmpty()) return;
        if (isSelfLoopTarget(host, port)) {
            try {
                clientOut.write("HTTP/1.1 508 Loop Detected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                clientOut.flush();
            } catch (IOException ignored) {}
            return;
        }

        Socket upstream = null;
        try {
            BodyData reqBody = readBody(clientIn, reqHead.headers, false);
            String plainFullUrl = buildUrl("http", host, port, path);
            ResponseRule skipRule = findMatchingRule(method, plainFullUrl);
            if (skipRule != null && skipRule.skipServer) {
                byte[] reqWireMock = buildRequestBytes(method, path, version, reqHead.headers, reqBody.wireBytes);
                deliverMockRuleResponse(clientOut, "http", method, host, port, path, reqStart, reqWireMock.length, reqHead, reqBody, skipRule);
                return;
            }
            upstream = new Socket(Proxy.NO_PROXY);
            protectSocket(upstream);
            String dialHost = (fallbackConnectHost != null && !fallbackConnectHost.isEmpty()) ? fallbackConnectHost : host;
            upstream.connect(new InetSocketAddress(dialHost, port), 15_000);
            upstream.setSoTimeout(SOCKET_TIMEOUT_MS);

            OutputStream upOut = upstream.getOutputStream();
            BufferedInputStream upIn = new BufferedInputStream(upstream.getInputStream(), 16384);

            byte[] reqWire = buildRequestBytes(method, path, version, reqHead.headers, reqBody.wireBytes);
            upOut.write(reqWire);
            upOut.flush();

            HeaderBlock respHead = readHeaderBlock(upIn);
            if (respHead == null || respHead.startLine.isEmpty()) {
                recordErrorFlow("http", method, host, port, path, reqStart, reqHead.headers,
                        formatBodyPreview(reqBody.decodedBytes, getHeader(reqHead.headers, "content-type"),
                                getHeader(reqHead.headers, "content-encoding")),
                        "Empty response from upstream");
                return;
            }

            int statusCode = parseStatusCode(respHead.startLine);
            String statusMsg = parseStatusMessage(respHead.startLine);
            boolean bodyless = "HEAD".equals(method) || statusCode == 204 || statusCode == 304
                    || (statusCode >= 100 && statusCode < 200);
            BodyData respBody = bodyless
                    ? BodyData.empty()
                    : readBody(upIn, respHead.headers, true);

            deliverResponseAndRecord(
                    clientOut,
                    "http",
                    method,
                    host,
                    port,
                    path,
                    reqStart,
                    reqWire.length,
                    reqHead,
                    reqBody,
                    respHead,
                    respBody,
                    statusCode,
                    statusMsg
            );
        } catch (Throwable e) {
            recordErrorFlow("http", method, host, port, path, reqStart, reqHead.headers, "",
                    e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
        } finally {
            closeQuietly(upstream);
        }
    }

    private void deliverMockRuleResponse(
            OutputStream clientOut,
            String scheme,
            String method,
            String host,
            int port,
            String path,
            long reqStart,
            long reqWireLen,
            HeaderBlock reqHead,
            BodyData reqBody,
            ResponseRule rule
    ) throws IOException {
        String fullUrl = buildUrl(scheme, host, port, path);
        String reqCt = getHeader(reqHead.headers, "content-type");
        String reqCe = getHeader(reqHead.headers, "content-encoding");
        String reqBodyPreview = formatBodyPreview(reqBody.decodedBytes, reqCt, reqCe);

        boolean bodyless = "HEAD".equals(method)
                || rule.statusCode == 204
                || rule.statusCode == 304
                || (rule.statusCode >= 100 && rule.statusCode < 200);
        byte[] bodyBytes = bodyless ? new byte[0] : rule.responseBody.getBytes(StandardCharsets.UTF_8);
        Map<String, String> parsedHeaders = parseHeadersText(rule.responseHeaders);
        if (getHeader(parsedHeaders, "content-type").isEmpty() && !bodyless) {
            parsedHeaders.put("Content-Type", "application/json; charset=utf-8");
        }
        Map<String, String> normalizedHeaders = normalizeEditedTextHeaders(parsedHeaders, bodyBytes.length, bodyless);
        byte[] headBytes = buildEditedResponseHeaderBytes(
                "HTTP/1.1",
                rule.statusCode,
                rule.statusMessage,
                normalizedHeaders,
                bodyBytes.length,
                bodyless,
                true
        );
        clientOut.write(headBytes);
        if (bodyBytes.length > 0) {
            clientOut.write(bodyBytes);
        }
        clientOut.flush();

        long elapsed = Math.max(1L, System.currentTimeMillis() - reqStart);
        String respCt = getHeader(normalizedHeaders, "content-type");
        addFlow(new HttpFlow(
                flowIdSeq.getAndIncrement(),
                reqStart,
                scheme,
                method,
                host,
                port,
                path,
                fullUrl,
                rule.statusCode,
                rule.statusMessage,
                respCt,
                elapsed,
                reqWireLen,
                headBytes.length + bodyBytes.length,
                true,
                "",
                reqHead.headers,
                normalizedHeaders,
                reqBodyPreview,
                rule.responseBody,
                false,
                true
        ));
    }

    private boolean deliverResponseAndRecord(
            OutputStream clientOut,
            String scheme,
            String method,
            String host,
            int port,
            String path,
            long reqStart,
            long reqWireLen,
            HeaderBlock reqHead,
            BodyData reqBody,
            HeaderBlock respHead,
            BodyData respBody,
            int statusCode,
            String statusMsg
    ) throws IOException {
        String fullUrl = buildUrl(scheme, host, port, path);
        String respCt = getHeader(respHead.headers, "content-type");
        String respCe = getHeader(respHead.headers, "content-encoding");
        String reqCt = getHeader(reqHead.headers, "content-type");
        String reqCe = getHeader(reqHead.headers, "content-encoding");
        String reqBodyPreview = formatBodyPreview(reqBody.decodedBytes, reqCt, reqCe);
        String respBodyPreview = formatBodyPreview(respBody.decodedBytes, respCt, respCe);

        long flowId = flowIdSeq.getAndIncrement();
        ResponseRule matchedRule = findMatchingRule(method, fullUrl);
        if (matchedRule != null) {
            boolean ruleBodyless = "HEAD".equals(method)
                    || matchedRule.statusCode == 204
                    || matchedRule.statusCode == 304
                    || (matchedRule.statusCode >= 100 && matchedRule.statusCode < 200);
            byte[] ruleBodyBytes = ruleBodyless
                    ? new byte[0]
                    : matchedRule.responseBody.getBytes(StandardCharsets.UTF_8);
            Map<String, String> baseHeaders = matchedRule.responseHeaders.trim().isEmpty()
                    ? new LinkedHashMap<>(respHead.headers)
                    : parseHeadersText(matchedRule.responseHeaders);
            Map<String, String> normalizedHeaders = normalizeEditedTextHeaders(
                    baseHeaders, ruleBodyBytes.length, ruleBodyless
            );
            byte[] ruleHeadBytes = buildEditedResponseHeaderBytes(
                    parseHttpVersion(respHead.startLine),
                    matchedRule.statusCode,
                    matchedRule.statusMessage,
                    normalizedHeaders,
                    ruleBodyBytes.length,
                    ruleBodyless,
                    true
            );
            clientOut.write(ruleHeadBytes);
            if (ruleBodyBytes.length > 0) {
                clientOut.write(ruleBodyBytes);
            }
            clientOut.flush();

            long elapsed = Math.max(1L, System.currentTimeMillis() - reqStart);
            String ruleCt = getHeader(normalizedHeaders, "content-type");
            addFlow(new HttpFlow(
                    flowId,
                    reqStart,
                    scheme,
                    method,
                    host,
                    port,
                    path,
                    fullUrl,
                    matchedRule.statusCode,
                    matchedRule.statusMessage,
                    ruleCt,
                    elapsed,
                    reqWireLen,
                    ruleHeadBytes.length + ruleBodyBytes.length,
                    true,
                    "",
                    reqHead.headers,
                    normalizedHeaders,
                    reqBodyPreview,
                    matchedRule.responseBody,
                    false,
                    true
            ));
            return true;
        }

        boolean shouldHold = holdResponses
                && running.get()
                && statusCode != 101
                && !(statusCode >= 100 && statusCode < 200);

        if (!shouldHold) {
            clientOut.write(respHead.rawBytes);
            if (respBody.wireBytes.length > 0) {
                clientOut.write(respBody.wireBytes);
            }
            clientOut.flush();

            long elapsed = Math.max(1L, System.currentTimeMillis() - reqStart);
            addFlow(new HttpFlow(
                    flowId,
                    reqStart,
                    scheme,
                    method,
                    host,
                    port,
                    path,
                    fullUrl,
                    statusCode,
                    statusMsg,
                    respCt,
                    elapsed,
                    reqWireLen,
                    respHead.rawBytes.length + respBody.wireBytes.length,
                    true,
                    "",
                    reqHead.headers,
                    respHead.headers,
                    reqBodyPreview,
                    respBodyPreview,
                    false,
                    false
            ));
            return true;
        }

        EditableBody editable = decodeBodyForEditing(respBody.decodedBytes, respCt, respCe);
        String httpVer = parseHttpVersion(respHead.startLine);
        HeldResponse hr = new HeldResponse(
                flowId,
                reqStart,
                scheme,
                method,
                host,
                port,
                path,
                fullUrl,
                httpVer,
                statusCode,
                statusMsg,
                reqHead.headers,
                reqBodyPreview,
                respHead.headers,
                respHead.rawBytes,
                respBody.wireBytes,
                editable.text,
                editable.binary
        );

        synchronized (heldLock) {
            heldResponses.put(flowId, hr);
        }

        addFlow(new HttpFlow(
                flowId,
                reqStart,
                scheme,
                method,
                host,
                port,
                path,
                fullUrl,
                statusCode,
                statusMsg,
                respCt,
                Math.max(1L, System.currentTimeMillis() - reqStart),
                reqWireLen,
                respHead.rawBytes.length + respBody.wireBytes.length,
                true,
                "",
                reqHead.headers,
                respHead.headers,
                reqBodyPreview,
                respBodyPreview,
                true,
                false
        ));

        try {
            hr.latch.await(HELD_RESPONSE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        } finally {
            synchronized (heldLock) {
                heldResponses.remove(flowId);
            }
        }

        int finalStatus = statusCode;
        String finalStatusMsg = statusMsg;
        Map<String, String> finalHeaders = respHead.headers;
        String finalBodyPreview = respBodyPreview;
        boolean wasModified = hr.modified;
        byte[] outHeadBytes;
        byte[] outBodyBytes;

        if (wasModified) {
            finalStatus = hr.editedStatusCode;
            finalStatusMsg = hr.editedStatusMessage != null ? hr.editedStatusMessage : "";
            Map<String, String> editedHeaders = hr.editedResponseHeaders != null
                    ? new LinkedHashMap<>(hr.editedResponseHeaders)
                    : new LinkedHashMap<>(respHead.headers);
            boolean finalBodyless = "HEAD".equals(method)
                    || finalStatus == 204
                    || finalStatus == 304
                    || (finalStatus >= 100 && finalStatus < 200);
            if (hr.binaryBody) {
                outBodyBytes = finalBodyless ? new byte[0] : hr.originalBodyWireBytes;
                outHeadBytes = buildEditedResponseHeaderBytes(
                        hr.httpVersion,
                        finalStatus,
                        finalStatusMsg,
                        editedHeaders,
                        outBodyBytes.length,
                        finalBodyless,
                        true
                );
                finalHeaders = editedHeaders;
            } else {
                String editedStr = hr.editedResponseBody != null ? hr.editedResponseBody : "";
                outBodyBytes = finalBodyless ? new byte[0] : editedStr.getBytes(StandardCharsets.UTF_8);
                Map<String, String> normalizedHeaders = normalizeEditedTextHeaders(
                        editedHeaders, outBodyBytes.length, finalBodyless
                );
                outHeadBytes = buildEditedResponseHeaderBytes(
                        hr.httpVersion,
                        finalStatus,
                        finalStatusMsg,
                        normalizedHeaders,
                        outBodyBytes.length,
                        finalBodyless,
                        true
                );
                finalHeaders = normalizedHeaders;
                finalBodyPreview = editedStr;
            }
        } else {
            outHeadBytes = respHead.rawBytes;
            outBodyBytes = respBody.wireBytes;
        }

        String finalCt = getHeader(finalHeaders, "content-type");
        try {
            clientOut.write(outHeadBytes);
            if (outBodyBytes.length > 0) {
                clientOut.write(outBodyBytes);
            }
            clientOut.flush();

            long elapsed = Math.max(1L, System.currentTimeMillis() - reqStart);
            updateFlowById(flowId, new HttpFlow(
                    flowId,
                    reqStart,
                    scheme,
                    method,
                    host,
                    port,
                    path,
                    fullUrl,
                    finalStatus,
                    finalStatusMsg,
                    finalCt,
                    elapsed,
                    reqWireLen,
                    outHeadBytes.length + outBodyBytes.length,
                    true,
                    "",
                    reqHead.headers,
                    finalHeaders,
                    reqBodyPreview,
                    finalBodyPreview,
                    false,
                    wasModified
            ));
            return true;
        } catch (IOException writeErr) {
            long elapsed = Math.max(1L, System.currentTimeMillis() - reqStart);
            String errMsg = writeErr.getMessage() != null ? writeErr.getMessage() : writeErr.getClass().getSimpleName();
            updateFlowById(flowId, new HttpFlow(
                    flowId,
                    reqStart,
                    scheme,
                    method,
                    host,
                    port,
                    path,
                    fullUrl,
                    finalStatus,
                    finalStatusMsg,
                    finalCt,
                    elapsed,
                    reqWireLen,
                    0,
                    true,
                    "Client closed connection before held response was sent (" + errMsg + ")",
                    reqHead.headers,
                    finalHeaders,
                    reqBodyPreview,
                    finalBodyPreview,
                    false,
                    wasModified
            ));
            return false;
        }
    }

    private static final class EditableBody {
        final String text;
        final boolean binary;

        EditableBody(String text, boolean binary) {
            this.text = text;
            this.binary = binary;
        }
    }

    private static EditableBody decodeBodyForEditing(byte[] raw, String contentType, String contentEncoding) {
        if (raw == null || raw.length == 0) {
            return new EditableBody("", false);
        }
        byte[] data = raw;
        String ce = contentEncoding != null ? contentEncoding.toLowerCase(Locale.US) : "";
        if (ce.contains("gzip")) {
            try (GZIPInputStream gis = new GZIPInputStream(new ByteArrayInputStream(raw));
                 ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = gis.read(buf)) > 0 && out.size() < MAX_BODY_CAPTURE) {
                    out.write(buf, 0, Math.min(n, MAX_BODY_CAPTURE - out.size()));
                }
                data = out.toByteArray();
            } catch (Throwable ignored) {
                return new EditableBody("", true);
            }
        } else if (ce.contains("br") || ce.contains("deflate") || ce.contains("zstd")) {
            return new EditableBody("", true);
        }

        String ct = contentType != null ? contentType.toLowerCase(Locale.US) : "";
        boolean likelyBinary = ct.startsWith("image/") || ct.startsWith("video/") || ct.startsWith("audio/")
                || ct.contains("octet-stream") || ct.contains("protobuf") || ct.contains("zip") || ct.contains("pdf");
        if (likelyBinary) {
            return new EditableBody("", true);
        }

        int len = Math.min(data.length, MAX_BODY_CAPTURE);
        int nonPrintable = 0;
        int checkLen = Math.min(len, 512);
        for (int i = 0; i < checkLen; i++) {
            int b = data[i] & 0xFF;
            if (b == 0 || (b < 0x09) || (b > 0x0D && b < 0x20)) {
                nonPrintable++;
            }
        }
        if (checkLen > 0 && (nonPrintable * 100 / checkLen) > 20) {
            return new EditableBody("", true);
        }
        return new EditableBody(new String(data, 0, len, StandardCharsets.UTF_8), false);
    }

    public static Map<String, String> normalizeEditedTextHeaders(
            Map<String, String> headers, int bodyByteLength, boolean bodyless
    ) {
        Map<String, String> out = new LinkedHashMap<>();
        if (headers != null) {
            for (Map.Entry<String, String> e : headers.entrySet()) {
                String k = e.getKey();
                if (k == null || k.trim().isEmpty()) continue;
                String kl = k.trim().toLowerCase(Locale.US);
                if (kl.equals("transfer-encoding") || kl.equals("content-encoding") || kl.equals("content-length")) {
                    continue;
                }
                out.put(k.trim(), e.getValue() != null ? e.getValue().trim() : "");
            }
        }
        if (!bodyless) {
            out.put("Content-Length", String.valueOf(Math.max(0, bodyByteLength)));
        }
        return out;
    }

    public static byte[] buildEditedResponseHeaderBytes(
            String httpVersion,
            int statusCode,
            String statusMessage,
            Map<String, String> headers,
            int bodyByteLength,
            boolean bodyless,
            boolean keepRawEncodingHeaders
    ) {
        String ver = (httpVersion == null || httpVersion.trim().isEmpty()) ? "HTTP/1.1" : httpVersion.trim();
        String msg = statusMessage != null ? statusMessage.trim() : "";
        StringBuilder sb = new StringBuilder();
        sb.append(ver).append(' ').append(statusCode);
        if (!msg.isEmpty()) {
            sb.append(' ').append(msg);
        }
        sb.append("\r\n");

        Map<String, String> toWrite = keepRawEncodingHeaders
                ? (headers != null ? headers : Collections.emptyMap())
                : normalizeEditedTextHeaders(headers, bodyByteLength, bodyless);

        for (Map.Entry<String, String> e : toWrite.entrySet()) {
            if (e.getKey() == null || e.getKey().trim().isEmpty()) continue;
            sb.append(e.getKey().trim()).append(": ")
                    .append(e.getValue() != null ? e.getValue().trim() : "")
                    .append("\r\n");
        }
        sb.append("\r\n");
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    public static Map<String, String> parseHeadersText(String text) {
        Map<String, String> map = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return map;
        String[] lines = text.split("\r?\n");
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty()) continue;
            int idx = line.indexOf(':');
            if (idx > 0) {
                String k = line.substring(0, idx).trim();
                String v = line.substring(idx + 1).trim();
                if (!k.isEmpty()) {
                    map.put(k, v);
                }
            }
        }
        return map;
    }

    public static String formatHeadersText(Map<String, String> headers) {
        if (headers == null || headers.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : headers.entrySet()) {
            sb.append(e.getKey()).append(": ").append(e.getValue() != null ? e.getValue() : "").append("\n");
        }
        if (sb.length() > 0 && sb.charAt(sb.length() - 1) == '\n') {
            sb.setLength(sb.length() - 1);
        }
        return sb.toString();
    }

    private static String parseHttpVersion(String startLine) {
        if (startLine == null || startLine.isEmpty()) return "HTTP/1.1";
        String[] p = startLine.trim().split(" ");
        if (p.length >= 1 && p[0].toUpperCase(Locale.US).startsWith("HTTP/")) {
            return p[0].trim();
        }
        return "HTTP/1.1";
    }

    private void recordErrorFlow(
            String scheme, String method, String host, int port, String path,
            long startMs, Map<String, String> reqHeaders, String reqBody, String err
    ) {
        addFlow(new HttpFlow(
                flowIdSeq.getAndIncrement(),
                startMs,
                scheme,
                method,
                host,
                port,
                path,
                buildUrl(scheme, host, port, path),
                502,
                "Proxy Error",
                "",
                Math.max(1L, System.currentTimeMillis() - startMs),
                0,
                0,
                false,
                err,
                reqHeaders,
                Collections.emptyMap(),
                reqBody,
                ""
        ));
    }

    // ---- HTTP Parsing & Wire Helpers ----

    private static final class HeaderBlock {
        final String startLine;
        final Map<String, String> headers;
        final byte[] rawBytes;

        HeaderBlock(String startLine, Map<String, String> headers, byte[] rawBytes) {
            this.startLine = startLine;
            this.headers = headers;
            this.rawBytes = rawBytes;
        }
    }

    private static final class BodyData {
        final byte[] wireBytes;
        final byte[] decodedBytes;
        final boolean readUntilEof;

        BodyData(byte[] wireBytes, byte[] decodedBytes, boolean readUntilEof) {
            this.wireBytes = wireBytes;
            this.decodedBytes = decodedBytes;
            this.readUntilEof = readUntilEof;
        }

        static BodyData empty() {
            return new BodyData(new byte[0], new byte[0], false);
        }
    }

    private static HeaderBlock readHeaderBlock(InputStream in) throws IOException {
        ByteArrayOutputStream raw = new ByteArrayOutputStream(1024);
        int prev3 = -1, prev2 = -1, prev1 = -1;
        while (raw.size() < MAX_HEADER_BYTES) {
            int b = in.read();
            if (b == -1) {
                if (raw.size() == 0) return null;
                break;
            }
            raw.write(b);
            if (prev3 == '\r' && prev2 == '\n' && prev1 == '\r' && b == '\n') {
                break;
            }
            prev3 = prev2;
            prev2 = prev1;
            prev1 = b;
        }
        byte[] rawBytes = raw.toByteArray();
        String text = new String(rawBytes, StandardCharsets.ISO_8859_1);
        String[] lines = text.split("\r\n");
        if (lines.length == 0) return null;
        String startLine = lines[0].trim();
        Map<String, String> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) break;
            int idx = line.indexOf(':');
            if (idx > 0) {
                String k = line.substring(0, idx).trim();
                String v = line.substring(idx + 1).trim();
                if (headers.containsKey(k)) {
                    headers.put(k, headers.get(k) + ", " + v);
                } else {
                    headers.put(k, v);
                }
            }
        }
        return new HeaderBlock(startLine, headers, rawBytes);
    }

    private static BodyData readBody(InputStream in, Map<String, String> headers, boolean allowEofRead) throws IOException {
        String te = getHeader(headers, "transfer-encoding").toLowerCase(Locale.US);
        if (te.contains("chunked")) {
            return readChunkedBody(in);
        }
        String clStr = getHeader(headers, "content-length");
        if (!clStr.isEmpty()) {
            long cl = 0;
            try {
                cl = Long.parseLong(clStr.trim());
            } catch (NumberFormatException ignored) {
                cl = 0;
            }
            if (cl <= 0) return BodyData.empty();
            long capped = Math.min(cl, MAX_IN_MEMORY_BODY);
            ByteArrayOutputStream wire = new ByteArrayOutputStream((int) Math.min(capped, 65536));
            byte[] buf = new byte[8192];
            long remaining = capped;
            while (remaining > 0) {
                int toRead = (int) Math.min(buf.length, remaining);
                int n = in.read(buf, 0, toRead);
                if (n <= 0) break;
                wire.write(buf, 0, n);
                remaining -= n;
            }
            byte[] data = wire.toByteArray();
            return new BodyData(data, data, cl > MAX_IN_MEMORY_BODY);
        }

        if (allowEofRead) {
            String conn = getHeader(headers, "connection").toLowerCase(Locale.US);
            if (conn.contains("close")) {
                ByteArrayOutputStream wire = new ByteArrayOutputStream(4096);
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0 && wire.size() < MAX_IN_MEMORY_BODY) {
                    int keep = (int) Math.min(n, MAX_IN_MEMORY_BODY - wire.size());
                    wire.write(buf, 0, keep);
                }
                byte[] data = wire.toByteArray();
                return new BodyData(data, data, true);
            }
        }
        return BodyData.empty();
    }

    private static BodyData readChunkedBody(InputStream in) throws IOException {
        ByteArrayOutputStream wire = new ByteArrayOutputStream(4096);
        ByteArrayOutputStream decoded = new ByteArrayOutputStream(4096);
        while (true) {
            String sizeLine = readLineCrlf(in, wire);
            if (sizeLine == null) break;
            String hex = sizeLine.trim();
            int semi = hex.indexOf(';');
            if (semi >= 0) hex = hex.substring(0, semi).trim();
            int chunkSize;
            try {
                chunkSize = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                break;
            }
            if (chunkSize == 0) {
                // Consume trailing headers until empty CRLF
                while (true) {
                    String trailer = readLineCrlf(in, wire);
                    if (trailer == null || trailer.isEmpty()) break;
                }
                break;
            }
            byte[] buf = new byte[Math.min(chunkSize, 8192)];
            int remaining = chunkSize;
            while (remaining > 0) {
                int n = in.read(buf, 0, Math.min(buf.length, remaining));
                if (n <= 0) break;
                wire.write(buf, 0, n);
                if (decoded.size() < MAX_BODY_CAPTURE) {
                    int keep = Math.min(n, MAX_BODY_CAPTURE - decoded.size());
                    decoded.write(buf, 0, keep);
                }
                remaining -= n;
            }
            // Read chunk trailing CRLF
            readLineCrlf(in, wire);
        }
        return new BodyData(wire.toByteArray(), decoded.toByteArray(), false);
    }

    private static String readLineCrlf(InputStream in, ByteArrayOutputStream wireOut) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream(64);
        int prev = -1;
        while (true) {
            int b = in.read();
            if (b == -1) {
                if (line.size() == 0) return null;
                break;
            }
            wireOut.write(b);
            if (b == '\n' && prev == '\r') {
                byte[] arr = line.toByteArray();
                return new String(arr, 0, Math.max(0, arr.length - 1), StandardCharsets.ISO_8859_1);
            }
            line.write(b);
            prev = b;
        }
        return new String(line.toByteArray(), StandardCharsets.ISO_8859_1);
    }

    private static byte[] buildRequestBytes(
            String method, String path, String version,
            Map<String, String> headers, byte[] bodyWire
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(path).append(' ').append(version).append("\r\n");
        for (Map.Entry<String, String> e : headers.entrySet()) {
            String kLower = e.getKey().toLowerCase(Locale.US);
            if (kLower.equals("proxy-connection") || kLower.equals("proxy-authorization")) continue;
            sb.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
        }
        sb.append("\r\n");
        byte[] headBytes = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        if (bodyWire == null || bodyWire.length == 0) return headBytes;
        byte[] all = new byte[headBytes.length + bodyWire.length];
        System.arraycopy(headBytes, 0, all, 0, headBytes.length);
        System.arraycopy(bodyWire, 0, all, headBytes.length, bodyWire.length);
        return all;
    }

    private static String formatBodyPreview(byte[] raw, String contentType, String contentEncoding) {
        if (raw == null || raw.length == 0) return "";
        byte[] data = raw;
        String ce = contentEncoding != null ? contentEncoding.toLowerCase(Locale.US) : "";
        if (ce.contains("gzip")) {
            try (GZIPInputStream gis = new GZIPInputStream(new ByteArrayInputStream(raw));
                 ByteArrayOutputStream out = new ByteArrayOutputStream()) {
                byte[] buf = new byte[4096];
                int n;
                while ((n = gis.read(buf)) > 0 && out.size() < MAX_BODY_CAPTURE) {
                    out.write(buf, 0, Math.min(n, MAX_BODY_CAPTURE - out.size()));
                }
                data = out.toByteArray();
            } catch (Throwable ignored) {
                // Keep raw bytes if gzip decode fails
            }
        }

        String ct = contentType != null ? contentType.toLowerCase(Locale.US) : "";
        boolean likelyBinary = ct.startsWith("image/") || ct.startsWith("video/") || ct.startsWith("audio/")
                || ct.contains("octet-stream") || ct.contains("protobuf") || ct.contains("zip") || ct.contains("pdf");
        if (likelyBinary) {
            return "[Binary payload: " + formatBytes(raw.length) + " (" + contentType + ")]";
        }

        int len = Math.min(data.length, MAX_BODY_CAPTURE);
        int nonPrintable = 0;
        int checkLen = Math.min(len, 512);
        for (int i = 0; i < checkLen; i++) {
            int b = data[i] & 0xFF;
            if (b == 0 || (b < 0x09) || (b > 0x0D && b < 0x20)) {
                nonPrintable++;
            }
        }
        if (checkLen > 0 && (nonPrintable * 100 / checkLen) > 20) {
            return "[Binary payload: " + formatBytes(raw.length) + (ct.isEmpty() ? "" : " (" + contentType + ")") + "]";
        }

        String text = new String(data, 0, len, StandardCharsets.UTF_8);
        if (data.length > MAX_BODY_CAPTURE) {
            text = text + "\n\n... [truncated at 256 KB]";
        }
        return text;
    }

    private static void pipeStream(Socket from, Socket to, AtomicLong counter) {
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                out.flush();
                counter.addAndGet(n);
            }
        } catch (Throwable ignored) {
        } finally {
            try {
                to.shutdownOutput();
            } catch (Throwable ignored) {
            }
        }
    }

    private static int parseStatusCode(String startLine) {
        String[] p = startLine.split(" ");
        if (p.length >= 2) {
            try {
                return Integer.parseInt(p[1].trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return 0;
    }

    private static String parseStatusMessage(String startLine) {
        String[] p = startLine.split(" ", 3);
        return p.length >= 3 ? p[2].trim() : "";
    }

    private static String getHeader(Map<String, String> headers, String nameLower) {
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey().equalsIgnoreCase(nameLower)) {
                return e.getValue() != null ? e.getValue() : "";
            }
        }
        return "";
    }

    private static String buildUrl(String scheme, String host, int port, String path) {
        boolean defaultPort = ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
        String p = (path == null || path.isEmpty()) ? "/" : path;
        if (!p.startsWith("/")) p = "/" + p;
        return scheme + "://" + host + (defaultPort ? "" : ":" + port) + p;
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (Throwable ignored) {
            }
        }
    }

    // ---- Utility Exports ----

    public static String buildCurlCommand(HttpFlow flow) {
        StringBuilder sb = new StringBuilder();
        sb.append("curl -X ").append(flow.method).append(" '").append(flow.url.replace("'", "'\\''")).append("'");
        for (Map.Entry<String, String> e : flow.requestHeaders.entrySet()) {
            String k = e.getKey();
            if (k.equalsIgnoreCase("content-length") || k.equalsIgnoreCase("host") || k.equalsIgnoreCase("proxy-connection")) {
                continue;
            }
            String val = e.getValue() != null ? e.getValue().replace("'", "'\\''") : "";
            sb.append(" \\\n  -H '").append(k).append(": ").append(val).append("'");
        }
        if (flow.requestBody != null && !flow.requestBody.isEmpty() && !flow.requestBody.startsWith("[Binary payload")) {
            sb.append(" \\\n  --data-raw '").append(flow.requestBody.replace("'", "'\\''")).append("'");
        }
        return sb.toString();
    }

    public static String exportFlowsAsJson(List<HttpFlow> list) {
        JSONArray arr = new JSONArray();
        for (HttpFlow f : list) {
            try {
                JSONObject o = new JSONObject();
                o.put("id", f.id);
                o.put("appName", f.appName);
                o.put("appPackage", f.appPackage);
                o.put("appUid", f.appUid);
                o.put("timestampMs", f.timestampMs);
                o.put("scheme", f.scheme);
                o.put("method", f.method);
                o.put("host", f.host);
                o.put("port", f.port);
                o.put("path", f.path);
                o.put("url", f.url);
                o.put("statusCode", f.statusCode);
                o.put("statusMessage", f.statusMessage);
                o.put("contentType", f.contentType);
                o.put("durationMs", f.durationMs);
                o.put("requestBytes", f.requestBytes);
                o.put("responseBytes", f.responseBytes);
                o.put("decrypted", f.decrypted);
                if (f.held) o.put("held", true);
                if (f.modified) o.put("modified", true);
                if (!f.error.isEmpty()) o.put("error", f.error);
                o.put("requestHeaders", new JSONObject(f.requestHeaders));
                o.put("responseHeaders", new JSONObject(f.responseHeaders));
                o.put("requestBody", f.requestBody);
                o.put("responseBody", f.responseBody);
                arr.put(o);
            } catch (Throwable ignored) {
            }
        }
        try {
            return arr.toString(2);
        } catch (Throwable t) {
            return arr.toString();
        }
    }

    public static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0));
    }
}
