package unshield.suvo.app.repack;

import unshield.suvo.app.FortifyExecutors;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

public final class RepackMcpServer {

    public interface EventListener {
        void onEvent(String status, int totalCalls);
    }

    private final RepackWorkspace workspace;
    private volatile DexEditorSession activeDexSession;
    private volatile EventListener eventListener;
    private final String authToken;
    private final AtomicInteger callCounter = new AtomicInteger(0);
    private ServerSocket serverSocket;
    private Thread acceptThread;
    private volatile boolean running = false;
    private int port = 8765;

    public RepackMcpServer(RepackWorkspace ws, DexEditorSession dexSession) {
        this.workspace = ws;
        this.activeDexSession = dexSession;
        this.authToken = generateToken();
    }

    public void setDexSession(DexEditorSession session) { this.activeDexSession = session; }
    public void setEventListener(EventListener l) { this.eventListener = l; }
    public boolean isRunning() { return running; }
    public int getPort() { return port; }
    public String getAuthToken() { return authToken; }
    public String getLocalUrl() { return "http://127.0.0.1:" + port + "/mcp"; }

    private void emit(String status) {
        EventListener l = eventListener;
        if (l != null) l.onEvent(status, callCounter.get());
    }

    public synchronized void start() throws IOException {
        if (running) return;
        IOException lastErr = null;
        for (int p = 8765; p <= 8795; p++) {
            try {
                serverSocket = new ServerSocket(p, 16, InetAddress.getByName("127.0.0.1"));
                port = p;
                lastErr = null;
                break;
            } catch (IOException e) {
                lastErr = e;
            }
        }
        if (lastErr != null) throw lastErr;

        running = true;
        acceptThread = new Thread(() -> {
            while (running) {
                try {
                    Socket s = serverSocket.accept();
                    FortifyExecutors.IO.execute(() -> handleClient(s));
                } catch (IOException ignored) {
                    if (!running) break;
                }
            }
        }, "fortify-mcp-server");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    public synchronized void stop() {
        running = false;
        if (serverSocket != null) {
            try { serverSocket.close(); } catch (IOException ignored) {}
            serverSocket = null;
        }
    }

    private void handleClient(Socket sock) {
        try (Socket s = sock) {
            s.setSoTimeout(15000);
            InputStream in = new BufferedInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();

            String reqLine = readLine(in);
            if (reqLine == null || reqLine.isEmpty()) return;
            String[] parts = reqLine.split(" ");
            String method = parts.length > 0 ? parts[0] : "";

            int contentLength = 0;
            String authHeader = "";
            String apiKeyHeader = "";
            String line;
            while ((line = readLine(in)) != null && !line.isEmpty()) {
                int c = line.indexOf(':');
                if (c > 0) {
                    String k = line.substring(0, c).trim().toLowerCase(Locale.US);
                    String v = line.substring(c + 1).trim();
                    if ("content-length".equals(k)) contentLength = Integer.parseInt(v);
                    else if ("authorization".equals(k)) authHeader = v;
                    else if ("x-api-key".equals(k)) apiKeyHeader = v;
                }
            }

            if ("OPTIONS".equalsIgnoreCase(method)) {
                writeHttp(out, 204, "No Content", "");
                return;
            }

            boolean bearerOk = ("Bearer " + authToken).equals(authHeader);
            boolean apiKeyOk = authToken.equals(apiKeyHeader);
            if (!bearerOk && !apiKeyOk) {
                emit("401 Unauthorized request");
                writeHttp(
                    out,
                    401,
                    "Unauthorized",
                    "{\"error\":\"Invalid credentials. Send Authorization: Bearer <token> or X-API-Key: <token>\"}"
                );
                return;
            }

            byte[] bodyBytes = new byte[Math.max(0, Math.min(contentLength, 8 * 1024 * 1024))];
            int read = 0;
            while (read < bodyBytes.length) {
                int r = in.read(bodyBytes, read, bodyBytes.length - read);
                if (r < 0) break;
                read += r;
            }
            String body = new String(bodyBytes, 0, read, StandardCharsets.UTF_8);
            String respJson = dispatchJsonRpc(body);
            writeHttp(out, 200, "OK", respJson);
        } catch (Throwable ignored) {}
    }

    private String dispatchJsonRpc(String body) {
        Object id = JSONObject.NULL;
        try {
            JSONObject req = new JSONObject(body);
            if (req.has("id")) id = req.get("id");
            String method = req.optString("method", "");
            JSONObject params = req.optJSONObject("params");
            if (params == null) params = new JSONObject();

            if ("initialize".equals(method)) {
                callCounter.incrementAndGet();
                emit("Agent connected (initialize)");
                JSONObject res = new JSONObject();
                res.put("protocolVersion", "2024-11-05");
                res.put("capabilities", new JSONObject().put("tools", new JSONObject()));
                res.put("serverInfo", new JSONObject().put("name", "fortify-repack-mcp").put("version", "1.1.0"));
                return rpcOk(id, res);
            }
            if ("tools/list".equals(method)) {
                callCounter.incrementAndGet();
                emit("tools/list");
                return rpcOk(id, new JSONObject().put("tools", buildToolList()));
            }
            if ("tools/call".equals(method)) {
                String name = params.optString("name", "");
                JSONObject args = params.optJSONObject("arguments");
                if (args == null) args = new JSONObject();
                callCounter.incrementAndGet();
                emit("Running: " + name);
                String textResult = executeTool(name, args);
                emit("Done: " + name);
                JSONObject content = new JSONObject().put("type", "text").put("text", textResult);
                JSONObject res = new JSONObject().put("content", new JSONArray().put(content));
                return rpcOk(id, res);
            }
            return rpcErr(id, -32601, "Method not found: " + method);
        } catch (Throwable t) {
            emit("Error: " + (t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName()));
            return rpcErr(id, -32000, t.getMessage() != null ? t.getMessage() : t.toString());
        }
    }

    private String executeTool(String name, JSONObject args) throws Exception {
        switch (name) {
            case "apk_list_files": {
                String dir = args.optString("dir", "");
                String filter = args.optString("filter", "");
                JSONArray arr = new JSONArray();
                for (RepackWorkspace.TreeNode n : workspace.listDirectory(dir, filter)) {
                    arr.put(new JSONObject()
                        .put("name", n.name)
                        .put("path", n.fullPath)
                        .put("isDir", n.isDir)
                        .put("size", n.size)
                        .put("modified", n.isModified));
                }
                return arr.toString(2);
            }
            case "file_read": {
                String path = args.getString("path");
                byte[] b = workspace.readEntry(path);
                if (b == null) throw new IOException("File not found: " + path);
                return new String(b, StandardCharsets.UTF_8);
            }
            case "file_write": {
                String path = args.getString("path");
                String content = args.getString("content");
                workspace.putOverlay(path, content.getBytes(StandardCharsets.UTF_8));
                RepackSessionService.notifyChanged();
                return "Saved overlay: " + path;
            }
            case "axml_decompile": {
                String path = args.optString("path", "AndroidManifest.xml");
                byte[] b = workspace.readEntry(path);
                if (b == null) throw new IOException("File not found: " + path);
                return BinaryXmlCodec.decompile(b);
            }
            case "axml_compile": {
                String path = args.optString("path", "AndroidManifest.xml");
                String xml = args.getString("xml");
                byte[] orig = workspace.readEntry(path);
                byte[] compiled = BinaryXmlCodec.compile(xml, orig);
                workspace.putOverlay(path, compiled);
                RepackSessionService.notifyChanged();
                return "Compiled & saved binary XML: " + path + " (" + compiled.length + " bytes)";
            }
            case "string_pool_search": {
                String path = args.optString("path", "resources.arsc");
                String q = args.optString("query", "").toLowerCase(Locale.US);
                byte[] b = workspace.readEntry(path);
                BinaryStringPoolCodec.PoolData pd = BinaryStringPoolCodec.read(b);
                JSONArray arr = new JSONArray();
                for (int i = 0; i < pd.strings.size() && arr.length() < 100; i++) {
                    String s = pd.strings.get(i);
                    if (q.isEmpty() || s.toLowerCase(Locale.US).contains(q)) {
                        arr.put(new JSONObject().put("index", i).put("value", s));
                    }
                }
                return arr.toString(2);
            }
            case "string_pool_edit": {
                String path = args.optString("path", "resources.arsc");
                int index = args.getInt("index");
                String newVal = args.getString("value");
                byte[] b = workspace.readEntry(path);
                BinaryStringPoolCodec.PoolData pd = BinaryStringPoolCodec.read(b);
                if (index < 0 || index >= pd.strings.size()) throw new IllegalArgumentException("Index out of range");
                pd.strings.set(index, newVal);
                workspace.putOverlay(path, BinaryStringPoolCodec.patch(b, pd, pd.strings));
                RepackSessionService.notifyChanged();
                return "Patched string[" + index + "] in " + path;
            }
            case "dex_list": {
                return new JSONArray(workspace.listDexEntries()).toString();
            }
            case "dex_search": {
                DexEditorSession sess = ensureDexSession(args.optString("dex", ""));
                String q = args.getString("query");
                String mode = args.optString("mode", "all");
                JSONArray arr = new JSONArray();
                for (DexEditorSession.SearchHit h : sess.search(q, mode, 60)) {
                    arr.put(new JSONObject()
                        .put("class", h.dottedName)
                        .put("descriptor", h.descriptor)
                        .put("dex", h.dexName)
                        .put("detail", h.detail));
                }
                return arr.toString(2);
            }
            case "dex_add_class": {
                String targetDex = args.optString("dex", "");
                DexEditorSession sess = ensureDexSession(targetDex);
                String smali = args.optString("smali", "").trim();
                if (smali.isEmpty()) {
                    String className = args.optString("class_name", "").trim();
                    if (className.isEmpty()) {
                        throw new IllegalArgumentException("Provide either 'smali' source or 'class_name' (e.g. com.example.Helper)");
                    }
                    String descPath = className.replace('.', '/');
                    if (descPath.startsWith("L") && descPath.endsWith(";")) {
                        descPath = descPath.substring(1, descPath.length() - 1);
                    }
                    String simple = descPath.contains("/") ? descPath.substring(descPath.lastIndexOf('/') + 1) : descPath;
                    smali = ".class public L" + descPath + ";\n"
                        + ".super Ljava/lang/Object;\n"
                        + ".source \"" + simple + ".java\"\n\n"
                        + "# direct methods\n"
                        + ".method public constructor <init>()V\n"
                        + "    .registers 1\n"
                        + "    invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n"
                        + "    return-void\n"
                        + ".end method\n";
                }
                String dexArg = targetDex.isEmpty() ? null : targetDex;
                String descriptor = sess.addOrReplaceClassFromSmali(smali, dexArg);
                int committed = sess.commitToWorkspace();
                RepackSessionService.notifyChanged();
                return "Added class " + descriptor + " (" + committed + " dex updated)";
            }
            case "smali_read": {
                DexEditorSession sess = ensureDexSession(args.optString("dex", ""));
                return sess.disassembleClass(args.getString("class_name"));
            }
            case "smali_write": {
                DexEditorSession sess = ensureDexSession(args.optString("dex", ""));
                String cls = args.getString("class_name");
                String smali = args.getString("smali");
                sess.assembleAndSaveClass(cls, smali);
                int committed = sess.commitToWorkspace();
                RepackSessionService.notifyChanged();
                return "Compiled & saved " + cls + " (" + committed + " dex updated)";
            }
            default:
                throw new IllegalArgumentException("Unknown tool: " + name);
        }
    }

    private DexEditorSession ensureDexSession(String specificDex) throws IOException {
        if (activeDexSession != null) return activeDexSession;
        List<String> target = (specificDex != null && !specificDex.isEmpty())
            ? Collections.singletonList(specificDex)
            : workspace.listDexEntries();
        activeDexSession = new DexEditorSession(workspace, target);
        return activeDexSession;
    }

    private static JSONArray buildToolList() {
        JSONArray a = new JSONArray();
        a.put(toolDef("apk_list_files", "List files/dirs inside APK", "dir", "filter"));
        a.put(toolDef("file_read", "Read UTF-8 text file from APK", "path"));
        a.put(toolDef("file_write", "Write UTF-8 text file to APK overlay", "path", "content"));
        a.put(toolDef("axml_decompile", "Decompile binary XML (AndroidManifest.xml / res/*.xml) to XML", "path"));
        a.put(toolDef("axml_compile", "Compile XML text back to binary AXML overlay", "path", "xml"));
        a.put(toolDef("string_pool_search", "Search binary string pool in AXML or resources.arsc", "path", "query"));
        a.put(toolDef("string_pool_edit", "Edit a string by index in AXML or resources.arsc", "path", "index", "value"));
        a.put(toolDef("dex_list", "List classes*.dex files in APK"));
        a.put(toolDef("dex_search", "Search classes/methods/strings in DEX", "query", "mode", "dex"));
        a.put(toolDef("dex_add_class", "Add a new class to DEX from Smali source or class_name stub", "class_name", "smali", "dex"));
        a.put(toolDef("smali_read", "Disassemble a single class to Smali", "class_name", "dex"));
        a.put(toolDef("smali_write", "Compile Smali and save class into DEX overlay", "class_name", "smali", "dex"));
        return a;
    }

    private static JSONObject toolDef(String name, String desc, String... props) {
        try {
            JSONObject p = new JSONObject();
            for (String pr : props) p.put(pr, new JSONObject().put("type", "string"));
            return new JSONObject()
                .put("name", name)
                .put("description", desc)
                .put("inputSchema", new JSONObject().put("type", "object").put("properties", p));
        } catch (Exception e) { return new JSONObject(); }
    }

    private static String rpcOk(Object id, JSONObject result) {
        try { return new JSONObject().put("jsonrpc", "2.0").put("id", id).put("result", result).toString(); }
        catch (Exception e) { return "{}"; }
    }

    private static String rpcErr(Object id, int code, String msg) {
        try {
            return new JSONObject().put("jsonrpc", "2.0").put("id", id)
                .put("error", new JSONObject().put("code", code).put("message", msg)).toString();
        } catch (Exception e) { return "{}"; }
    }

    private static void writeHttp(
        OutputStream out,
        int code,
        String status,
        String body
    ) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        String hdr =
            "HTTP/1.1 " + code + " " + status + "\r\n" +
            "Content-Type: application/json; charset=utf-8\r\n" +
            "Access-Control-Allow-Origin: *\r\n" +
            "Access-Control-Allow-Methods: GET, POST, OPTIONS, DELETE\r\n" +
            "Access-Control-Allow-Headers: Authorization, X-API-Key, Content-Type, Accept, " +
            "Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID\r\n" +
            "Access-Control-Expose-Headers: Mcp-Session-Id, " +
            "MCP-Protocol-Version, Content-Type\r\n" +
            "Access-Control-Max-Age: 86400\r\n" +
            "Content-Length: " + b.length + "\r\n" +
            "Connection: close\r\n\r\n";

        out.write(hdr.getBytes(StandardCharsets.UTF_8));
        out.write(b);
        out.flush();
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n') break;
            if (c != '\r') bo.write(c);
        }
        if (c == -1 && bo.size() == 0) return null;
        return new String(bo.toByteArray(), StandardCharsets.UTF_8);
    }

    private static String generateToken() {
        byte[] b = new byte[18];
        new SecureRandom().nextBytes(b);
        StringBuilder sb = new StringBuilder("ftfy_");
        for (byte x : b) sb.append(String.format(Locale.US, "%02x", x & 0xFF));
        return sb.toString();
    }
}