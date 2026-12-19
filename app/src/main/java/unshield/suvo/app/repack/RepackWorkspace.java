package unshield.suvo.app.repack;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;

import com.android.apksig.ApkSigner;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.zip.CRC32;
import java.util.zip.Inflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

public final class RepackWorkspace {

    public static final class EntryInfo {
        public final String path;
        public final int method;
        public final int dosTime;
        public final int dosDate;
        public final long crc;
        public final long compSize;
        public final long uncompSize;
        public final long lfhOffset;

        public EntryInfo(String path, int method, int dosTime, int dosDate,
                         long crc, long compSize, long uncompSize, long lfhOffset) {
            this.path = path;
            this.method = method;
            this.dosTime = dosTime;
            this.dosDate = dosDate;
            this.crc = crc;
            this.compSize = compSize;
            this.uncompSize = uncompSize;
            this.lfhOffset = lfhOffset;
        }

        public String formattedDate() {
            int year  = ((dosDate >> 9) & 0x7F) + 1980;
            int month = Math.max(1, (dosDate >> 5) & 0x0F);
            int day   = Math.max(1, dosDate & 0x1F);
            int hour  = (dosTime >> 11) & 0x1F;
            int min   = (dosTime >> 5) & 0x3F;
            return String.format(Locale.US, "%02d-%02d-%02d %02d:%02d",
                year % 100, month, day, hour, min);
        }
    }

    public static final class TreeNode {
        public final String name;
        public final String fullPath;
        public final boolean isDir;
        public final long size;
        public final String dateStr;
        public final boolean isModified;
        public final boolean isAdded;

        public TreeNode(String name, String fullPath, boolean isDir, long size,
                        String dateStr, boolean isModified, boolean isAdded) {
            this.name = name;
            this.fullPath = fullPath;
            this.isDir = isDir;
            this.size = size;
            this.dateStr = dateStr;
            this.isModified = isModified;
            this.isAdded = isAdded;
        }
    }

    private static final class UndoRecord {
        final String label;
        final Map<String, byte[]> prevDirty;
        final Map<String, Boolean> prevDeleted;
        final Set<String> addedVirtualDirs;
        final Set<String> removedVirtualDirs;

        UndoRecord(String label, Map<String, byte[]> prevDirty, Map<String, Boolean> prevDeleted,
                   Set<String> addedVirtualDirs, Set<String> removedVirtualDirs) {
            this.label = label;
            this.prevDirty = prevDirty;
            this.prevDeleted = prevDeleted;
            this.addedVirtualDirs = addedVirtualDirs;
            this.removedVirtualDirs = removedVirtualDirs;
        }
    }

    private final File sourceApk;
    private final String displayName;
    private final LinkedHashMap<String, EntryInfo> origEntries = new LinkedHashMap<>();
    private final LinkedHashMap<String, byte[]> dirtyMap = new LinkedHashMap<>();
    private final HashSet<String> deletedSet = new HashSet<>();
    private final HashSet<String> virtualDirs = new HashSet<>();
    private final ArrayDeque<UndoRecord> undoStack = new ArrayDeque<>();

    public RepackWorkspace(File sourceApk, String displayName) throws IOException {
        this.sourceApk = sourceApk;
        this.displayName = displayName != null ? displayName : sourceApk.getName();
        parseCentralDirectory();
    }

    public File getSourceApk() { return sourceApk; }
    public String getDisplayName() { return displayName; }
    public int getTotalFileCount() { return getEffectivePaths().size(); }
    public int getModifiedCount() { return dirtyMap.size(); }
    public int getDeletedCount() { return deletedSet.size(); }
    public boolean hasChanges() { return !dirtyMap.isEmpty() || !deletedSet.isEmpty() || !virtualDirs.isEmpty(); }
    public boolean canUndo() { return !undoStack.isEmpty(); }
    public boolean isModified(String path) { return dirtyMap.containsKey(path); }
    public boolean isAdded(String path) { return dirtyMap.containsKey(path) && !origEntries.containsKey(path); }

    private void parseCentralDirectory() throws IOException {
        try (RandomAccessFile raf = new RandomAccessFile(sourceApk, "r")) {
            long len = raf.length();
            if (len < 22) throw new IOException("Invalid APK/ZIP file");

            int searchLen = (int) Math.min(len, 65557);
            byte[] tail = new byte[searchLen];
            raf.seek(len - searchLen);
            raf.readFully(tail);

            int eocdOff = -1;
            for (int i = searchLen - 22; i >= 0; i--) {
                if (tail[i] == 0x50 && tail[i + 1] == 0x4B
                        && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
                    eocdOff = i;
                    break;
                }
            }
            if (eocdOff < 0) throw new IOException("ZIP End of Central Directory not found");

            ByteBuffer eb = ByteBuffer.wrap(tail, eocdOff, 22).slice().order(ByteOrder.LITTLE_ENDIAN);
            long cdSize = eb.getInt(12) & 0xFFFFFFFFL;
            long cdOffset = eb.getInt(16) & 0xFFFFFFFFL;
            long cdEnd = Math.min(len, cdOffset + cdSize);

            long pos = cdOffset;
            byte[] hdr = new byte[46];
            while (pos + 46 <= cdEnd) {
                raf.seek(pos);
                raf.readFully(hdr);
                ByteBuffer cb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN);
                if (cb.getInt(0) != 0x02014B50) break;

                int method     = cb.getShort(10) & 0xFFFF;
                int dosTime    = cb.getShort(12) & 0xFFFF;
                int dosDate    = cb.getShort(14) & 0xFFFF;
                long crc       = cb.getInt(16) & 0xFFFFFFFFL;
                long compSize  = cb.getInt(20) & 0xFFFFFFFFL;
                long uncompSz  = cb.getInt(24) & 0xFFFFFFFFL;
                int nameLen    = cb.getShort(28) & 0xFFFF;
                int extraLen   = cb.getShort(30) & 0xFFFF;
                int commentLen = cb.getShort(32) & 0xFFFF;
                long lfhOffset = cb.getInt(42) & 0xFFFFFFFFL;

                byte[] nameBytes = new byte[nameLen];
                raf.readFully(nameBytes);
                String name = new String(nameBytes, StandardCharsets.UTF_8);

                if (!name.isEmpty() && !name.endsWith("/")) {
                    origEntries.put(name, new EntryInfo(
                        name, method, dosTime, dosDate, crc, compSize, uncompSz, lfhOffset
                    ));
                }
                pos += 46L + nameLen + extraLen + commentLen;
            }
        }
    }

    public List<String> getEffectivePaths() {
        List<String> out = new ArrayList<>();
        for (String p : origEntries.keySet()) {
            if (!deletedSet.contains(p)) out.add(p);
        }
        for (String p : dirtyMap.keySet()) {
            if (!origEntries.containsKey(p) && !deletedSet.contains(p)) out.add(p);
        }
        return out;
    }

    public List<String> listDexEntries() {
        List<String> dexes = new ArrayList<>();
        for (String p : getEffectivePaths()) {
            if (p.indexOf('/') < 0 && p.matches("classes\\d*\\.dex")) dexes.add(p);
        }
        dexes.sort((a, b) -> Integer.compare(dexIndex(a), dexIndex(b)));
        return dexes;
    }

    private static int dexIndex(String name) {
        if ("classes.dex".equals(name)) return 1;
        try { return Integer.parseInt(name.substring(7, name.length() - 4)); }
        catch (Exception e) { return Integer.MAX_VALUE; }
    }

    public List<TreeNode> listDirectory(String currentDir, String filter) {
        String prefix = (currentDir == null) ? "" : currentDir;
        if (!prefix.isEmpty() && !prefix.endsWith("/")) prefix += "/";
        String q = (filter == null) ? "" : filter.trim().toLowerCase(Locale.US);

        TreeMap<String, Long> dirSizes = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        TreeMap<String, String> dirDates = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        Set<String> dirtyDirs = new HashSet<>();
        Set<String> newDirs = new HashSet<>();
        List<TreeNode> files = new ArrayList<>();

        // Include newly created virtual folders
        for (String vd : virtualDirs) {
            if (!vd.startsWith(prefix)) continue;
            String rel = vd.substring(prefix.length());
            if (rel.isEmpty()) continue;
            int slash = rel.indexOf('/');
            String dirName = slash > 0 ? rel.substring(0, slash) : rel;
            if (!q.isEmpty() && !dirName.toLowerCase(Locale.US).contains(q)) continue;
            if (!dirSizes.containsKey(dirName)) {
                dirSizes.put(dirName, 0L);
                dirDates.put(dirName, "NEW");
                newDirs.add(dirName);
            }
        }

        for (String path : getEffectivePaths()) {
            if (!path.startsWith(prefix)) continue;
            String rel = path.substring(prefix.length());
            if (rel.isEmpty()) continue;

            byte[] dirty = dirtyMap.get(path);
            EntryInfo orig = origEntries.get(path);
            long size = (dirty != null) ? dirty.length : (orig != null ? orig.uncompSize : 0L);
            String dateStr = (orig != null) ? orig.formattedDate() : "NEW";
            boolean mod = dirty != null;
            boolean added = mod && orig == null;

            int slash = rel.indexOf('/');
            if (slash > 0) {
                String dirName = rel.substring(0, slash);
                if (!q.isEmpty() && !dirName.toLowerCase(Locale.US).contains(q)) continue;
                Long prev = dirSizes.get(dirName);
                dirSizes.put(dirName, (prev == null ? 0L : prev) + size);
                if (!dirDates.containsKey(dirName) || "NEW".equals(dirDates.get(dirName))) {
                    dirDates.put(dirName, dateStr);
                }
                if (mod) dirtyDirs.add(dirName);
            } else {
                if (!q.isEmpty() && !rel.toLowerCase(Locale.US).contains(q)) continue;
                files.add(new TreeNode(rel, path, false, size, dateStr, mod, added));
            }
        }

        List<TreeNode> result = new ArrayList<>(dirSizes.size() + files.size());
        for (Map.Entry<String, Long> e : dirSizes.entrySet()) {
            String dn = e.getKey();
            result.add(new TreeNode(
                dn, prefix + dn + "/", true, e.getValue(),
                dirDates.getOrDefault(dn, ""),
                dirtyDirs.contains(dn),
                newDirs.contains(dn) && e.getValue() == 0L
            ));
        }

        files.sort((a, b) -> a.name.compareToIgnoreCase(b.name));
        result.addAll(files);
        return result;
    }

    public byte[] readEntry(String path) throws IOException {
        if (deletedSet.contains(path)) return null;
        byte[] dirty = dirtyMap.get(path);
        if (dirty != null) return dirty;
        EntryInfo info = origEntries.get(path);
        if (info == null) return null;
        return readRawFromApk(info);
    }

    public boolean isBinaryAxml(String path) {
        try {
            byte[] data = readEntry(path);
            return data != null && data.length >= 4 && data[0] == 0x03 && data[1] == 0x00;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private byte[] readRawFromApk(EntryInfo info) throws IOException {
        byte[] comp;
        try (RandomAccessFile raf = new RandomAccessFile(sourceApk, "r")) {
            raf.seek(info.lfhOffset);
            byte[] lfh = new byte[30];
            raf.readFully(lfh);
            ByteBuffer lb = ByteBuffer.wrap(lfh).order(ByteOrder.LITTLE_ENDIAN);
            int lfhNameLen = lb.getShort(26) & 0xFFFF;
            int lfhExtraLen = lb.getShort(28) & 0xFFFF;
            long dataOff = info.lfhOffset + 30L + lfhNameLen + lfhExtraLen;

            raf.seek(dataOff);
            comp = new byte[(int) info.compSize];
            raf.readFully(comp);
        }

        if (info.method == ZipEntry.STORED) {
            return comp;
        } else if (info.method == ZipEntry.DEFLATED) {
            Inflater inf = new Inflater(true);
            try {
                inf.setInput(comp);
                ByteArrayOutputStream bo = new ByteArrayOutputStream(
                    (int) Math.max(256, Math.min(info.uncompSize, 16 * 1024 * 1024))
                );
                byte[] buf = new byte[16384];
                while (!inf.finished()) {
                    int n = inf.inflate(buf);
                    if (n > 0) bo.write(buf, 0, n);
                    else if (inf.needsInput() || inf.needsDictionary()) break;
                }
                return bo.toByteArray();
            } catch (Exception e) {
                throw new IOException("Inflate failed for " + info.path + ": " + e.getMessage(), e);
            } finally {
                inf.end();
            }
        } else {
            throw new IOException("Unsupported ZIP compression method " + info.method + " for " + info.path);
        }
    }

    public void createFolder(String dirPath) {
        if (dirPath == null || dirPath.trim().isEmpty()) return;
        String clean = dirPath.trim();
        while (clean.startsWith("/")) clean = clean.substring(1);
        if (!clean.endsWith("/")) clean += "/";
        if (virtualDirs.add(clean)) {
            Set<String> added = new HashSet<>();
            added.add(clean);
            pushUndo("Create folder " + clean, Collections.emptyMap(), Collections.emptyMap(), added, Collections.emptySet());
        }
    }

    public void putOverlay(String path, byte[] data) {
        if (path == null || path.trim().isEmpty()) return;
        String clean = path.startsWith("/") ? path.substring(1) : path;
        Map<String, byte[]> prevDirty = new HashMap<>();
        prevDirty.put(clean, dirtyMap.get(clean));
        Map<String, Boolean> prevDel = new HashMap<>();
        prevDel.put(clean, deletedSet.contains(clean));
        pushUndo("Edit " + clean, prevDirty, prevDel, Collections.emptySet(), Collections.emptySet());

        deletedSet.remove(clean);
        dirtyMap.put(clean, data);
    }

    public void deleteEntry(String path) {
        Map<String, byte[]> prevDirty = new HashMap<>();
        prevDirty.put(path, dirtyMap.get(path));
        Map<String, Boolean> prevDel = new HashMap<>();
        prevDel.put(path, deletedSet.contains(path));
        pushUndo("Delete " + path, prevDirty, prevDel, Collections.emptySet(), Collections.emptySet());

        dirtyMap.remove(path);
        if (origEntries.containsKey(path)) deletedSet.add(path);
    }

    public void deleteDirectory(String dirPath) {
        String prefix = dirPath.endsWith("/") ? dirPath : dirPath + "/";
        Map<String, byte[]> prevDirty = new HashMap<>();
        Map<String, Boolean> prevDel = new HashMap<>();
        Set<String> removedVdirs = new HashSet<>();

        for (String p : new ArrayList<>(getEffectivePaths())) {
            if (p.startsWith(prefix)) {
                prevDirty.put(p, dirtyMap.get(p));
                prevDel.put(p, deletedSet.contains(p));
                dirtyMap.remove(p);
                if (origEntries.containsKey(p)) deletedSet.add(p);
            }
        }
        for (String vd : new ArrayList<>(virtualDirs)) {
            if (vd.startsWith(prefix)) {
                removedVdirs.add(vd);
                virtualDirs.remove(vd);
            }
        }
        if (!prevDirty.isEmpty() || !removedVdirs.isEmpty()) {
            pushUndo("Delete folder " + prefix, prevDirty, prevDel, Collections.emptySet(), removedVdirs);
        }
    }

    public void revertEntry(String path) {
        Map<String, byte[]> prevDirty = new HashMap<>();
        prevDirty.put(path, dirtyMap.get(path));
        Map<String, Boolean> prevDel = new HashMap<>();
        prevDel.put(path, deletedSet.contains(path));
        pushUndo("Revert " + path, prevDirty, prevDel, Collections.emptySet(), Collections.emptySet());

        dirtyMap.remove(path);
        deletedSet.remove(path);
    }

    /** Undoes ONLY the single most recent change (does NOT wipe all edits). */
    public String undoLast() {
        UndoRecord rec = undoStack.pollFirst();
        if (rec == null) return null;
        for (Map.Entry<String, byte[]> e : rec.prevDirty.entrySet()) {
            if (e.getValue() == null) dirtyMap.remove(e.getKey());
            else dirtyMap.put(e.getKey(), e.getValue());
        }
        for (Map.Entry<String, Boolean> e : rec.prevDeleted.entrySet()) {
            if (Boolean.TRUE.equals(e.getValue())) deletedSet.add(e.getKey());
            else deletedSet.remove(e.getKey());
        }
        for (String vd : rec.addedVirtualDirs) virtualDirs.remove(vd);
        for (String vd : rec.removedVirtualDirs) virtualDirs.add(vd);
        return rec.label;
    }

    public void revertAll() {
        dirtyMap.clear();
        deletedSet.clear();
        virtualDirs.clear();
        undoStack.clear();
    }

    private void pushUndo(String label, Map<String, byte[]> prevDirty, Map<String, Boolean> prevDel,
                          Set<String> addedVdirs, Set<String> removedVdirs) {
        undoStack.addFirst(new UndoRecord(label, prevDirty, prevDel, addedVdirs, removedVdirs));
        while (undoStack.size() > 60) undoStack.removeLast();
    }

    public String repackAndSign(Context ctx, File outApk, File keystore,
                                String storePass, String alias, String keyPass,
                                boolean signV1, boolean signV2, boolean signV3,
                                int zipAlignPage) throws Exception {
        if (!signV1 && !signV2 && !signV3) {
            throw new IllegalArgumentException("Enable at least one signature scheme");
        }

        File unsigned = new File(outApk.getParentFile(), "repack_unsigned_" + System.currentTimeMillis() + ".apk");
        try {
            try (CountingOutputStream counter = new CountingOutputStream(new FileOutputStream(unsigned));
                 ZipOutputStream zout = new ZipOutputStream(counter)) {

                Set<String> written = new HashSet<>();

                for (Map.Entry<String, EntryInfo> e : origEntries.entrySet()) {
                    String name = e.getKey();
                    if (deletedSet.contains(name) || isSignatureFile(name)) continue;

                    EntryInfo orig = e.getValue();
                    byte[] data = dirtyMap.containsKey(name) ? dirtyMap.get(name) : readRawFromApk(orig);
                    writeEntryAligned(zout, counter, name, data, orig.method != ZipEntry.STORED, zipAlignPage);
                    written.add(name);
                }

                for (Map.Entry<String, byte[]> e : dirtyMap.entrySet()) {
                    String name = e.getKey();
                    if (written.contains(name) || deletedSet.contains(name) || isSignatureFile(name)) continue;
                    writeEntryAligned(zout, counter, name, e.getValue(), true, zipAlignPage);
                }
            }

            KeyStore ks = loadKeyStore(keystore, storePass, alias);
            PrivateKey privKey = (PrivateKey) ks.getKey(alias, keyPass.toCharArray());
            if (privKey == null) throw new RuntimeException("Alias '" + alias + "' not found or wrong key password");
            Certificate[] chain = ks.getCertificateChain(alias);
            List<X509Certificate> certs = new ArrayList<>();
            for (Certificate c : chain) certs.add((X509Certificate) c);

            ApkSigner.SignerConfig cfg = new ApkSigner.SignerConfig.Builder("CERT", privKey, certs).build();
            new ApkSigner.Builder(Collections.singletonList(cfg))
                .setInputApk(unsigned)
                .setOutputApk(outApk)
                .setV1SigningEnabled(signV1)
                .setV2SigningEnabled(signV2)
                .setV3SigningEnabled(signV3)
                .build()
                .sign();

            String pub = publishToDownloads(ctx, outApk);
            return pub != null ? pub : outApk.getName();
        } finally {
            //noinspection ResultOfMethodCallIgnored
            unsigned.delete();
        }
    }

    private static boolean isSignatureFile(String n) {
        return n.startsWith("META-INF/") && (
            n.endsWith(".RSA") || n.endsWith(".DSA") || n.endsWith(".EC")
            || n.endsWith(".SF") || n.equals("META-INF/MANIFEST.MF")
        );
    }

    private static void writeEntryAligned(ZipOutputStream z, CountingOutputStream counter,
                                          String name, byte[] data, boolean origDeflate,
                                          int pageAlign) throws IOException {
        boolean deflate;
        int align;
        if ("resources.arsc".equals(name)) {
            deflate = false;
            align = pageAlign > 0 ? 4 : 0;
        } else if (name.startsWith("lib/") && name.endsWith(".so")) {
            deflate = false;
            align = pageAlign;
        } else {
            deflate = origDeflate;
            align = deflate ? 0 : (pageAlign > 0 ? 4 : 0);
        }

        ZipEntry ze = new ZipEntry(name);
        if (!deflate) {
            ze.setMethod(ZipEntry.STORED);
            ze.setSize(data.length);
            ze.setCompressedSize(data.length);
            CRC32 crc = new CRC32();
            crc.update(data);
            ze.setCrc(crc.getValue());

            if (align > 1) {
                z.flush();
                byte[] nb = name.getBytes(StandardCharsets.UTF_8);
                long dataOffset = counter.getCount() + 30L + nb.length;
                int rem = (int) (dataOffset % align);
                if (rem != 0) ze.setExtra(new byte[align - rem]);
            }
        } else {
            ze.setMethod(ZipEntry.DEFLATED);
        }
        z.putNextEntry(ze);
        z.write(data);
        z.closeEntry();
    }

    private static KeyStore loadKeyStore(File ksFile, String storePass, String alias) throws Exception {
        String[] types = {"PKCS12", "BKS", "JKS"};
        Exception last = null;
        for (String t : types) {
            try {
                KeyStore ks = KeyStore.getInstance(t);
                try (FileInputStream f = new FileInputStream(ksFile)) {
                    ks.load(f, storePass.toCharArray());
                }
                if (ks.containsAlias(alias)) return ks;
            } catch (Exception e) { last = e; }
        }
        throw new RuntimeException("Keystore load failed: " + last);
    }

    private static String publishToDownloads(Context ctx, File src) {
        if (ctx == null || src == null || !src.isFile()) return null;
        String name = src.getName();
        try {
            ContentResolver cr = ctx.getContentResolver();
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
            values.put(MediaStore.MediaColumns.MIME_TYPE, "application/vnd.android.package-archive");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                values.put(MediaStore.MediaColumns.IS_PENDING, 1);
            }
            Uri collection = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                ? MediaStore.Downloads.EXTERNAL_CONTENT_URI
                : MediaStore.Files.getContentUri("external");
            Uri item = cr.insert(collection, values);
            if (item == null) return null;
            try (InputStream in = new FileInputStream(src);
                 OutputStream out = cr.openOutputStream(item)) {
                if (out == null) { cr.delete(item, null, null); return null; }
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                values.clear();
                values.put(MediaStore.MediaColumns.IS_PENDING, 0);
                cr.update(item, values, null, null);
            }
            return name;
        } catch (Throwable ignored) {
            try {
                File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                if (dir != null) {
                    //noinspection ResultOfMethodCallIgnored
                    dir.mkdirs();
                    File dest = new File(dir, name);
                    try (InputStream in = new FileInputStream(src);
                         OutputStream out = new FileOutputStream(dest)) {
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    }
                    Intent scan = new Intent(Intent.ACTION_MEDIA_SCANNER_SCAN_FILE);
                    scan.setData(Uri.fromFile(dest));
                    ctx.sendBroadcast(scan);
                    return name;
                }
            } catch (Throwable ignored2) {}
            return null;
        }
    }

    public static String formatSize(long bytes) {
        if (bytes < 1024) return bytes + "B";
        if (bytes < 1024 * 1024) return String.format(Locale.US, "%.2fK", bytes / 1024.0);
        return String.format(Locale.US, "%.2fM", bytes / (1024.0 * 1024.0));
    }

    private static final class CountingOutputStream extends FilterOutputStream {
        private long count = 0;
        CountingOutputStream(OutputStream out) { super(out); }
        @Override public void write(int b) throws IOException { out.write(b); count++; }
        @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); count += len; }
        long getCount() { return count; }
    }
}
