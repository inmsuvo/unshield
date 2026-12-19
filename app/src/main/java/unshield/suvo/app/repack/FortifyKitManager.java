package unshield.suvo.app.repack;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Persistent Fortify Kit library & encrypted password store.
 *
 * - Copies every imported/applied Kit (.zip / .yml / .yaml) into app-private storage
 *   (filesDir/fortify_kits/) and deduplicates by SHA-256 so users don't have to re-import.
 * - Stores unlocked Kit passwords encrypted via Android Keystore (AES-256-GCM) so
 *   password-protected kits only need to be unlocked once.
 */
public final class FortifyKitManager {

    private static final String DIR_NAME = "fortify_kits";
    private static final String INDEX_FILE = "kits_index.json";
    private static final String SECRETS_FILE = "kit_secrets.json";
    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String KEY_ALIAS = "fortify_kit_pwd_aes_key_v1";
    private static final Object LOCK = new Object();

    public static final class SavedKit {
        public final String id;
        public final String sha256;
        public final String fileName;
        public final String displayName;
        public final String kitName;
        public final String version;
        public final String author;
        public final String description;
        public final String summary;
        public final boolean isStandaloneScript;
        public final boolean isPasswordProtected;
        public final boolean hasSavedPassword;
        public final long addedAt;
        public final long lastUsedAt;
        public final int useCount;

        public SavedKit(String id, String sha256, String fileName, String displayName,
                        String kitName, String version, String author, String description,
                        String summary, boolean isStandaloneScript, boolean isPasswordProtected,
                        boolean hasSavedPassword, long addedAt, long lastUsedAt, int useCount) {
            this.id = id;
            this.sha256 = sha256;
            this.fileName = fileName;
            this.displayName = displayName;
            this.kitName = kitName;
            this.version = version;
            this.author = author;
            this.description = description;
            this.summary = summary;
            this.isStandaloneScript = isStandaloneScript;
            this.isPasswordProtected = isPasswordProtected;
            this.hasSavedPassword = hasSavedPassword;
            this.addedAt = addedAt;
            this.lastUsedAt = lastUsedAt;
            this.useCount = useCount;
        }
    }

    private FortifyKitManager() {}

    private static File getStoreDir(Context ctx) {
        File dir = new File(ctx.getApplicationContext().getFilesDir(), DIR_NAME);
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    public static File getKitFile(Context ctx, SavedKit kit) {
        if (kit == null || kit.fileName == null || kit.fileName.isEmpty()) return null;
        return new File(getStoreDir(ctx), kit.fileName);
    }

    public static List<SavedKit> listKits(Context ctx) {
        synchronized (LOCK) {
            List<SavedKit> out = new ArrayList<>();
            File dir = getStoreDir(ctx);
            JSONArray arr = readIndexArray(dir);
            JSONObject secrets = readSecretsObj(dir);
            boolean pruned = false;
            JSONArray kept = new JSONArray();

            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) { pruned = true; continue; }
                String id = o.optString("id", "");
                String fileName = o.optString("fileName", "");
                File f = new File(dir, fileName);
                if (id.isEmpty() || fileName.isEmpty() || !f.isFile()) {
                    pruned = true;
                    continue;
                }
                boolean hasPwd = secrets.has(id) && !secrets.optString(id, "").isEmpty();
                out.add(new SavedKit(
                    id,
                    o.optString("sha256", ""),
                    fileName,
                    o.optString("displayName", fileName),
                    o.optString("kitName", fileName),
                    o.optString("version", ""),
                    o.optString("author", ""),
                    o.optString("description", ""),
                    o.optString("summary", ""),
                    o.optBoolean("isStandaloneScript", false),
                    o.optBoolean("isPasswordProtected", false),
                    hasPwd,
                    o.optLong("addedAt", 0L),
                    o.optLong("lastUsedAt", 0L),
                    o.optInt("useCount", 0)
                ));
                kept.put(o);
            }
            if (pruned) writeIndexArray(dir, kept);

            Collections.sort(out, (a, b) -> {
                long ta = Math.max(a.lastUsedAt, a.addedAt);
                long tb = Math.max(b.lastUsedAt, b.addedAt);
                return Long.compare(tb, ta);
            });
            return out;
        }
    }

    /**
     * Checks if a newly picked file matches an already saved Kit (by SHA-256) that has a saved password.
     * Lets users re-import the same encrypted ZIP without typing the password again.
     */
    public static char[] findSavedPasswordByFile(Context ctx, File file) {
        if (file == null || !file.isFile()) return null;
        synchronized (LOCK) {
            try {
                String hash = sha256File(file);
                File dir = getStoreDir(ctx);
                JSONArray arr = readIndexArray(dir);
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.optJSONObject(i);
                    if (o != null && hash.equals(o.optString("sha256", ""))) {
                        return getSavedPassword(ctx, o.optString("id", ""));
                    }
                }
            } catch (Throwable ignored) {}
            return null;
        }
    }

    /**
     * Saves or updates a kit in persistent storage after successful inspection/unlock.
     * If password is non-empty, encrypts and stores it so future runs don't ask again.
     */
    public static SavedKit saveOrUpdateKit(
            Context ctx,
            File sourceFile,
            String displayName,
            FortifyKitEngine.KitPreview preview,
            char[] password,
            boolean isPasswordProtected) throws IOException {
        synchronized (LOCK) {
            File dir = getStoreDir(ctx);
            String hash = sha256File(sourceFile);
            JSONArray arr = readIndexArray(dir);
            long now = System.currentTimeMillis();

            int existingIdx = -1;
            JSONObject existingObj = null;
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null && hash.equals(o.optString("sha256", ""))) {
                    existingIdx = i;
                    existingObj = o;
                    break;
                }
            }

            String id = existingObj != null
                ? existingObj.optString("id", UUID.randomUUID().toString().replace("-", "").substring(0, 12))
                : UUID.randomUUID().toString().replace("-", "").substring(0, 12);

            String ext = guessExtension(displayName, preview != null && preview.isStandaloneScript);
            String storedFileName = existingObj != null && !existingObj.optString("fileName", "").isEmpty()
                ? existingObj.optString("fileName")
                : ("kit_" + id + ext);
            File dest = new File(dir, storedFileName);

            if (!dest.getCanonicalPath().equals(sourceFile.getCanonicalPath())) {
                copyFile(sourceFile, dest);
            }

            String kitName = (preview != null && preview.name != null && !preview.name.isEmpty())
                ? preview.name
                : (displayName != null && !displayName.isEmpty() ? displayName : storedFileName);
            String summary = buildSummary(preview);

            long addedAt = existingObj != null ? existingObj.optLong("addedAt", now) : now;
            long lastUsedAt = existingObj != null ? existingObj.optLong("lastUsedAt", 0L) : 0L;
            int useCount = existingObj != null ? existingObj.optInt("useCount", 0) : 0;

            JSONObject entry = new JSONObject();
            try {
                entry.put("id", id);
                entry.put("sha256", hash);
                entry.put("fileName", storedFileName);
                entry.put("displayName", displayName != null ? displayName : storedFileName);
                entry.put("kitName", kitName);
                entry.put("version", preview != null && preview.version != null ? preview.version : "");
                entry.put("author", preview != null && preview.author != null ? preview.author : "");
                entry.put("description", preview != null && preview.description != null ? preview.description : "");
                entry.put("summary", summary);
                entry.put("isStandaloneScript", preview != null && preview.isStandaloneScript);
                entry.put("isPasswordProtected", isPasswordProtected);
                entry.put("addedAt", addedAt);
                entry.put("lastUsedAt", lastUsedAt);
                entry.put("useCount", useCount);
            } catch (Exception ignored) {}

            if (existingIdx >= 0) {
                try { arr.put(existingIdx, entry); } catch (Exception ignored) {}
            } else {
                arr.put(entry);
            }
            writeIndexArray(dir, arr);

            if (password != null && password.length > 0) {
                savePassword(ctx, id, password);
            }

            boolean hasPwd = getSavedPassword(ctx, id) != null;
            return new SavedKit(
                id, hash, storedFileName,
                entry.optString("displayName", storedFileName),
                kitName,
                entry.optString("version", ""),
                entry.optString("author", ""),
                entry.optString("description", ""),
                summary,
                entry.optBoolean("isStandaloneScript", false),
                isPasswordProtected,
                hasPwd,
                addedAt, lastUsedAt, useCount
            );
        }
    }

    public static void markUsed(Context ctx, String kitId, char[] password) {
        if (kitId == null || kitId.isEmpty()) return;
        synchronized (LOCK) {
            File dir = getStoreDir(ctx);
            JSONArray arr = readIndexArray(dir);
            long now = System.currentTimeMillis();
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null && kitId.equals(o.optString("id", ""))) {
                    try {
                        o.put("lastUsedAt", now);
                        o.put("useCount", o.optInt("useCount", 0) + 1);
                    } catch (Exception ignored) {}
                    writeIndexArray(dir, arr);
                    break;
                }
            }
            if (password != null && password.length > 0) {
                savePassword(ctx, kitId, password);
            }
        }
    }

    public static boolean deleteKit(Context ctx, String kitId) {
        if (kitId == null || kitId.isEmpty()) return false;
        synchronized (LOCK) {
            File dir = getStoreDir(ctx);
            JSONArray arr = readIndexArray(dir);
            JSONArray next = new JSONArray();
            boolean removed = false;
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o == null) continue;
                if (kitId.equals(o.optString("id", ""))) {
                    String fn = o.optString("fileName", "");
                    if (!fn.isEmpty()) {
                        try { new File(dir, fn).delete(); } catch (Throwable ignored) {}
                    }
                    removed = true;
                } else {
                    next.put(o);
                }
            }
            if (removed) {
                writeIndexArray(dir, next);
                clearSavedPassword(ctx, kitId);
            }
            return removed;
        }
    }

    public static void savePassword(Context ctx, String kitId, char[] password) {
        if (kitId == null || kitId.isEmpty() || password == null || password.length == 0) return;
        synchronized (LOCK) {
            try {
                File dir = getStoreDir(ctx);
                JSONObject secrets = readSecretsObj(dir);
                String encoded = encryptString(new String(password));
                secrets.put(kitId, encoded);
                writeSecretsObj(dir, secrets);
            } catch (Throwable ignored) {}
        }
    }

    public static char[] getSavedPassword(Context ctx, String kitId) {
        if (kitId == null || kitId.isEmpty()) return null;
        synchronized (LOCK) {
            try {
                File dir = getStoreDir(ctx);
                JSONObject secrets = readSecretsObj(dir);
                String encoded = secrets.optString(kitId, "");
                if (encoded.isEmpty()) return null;
                String plain = decryptString(encoded);
                return plain != null && !plain.isEmpty() ? plain.toCharArray() : null;
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    public static void clearSavedPassword(Context ctx, String kitId) {
        if (kitId == null || kitId.isEmpty()) return;
        synchronized (LOCK) {
            File dir = getStoreDir(ctx);
            JSONObject secrets = readSecretsObj(dir);
            if (secrets.has(kitId)) {
                secrets.remove(kitId);
                writeSecretsObj(dir, secrets);
            }
        }
    }

    // =========================================================================
    // Android Keystore AES-256-GCM Password Encryption
    // =========================================================================

    private static SecretKey getOrCreateSecretKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            KeyStore.Entry entry = ks.getEntry(KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build();
        kg.init(spec);
        return kg.generateKey();
    }

    private static String encryptString(String plain) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                SecretKey key = getOrCreateSecretKey();
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, key);
                byte[] iv = cipher.getIV();
                byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
                return "ks1:" + Base64.encodeToString(iv, Base64.NO_WRAP)
                    + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
            }
        } catch (Throwable ignored) {}
        // Fallback obfuscation only if AndroidKeyStore is unavailable on device
        byte[] raw = plain.getBytes(StandardCharsets.UTF_8);
        byte[] obf = new byte[raw.length];
        for (int i = 0; i < raw.length; i++) {
            obf[i] = (byte) (raw[i] ^ (0x5A + (i * 17)));
        }
        return "fb1:" + Base64.encodeToString(obf, Base64.NO_WRAP);
    }

    private static String decryptString(String encoded) {
        if (encoded == null || encoded.isEmpty()) return null;
        try {
            if (encoded.startsWith("ks1:") && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                String[] parts = encoded.split(":", 3);
                if (parts.length != 3) return null;
                byte[] iv = Base64.decode(parts[1], Base64.NO_WRAP);
                byte[] ct = Base64.decode(parts[2], Base64.NO_WRAP);
                SecretKey key = getOrCreateSecretKey();
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
                return new String(cipher.doFinal(ct), StandardCharsets.UTF_8);
            }
            if (encoded.startsWith("fb1:")) {
                byte[] obf = Base64.decode(encoded.substring(4), Base64.NO_WRAP);
                byte[] raw = new byte[obf.length];
                for (int i = 0; i < obf.length; i++) {
                    raw[i] = (byte) (obf[i] ^ (0x5A + (i * 17)));
                }
                return new String(raw, StandardCharsets.UTF_8);
            }
        } catch (Throwable ignored) {}
        return null;
    }

    // =========================================================================
    // Storage & Metadata Helpers
    // =========================================================================

    private static String buildSummary(FortifyKitEngine.KitPreview p) {
        if (p == null) return "";
        List<String> parts = new ArrayList<>();
        parts.add(p.isStandaloneScript ? "YAML" : "ZIP");
        if (p.dexCount > 0) parts.add(p.dexCount + " DEX");
        if (p.fileCount > 0) parts.add(p.fileCount + " Files");
        if (p.hasManifest || p.manifestRuleCount > 0 || !p.permissions.isEmpty() || !p.removePermissions.isEmpty()) {
            parts.add("Manifest");
        }
        if (!p.hookSummaries.isEmpty()) parts.add(p.hookSummaries.size() + " Hooks");
        if (p.smaliPatchCount > 0) parts.add(p.smaliPatchCount + " Smali");
        if (p.stringPatchCount > 0) parts.add(p.stringPatchCount + " Str");
        if (p.arscPatchCount > 0) parts.add(p.arscPatchCount + " ARSC");
        if (p.fileOpCount > 0) parts.add(p.fileOpCount + " FileOps");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) sb.append(" · ");
            sb.append(parts.get(i));
        }
        return sb.toString();
    }

    private static String guessExtension(String displayName, boolean standalone) {
        String low = displayName != null ? displayName.toLowerCase(Locale.US) : "";
        if (low.endsWith(".yaml")) return ".yaml";
        if (low.endsWith(".yml") || standalone) return ".yml";
        return ".zip";
    }

    private static String sha256File(File f) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (FileInputStream fis = new FileInputStream(f)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = fis.read(buf)) > 0) md.update(buf, 0, n);
            }
            byte[] dig = md.digest();
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) sb.append(String.format(Locale.US, "%02x", b & 0xFF));
            return sb.toString();
        } catch (IOException ioe) {
            throw ioe;
        } catch (Exception e) {
            throw new IOException("SHA-256 failed", e);
        }
    }

    private static void copyFile(File src, File dst) throws IOException {
        try (FileInputStream fis = new FileInputStream(src);
             FileOutputStream fos = new FileOutputStream(dst)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = fis.read(buf)) > 0) fos.write(buf, 0, n);
        }
    }

    private static JSONArray readIndexArray(File dir) {
        File f = new File(dir, INDEX_FILE);
        if (!f.isFile()) return new JSONArray();
        try {
            return new JSONArray(readText(f));
        } catch (Throwable ignored) {
            return new JSONArray();
        }
    }

    private static void writeIndexArray(File dir, JSONArray arr) {
        writeText(new File(dir, INDEX_FILE), arr.toString());
    }

    private static JSONObject readSecretsObj(File dir) {
        File f = new File(dir, SECRETS_FILE);
        if (!f.isFile()) return new JSONObject();
        try {
            return new JSONObject(readText(f));
        } catch (Throwable ignored) {
            return new JSONObject();
        }
    }

    private static void writeSecretsObj(File dir, JSONObject obj) {
        writeText(new File(dir, SECRETS_FILE), obj.toString());
    }

    private static String readText(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = fis.read(buf)) > 0) baos.write(buf, 0, n);
            return new String(baos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static void writeText(File f, String txt) {
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(txt.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {}
    }
}
