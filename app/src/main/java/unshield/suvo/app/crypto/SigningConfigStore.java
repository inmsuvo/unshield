package unshield.suvo.app.crypto;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import com.android.apksig.ApkSigner;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.Enumeration;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Global single-source-of-truth Signing & Zipalign configuration shared across
 * Pack, Repack, APKS Converter, AAB Converter, and KeyStore tabs.
 * Custom keystore passwords are encrypted at rest using Android Keystore (AES-256-GCM).
 */
public final class SigningConfigStore {

    private static final String PREFS = "fortify_global_signing";
    private static final String CUSTOM_KS_FILENAME = "active_custom_keystore.p12";
    private static final String ANDROID_KEYSTORE = "AndroidKeyStore";
    private static final String PREF_KEY_ALIAS = "fortify_signing_prefs_v1";
    private static final String ENC_PREFIX = "enc_v1:";

    public static final class Config {
        public boolean importKeystore;
        public String customKsName;
        public String alias;
        public String storePass;
        public String keyPass;
        public boolean signV1;
        public boolean signV2;
        public boolean signV3;
        public int zipAlignPage;

        public Config(boolean importKeystore, String customKsName,
                      String alias, String storePass, String keyPass,
                      boolean signV1, boolean signV2, boolean signV3,
                      int zipAlignPage) {
            this.importKeystore = importKeystore;
            this.customKsName = customKsName != null ? customKsName : "";
            this.alias = alias != null ? alias : "";
            this.storePass = storePass != null ? storePass : "";
            this.keyPass = keyPass != null ? keyPass : "";
            this.signV1 = signV1;
            this.signV2 = signV2;
            this.signV3 = signV3;
            this.zipAlignPage = zipAlignPage;
        }
    }

    private SigningConfigStore() {}

    public static File getCustomKeystoreFile(Context ctx) {
        return new File(ctx.getFilesDir(), CUSTOM_KS_FILENAME);
    }

    public static boolean hasCustomKeystore(Context ctx) {
        File f = getCustomKeystoreFile(ctx);
        return f.exists() && f.length() > 0;
    }

    public static Config load(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        return new Config(
            sp.getBoolean("import_ks", false),
            sp.getString("ks_name", ""),
            sp.getString("ks_alias", ""),
            decryptSecret(sp.getString("ks_store", "")),
            decryptSecret(sp.getString("ks_key", "")),
            sp.getBoolean("sign_v1", true),
            sp.getBoolean("sign_v2", true),
            sp.getBoolean("sign_v3", true),
            sp.getInt("zipalign_page", 16384)
        );
    }

    public static void save(Context ctx, Config cfg) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("import_ks", cfg.importKeystore)
            .putString("ks_name", cfg.customKsName)
            .putString("ks_alias", cfg.alias)
            .putString("ks_store", encryptSecret(cfg.storePass))
            .putString("ks_key", encryptSecret(cfg.keyPass))
            .putBoolean("sign_v1", cfg.signV1)
            .putBoolean("sign_v2", cfg.signV2)
            .putBoolean("sign_v3", cfg.signV3)
            .putInt("zipalign_page", cfg.zipAlignPage)
            .apply();
    }

    private static SecretKey getOrCreatePrefKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(ANDROID_KEYSTORE);
        ks.load(null);
        if (ks.containsAlias(PREF_KEY_ALIAS)) {
            KeyStore.Entry entry = ks.getEntry(PREF_KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                PREF_KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        kg.init(spec);
        return kg.generateKey();
    }

    private static String encryptSecret(String plain) {
        if (plain == null || plain.isEmpty()) return "";
        try {
            SecretKey key = getOrCreatePrefKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            return ENC_PREFIX
                    + Base64.encodeToString(iv, Base64.NO_WRAP)
                    + ":"
                    + Base64.encodeToString(ct, Base64.NO_WRAP);
        } catch (Throwable ignored) {
            return plain;
        }
    }

    private static String decryptSecret(String stored) {
        if (stored == null || stored.isEmpty()) return "";
        if (!stored.startsWith(ENC_PREFIX)) return stored; // backwards-compatible migration
        try {
            String rest = stored.substring(ENC_PREFIX.length());
            int sep = rest.indexOf(':');
            if (sep <= 0) return "";
            byte[] iv = Base64.decode(rest.substring(0, sep), Base64.NO_WRAP);
            byte[] ct = Base64.decode(rest.substring(sep + 1), Base64.NO_WRAP);
            SecretKey key = getOrCreatePrefKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            byte[] plain = cipher.doFinal(ct);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return "";
        }
    }

    public static void importCustomKeystore(Context ctx, Uri uri, String displayName) throws IOException {
        File dst = getCustomKeystoreFile(ctx);
        try (InputStream is = ctx.getContentResolver().openInputStream(uri);
             FileOutputStream fos = new FileOutputStream(dst)) {
            if (is == null) throw new IOException("Cannot read selected keystore");
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) > 0) fos.write(buf, 0, n);
            fos.flush();
        }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("ks_name", displayName != null ? displayName : "custom.p12")
            .putBoolean("import_ks", true)
            .apply();
    }

    /** Returns the active keystore File (custom if selected & present, otherwise bundled debug.jks). */
    public static File resolveKeystoreFile(Context ctx, Config cfg) throws IOException {
        if (cfg.importKeystore && hasCustomKeystore(ctx)) {
            return getCustomKeystoreFile(ctx);
        }
        File def = new File(ctx.getCacheDir(), "fortify_builtin_debug.jks");
        if (!def.exists() || def.length() == 0) {
            try (InputStream is = ctx.getAssets().open("debug.jks");
                 FileOutputStream fos = new FileOutputStream(def)) {
                byte[] buf = new byte[16384];
                int n;
                while ((n = is.read(buf)) > 0) fos.write(buf, 0, n);
                fos.flush();
            }
        }
        return def;
    }

    public static String effectiveAlias(Config cfg) {
        return cfg.importKeystore ? cfg.alias.trim() : "suvo";
    }

    public static String effectiveStorePass(Config cfg) {
        return cfg.importKeystore ? cfg.storePass : "suvo12345";
    }

    public static String effectiveKeyPass(Config cfg) {
        if (!cfg.importKeystore) return "suvo12345";
        return cfg.keyPass.isEmpty() ? cfg.storePass : cfg.keyPass;
    }

    /** Signs any APK using the global active KeyStore & V1/V2/V3 configuration. */
    public static void signApk(Context ctx, File inApk, File outApk) throws Exception {
        Config cfg = load(ctx);
        if (!cfg.signV1 && !cfg.signV2 && !cfg.signV3) {
            throw new IOException("Enable at least one signature scheme (V1/V2/V3) in KeyStore tab");
        }
        if (cfg.importKeystore && !hasCustomKeystore(ctx)) {
            throw new IOException("Custom keystore selected in KeyStore tab, please import a .p12/.jks file");
        }

        File ksFile = resolveKeystoreFile(ctx, cfg);
        char[] sp = effectiveStorePass(cfg).toCharArray();
        char[] kp = effectiveKeyPass(cfg).toCharArray();
        String al = effectiveAlias(cfg);

        KeyStore ks = null;
        Throwable lastErr = null;
        for (String type : new String[]{"PKCS12", "BKS", "JKS"}) {
            try (FileInputStream fis = new FileInputStream(ksFile)) {
                KeyStore cand = KeyStore.getInstance(type);
                cand.load(fis, sp);
                ks = cand;
                break;
            } catch (Throwable t) {
                lastErr = t;
            }
        }
        if (ks == null) {
            throw new IOException("Failed to load keystore: " + (lastErr != null ? lastErr.getMessage() : "unknown"));
        }

        if (al.isEmpty()) {
            Enumeration<String> en = ks.aliases();
            if (en.hasMoreElements()) al = en.nextElement();
        }
        PrivateKey pk = (PrivateKey) ks.getKey(al, kp);
        X509Certificate cert = (X509Certificate) ks.getCertificate(al);
        if (pk == null || cert == null) {
            throw new IOException("Alias '" + al + "' or key password invalid in keystore");
        }

        ApkSigner.SignerConfig sc = new ApkSigner.SignerConfig.Builder(
            "FORTIFY", pk, Collections.singletonList(cert)
        ).build();

        new ApkSigner.Builder(Collections.singletonList(sc))
            .setInputApk(inApk)
            .setOutputApk(outApk)
            .setV1SigningEnabled(cfg.signV1)
            .setV2SigningEnabled(cfg.signV2)
            .setV3SigningEnabled(cfg.signV3)
            .build()
            .sign();
    }
}
