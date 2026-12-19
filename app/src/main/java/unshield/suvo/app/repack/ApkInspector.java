package unshield.suvo.app.repack;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import com.android.apksig.ApkVerifier;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Inspects an APK file for Basic Info (app label, package, version, SDK, size, protection)
 * and full Cryptographic Signature & File Integrity Information (V1/V2/V3, cert DN, dates,
 * MD5, SHA-1, SHA-256, CRC32, hashCode).
 */
public final class ApkInspector {

    public static final class Report {
        public String fileName = "";
        public long fileSizeBytes = 0;
        public String appLabel = "";
        public String packageName = "";
        public String versionName = "";
        public long versionCode = 0;
        public int minSdk = 0;
        public int targetSdk = 0;
        public String protection = "No protection";

        // File hashes (raw lowercase hex without colons)
        public String fileMd5Hex = "";
        public String fileSha1Hex = "";
        public String fileSha256Hex = "";
        public long fileCrc32 = 0;

        // Signature verification
        public String scheme = "Unsigned";
        public boolean verified = false;
        public String statusText = "Not signed";
        public String algorithm = "-";
        public String created = "-";
        public String expired = "-";
        public String owner = "-";
        public int certHashCode = 0;
        public long certCrc32 = 0;
        public String certMd5Hex = "";
        public String certSha1Hex = "";
        public String certSha256Hex = "";
    }

    private ApkInspector() {}

    public static Report inspect(Context ctx, File apkFile, String displayName) {
        Report r = new Report();
        r.fileName = (displayName != null && !displayName.isEmpty()) ? displayName : apkFile.getName();
        r.fileSizeBytes = apkFile.length();

        // 1. PackageManager archive metadata
        try {
            PackageManager pm = ctx.getPackageManager();
            PackageInfo pi = (Build.VERSION.SDK_INT >= 33)
                ? pm.getPackageArchiveInfo(apkFile.getAbsolutePath(), PackageManager.PackageInfoFlags.of(0))
                : pm.getPackageArchiveInfo(apkFile.getAbsolutePath(), 0);
            if (pi != null) {
                r.packageName = pi.packageName != null ? pi.packageName : "";
                r.versionName = pi.versionName != null ? pi.versionName : "";
                r.versionCode = (Build.VERSION.SDK_INT >= 28) ? pi.getLongVersionCode() : pi.versionCode;
                ApplicationInfo ai = pi.applicationInfo;
                if (ai != null) {
                    ai.sourceDir = apkFile.getAbsolutePath();
                    ai.publicSourceDir = apkFile.getAbsolutePath();
                    CharSequence lbl = pm.getApplicationLabel(ai);
                    r.appLabel = lbl != null ? lbl.toString() : r.packageName;
                    r.targetSdk = ai.targetSdkVersion;
                    if (Build.VERSION.SDK_INT >= 24) r.minSdk = ai.minSdkVersion;
                }
            }
        } catch (Throwable ignored) {}

        if (r.appLabel.isEmpty()) r.appLabel = r.fileName;

        // 2. File digests (MD5, SHA-1, SHA-256, CRC32)
        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            CRC32 crc = new CRC32();
            byte[] buf = new byte[65536];
            try (FileInputStream fis = new FileInputStream(apkFile)) {
                int n;
                while ((n = fis.read(buf)) > 0) {
                    md5.update(buf, 0, n);
                    sha1.update(buf, 0, n);
                    sha256.update(buf, 0, n);
                    crc.update(buf, 0, n);
                }
            }
            r.fileMd5Hex = toHex(md5.digest());
            r.fileSha1Hex = toHex(sha1.digest());
            r.fileSha256Hex = toHex(sha256.digest());
            r.fileCrc32 = crc.getValue();
        } catch (Throwable ignored) {}

        // 3. Protection detection via ZIP entries
        r.protection = detectProtection(apkFile);

        // 4. APK Signature verification via apksig
        try {
            ApkVerifier verifier = new ApkVerifier.Builder(apkFile).build();
            ApkVerifier.Result vr = verifier.verify();
            List<String> schemes = new ArrayList<>();
            if (vr.isVerifiedUsingV1Scheme()) schemes.add("V1");
            if (vr.isVerifiedUsingV2Scheme()) schemes.add("V2");
            if (vr.isVerifiedUsingV3Scheme()) schemes.add("V3");
            if (vr.isVerifiedUsingV31Scheme()) schemes.add("V3.1");
            if (vr.isVerifiedUsingV4Scheme()) schemes.add("V4");
            r.verified = vr.isVerified();
            r.scheme = schemes.isEmpty() ? (r.verified ? "Verified" : "Unsigned / Invalid") : join(schemes, " + ");
            r.statusText = r.verified ? "Verified successfully" : "Verification failed";

            List<X509Certificate> certs = vr.getSignerCertificates();
            if (certs != null && !certs.isEmpty()) {
                X509Certificate cert = certs.get(0);
                r.algorithm = cert.getSigAlgName() != null ? cert.getSigAlgName() : "-";
                SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US);
                Date nb = cert.getNotBefore();
                Date na = cert.getNotAfter();
                r.created = nb != null ? df.format(nb) : "-";
                r.expired = na != null ? df.format(na) : "-";
                r.owner = cert.getSubjectX500Principal() != null ? cert.getSubjectX500Principal().getName() : "-";

                byte[] der = cert.getEncoded();
                r.certHashCode = java.util.Arrays.hashCode(der);
                CRC32 cc = new CRC32();
                cc.update(der);
                r.certCrc32 = cc.getValue();
                r.certMd5Hex = toHex(MessageDigest.getInstance("MD5").digest(der));
                r.certSha1Hex = toHex(MessageDigest.getInstance("SHA-1").digest(der));
                r.certSha256Hex = toHex(MessageDigest.getInstance("SHA-256").digest(der));
            }
        } catch (Throwable e) {
            r.statusText = "Error: " + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
        }

        return r;
    }

    private static String detectProtection(File apkFile) {
        List<String> hits = new ArrayList<>();
        try (ZipFile zf = new ZipFile(apkFile)) {
            boolean fortify = false, jiagu = false, secneo = false, legu = false, pairip = false, ijiami = false;
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                String n = en.nextElement().getName();
                if (n.contains("libdexguard.so") || n.contains("libdexguard_plus.so")
                    || n.contains("libdexvm.so") || n.contains("libdexvm_pro.so")
                    || n.contains("libfortify_shield.so") || n.equals("assets/fortify_protected.txt")) {
                    fortify = true;
                } else if (n.contains("libjiagu")) {
                    jiagu = true;
                } else if (n.contains("libDexHelper") || n.contains("libSecShell")) {
                    secneo = true;
                } else if (n.contains("libshella") || n.contains("libtup")) {
                    legu = true;
                } else if (n.contains("libpairipcore.so")) {
                    pairip = true;
                } else if (n.contains("libexec.so") || n.contains("libexecmain.so")) {
                    ijiami = true;
                }
            }
            if (fortify) hits.add("Fortify");
            if (pairip) hits.add("Google PairIP");
            if (jiagu) hits.add("360 Jiagu");
            if (secneo) hits.add("Bangcle / SecNeo");
            if (legu) hits.add("Tencent Legu");
            if (ijiami) hits.add("Ijiami");
        } catch (Throwable ignored) {}
        return hits.isEmpty() ? "No protection" : join(hits, ", ");
    }

    public static String formatDigest(String rawHex, boolean addColon, boolean upperCase) {
        if (rawHex == null || rawHex.isEmpty()) return "-";
        String s = upperCase ? rawHex.toUpperCase(Locale.US) : rawHex.toLowerCase(Locale.US);
        if (!addColon) return s;
        StringBuilder sb = new StringBuilder(s.length() + s.length() / 2);
        for (int i = 0; i < s.length(); i += 2) {
            if (i > 0) sb.append(':');
            sb.append(s, i, Math.min(i + 2, s.length()));
        }
        return sb.toString();
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format(Locale.US, "%02x", x & 0xFF));
        return sb.toString();
    }

    private static String join(List<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }
}
