package unshield.suvo.app.crypto;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * Pure-Java self-contained PKCS12 (.jks/.p12) Keystore Generator for Android (zero BouncyCastle dependency).
 * Generates a real RSA 2048/4096 keypair + RFC 5280 X.509v3 self-signed certificate (SHA256withRSA),
 * validates it with Android's CertificateFactory, and saves a PKCS12 keystore compatible with
 * ProtectEngine, apksig, Android Studio, and jarsigner.
 */
public final class KeystoreGenerator {

    public static final class Params {
        public final String alias;
        public final String storePass;
        public final String keyPass;
        public final int keyBits;
        public final int validityYears;
        public final String cn;
        public final String ou;
        public final String org;
        public final String locality;
        public final String state;
        public final String country;

        public Params(String alias, String storePass, String keyPass,
                      int keyBits, int validityYears,
                      String cn, String ou, String org,
                      String locality, String state, String country) {
            this.alias = alias;
            this.storePass = storePass;
            this.keyPass = keyPass;
            this.keyBits = (keyBits == 4096) ? 4096 : 2048;
            this.validityYears = Math.max(1, Math.min(100, validityYears));
            this.cn = safeStr(cn, "Fortify Developer");
            this.ou = safeStr(ou, "");
            this.org = safeStr(org, "");
            this.locality = safeStr(locality, "");
            this.state = safeStr(state, "");
            this.country = safeStr(country, "").toUpperCase(Locale.US);
        }

        private static String safeStr(String s, String fallback) {
            if (s == null) return fallback;
            String t = s.trim();
            return t.isEmpty() ? fallback : t;
        }
    }

    public static final class Result {
        public final File file;
        public final String sha256;
        public final String sha1;

        public Result(File file, String sha256, String sha1) {
            this.file = file;
            this.sha256 = sha256;
            this.sha1 = sha1;
        }
    }

    private KeystoreGenerator() {}

    public static Result generate(File outFile, Params p) throws Exception {
        if (p.alias == null || p.alias.trim().isEmpty()) {
            throw new IllegalArgumentException("Key alias is required");
        }
        if (p.storePass == null || p.storePass.length() < 6) {
            throw new IllegalArgumentException("Store password must be at least 6 characters");
        }
        if (p.keyPass == null || p.keyPass.length() < 6) {
            throw new IllegalArgumentException("Key password must be at least 6 characters");
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(p.keyBits, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();

        Date notBefore = new Date(System.currentTimeMillis() - 60_000L);
        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        cal.setTime(notBefore);
        cal.add(Calendar.YEAR, p.validityYears);
        Date notAfter = cal.getTime();

        byte[] certDer = buildSelfSignedX509v3(kp, p, notBefore, notAfter);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certDer));

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(p.alias.trim(), kp.getPrivate(), p.keyPass.toCharArray(), new Certificate[]{cert});

        File parent = outFile.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        try (FileOutputStream fos = new FileOutputStream(outFile)) {
            ks.store(fos, p.storePass.toCharArray());
            fos.flush();
        }

        byte[] encoded = cert.getEncoded();
        return new Result(outFile, digestColonHex(encoded, "SHA-256"), digestColonHex(encoded, "SHA-1"));
    }

    private static String digestColonHex(byte[] data, String alg) throws Exception {
        byte[] d = MessageDigest.getInstance(alg).digest(data);
        StringBuilder sb = new StringBuilder(d.length * 3);
        for (int i = 0; i < d.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format(Locale.US, "%02X", d[i] & 0xFF));
        }
        return sb.toString();
    }

    // =========================================================================
    //  Minimal RFC 5280 ASN.1 DER X.509v3 Certificate Builder (SHA256withRSA)
    // =========================================================================
    private static byte[] buildSelfSignedX509v3(KeyPair kp, Params p, Date notBefore, Date notAfter) throws Exception {
        // sha256WithRSAEncryption OID: 1.2.840.113549.1.1.11
        byte[] sigAlgId = derSeq(concat(
            derOid(new int[]{1, 2, 840, 113549, 1, 1, 11}),
            new byte[]{0x05, 0x00} // NULL
        ));

        byte[] version = derTag(0xA0, derInteger(BigInteger.valueOf(2))); // v3
        byte[] serialBytes = new byte[8];
        new SecureRandom().nextBytes(serialBytes);
        serialBytes[0] &= 0x7F;
        if (serialBytes[0] == 0) serialBytes[0] = 1;
        byte[] serial = derInteger(new BigInteger(1, serialBytes));

        byte[] dn = buildName(p);
        byte[] validity = derSeq(concat(derTime(notBefore), derTime(notAfter)));
        byte[] spki = kp.getPublic().getEncoded(); // already valid SubjectPublicKeyInfo DER

        byte[] tbs = derSeq(concat(version, serial, sigAlgId, dn, validity, dn, spki));

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(tbs);
        byte[] sigBytes = sig.sign();

        return derSeq(concat(tbs, sigAlgId, derBitString(sigBytes)));
    }

    private static byte[] buildName(Params p) throws Exception {
        ByteArrayOutputStream rdns = new ByteArrayOutputStream();
        appendRdn(rdns, new int[]{2, 5, 4, 3},  p.cn, false);      // CN
        appendRdn(rdns, new int[]{2, 5, 4, 11}, p.ou, false);      // OU
        appendRdn(rdns, new int[]{2, 5, 4, 10}, p.org, false);     // O
        appendRdn(rdns, new int[]{2, 5, 4, 7},  p.locality, false);// L
        appendRdn(rdns, new int[]{2, 5, 4, 8},  p.state, false);   // ST
        if (p.country.length() == 2) {
            appendRdn(rdns, new int[]{2, 5, 4, 6}, p.country, true); // C (PrintableString)
        }
        return derSeq(rdns.toByteArray());
    }

    private static void appendRdn(ByteArrayOutputStream out, int[] oid, String val, boolean printable) throws Exception {
        if (val == null || val.isEmpty()) return;
        byte[] strBytes = val.getBytes(StandardCharsets.UTF_8);
        byte[] valDer = derTag(printable ? 0x13 : 0x0C, strBytes);
        byte[] atv = derSeq(concat(derOid(oid), valDer));
        out.write(derTag(0x31, atv)); // SET
    }

    private static byte[] derTime(Date d) throws Exception {
        Calendar c = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        c.setTime(d);
        int year = c.get(Calendar.YEAR);
        if (year >= 1950 && year < 2050) {
            SimpleDateFormat fmt = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
            fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
            return derTag(0x17, fmt.format(d).getBytes(StandardCharsets.US_ASCII)); // UTCTime
        } else {
            SimpleDateFormat fmt = new SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US);
            fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
            return derTag(0x18, fmt.format(d).getBytes(StandardCharsets.US_ASCII)); // GeneralizedTime
        }
    }

    private static byte[] derInteger(BigInteger v) throws Exception {
        return derTag(0x02, v.toByteArray());
    }

    private static byte[] derBitString(byte[] bytes) throws Exception {
        byte[] body = new byte[bytes.length + 1];
        body[0] = 0; // 0 unused bits
        System.arraycopy(bytes, 0, body, 1, bytes.length);
        return derTag(0x03, body);
    }

    private static byte[] derOid(int[] arcs) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        bo.write(arcs[0] * 40 + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int v = arcs[i];
            byte[] tmp = new byte[5];
            int n = 0;
            tmp[n++] = (byte) (v & 0x7F);
            v >>>= 7;
            while (v > 0) {
                tmp[n++] = (byte) ((v & 0x7F) | 0x80);
                v >>>= 7;
            }
            for (int k = n - 1; k >= 0; k--) bo.write(tmp[k]);
        }
        return derTag(0x06, bo.toByteArray());
    }

    private static byte[] derSeq(byte[] content) throws Exception {
        return derTag(0x30, content);
    }

    private static byte[] derTag(int tag, byte[] content) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        bo.write(tag);
        int len = content.length;
        if (len < 128) {
            bo.write(len);
        } else if (len < 256) {
            bo.write(0x81);
            bo.write(len);
        } else if (len < 65536) {
            bo.write(0x82);
            bo.write((len >>> 8) & 0xFF);
            bo.write(len & 0xFF);
        } else {
            bo.write(0x83);
            bo.write((len >>> 16) & 0xFF);
            bo.write((len >>> 8) & 0xFF);
            bo.write(len & 0xFF);
        }
        bo.write(content);
        return bo.toByteArray();
    }

    private static byte[] concat(byte[]... arrays) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        for (byte[] a : arrays) bo.write(a);
        return bo.toByteArray();
    }
}
