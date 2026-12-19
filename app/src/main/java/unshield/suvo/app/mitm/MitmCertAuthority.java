package unshield.suvo.app.mitm;

import android.content.Context;
import android.net.Uri;
import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * Pure-Java local Debug Root CA and dynamic per-host leaf certificate generator
 * for Fortify's local loopback (127.0.0.1) HTTP/HTTPS Debugging Proxy.
 * Zero external crypto dependencies (uses Android JCA + RFC 5280 ASN.1 DER).
 */
public final class MitmCertAuthority {

    private static final String CA_DIR = "mitm_ca";
    private static final String CA_P12 = "fortify_ca.p12";
    private static final String CA_ALIAS = "fortify_debug_ca";
    private static final char[] CA_PASS = "fortify_local_ca".toCharArray();

    private static final String CA_CN = "Fortify Local Debug CA";
    private static final String CA_ORG = "Fortify QA Proxy";

    private static volatile MitmCertAuthority instance;

    private final File caDir;
    private final File caStoreFile;
    private final SecureRandom random = new SecureRandom();
    private final ConcurrentHashMap<String, SSLContext> hostContextCache = new ConcurrentHashMap<>();

    private volatile X509Certificate caCert;
    private volatile PrivateKey caPrivateKey;
    private volatile KeyPair sharedLeafKeyPair;

    private MitmCertAuthority(Context appContext) {
        this.caDir = new File(appContext.getFilesDir(), CA_DIR);
        if (!caDir.exists()) caDir.mkdirs();
        this.caStoreFile = new File(caDir, CA_P12);
    }

    public static MitmCertAuthority getInstance(Context context) {
        if (instance == null) {
            synchronized (MitmCertAuthority.class) {
                if (instance == null) {
                    instance = new MitmCertAuthority(context.getApplicationContext());
                }
            }
        }
        return instance;
    }

    public synchronized void ensureLoaded() throws Exception {
        if (caCert != null && caPrivateKey != null) return;
        if (caStoreFile.exists() && caStoreFile.length() > 0) {
            try {
                KeyStore ks = KeyStore.getInstance("PKCS12");
                try (FileInputStream fis = new FileInputStream(caStoreFile)) {
                    ks.load(fis, CA_PASS);
                }
                Certificate cert = ks.getCertificate(CA_ALIAS);
                PrivateKey key = (PrivateKey) ks.getKey(CA_ALIAS, CA_PASS);
                if (cert instanceof X509Certificate && key != null) {
                    caCert = (X509Certificate) cert;
                    caPrivateKey = key;
                    return;
                }
            } catch (Throwable ignored) {
                // Corrupt keystore: regenerate below
            }
        }
        regenerateCa();
    }

    public synchronized void regenerateCa() throws Exception {
        hostContextCache.clear();
        sharedLeafKeyPair = null;

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, random);
        KeyPair caPair = kpg.generateKeyPair();

        Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 5L * 365L * 86_400_000L);

        X509Certificate cert = buildCertificate(
                CA_CN, CA_ORG,
                CA_CN, CA_ORG,
                caPair.getPublic(),
                caPair.getPrivate(),
                notBefore, notAfter,
                true,
                null
        );

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry(CA_ALIAS, caPair.getPrivate(), CA_PASS, new Certificate[]{cert});
        if (!caDir.exists()) caDir.mkdirs();
        try (FileOutputStream fos = new FileOutputStream(caStoreFile)) {
            ks.store(fos, CA_PASS);
        }

        this.caCert = cert;
        this.caPrivateKey = caPair.getPrivate();
    }

    public X509Certificate getCaCert() throws Exception {
        ensureLoaded();
        return caCert;
    }

    public String getCaPem() throws Exception {
        ensureLoaded();
        String b64 = Base64.encodeToString(caCert.getEncoded(), Base64.NO_WRAP);
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN CERTIFICATE-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END CERTIFICATE-----\n");
        return sb.toString();
    }

    public void exportCaCertToUri(Context context, Uri destUri) throws Exception {
        byte[] pemBytes = getCaPem().getBytes(StandardCharsets.US_ASCII);
        try (OutputStream out = context.getContentResolver().openOutputStream(destUri)) {
            if (out == null) throw new IOException("Cannot open destination URI");
            out.write(pemBytes);
            out.flush();
        }
    }

    public String getCaSha256Fingerprint() {
        try {
            ensureLoaded();
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(caCert.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format(Locale.US, "%02X", digest[i] & 0xFF));
            }
            return sb.toString();
        } catch (Throwable t) {
            return "Unavailable";
        }
    }

    public SSLContext getSslContextForHost(String rawHost) throws Exception {
        ensureLoaded();
        String host = normalizeHost(rawHost);
        SSLContext cached = hostContextCache.get(host);
        if (cached != null) return cached;

        synchronized (this) {
            cached = hostContextCache.get(host);
            if (cached != null) return cached;

            if (sharedLeafKeyPair == null) {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
                kpg.initialize(2048, random);
                sharedLeafKeyPair = kpg.generateKeyPair();
            }

            Date notBefore = new Date(System.currentTimeMillis() - 86_400_000L);
            Date notAfter = new Date(System.currentTimeMillis() + 365L * 86_400_000L);

            X509Certificate leafCert = buildCertificate(
                    CA_CN, CA_ORG,
                    host, CA_ORG,
                    sharedLeafKeyPair.getPublic(),
                    caPrivateKey,
                    notBefore, notAfter,
                    false,
                    host
            );

            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, null);
            ks.setKeyEntry("leaf", sharedLeafKeyPair.getPrivate(), CA_PASS,
                    new Certificate[]{leafCert, caCert});

            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, CA_PASS);

            SSLContext sslCtx = SSLContext.getInstance("TLS");
            sslCtx.init(kmf.getKeyManagers(), null, random);
            if (hostContextCache.size() > 128) {
                hostContextCache.clear();
            }
            hostContextCache.put(host, sslCtx);
            return sslCtx;
        }
    }

    private static String normalizeHost(String raw) {
        if (raw == null || raw.trim().isEmpty()) return "localhost";
        String h = raw.trim().toLowerCase(Locale.US);
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        return h;
    }

    private X509Certificate buildCertificate(
            String issuerCn, String issuerOrg,
            String subjectCn, String subjectOrg,
            PublicKey subjectPublicKey,
            PrivateKey signingKey,
            Date notBefore, Date notAfter,
            boolean isCa,
            String sanHost
    ) throws Exception {
        byte[] serialBytes = new byte[16];
        random.nextBytes(serialBytes);
        serialBytes[0] = (byte) ((serialBytes[0] & 0x7F) | 0x01);
        BigInteger serial = new BigInteger(1, serialBytes);

        // AlgorithmIdentifier: sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
        byte[] sigAlgId = derSeq(concat(
                derOid(new int[]{1, 2, 840, 113549, 1, 1, 11}),
                new byte[]{0x05, 0x00}
        ));

        byte[] version = derExplicitTag(0, derInteger(BigInteger.valueOf(2))); // X.509 v3
        byte[] serialDer = derInteger(serial);
        byte[] issuerDer = derName(issuerCn, issuerOrg);
        byte[] validityDer = derSeq(concat(derUtcTime(notBefore), derUtcTime(notAfter)));
        byte[] subjectDer = derName(subjectCn, subjectOrg);
        byte[] spkiDer = subjectPublicKey.getEncoded(); // already DER SubjectPublicKeyInfo

        // Extensions
        ByteArrayOutputStream extSeq = new ByteArrayOutputStream();

        // 1. BasicConstraints (2.5.29.19), critical = TRUE
        byte[] bcVal = isCa ? derSeq(new byte[]{0x01, 0x01, (byte) 0xFF}) : derSeq(new byte[0]);
        extSeq.write(derExtension(new int[]{2, 5, 29, 19}, true, bcVal));

        // 2. KeyUsage (2.5.29.15), critical = TRUE
        // CA: keyCertSign(5) + cRLSign(6) -> 0x06, unused=1
        // Leaf: digitalSignature(0) + keyEncipherment(2) -> 0xA0, unused=5
        byte[] kuBits = isCa
                ? new byte[]{0x03, 0x02, 0x01, 0x06}
                : new byte[]{0x03, 0x02, 0x05, (byte) 0xA0};
        extSeq.write(derExtension(new int[]{2, 5, 29, 15}, true, kuBits));

        // 3. SubjectKeyIdentifier (2.5.29.14)
        byte[] skiHash = MessageDigest.getInstance("SHA-1").digest(spkiDer);
        extSeq.write(derExtension(new int[]{2, 5, 29, 14}, false, derOctetString(skiHash)));

        if (!isCa) {
            // 4. ExtendedKeyUsage (2.5.29.37): serverAuth (1.3.6.1.5.5.7.3.1)
            byte[] ekuVal = derSeq(derOid(new int[]{1, 3, 6, 1, 5, 5, 7, 3, 1}));
            extSeq.write(derExtension(new int[]{2, 5, 29, 37}, false, ekuVal));

            // 5. SubjectAlternativeName (2.5.29.17)
            if (sanHost != null && !sanHost.isEmpty()) {
                byte[] sanEntry = buildSanGeneralName(sanHost);
                extSeq.write(derExtension(new int[]{2, 5, 29, 17}, false, derSeq(sanEntry)));
            }
        }

        byte[] extensionsDer = derExplicitTag(3, derSeq(extSeq.toByteArray()));

        byte[] tbsCert = derSeq(concat(
                version,
                serialDer,
                sigAlgId,
                issuerDer,
                validityDer,
                subjectDer,
                spkiDer,
                extensionsDer
        ));

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(signingKey, random);
        sig.update(tbsCert);
        byte[] sigBytes = sig.sign();

        byte[] certDer = derSeq(concat(tbsCert, sigAlgId, derBitString(sigBytes)));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certDer));
    }

    private static byte[] buildSanGeneralName(String host) {
        // Check if host is IPv4 or IPv6 literal
        boolean looksLikeIp = isIpLiteral(host);
        if (looksLikeIp) {
            try {
                byte[] addr = InetAddress.getByName(host).getAddress();
                return derTlv(0x87, addr); // [7] IMPLICIT iPAddress
            } catch (Throwable ignored) {
                // Fall back to dNSName
            }
        }
        return derTlv(0x82, host.getBytes(StandardCharsets.US_ASCII)); // [2] IMPLICIT dNSName
    }

    public static boolean isIpLiteral(String host) {
        if (host == null || host.isEmpty()) return false;
        if (host.contains(":")) return true; // IPv6
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) return false;
            for (int i = 0; i < p.length(); i++) {
                char c = p.charAt(i);
                if (c < '0' || c > '9') return false;
            }
            int v = Integer.parseInt(p);
            if (v < 0 || v > 255) return false;
        }
        return true;
    }

    // ---- Minimal RFC 5280 ASN.1 DER encoders ----

    private static byte[] derExtension(int[] oid, boolean critical, byte[] extnValue) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            out.write(derOid(oid));
            if (critical) {
                out.write(new byte[]{0x01, 0x01, (byte) 0xFF});
            }
            out.write(derOctetString(extnValue));
        } catch (IOException ignored) {
        }
        return derSeq(out.toByteArray());
    }

    private static byte[] derName(String cn, String org) {
        byte[] rdnOrg = derSet(derSeq(concat(
                derOid(new int[]{2, 5, 4, 10}),
                derUtf8String(org)
        )));
        byte[] rdnCn = derSet(derSeq(concat(
                derOid(new int[]{2, 5, 4, 3}),
                derUtf8String(cn)
        )));
        return derSeq(concat(rdnOrg, rdnCn));
    }

    private static byte[] derUtcTime(Date date) {
        SimpleDateFormat fmt = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return derTlv(0x17, fmt.format(date).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] derUtf8String(String s) {
        return derTlv(0x0C, s.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] derOctetString(byte[] data) {
        return derTlv(0x04, data);
    }

    private static byte[] derBitString(byte[] data) {
        byte[] body = new byte[data.length + 1];
        body[0] = 0x00; // 0 unused bits
        System.arraycopy(data, 0, body, 1, data.length);
        return derTlv(0x03, body);
    }

    private static byte[] derInteger(BigInteger v) {
        return derTlv(0x02, v.toByteArray());
    }

    private static byte[] derSeq(byte[] content) {
        return derTlv(0x30, content);
    }

    private static byte[] derSet(byte[] content) {
        return derTlv(0x31, content);
    }

    private static byte[] derExplicitTag(int tagNum, byte[] content) {
        return derTlv(0xA0 | (tagNum & 0x1F), content);
    }

    private static byte[] derOid(int[] arcs) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(arcs[0] * 40 + arcs[1]);
        for (int i = 2; i < arcs.length; i++) {
            int val = arcs[i];
            if (val < 128) {
                out.write(val);
            } else {
                byte[] tmp = new byte[5];
                int pos = 4;
                tmp[pos--] = (byte) (val & 0x7F);
                val >>>= 7;
                while (val > 0) {
                    tmp[pos--] = (byte) ((val & 0x7F) | 0x80);
                    val >>>= 7;
                }
                out.write(tmp, pos + 1, 4 - pos);
            }
        }
        return derTlv(0x06, out.toByteArray());
    }

    private static byte[] derTlv(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(content.length + 6);
        out.write(tag);
        int len = content.length;
        if (len < 0x80) {
            out.write(len);
        } else if (len < 0x100) {
            out.write(0x81);
            out.write(len);
        } else if (len < 0x10000) {
            out.write(0x82);
            out.write((len >> 8) & 0xFF);
            out.write(len & 0xFF);
        } else {
            out.write(0x83);
            out.write((len >> 16) & 0xFF);
            out.write((len >> 8) & 0xFF);
            out.write(len & 0xFF);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) total += p.length;
        byte[] res = new byte[total];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, res, off, p.length);
            off += p.length;
        }
        return res;
    }
}
