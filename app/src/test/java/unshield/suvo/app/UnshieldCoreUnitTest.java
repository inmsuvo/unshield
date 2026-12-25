package unshield.suvo.app;

import unshield.suvo.app.mitm.MitmCertAuthority;
import unshield.suvo.app.mitm.MitmProxyEngine;
import unshield.suvo.app.mitm.MitmTunBridge;

import org.junit.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class UnshieldCoreUnitTest {

    @Test
    public void mitmIpLiteralDetectionWorks() {
        assertTrue(MitmCertAuthority.isIpLiteral("127.0.0.1"));
        assertTrue(MitmCertAuthority.isIpLiteral("192.168.1.10"));
        assertTrue(MitmCertAuthority.isIpLiteral("::1"));
        assertFalse(MitmCertAuthority.isIpLiteral("api.example.com"));
        assertFalse(MitmCertAuthority.isIpLiteral("999.1.1.1"));
        assertFalse(MitmCertAuthority.isIpLiteral(""));
    }

    @Test
    public void mitmFormatBytesFormatsCleanly() {
        assertEquals("512 B", MitmProxyEngine.formatBytes(512));
        assertEquals("2.0 KB", MitmProxyEngine.formatBytes(2048));
        assertEquals("1.50 MB", MitmProxyEngine.formatBytes(1572864));
    }

    @Test
    public void mitmBuildCurlEscapesQuotesAndIncludesHeaders() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Accept", "application/json");
        headers.put("X-Test", "o'reilly");
        MitmProxyEngine.HttpFlow flow = new MitmProxyEngine.HttpFlow(
                1L, 1700000000000L, "https", "POST", "api.example.com", 443,
                "/v1/test", "https://api.example.com/v1/test", 200, "OK",
                "application/json", 45L, 128L, 256L, true, "",
                headers, Collections.emptyMap(), "{\"ok\":true}", "{\"status\":\"ok\"}"
        );
        String curl = MitmProxyEngine.buildCurlCommand(flow);
        assertTrue(curl.contains("curl -X POST 'https://api.example.com/v1/test'"));
        assertTrue(curl.contains("-H 'Accept: application/json'"));
        assertTrue(curl.contains("o'\\''reilly"));
        assertTrue(curl.contains("--data-raw '{\"ok\":true}'"));
    }

    @Test
    public void mitmTunBridgeDetectsProtocolsAndParsesTlsSni() {
        byte[] httpReq = "GET /api/v1/status HTTP/1.1\r\nHost: example.com\r\n\r\n"
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        assertEquals(MitmTunBridge.PROTO_HTTP, MitmTunBridge.detectProtocol(httpReq));
        assertEquals(MitmTunBridge.PROTO_RAW, MitmTunBridge.detectProtocol(new byte[]{0x01, 0x02, 0x03, 0x04}));

        // Construct minimal valid TLS 1.2 ClientHello with SNI = "api.github.com"
        byte[] hostBytes = "api.github.com".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        int sniEntryLen = 1 + 2 + hostBytes.length;
        int sniListLen = 2 + sniEntryLen;
        int extTotalLen = 4 + sniListLen;
        int bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extTotalLen;
        byte[] ch = new byte[5 + 4 + bodyLen];
        int p = 0;
        ch[p++] = 0x16; ch[p++] = 0x03; ch[p++] = 0x01; // TLS Handshake record
        ch[p++] = (byte) (((4 + bodyLen) >> 8) & 0xFF);
        ch[p++] = (byte) ((4 + bodyLen) & 0xFF);
        ch[p++] = 0x01; // ClientHello
        ch[p++] = 0x00;
        ch[p++] = (byte) ((bodyLen >> 8) & 0xFF);
        ch[p++] = (byte) (bodyLen & 0xFF);
        ch[p++] = 0x03; ch[p++] = 0x03; // TLS 1.2
        p += 32; // Random
        ch[p++] = 0x00; // Session ID len = 0
        ch[p++] = 0x00; ch[p++] = 0x02; // Cipher suites len = 2
        ch[p++] = 0x13; ch[p++] = 0x01; // TLS_AES_128_GCM_SHA256
        ch[p++] = 0x01; ch[p++] = 0x00; // Compression methods = [null]
        ch[p++] = (byte) ((extTotalLen >> 8) & 0xFF);
        ch[p++] = (byte) (extTotalLen & 0xFF);
        ch[p++] = 0x00; ch[p++] = 0x00; // Extension type = SNI (0x0000)
        ch[p++] = (byte) ((sniListLen >> 8) & 0xFF);
        ch[p++] = (byte) (sniListLen & 0xFF);
        ch[p++] = (byte) ((sniEntryLen >> 8) & 0xFF);
        ch[p++] = (byte) (sniEntryLen & 0xFF);
        ch[p++] = 0x00; // host_name
        ch[p++] = (byte) ((hostBytes.length >> 8) & 0xFF);
        ch[p++] = (byte) (hostBytes.length & 0xFF);
        System.arraycopy(hostBytes, 0, ch, p, hostBytes.length);

        assertEquals(MitmTunBridge.PROTO_TLS, MitmTunBridge.detectProtocol(ch));
        assertEquals("api.github.com", MitmTunBridge.extractTlsSni(ch));
    }

    @Test
    public void mitmTunBridgeBuildsValidIpv4TcpChecksum() {
        int srcIp = (10 << 24) | (215 << 16) | (173 << 8) | 1;
        int dstIp = (1 << 24) | (1 << 16) | (1 << 8) | 1;
        byte[] pkt = MitmTunBridge.buildIpv4TcpPacket(
                srcIp, 443, dstIp, 54321, 1000L, 2000L, 0x12, 65535, null, 0, 0, true
        );
        // RFC 1071 verification: checksum over header including checksum field must equal 0
        assertEquals(0, MitmTunBridge.computeChecksum(pkt, 0, 20));
        assertEquals(0, MitmTunBridge.computeIpv4TransportChecksum(srcIp, dstIp, 6, pkt, 20, pkt.length - 20));
    }

    @Test
    public void mitmEditedResponseHeadersRecalculateContentLength() {
        Map<String, String> parsed = MitmProxyEngine.parseHeadersText(
                "Content-Type: application/json\nTransfer-Encoding: chunked\nContent-Encoding: gzip\nX-Custom: ok"
        );
        assertEquals("application/json", parsed.get("Content-Type"));
        assertEquals("ok", parsed.get("X-Custom"));

        byte[] headerBytes = MitmProxyEngine.buildEditedResponseHeaderBytes(
                "HTTP/1.1", 200, "OK", parsed, 24, false, false
        );
        String headerText = new String(headerBytes, java.nio.charset.StandardCharsets.ISO_8859_1);
        assertTrue(headerText.startsWith("HTTP/1.1 200 OK\r\n"));
        assertTrue(headerText.contains("Content-Length: 24\r\n"));
        assertFalse(headerText.toLowerCase(java.util.Locale.US).contains("transfer-encoding"));
        assertFalse(headerText.toLowerCase(java.util.Locale.US).contains("content-encoding"));
        assertTrue(headerText.endsWith("\r\n\r\n"));
    }

    @Test
    public void mitmResponseRuleMatchesExactPrefixAndWildcard() {
        MitmProxyEngine.ResponseRule exact = new MitmProxyEngine.ResponseRule(
                "r1", "Test", "https://t.my.domen/bcz", "GET", true, false,
                201, "Created", "Content-Type: application/json", "{\"ok\":true}"
        );
        assertTrue(exact.matches("GET", "https://t.my.domen/bcz"));
        assertTrue(exact.matches("GET", "https://t.my.domen/bcz?x=1"));
        assertFalse(exact.matches("POST", "https://t.my.domen/bcz"));
        assertFalse(exact.matches("GET", "https://other.example/bcz"));

        MitmProxyEngine.ResponseRule wild = new MitmProxyEngine.ResponseRule(
                "r2", "Wild", "https://t.my.domen/*/profile", "ANY", true, true,
                200, "OK", "", "{}"
        );
        assertTrue(wild.matches("POST", "https://t.my.domen/v2/profile"));
        assertFalse(wild.matches("POST", "https://t.my.domen/v2/settings"));
    }
}
