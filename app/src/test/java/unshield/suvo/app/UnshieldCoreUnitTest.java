package unshield.suvo.app;

import unshield.suvo.app.mitm.MitmCertAuthority;
import unshield.suvo.app.mitm.MitmProxyEngine;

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
}
