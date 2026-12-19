package unshield.suvo.app.repack;

import android.content.Context;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Annotates decompiled AndroidManifest.xml with human-readable XML comments
 * above each <uses-permission> tag using assets/permissions_desc.txt.
 * Each line has the format: PERMISSION_KEY Description text...
 * Supports matching both full permission names (e.g. android.permission.INTERNET)
 * and short constant keys (e.g. INTERNET, ACCESS_FINE_LOCATION).
 * Comments are safely ignored by XmlPullParser on recompile.
 */
public final class PermissionAnnotator {

    private static volatile Map<String, String> cache;
    private static final Pattern PERM_NAME_PATTERN = Pattern.compile(
        "<uses-permission(?:-sdk-23)?\\b[^>]*\\bandroid:name=\"([^\"]+)\""
    );

    private PermissionAnnotator() {}

    private static Map<String, String> loadMap(Context ctx) {
        Map<String, String> cur = cache;
        if (cur != null) return cur;
        synchronized (PermissionAnnotator.class) {
            if (cache != null) return cache;
            Map<String, String> map = new HashMap<>(512);
            try (InputStream is = ctx.getAssets().open("permissions_desc.txt");
                 BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
                    int sep = -1;
                    for (int i = 0; i < trimmed.length(); i++) {
                        char c = trimmed.charAt(i);
                        if (c == ' ' || c == '\t') {
                            sep = i;
                            break;
                        }
                    }
                    if (sep <= 0) continue;
                    String key = trimmed.substring(0, sep).trim();
                    String val = trimmed.substring(sep + 1).trim();
                    if (!key.isEmpty() && !val.isEmpty()) {
                        map.put(key.toLowerCase(Locale.US), val);
                    }
                }
            } catch (Throwable ignored) {}
            cache = map;
            return map;
        }
    }

    private static String lookupDescription(Map<String, String> map, String perm) {
        if (perm == null || perm.isEmpty()) return null;
        String lower = perm.toLowerCase(Locale.US);
        String desc = map.get(lower);
        if (desc != null) return desc;
        int lastDot = lower.lastIndexOf('.');
        if (lastDot >= 0 && lastDot + 1 < lower.length()) {
            return map.get(lower.substring(lastDot + 1));
        }
        return null;
    }

    public static String annotateManifest(Context ctx, String xml) {
        if (ctx == null || xml == null || xml.isEmpty()) return xml;
        Map<String, String> map = loadMap(ctx);
        if (map.isEmpty()) return xml;

        String[] lines = xml.split("\n", -1);
        StringBuilder out = new StringBuilder(xml.length() + 2048);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line.contains("<uses-permission")) {
                Matcher m = PERM_NAME_PATTERN.matcher(line);
                if (m.find()) {
                    String perm = m.group(1);
                    String desc = lookupDescription(map, perm);
                    if (desc != null && !desc.isEmpty()) {
                        // Match leading indentation of the <uses-permission> line
                        int indentEnd = 0;
                        while (indentEnd < line.length() && (line.charAt(indentEnd) == ' ' || line.charAt(indentEnd) == '\t')) {
                            indentEnd++;
                        }
                        String indent = line.substring(0, indentEnd);
                        String safeDesc = desc.replace("--", "- -");
                        out.append(indent).append("<!-- ").append(safeDesc).append(" -->\n");
                    }
                }
            }
            out.append(line);
            if (i < lines.length - 1) out.append('\n');
        }
        return out.toString();
    }
}
