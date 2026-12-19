package unshield.suvo.app.repack;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * On-device Binary AXML (AndroidManifest.xml / res/*.xml) full decompiler & recompiler.
 * Uses original AXML's resource ID map + common android:* attr IDs so edits compile cleanly without aapt2.
 */
public final class BinaryXmlCodec {

    private static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";

    private static final Map<String, Integer> COMMON_ANDROID_ATTRS = new HashMap<>();
    static {
        COMMON_ANDROID_ATTRS.put("theme", 0x01010000);
        COMMON_ANDROID_ATTRS.put("label", 0x01010001);
        COMMON_ANDROID_ATTRS.put("icon", 0x01010002);
        COMMON_ANDROID_ATTRS.put("name", 0x01010003);
        COMMON_ANDROID_ATTRS.put("permission", 0x01010006);
        COMMON_ANDROID_ATTRS.put("enabled", 0x0101000e);
        COMMON_ANDROID_ATTRS.put("debuggable", 0x0101000f);
        COMMON_ANDROID_ATTRS.put("exported", 0x01010010);
        COMMON_ANDROID_ATTRS.put("authorities", 0x01010018);
        COMMON_ANDROID_ATTRS.put("screenOrientation", 0x0101001e);
        COMMON_ANDROID_ATTRS.put("configChanges", 0x0101001f);
        COMMON_ANDROID_ATTRS.put("value", 0x01010024);
        COMMON_ANDROID_ATTRS.put("resource", 0x01010025);
        COMMON_ANDROID_ATTRS.put("id", 0x010100d0);
        COMMON_ANDROID_ATTRS.put("layout_width", 0x010100f4);
        COMMON_ANDROID_ATTRS.put("layout_height", 0x010100f5);
        COMMON_ANDROID_ATTRS.put("text", 0x0101014f);
        COMMON_ANDROID_ATTRS.put("minSdkVersion", 0x0101020c);
        COMMON_ANDROID_ATTRS.put("versionCode", 0x0101021b);
        COMMON_ANDROID_ATTRS.put("versionName", 0x0101021c);
        COMMON_ANDROID_ATTRS.put("targetSdkVersion", 0x01010270);
        COMMON_ANDROID_ATTRS.put("allowBackup", 0x01010280);
        COMMON_ANDROID_ATTRS.put("supportsRtl", 0x010103af);
        COMMON_ANDROID_ATTRS.put("extractNativeLibs", 0x010104ea);
        COMMON_ANDROID_ATTRS.put("usesCleartextTraffic", 0x010104ec);
        COMMON_ANDROID_ATTRS.put("roundIcon", 0x0101052c);
        COMMON_ANDROID_ATTRS.put("requestLegacyExternalStorage", 0x01010603);
    }

    private BinaryXmlCodec() {}

    public static String decompile(byte[] axml) throws IOException {
        BinaryStringPoolCodec.PoolData pool = BinaryStringPoolCodec.read(axml);
        List<String> strs = pool.strings;
        ByteBuffer bb = ByteBuffer.wrap(axml).order(ByteOrder.LITTLE_ENDIAN);

        StringBuilder sb = new StringBuilder("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        Map<String, String> nsUriToPrefix = new LinkedHashMap<>();
        List<String[]> pendingNs = new ArrayList<>();
        int indent = 0;

        int pos = 8;
        while (pos + 8 <= axml.length) {
            int type = bb.getShort(pos) & 0xFFFF;
            int headerSize = bb.getShort(pos + 2) & 0xFFFF;
            int size = bb.getInt(pos + 4);
            if (size <= 0 || pos + size > axml.length) break;

            if (type == 0x0100) { // START_NAMESPACE
                int pfxIdx = bb.getInt(pos + headerSize);
                int uriIdx = bb.getInt(pos + headerSize + 4);
                String pfx = getStr(strs, pfxIdx);
                String uri = getStr(strs, uriIdx);
                if (!uri.isEmpty()) {
                    nsUriToPrefix.put(uri, pfx);
                    pendingNs.add(new String[]{pfx, uri});
                }
            } else if (type == 0x0102) { // START_ELEMENT
                int nsIdx = bb.getInt(pos + headerSize);
                int nameIdx = bb.getInt(pos + headerSize + 4);
                int attrStart = bb.getShort(pos + headerSize + 8) & 0xFFFF;
                int attrSize = bb.getShort(pos + headerSize + 10) & 0xFFFF;
                int attrCount = bb.getShort(pos + headerSize + 12) & 0xFFFF;

                appendIndent(sb, indent);
                sb.append('<');
                String tagNs = getStr(strs, nsIdx);
                if (!tagNs.isEmpty() && nsUriToPrefix.containsKey(tagNs)) {
                    sb.append(nsUriToPrefix.get(tagNs)).append(':');
                }
                sb.append(getStr(strs, nameIdx));

                if (!pendingNs.isEmpty()) {
                    for (String[] pair : pendingNs) {
                        sb.append(" xmlns:").append(pair[0]).append("=\"").append(escXml(pair[1])).append('"');
                    }
                    pendingNs.clear();
                }

                int aBase = pos + headerSize + attrStart;
                for (int i = 0; i < attrCount; i++) {
                    int off = aBase + i * attrSize;
                    if (off + 20 > pos + size) break;
                    int aNsIdx = bb.getInt(off);
                    int aNameIdx = bb.getInt(off + 4);
                    int aRawValIdx = bb.getInt(off + 8);
                    int valType = bb.get(off + 15) & 0xFF;
                    int valData = bb.getInt(off + 16);

                    String aNs = getStr(strs, aNsIdx);
                    String aName = getStr(strs, aNameIdx);
                    String aVal = formatTypedValue(strs, aRawValIdx, valType, valData);

                    sb.append(attrCount > 2 ? "\n" : " ");
                    if (attrCount > 2) appendIndent(sb, indent + 1);
                    if (!aNs.isEmpty() && nsUriToPrefix.containsKey(aNs)) {
                        sb.append(nsUriToPrefix.get(aNs)).append(':');
                    }
                    sb.append(aName).append("=\"").append(escXml(aVal)).append('"');
                }
                sb.append(">\n");
                indent++;
            } else if (type == 0x0103) { // END_ELEMENT
                indent = Math.max(0, indent - 1);
                int nsIdx = bb.getInt(pos + headerSize);
                int nameIdx = bb.getInt(pos + headerSize + 4);
                appendIndent(sb, indent);
                sb.append("</");
                String tagNs = getStr(strs, nsIdx);
                if (!tagNs.isEmpty() && nsUriToPrefix.containsKey(tagNs)) {
                    sb.append(nsUriToPrefix.get(tagNs)).append(':');
                }
                sb.append(getStr(strs, nameIdx)).append(">\n");
            }
            pos += size;
        }
        return sb.toString();
    }

    /** Compiles edited XML back to binary AXML using original AXML's resource map for attribute IDs. */
    public static byte[] compile(String xmlText, byte[] originalAxml) throws Exception {
        Map<String, Integer> attrResIds = new HashMap<>(COMMON_ANDROID_ATTRS);
        if (originalAxml != null && originalAxml.length >= 32) {
            extractOriginalResourceMap(originalAxml, attrResIds);
        }

        // First pass: collect all strings & events via Android XmlPullParser
        XmlPullParserFactory factory = XmlPullParserFactory.newInstance();
        factory.setNamespaceAware(true);
        XmlPullParser p = factory.newPullParser();
        p.setInput(new StringReader(xmlText));

        List<String> poolStrings = new ArrayList<>();
        Map<String, Integer> poolIdx = new HashMap<>();
        List<Integer> resMapIds = new ArrayList<>();

        // Reserve resource-mapped attribute names first (Android requires index i in StringPool == index i in ResourceMap)
        List<Event> events = new ArrayList<>();
        Map<String, String> declaredNs = new LinkedHashMap<>();

        int ev = p.getEventType();
        while (ev != XmlPullParser.END_DOCUMENT) {
            if (ev == XmlPullParser.START_TAG) {
                int nsStart = p.getNamespaceCount(p.getDepth() - 1);
                int nsEnd = p.getNamespaceCount(p.getDepth());
                for (int i = nsStart; i < nsEnd; i++) {
                    String pfx = p.getNamespacePrefix(i);
                    String uri = p.getNamespaceUri(i);
                    if (pfx != null && uri != null) {
                        declaredNs.put(pfx, uri);
                        events.add(Event.startNs(pfx, uri, p.getLineNumber()));
                    }
                }
                List<Attr> attrs = new ArrayList<>();
                for (int i = 0; i < p.getAttributeCount(); i++) {
                    String aNs = p.getAttributeNamespace(i);
                    String aName = p.getAttributeName(i);
                    String aVal = p.getAttributeValue(i);
                    attrs.add(new Attr(aNs == null ? "" : aNs, aName, aVal));
                }
                events.add(Event.startTag(p.getNamespace() == null ? "" : p.getNamespace(),
                    p.getName(), attrs, p.getLineNumber()));
            } else if (ev == XmlPullParser.END_TAG) {
                events.add(Event.endTag(p.getNamespace() == null ? "" : p.getNamespace(),
                    p.getName(), p.getLineNumber()));
                int nsStart = p.getNamespaceCount(p.getDepth() - 1);
                int nsEnd = p.getNamespaceCount(p.getDepth());
                for (int i = nsEnd - 1; i >= nsStart; i--) {
                    String pfx = p.getNamespacePrefix(i);
                    String uri = p.getNamespaceUri(i);
                    if (pfx != null && uri != null) {
                        events.add(Event.endNs(pfx, uri, p.getLineNumber()));
                    }
                }
            }
            ev = p.next();
        }

        // Intern all attribute names that have a resource ID FIRST
        for (Event e : events) {
            if (e.kind == 2) {
                for (Attr a : e.attrs) {
                    if (ANDROID_NS.equals(a.ns) && attrResIds.containsKey(a.name)) {
                        if (!poolIdx.containsKey(a.name)) {
                            poolIdx.put(a.name, poolStrings.size());
                            poolStrings.add(a.name);
                            resMapIds.add(attrResIds.get(a.name));
                        }
                    }
                }
            }
        }

        // Intern remaining strings
        for (Event e : events) {
            if (e.kind == 0 || e.kind == 1) {
                intern(poolStrings, poolIdx, e.s1);
                intern(poolStrings, poolIdx, e.s2);
            } else if (e.kind == 2) {
                if (!e.s1.isEmpty()) intern(poolStrings, poolIdx, e.s1);
                intern(poolStrings, poolIdx, e.s2);
                for (Attr a : e.attrs) {
                    if (!a.ns.isEmpty()) intern(poolStrings, poolIdx, a.ns);
                    intern(poolStrings, poolIdx, a.name);
                    int[] tv = parseTypedValue(a.value, poolStrings, poolIdx);
                    a.valType = tv[0];
                    a.valData = tv[1];
                    a.rawStrIdx = (a.valType == 0x03) ? a.valData : -1;
                }
            } else if (e.kind == 3) {
                if (!e.s1.isEmpty()) intern(poolStrings, poolIdx, e.s1);
                intern(poolStrings, poolIdx, e.s2);
            }
        }

        byte[] spChunk = BinaryStringPoolCodec.buildStringPoolChunk(poolStrings, true, 1 << 8, 0, null);
        byte[] rmChunk = buildResMapChunk(resMapIds);

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(spChunk);
        if (rmChunk.length > 0) body.write(rmChunk);

        for (Event e : events) {
            if (e.kind == 0) {
                writeNsChunk(body, 0x0100, e.line, poolIdx.get(e.s1), poolIdx.get(e.s2));
            } else if (e.kind == 1) {
                writeNsChunk(body, 0x0101, e.line, poolIdx.get(e.s1), poolIdx.get(e.s2));
            } else if (e.kind == 2) {
                writeStartElemChunk(body, e, poolIdx);
            } else if (e.kind == 3) {
                writeEndElemChunk(body, e, poolIdx);
            }
        }

        byte[] bodyBytes = body.toByteArray();
        int totalSize = 8 + bodyBytes.length;
        ByteBuffer out = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN);
        out.putShort((short) 0x0003);
        out.putShort((short) 8);
        out.putInt(totalSize);
        out.put(bodyBytes);
        return out.array();
    }

    private static void extractOriginalResourceMap(byte[] axml, Map<String, Integer> dst) {
        try {
            BinaryStringPoolCodec.PoolData pool = BinaryStringPoolCodec.read(axml);
            ByteBuffer bb = ByteBuffer.wrap(axml).order(ByteOrder.LITTLE_ENDIAN);
            int pos = 8;
            while (pos + 8 <= axml.length) {
                int type = bb.getShort(pos) & 0xFFFF;
                int headerSize = bb.getShort(pos + 2) & 0xFFFF;
                int size = bb.getInt(pos + 4);
                if (size <= 0 || pos + size > axml.length) break;
                if (type == 0x0180) {
                    int cnt = (size - headerSize) / 4;
                    for (int i = 0; i < cnt && i < pool.strings.size(); i++) {
                        int id = bb.getInt(pos + headerSize + i * 4);
                        String name = pool.strings.get(i);
                        if (id != 0 && name != null && !name.isEmpty()) dst.put(name, id);
                    }
                    break;
                }
                pos += size;
            }
        } catch (Throwable ignored) {}
    }

    private static int intern(List<String> list, Map<String, Integer> map, String s) {
        Integer idx = map.get(s);
        if (idx != null) return idx;
        int id = list.size();
        list.add(s);
        map.put(s, id);
        return id;
    }

    private static int[] parseTypedValue(String val, List<String> pool, Map<String, Integer> map) {
        if ("true".equals(val))  return new int[]{0x12, -1};
        if ("false".equals(val)) return new int[]{0x12, 0};
        if (val.startsWith("@0x") && val.length() == 11) {
            try { return new int[]{0x01, (int) Long.parseLong(val.substring(3), 16)}; }
            catch (Exception ignored) {}
        }
        if (val.startsWith("?0x") && val.length() == 11) {
            try { return new int[]{0x02, (int) Long.parseLong(val.substring(3), 16)}; }
            catch (Exception ignored) {}
        }
        if (val.startsWith("0x") && val.length() >= 3 && val.length() <= 10) {
            try { return new int[]{0x11, (int) Long.parseLong(val.substring(2), 16)}; }
            catch (Exception ignored) {}
        }
        if (val.matches("-?\\d{1,9}")) {
            try { return new int[]{0x10, Integer.parseInt(val)}; }
            catch (Exception ignored) {}
        }
        return new int[]{0x03, intern(pool, map, val)};
    }

    private static byte[] buildResMapChunk(List<Integer> ids) {
        if (ids.isEmpty()) return new byte[0];
        int size = 8 + ids.size() * 4;
        ByteBuffer bb = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort((short) 0x0180);
        bb.putShort((short) 8);
        bb.putInt(size);
        for (int id : ids) bb.putInt(id);
        return bb.array();
    }

    private static void writeNsChunk(ByteArrayOutputStream bo, int type, int line, int pfxIdx, int uriIdx) throws IOException {
        ByteBuffer bb = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort((short) type);
        bb.putShort((short) 16);
        bb.putInt(24);
        bb.putInt(line);
        bb.putInt(-1);
        bb.putInt(pfxIdx);
        bb.putInt(uriIdx);
        bo.write(bb.array());
    }

    private static void writeStartElemChunk(ByteArrayOutputStream bo, Event e, Map<String, Integer> poolIdx) throws IOException {
        int attrCount = e.attrs.size();
        int size = 36 + attrCount * 20;
        ByteBuffer bb = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort((short) 0x0102);
        bb.putShort((short) 16);
        bb.putInt(size);
        bb.putInt(e.line);
        bb.putInt(-1);
        bb.putInt(e.s1.isEmpty() ? -1 : poolIdx.get(e.s1));
        bb.putInt(poolIdx.get(e.s2));
        bb.putShort((short) 20); // attrStart
        bb.putShort((short) 20); // attrSize
        bb.putShort((short) attrCount);
        bb.putShort((short) 0);  // idIndex
        bb.putShort((short) 0);  // classIndex
        bb.putShort((short) 0);  // styleIndex

        for (Attr a : e.attrs) {
            bb.putInt(a.ns.isEmpty() ? -1 : poolIdx.get(a.ns));
            bb.putInt(poolIdx.get(a.name));
            bb.putInt(a.rawStrIdx);
            bb.putShort((short) 8); // TypedValue size
            bb.put((byte) 0);       // res0
            bb.put((byte) a.valType);
            bb.putInt(a.valData);
        }
        bo.write(bb.array());
    }

    private static void writeEndElemChunk(ByteArrayOutputStream bo, Event e, Map<String, Integer> poolIdx) throws IOException {
        ByteBuffer bb = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort((short) 0x0103);
        bb.putShort((short) 16);
        bb.putInt(24);
        bb.putInt(e.line);
        bb.putInt(-1);
        bb.putInt(e.s1.isEmpty() ? -1 : poolIdx.get(e.s1));
        bb.putInt(poolIdx.get(e.s2));
        bo.write(bb.array());
    }

    private static String formatTypedValue(List<String> strs, int rawIdx, int type, int data) {
        if (type == 0x03) return getStr(strs, data >= 0 ? data : rawIdx);
        if (type == 0x12) return data != 0 ? "true" : "false";
        if (type == 0x01) return String.format(Locale.US, "@0x%08x", data);
        if (type == 0x02) return String.format(Locale.US, "?0x%08x", data);
        if (type == 0x10) return Integer.toString(data);
        if (type == 0x11) return String.format(Locale.US, "0x%x", data);
        if (type == 0x04) return Float.toString(Float.intBitsToFloat(data));
        if (rawIdx >= 0 && rawIdx < strs.size()) return strs.get(rawIdx);
        return String.format(Locale.US, "0x%x", data);
    }

    private static String getStr(List<String> strs, int idx) {
        return (idx >= 0 && idx < strs.size()) ? strs.get(idx) : "";
    }

    private static void appendIndent(StringBuilder sb, int n) {
        for (int i = 0; i < n; i++) sb.append("    ");
    }

    private static String escXml(String s) {
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private static final class Attr {
        final String ns, name, value;
        int valType, valData, rawStrIdx;
        Attr(String ns, String name, String value) { this.ns = ns; this.name = name; this.value = value; }
    }

    private static final class Event {
        final int kind; // 0=startNs, 1=endNs, 2=startTag, 3=endTag
        final String s1, s2;
        final List<Attr> attrs;
        final int line;
        Event(int k, String s1, String s2, List<Attr> attrs, int line) {
            this.kind = k; this.s1 = s1; this.s2 = s2; this.attrs = attrs; this.line = line;
        }
        static Event startNs(String pfx, String uri, int l) { return new Event(0, pfx, uri, null, l); }
        static Event endNs(String pfx, String uri, int l)   { return new Event(1, pfx, uri, null, l); }
        static Event startTag(String ns, String name, List<Attr> a, int l) { return new Event(2, ns, name, a, l); }
        static Event endTag(String ns, String name, int l)  { return new Event(3, ns, name, null, l); }
    }
}
