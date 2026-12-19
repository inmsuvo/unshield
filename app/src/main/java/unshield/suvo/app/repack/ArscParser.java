package unshield.suvo.app.repack;

import android.content.res.Resources;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserFactory;

import java.io.IOException;
import java.io.StringReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ArscParser {

    public static final class BagItem {
        public final int nameId;
        public final int valueType;
        public int rawData;
        public final int valDataOffset;   // byte offset of 4-byte valData in workingBytes
        public final int globalStringIdx; // >= 0 if TYPE_STRING in global string pool
        public String resolvedName;
        public String displayValue;

        public BagItem(int nameId, int valueType, int rawData, int valDataOffset,
                       int globalStringIdx, String resolvedName, String displayValue) {
            this.nameId = nameId;
            this.valueType = valueType;
            this.rawData = rawData;
            this.valDataOffset = valDataOffset;
            this.globalStringIdx = globalStringIdx;
            this.resolvedName = resolvedName;
            this.displayValue = displayValue;
        }
    }

    public static final class ResEntry {
        public final int resId;
        public final String hexId;
        public final String packageName;
        public final String typeName;
        public final String entryName;
        public final String configQualifier;
        public final int valueType;
        public int rawData;
        public final int valDataOffset;   // byte offset of 4-byte valData in rawBytes (-1 if bag)
        public final int globalStringIdx; // >= 0 if TYPE_STRING in global string pool
        public final boolean isComplex;
        public final int parentResId;
        public final List<BagItem> bagItems;
        public String displayValue;

        public ResEntry(int resId, String pkg, String typeName, String entryName,
                        int valueType, int rawData, int valDataOffset,
                        int globalStringIdx, String displayValue) {
            this(resId, pkg, typeName, entryName, "", valueType, rawData, valDataOffset,
                 globalStringIdx, false, 0, new ArrayList<>(), displayValue);
        }

        public ResEntry(int resId, String pkg, String typeName, String entryName,
                        String configQualifier, int valueType, int rawData, int valDataOffset,
                        int globalStringIdx, boolean isComplex, int parentResId,
                        List<BagItem> bagItems, String displayValue) {
            this.resId = resId;
            this.hexId = String.format(Locale.US, "0x%08x", resId);
            this.packageName = pkg;
            this.typeName = typeName;
            this.entryName = entryName;
            this.configQualifier = configQualifier != null ? configQualifier : "";
            this.valueType = valueType;
            this.rawData = rawData;
            this.valDataOffset = valDataOffset;
            this.globalStringIdx = globalStringIdx;
            this.isComplex = isComplex;
            this.parentResId = parentResId;
            this.bagItems = bagItems != null ? bagItems : new ArrayList<>();
            this.displayValue = displayValue;
        }
    }

    public static final class ConfigGroup {
        public final int typeId;
        public final String typeName;
        public final String qualifier;   // "", "-xhdpi", "-night", etc.
        public final String displayName; // "drawable", "drawable-xhdpi", "mipmap-xhdpi"
        public final List<ResEntry> entries = new ArrayList<>();

        public ConfigGroup(int typeId, String typeName, String qualifier) {
            this.typeId = typeId;
            this.typeName = typeName;
            this.qualifier = qualifier != null ? qualifier : "";
            this.displayName = typeName + this.qualifier;
        }
    }

    public static final class TypeGroup {
        public final int typeId;
        public final String typeName;
        public final List<ResEntry> entries = new ArrayList<>();
        public final List<ConfigGroup> configs = new ArrayList<>();
        public final Map<String, ConfigGroup> configMap = new LinkedHashMap<>();

        public TypeGroup(int typeId, String typeName) {
            this.typeId = typeId;
            this.typeName = typeName;
        }

        public int uniqueIdCount() {
            if (configs.size() <= 1) return entries.size();
            Map<Integer, Boolean> seen = new LinkedHashMap<>();
            for (ResEntry e : entries) seen.put(e.resId, Boolean.TRUE);
            return seen.size();
        }
    }

    public static final class PackageNode {
        public final int packageId;
        public final String packageName;
        public final Map<Integer, TypeGroup> types = new LinkedHashMap<>();

        public PackageNode(int packageId, String packageName) {
            this.packageId = packageId;
            this.packageName = packageName;
        }
    }

    public static final class ArscModel {
        public final byte[] workingBytes;
        public final BinaryStringPoolCodec.PoolData globalPool;
        public final List<PackageNode> packages = new ArrayList<>();
        public final List<ResEntry> allEntries = new ArrayList<>();
        public final Map<Integer, ResEntry> idMap = new HashMap<>();

        ArscModel(byte[] rawBytes, BinaryStringPoolCodec.PoolData globalPool) {
            this.workingBytes = rawBytes.clone();
            this.globalPool = globalPool;
        }
    }

    public interface ProgressCallback {
        void onProgress(int processed, int total, int found);
    }

    public static final class IndexedString {
        public final int index;
        public final String value;

        public IndexedString(int index, String value) {
            this.index = index;
            this.value = value;
        }
    }

    private static final Map<Integer, String> FRAMEWORK_NAME_CACHE = new HashMap<>();
    private static final String[] DIMENSION_UNITS = {"px", "dp", "sp", "pt", "in", "mm"};
    private static final String[] FRACTION_UNITS = {"%", "%p"};

    private ArscParser() {}

    /** Background-safe, cancellable search across ARSC entries with live progress. */
    public static List<ResEntry> searchEntriesWithProgress(
            ArscModel model,
            String query,
            String mode,
            int maxResults,
            AtomicBoolean cancelled,
            ProgressCallback cb) {
        List<ResEntry> out = new ArrayList<>();
        if (model == null || query == null || query.trim().isEmpty()) return out;
        String q = query.trim().toLowerCase(Locale.US);
        List<ResEntry> entries = model.allEntries;
        List<String> pool = model.globalPool.strings;
        int total = entries.size();
        int processed = 0;
        if (cb != null) cb.onProgress(0, total, 0);

        for (int i = 0; i < total; i++) {
            if (cancelled != null && cancelled.get()) break;
            if (out.size() >= maxResults) break;
            ResEntry e = entries.get(i);
            String v = (e.globalStringIdx >= 0 && e.globalStringIdx < pool.size())
                ? pool.get(e.globalStringIdx) : e.displayValue;
            boolean match;
            if ("name".equals(mode)) {
                match = e.entryName.toLowerCase(Locale.US).contains(q)
                    || e.typeName.toLowerCase(Locale.US).contains(q);
            } else if ("id".equals(mode)) {
                match = e.hexId.toLowerCase(Locale.US).contains(q);
            } else if ("value".equals(mode)) {
                match = (v != null && v.toLowerCase(Locale.US).contains(q))
                    || bagContainsQuery(e, pool, q);
            } else {
                match = e.entryName.toLowerCase(Locale.US).contains(q)
                    || e.hexId.toLowerCase(Locale.US).contains(q)
                    || (v != null && v.toLowerCase(Locale.US).contains(q))
                    || bagContainsQuery(e, pool, q);
            }
            if (match) out.add(e);
            processed++;
            if (cb != null && (processed & 63) == 0) {
                cb.onProgress(processed, total, out.size());
            }
        }
        if (cb != null) cb.onProgress(processed, total, out.size());
        return out;
    }

    private static boolean bagContainsQuery(ResEntry e, List<String> pool, String q) {
        if (!e.isComplex || e.bagItems.isEmpty()) return false;
        for (BagItem b : e.bagItems) {
            if (b.resolvedName != null && b.resolvedName.toLowerCase(Locale.US).contains(q)) return true;
            String bv = (b.globalStringIdx >= 0 && b.globalStringIdx < pool.size())
                ? pool.get(b.globalStringIdx) : b.displayValue;
            if (bv != null && bv.toLowerCase(Locale.US).contains(q)) return true;
        }
        return false;
    }

    /** Narrows an existing ARSC search result list in background with progress. */
    public static List<ResEntry> filterEntriesWithProgress(
            ArscModel model,
            List<ResEntry> currentHits,
            String query,
            AtomicBoolean cancelled,
            ProgressCallback cb) {
        List<ResEntry> out = new ArrayList<>();
        if (model == null || currentHits == null || currentHits.isEmpty()
                || query == null || query.trim().isEmpty()) return out;
        String q = query.trim().toLowerCase(Locale.US);
        List<String> pool = model.globalPool.strings;
        int total = currentHits.size();
        int processed = 0;
        if (cb != null) cb.onProgress(0, total, 0);
        for (int i = 0; i < total; i++) {
            if (cancelled != null && cancelled.get()) break;
            ResEntry e = currentHits.get(i);
            String v = (e.globalStringIdx >= 0 && e.globalStringIdx < pool.size())
                ? pool.get(e.globalStringIdx) : e.displayValue;
            if (e.entryName.toLowerCase(Locale.US).contains(q)
                    || e.typeName.toLowerCase(Locale.US).contains(q)
                    || e.hexId.toLowerCase(Locale.US).contains(q)
                    || (v != null && v.toLowerCase(Locale.US).contains(q))
                    || bagContainsQuery(e, pool, q)) {
                out.add(e);
            }
            processed++;
            if (cb != null && (processed & 63) == 0) {
                cb.onProgress(processed, total, out.size());
            }
        }
        if (cb != null) cb.onProgress(processed, total, out.size());
        return out;
    }

    /** Background-safe, cancellable filter across ARSC global string pool with live progress. */
    public static List<IndexedString> filterStringsWithProgress(
            ArscModel model,
            String query,
            int maxResults,
            AtomicBoolean cancelled,
            ProgressCallback cb) {
        List<IndexedString> out = new ArrayList<>();
        if (model == null || model.globalPool == null) return out;
        List<String> pool = model.globalPool.strings;
        String q = query == null ? "" : query.trim().toLowerCase(Locale.US);
        int total = pool.size();
        int processed = 0;
        if (cb != null) cb.onProgress(0, total, 0);

        for (int i = 0; i < total; i++) {
            if (cancelled != null && cancelled.get()) break;
            if (out.size() >= maxResults) break;
            String s = pool.get(i);
            if (q.isEmpty() || (s != null && s.toLowerCase(Locale.US).contains(q))) {
                out.add(new IndexedString(i, s != null ? s : ""));
            }
            processed++;
            if (cb != null && (processed & 127) == 0) {
                cb.onProgress(processed, total, out.size());
            }
        }
        if (cb != null) cb.onProgress(processed, total, out.size());
        return out;
    }

    public static ArscModel parse(byte[] data) throws IOException {
        BinaryStringPoolCodec.PoolData globalPool = BinaryStringPoolCodec.read(data);
        ArscModel model = new ArscModel(data, globalPool);

        ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int headerSize = bb.getShort(2) & 0xFFFF;
        int pos = headerSize;

        while (pos + 8 <= data.length) {
            int type = bb.getShort(pos) & 0xFFFF;
            int chunkHdr = bb.getShort(pos + 2) & 0xFFFF;
            int size = bb.getInt(pos + 4);
            if (size <= 0 || pos + size > data.length) break;
            if (type == 0x0200) parsePackage(data, bb, pos, chunkHdr, size, model);
            pos += size;
        }

        resolveAllDisplayValues(model);
        return model;
    }

    private static void parsePackage(byte[] data, ByteBuffer bb, int pkgStart, int hdrSize, int pkgSize,
                                     ArscModel model) {
        if (pkgStart + 284 > data.length) return;
        int pkgId = bb.getInt(pkgStart + 8);
        String pkgName = readUtf16Fixed(data, pkgStart + 12, 256);
        int typeStringsOff = bb.getInt(pkgStart + 268);
        int keyStringsOff = bb.getInt(pkgStart + 276);

        List<String> typeStrings = (typeStringsOff > 0 && pkgStart + typeStringsOff < pkgStart + pkgSize)
            ? readSubPool(data, pkgStart + typeStringsOff) : new ArrayList<>();
        List<String> keyStrings = (keyStringsOff > 0 && pkgStart + keyStringsOff < pkgStart + pkgSize)
            ? readSubPool(data, pkgStart + keyStringsOff) : new ArrayList<>();

        PackageNode pkgNode = new PackageNode(pkgId, pkgName.isEmpty() ? ("pkg_" + Integer.toHexString(pkgId)) : pkgName);
        int pkgEnd = pkgStart + pkgSize;
        int pos = pkgStart + hdrSize;

        while (pos + 8 <= pkgEnd) {
            int cType = bb.getShort(pos) & 0xFFFF;
            int cHdr = bb.getShort(pos + 2) & 0xFFFF;
            int cSize = bb.getInt(pos + 4);
            if (cSize <= 0 || pos + cSize > pkgEnd) break;

            if (cType == 0x0201 && pos + 20 <= pkgEnd) {
                int typeId = data[pos + 8] & 0xFF;
                int typeFlags = data[pos + 9] & 0xFF;
                boolean isSparse = (typeFlags & 0x01) != 0;
                int entryCount = bb.getInt(pos + 12);
                int entriesStart = bb.getInt(pos + 16);

                String qualifier = (pos + 24 <= pos + cHdr) ? decodeConfigQualifier(data, bb, pos + 20, pos + cHdr) : "";
                String typeName = (typeId >= 1 && typeId <= typeStrings.size())
                    ? typeStrings.get(typeId - 1) : ("type_" + typeId);
                TypeGroup tg = pkgNode.types.get(typeId);
                if (tg == null) {
                    tg = new TypeGroup(typeId, typeName);
                    pkgNode.types.put(typeId, tg);
                }

                ConfigGroup cfg = tg.configMap.get(qualifier);
                if (cfg == null) {
                    cfg = new ConfigGroup(typeId, typeName, qualifier);
                }

                int offsetsBase = pos + cHdr;
                int dataBase = pos + entriesStart;
                int chunkEnd = pos + cSize;

                for (int i = 0; i < entryCount; i++) {
                    int entryIndex;
                    int ep;
                    if (isSparse) {
                        if (offsetsBase + i * 4 + 4 > chunkEnd) break;
                        entryIndex = bb.getShort(offsetsBase + i * 4) & 0xFFFF;
                        int offUnits = bb.getShort(offsetsBase + i * 4 + 2) & 0xFFFF;
                        ep = dataBase + offUnits * 4;
                    } else {
                        if (offsetsBase + i * 4 + 4 > chunkEnd) break;
                        int eOff = bb.getInt(offsetsBase + i * 4);
                        if (eOff == -1) continue;
                        entryIndex = i;
                        ep = dataBase + eOff;
                    }
                    if (ep < dataBase || ep + 8 > chunkEnd) continue;

                    int eSize = bb.getShort(ep) & 0xFFFF;
                    int eFlags = bb.getShort(ep + 2) & 0xFFFF;
                    int keyIdx = bb.getInt(ep + 4);
                    String eName = (keyIdx >= 0 && keyIdx < keyStrings.size()) ? keyStrings.get(keyIdx) : ("entry_" + entryIndex);
                    int resId = (pkgId << 24) | (typeId << 16) | (entryIndex & 0xFFFF);

                    boolean isComplex = (eFlags & 0x0001) != 0;
                    if (!isComplex && ep + eSize + 8 <= chunkEnd) {
                        int valOff = ep + eSize;
                        int valType = data[valOff + 3] & 0xFF;
                        int valData = bb.getInt(valOff + 4);
                        int strIdx = (valType == 0x03 && valData >= 0 && valData < model.globalPool.strings.size())
                            ? valData : -1;
                        String disp = formatVal(model, pkgNode.packageName, valType, valData);
                        ResEntry re = new ResEntry(resId, pkgNode.packageName, typeName, eName,
                            qualifier, valType, valData, valOff + 4, strIdx, false, 0, null, disp);
                        tg.entries.add(re);
                        cfg.entries.add(re);
                        model.allEntries.add(re);
                        if (!model.idMap.containsKey(resId)) model.idMap.put(resId, re);
                    } else if (isComplex && ep + 16 <= chunkEnd) {
                        int parentResId = bb.getInt(ep + 8);
                        int count = bb.getInt(ep + 12);
                        List<BagItem> bagItems = new ArrayList<>(Math.max(0, Math.min(count, 4096)));
                        int itemOff = ep + eSize;
                        for (int b = 0; b < count; b++) {
                            if (itemOff + 12 > chunkEnd) break;
                            int nameId = bb.getInt(itemOff);
                            int valType = data[itemOff + 7] & 0xFF;
                            int valData = bb.getInt(itemOff + 8);
                            int strIdx = (valType == 0x03 && valData >= 0 && valData < model.globalPool.strings.size())
                                ? valData : -1;
                            bagItems.add(new BagItem(nameId, valType, valData, itemOff + 8, strIdx, "", ""));
                            itemOff += 12;
                        }
                        String disp = "<" + typeName + ": " + bagItems.size() + " items>";
                        ResEntry re = new ResEntry(resId, pkgNode.packageName, typeName, eName,
                            qualifier, -1, count, -1, -1, true, parentResId, bagItems, disp);
                        tg.entries.add(re);
                        cfg.entries.add(re);
                        model.allEntries.add(re);
                        if (!model.idMap.containsKey(resId)) model.idMap.put(resId, re);
                    }
                }

                if (!cfg.entries.isEmpty() && !tg.configMap.containsKey(qualifier)) {
                    tg.configMap.put(qualifier, cfg);
                    tg.configs.add(cfg);
                }
            }
            pos += cSize;
        }
        model.packages.add(pkgNode);
    }

    private static void resolveAllDisplayValues(ArscModel model) {
        for (ResEntry e : model.allEntries) {
            if (!e.isComplex) {
                e.displayValue = formatVal(model, e.packageName, e.valueType, e.rawData);
            } else {
                for (BagItem b : e.bagItems) {
                    b.resolvedName = resolveAttrName(model, e.packageName, b.nameId);
                    b.displayValue = formatVal(model, e.packageName, b.valueType, b.rawData);
                }
                e.displayValue = "<" + e.typeName + ": " + e.bagItems.size() + " items>";
            }
        }
    }

    /** Generates package-info XML (MT Arsc Editor style). */
    public static String exportPackageInfoXml(PackageNode pkg) {
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
            + "<package id=\"" + String.format(Locale.US, "0x%02x", pkg.packageId) + "\" name=\""
            + esc(pkg.packageName) + "\" />\n";
    }

    /** Generates type-info XML listing unique entry IDs & names for a TypeGroup. */
    public static String exportTypeInfoXml(TypeGroup tg) {
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        sb.append("<type id=\"").append(String.format(Locale.US, "0x%02x", tg.typeId))
          .append("\" name=\"").append(esc(tg.typeName)).append("\">\n");
        Map<Integer, ResEntry> unique = new LinkedHashMap<>();
        for (ResEntry e : tg.entries) {
            if (!unique.containsKey(e.resId)) unique.put(e.resId, e);
        }
        for (ResEntry e : unique.values()) {
            sb.append("    <entry id=\"").append(e.hexId)
              .append("\" name=\"").append(esc(e.entryName)).append("\" />\n");
        }
        sb.append("</type>\n");
        return sb.toString();
    }

    /** Generates editable <resources> XML for a specific ConfigGroup (MT Manager style). */
    public static String exportConfigResourcesXml(ArscModel model, ConfigGroup cfg) {
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
        for (ResEntry e : cfg.entries) {
            if (e.isComplex) {
                appendComplexEntryXml(sb, model, e);
            } else {
                appendScalarEntryXml(sb, model, cfg.typeName, e);
            }
        }
        sb.append("</resources>\n");
        return sb.toString();
    }

    /** Backwards-compatible wrapper exporting the first config or all entries of a TypeGroup. */
    public static String exportTypeResourcesXml(ArscModel model, TypeGroup tg) {
        if (!tg.configs.isEmpty()) {
            return exportConfigResourcesXml(model, tg.configs.get(0));
        }
        StringBuilder sb = new StringBuilder();
        sb.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
        for (ResEntry e : tg.entries) {
            if (e.isComplex) appendComplexEntryXml(sb, model, e);
            else appendScalarEntryXml(sb, model, tg.typeName, e);
        }
        sb.append("</resources>\n");
        return sb.toString();
    }

    private static void appendScalarEntryXml(StringBuilder sb, ArscModel model, String typeName, ResEntry e) {
        String val = (e.globalStringIdx >= 0) ? model.globalPool.strings.get(e.globalStringIdx) : formatVal(model, e.packageName, e.valueType, e.rawData);
        if ("id".equals(typeName) && ("false".equals(val) || "@null".equals(val) || "".equals(val))) {
            sb.append("    <item type=\"id\" name=\"").append(esc(e.entryName)).append("\" />\n");
            return;
        }
        String tag;
        if ("string".equals(typeName) || "color".equals(typeName) || "bool".equals(typeName)
                || "integer".equals(typeName) || "dimen".equals(typeName)
                || "drawable".equals(typeName) || "mipmap".equals(typeName)
                || "layout".equals(typeName) || "anim".equals(typeName)
                || "xml".equals(typeName) || "raw".equals(typeName) || "font".equals(typeName)) {
            tag = typeName;
        } else {
            sb.append("    <item type=\"").append(esc(typeName)).append("\" name=\"").append(esc(e.entryName)).append("\">")
              .append(esc(val)).append("</item>\n");
            return;
        }
        sb.append("    <").append(tag)
          .append(" name=\"").append(esc(e.entryName)).append("\">")
          .append(esc(val))
          .append("</").append(tag).append(">\n");
    }

    private static void appendComplexEntryXml(StringBuilder sb, ArscModel model, ResEntry e) {
        String t = e.typeName;
        if ("style".equals(t)) {
            sb.append("    <style name=\"").append(esc(e.entryName)).append("\"");
            if (e.parentResId != 0) {
                sb.append(" parent=\"").append(esc(resolveRef(model, e.packageName, e.parentResId))).append("\"");
            }
            if (e.bagItems.isEmpty()) {
                sb.append(" />\n");
                return;
            }
            sb.append(">\n");
            for (BagItem b : e.bagItems) {
                String attrName = (b.resolvedName != null && !b.resolvedName.isEmpty())
                    ? b.resolvedName : resolveAttrName(model, e.packageName, b.nameId);
                String val = (b.globalStringIdx >= 0) ? model.globalPool.strings.get(b.globalStringIdx)
                    : formatVal(model, e.packageName, b.valueType, b.rawData);
                sb.append("        <item name=\"").append(esc(attrName)).append("\">")
                  .append(esc(val)).append("</item>\n");
            }
            sb.append("    </style>\n");
            return;
        }

        if ("plurals".equals(t)) {
            sb.append("    <plurals name=\"").append(esc(e.entryName)).append("\">\n");
            for (BagItem b : e.bagItems) {
                String qty = decodePluralQuantity(b.nameId);
                String val = (b.globalStringIdx >= 0) ? model.globalPool.strings.get(b.globalStringIdx)
                    : formatVal(model, e.packageName, b.valueType, b.rawData);
                sb.append("        <item quantity=\"").append(esc(qty)).append("\">")
                  .append(esc(val)).append("</item>\n");
            }
            sb.append("    </plurals>\n");
            return;
        }

        if ("array".equals(t)) {
            boolean allStr = !e.bagItems.isEmpty();
            boolean allInt = !e.bagItems.isEmpty();
            for (BagItem b : e.bagItems) {
                if (b.valueType != 0x03) allStr = false;
                if (b.valueType != 0x10 && b.valueType != 0x11) allInt = false;
            }
            String arrTag = allStr ? "string-array" : (allInt ? "integer-array" : "array");
            sb.append("    <").append(arrTag).append(" name=\"").append(esc(e.entryName)).append("\">\n");
            for (BagItem b : e.bagItems) {
                String val = (b.globalStringIdx >= 0) ? model.globalPool.strings.get(b.globalStringIdx)
                    : formatVal(model, e.packageName, b.valueType, b.rawData);
                sb.append("        <item>").append(esc(val)).append("</item>\n");
            }
            sb.append("    </").append(arrTag).append(">\n");
            return;
        }

        if ("attr".equals(t)) {
            String fmt = null;
            List<BagItem> others = new ArrayList<>();
            for (BagItem b : e.bagItems) {
                if (b.nameId == 0x01000000) {
                    fmt = decodeAttrFormat(b.rawData);
                } else {
                    others.add(b);
                }
            }
            sb.append("    <attr name=\"").append(esc(e.entryName)).append("\"");
            if (fmt != null && !fmt.isEmpty()) sb.append(" format=\"").append(esc(fmt)).append("\"");
            if (others.isEmpty()) {
                sb.append(" />\n");
                return;
            }
            sb.append(">\n");
            boolean isFlags = fmt != null && fmt.contains("flags");
            String itemTag = isFlags ? "flag" : "enum";
            for (BagItem b : others) {
                String itemName = resolveAttrName(model, e.packageName, b.nameId);
                String val = formatVal(model, e.packageName, b.valueType, b.rawData);
                sb.append("        <").append(itemTag).append(" name=\"").append(esc(itemName))
                  .append("\" value=\"").append(esc(val)).append("\" />\n");
            }
            sb.append("    </attr>\n");
            return;
        }

        // Generic complex bag
        sb.append("    <").append(esc(t)).append(" name=\"").append(esc(e.entryName)).append("\">\n");
        for (BagItem b : e.bagItems) {
            String itemName = resolveAttrName(model, e.packageName, b.nameId);
            String val = (b.globalStringIdx >= 0) ? model.globalPool.strings.get(b.globalStringIdx)
                : formatVal(model, e.packageName, b.valueType, b.rawData);
            sb.append("        <item name=\"").append(esc(itemName)).append("\">")
              .append(esc(val)).append("</item>\n");
        }
        sb.append("    </").append(esc(t)).append(">\n");
    }

    /** Parses edited <resources> XML and applies changes to a specific ConfigGroup. */
    public static int applyConfigResourcesXml(ArscModel model, ConfigGroup cfg, String xml) throws Exception {
        return applyEntriesXml(model, cfg.entries, xml);
    }

    /** Backwards-compatible wrapper applying edited <resources> XML to a TypeGroup. */
    public static int applyTypeResourcesXml(ArscModel model, TypeGroup tg, String xml) throws Exception {
        if (!tg.configs.isEmpty()) {
            return applyEntriesXml(model, tg.configs.get(0).entries, xml);
        }
        return applyEntriesXml(model, tg.entries, xml);
    }

    private static int applyEntriesXml(ArscModel model, List<ResEntry> entries, String xml) throws Exception {
        Map<String, List<ResEntry>> byName = new HashMap<>();
        for (ResEntry e : entries) {
            byName.computeIfAbsent(e.entryName, k -> new ArrayList<>()).add(e);
        }

        XmlPullParserFactory f = XmlPullParserFactory.newInstance();
        XmlPullParser p = f.newPullParser();
        p.setInput(new StringReader(xml));

        ByteBuffer bb = ByteBuffer.wrap(model.workingBytes).order(ByteOrder.LITTLE_ENDIAN);
        int updated = 0;
        int ev = p.getEventType();
        while (ev != XmlPullParser.END_DOCUMENT) {
            if (ev == XmlPullParser.START_TAG) {
                String tag = p.getName();
                if (!"resources".equals(tag)) {
                    String name = p.getAttributeValue(null, "name");
                    if (name != null && byName.containsKey(name)) {
                        List<ResEntry> targets = byName.get(name);
                        boolean anyComplex = false;
                        for (ResEntry e : targets) if (e.isComplex) { anyComplex = true; break; }

                        if (anyComplex) {
                            updated += parseAndApplyBagTag(model, bb, p, tag, targets);
                        } else {
                            String text = p.nextText();
                            for (ResEntry e : targets) {
                                if (e.globalStringIdx >= 0) {
                                    String cur = model.globalPool.strings.get(e.globalStringIdx);
                                    if (!text.equals(cur)) {
                                        model.globalPool.strings.set(e.globalStringIdx, text);
                                        e.displayValue = text;
                                        updated++;
                                    }
                                } else if (e.valDataOffset >= 0 && e.valDataOffset + 4 <= model.workingBytes.length) {
                                    Integer parsed = parseScalar(model, e.packageName, e.valueType, text.trim());
                                    if (parsed != null && parsed != e.rawData) {
                                        bb.putInt(e.valDataOffset, parsed);
                                        e.rawData = parsed;
                                        e.displayValue = formatVal(model, e.packageName, e.valueType, parsed);
                                        updated++;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ev = p.next();
        }
        return updated;
    }

    private static int parseAndApplyBagTag(ArscModel model, ByteBuffer bb, XmlPullParser p,
                                           String outerTag, List<ResEntry> targets) throws Exception {
        int updated = 0;
        int arrayIdx = 0;
        int ev = p.next();
        while (ev != XmlPullParser.END_DOCUMENT) {
            if (ev == XmlPullParser.END_TAG && outerTag.equals(p.getName())) break;
            if (ev == XmlPullParser.START_TAG) {
                String childTag = p.getName();
                String itemName = p.getAttributeValue(null, "name");
                String qty = p.getAttributeValue(null, "quantity");
                String attrVal = p.getAttributeValue(null, "value");
                String text = (attrVal != null) ? attrVal : p.nextText();
                if (attrVal != null) skipCurrentTag(p, childTag);

                for (ResEntry e : targets) {
                    if (!e.isComplex) continue;
                    BagItem matched = null;
                    if ("plurals".equals(e.typeName) && qty != null) {
                        for (BagItem b : e.bagItems) {
                            if (qty.equals(decodePluralQuantity(b.nameId))) { matched = b; break; }
                        }
                    } else if ("array".equals(e.typeName)) {
                        if (arrayIdx < e.bagItems.size()) matched = e.bagItems.get(arrayIdx);
                    } else if (itemName != null) {
                        for (BagItem b : e.bagItems) {
                            if (itemName.equals(b.resolvedName)) { matched = b; break; }
                        }
                    }
                    if (matched != null) {
                        if (matched.globalStringIdx >= 0) {
                            String cur = model.globalPool.strings.get(matched.globalStringIdx);
                            if (!text.equals(cur)) {
                                model.globalPool.strings.set(matched.globalStringIdx, text);
                                matched.displayValue = text;
                                updated++;
                            }
                        } else if (matched.valDataOffset >= 0 && matched.valDataOffset + 4 <= model.workingBytes.length) {
                            Integer parsed = parseScalar(model, e.packageName, matched.valueType, text.trim());
                            if (parsed != null && parsed != matched.rawData) {
                                bb.putInt(matched.valDataOffset, parsed);
                                matched.rawData = parsed;
                                matched.displayValue = formatVal(model, e.packageName, matched.valueType, parsed);
                                updated++;
                            }
                        }
                    }
                }
                if ("array".equals(targets.get(0).typeName)) arrayIdx++;
            }
            ev = p.next();
        }
        return updated;
    }

    private static void skipCurrentTag(XmlPullParser p, String tag) throws Exception {
        int depth = 1;
        while (depth > 0) {
            int ev = p.next();
            if (ev == XmlPullParser.START_TAG) depth++;
            else if (ev == XmlPullParser.END_TAG) depth--;
            else if (ev == XmlPullParser.END_DOCUMENT) break;
        }
    }

    public static byte[] buildPatchedArsc(ArscModel model) throws IOException {
        return BinaryStringPoolCodec.patch(model.workingBytes, model.globalPool, model.globalPool.strings);
    }

    private static Integer parseScalar(ArscModel model, String currentPkg, int valueType, String text) {
        try {
            if (valueType == 0x01 || valueType == 0x02) {
                return parseReference(model, currentPkg, text);
            }
            if (valueType == 0x12) {
                if ("true".equalsIgnoreCase(text)) return -1;
                if ("false".equalsIgnoreCase(text)) return 0;
            }
            if (valueType == 0x10) return Integer.parseInt(text);
            if (valueType == 0x11) {
                String hex = text.startsWith("0x") || text.startsWith("0X") ? text.substring(2) : text;
                return (int) Long.parseLong(hex, 16);
            }
            if (valueType == 0x04) return Float.floatToRawIntBits(Float.parseFloat(text));
            if (valueType >= 0x1c && valueType <= 0x1f && text.startsWith("#")) {
                String hex = text.substring(1);
                if (hex.length() == 6) hex = "FF" + hex;
                else if (hex.length() == 3) {
                    hex = "FF" + hex.charAt(0) + hex.charAt(0) + hex.charAt(1) + hex.charAt(1) + hex.charAt(2) + hex.charAt(2);
                }
                return (int) Long.parseLong(hex, 16);
            }
            if (text.startsWith("0x") || text.startsWith("@0x")) {
                String hex = text.startsWith("@0x") ? text.substring(3) : text.substring(2);
                return (int) Long.parseLong(hex, 16);
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static Integer parseReference(ArscModel model, String currentPkg, String text) {
        if ("@null".equals(text) || "@empty".equals(text)) return 0;
        String clean = text;
        if (clean.startsWith("@") || clean.startsWith("?")) clean = clean.substring(1);
        if (clean.startsWith("0x") || clean.startsWith("0X")) {
            return (int) Long.parseLong(clean.substring(2), 16);
        }
        if (clean.startsWith("android:")) {
            try {
                int id = Resources.getSystem().getIdentifier(clean, null, null);
                if (id != 0) return id;
            } catch (Throwable ignored) {}
        }
        int slash = clean.indexOf('/');
        if (slash > 0) {
            String left = clean.substring(0, slash);
            String entry = clean.substring(slash + 1);
            String pkg = currentPkg;
            String type = left;
            int colon = left.indexOf(':');
            if (colon > 0) {
                pkg = left.substring(0, colon);
                type = left.substring(colon + 1);
            }
            for (ResEntry e : model.allEntries) {
                if (e.typeName.equals(type) && e.entryName.equals(entry)
                        && (pkg == null || pkg.equals(e.packageName))) {
                    return e.resId;
                }
            }
        }
        return null;
    }

    private static String resolveFrameworkName(int resId) {
        synchronized (FRAMEWORK_NAME_CACHE) {
            if (FRAMEWORK_NAME_CACHE.containsKey(resId)) {
                return FRAMEWORK_NAME_CACHE.get(resId);
            }
        }
        String resolved = null;
        try {
            resolved = Resources.getSystem().getResourceName(resId);
        } catch (Throwable ignored) {}
        synchronized (FRAMEWORK_NAME_CACHE) {
            FRAMEWORK_NAME_CACHE.put(resId, resolved);
        }
        return resolved;
    }

    private static String resolveRef(ArscModel model, String currentPkg, int resId) {
        if (resId == 0) return "@null";
        int pkgId = (resId >>> 24) & 0xFF;
        if (pkgId == 0x01) {
            String fw = resolveFrameworkName(resId);
            if (fw != null && !fw.isEmpty()) return "@" + fw;
        }
        ResEntry target = model.idMap.get(resId);
        if (target != null) {
            if (currentPkg != null && currentPkg.equals(target.packageName)) {
                return "@" + target.typeName + "/" + target.entryName;
            }
            return "@" + target.packageName + ":" + target.typeName + "/" + target.entryName;
        }
        return String.format(Locale.US, "@0x%08x", resId);
    }

    private static String resolveAttrRef(ArscModel model, String currentPkg, int resId) {
        if (resId == 0) return "?null";
        int pkgId = (resId >>> 24) & 0xFF;
        if (pkgId == 0x01) {
            String fw = resolveFrameworkName(resId);
            if (fw != null && !fw.isEmpty()) {
                return "?" + fw.replace("android:attr/", "android:");
            }
        }
        ResEntry target = model.idMap.get(resId);
        if (target != null) {
            if (currentPkg != null && currentPkg.equals(target.packageName)) {
                return "?" + ("attr".equals(target.typeName) ? "" : target.typeName + "/") + target.entryName;
            }
            return "?" + target.packageName + ":" + target.entryName;
        }
        return String.format(Locale.US, "?0x%08x", resId);
    }

    private static String resolveAttrName(ArscModel model, String currentPkg, int nameId) {
        int pkgId = (nameId >>> 24) & 0xFF;
        if (pkgId == 0x01) {
            String fw = resolveFrameworkName(nameId);
            if (fw != null && !fw.isEmpty()) {
                if (fw.startsWith("android:attr/")) return "android:" + fw.substring("android:attr/".length());
                return fw;
            }
        }
        ResEntry target = model.idMap.get(nameId);
        if (target != null) {
            if (currentPkg != null && currentPkg.equals(target.packageName)) {
                return target.entryName;
            }
            return target.packageName + ":" + target.entryName;
        }
        return String.format(Locale.US, "0x%08x", nameId);
    }

    private static String decodePluralQuantity(int nameId) {
        switch (nameId) {
            case 0x01000004: return "other";
            case 0x01000005: return "zero";
            case 0x01000006: return "one";
            case 0x01000007: return "two";
            case 0x01000008: return "few";
            case 0x01000009: return "many";
            default: return String.format(Locale.US, "0x%08x", nameId);
        }
    }

    private static String decodeAttrFormat(int flags) {
        List<String> parts = new ArrayList<>();
        if ((flags & 0x0001) != 0) parts.add("reference");
        if ((flags & 0x0002) != 0) parts.add("string");
        if ((flags & 0x0004) != 0) parts.add("integer");
        if ((flags & 0x0008) != 0) parts.add("boolean");
        if ((flags & 0x0010) != 0) parts.add("color");
        if ((flags & 0x0020) != 0) parts.add("float");
        if ((flags & 0x0040) != 0) parts.add("dimension");
        if ((flags & 0x0080) != 0) parts.add("fraction");
        if ((flags & 0x10000) != 0) parts.add("enum");
        if ((flags & 0x20000) != 0) parts.add("flags");
        return String.join("|", parts);
    }

    private static String formatVal(ArscModel model, String currentPkg, int type, int data) {
        List<String> globalStrs = model.globalPool.strings;
        switch (type) {
            case 0x00:
                return data == 1 ? "@empty" : "@null";
            case 0x01:
                return resolveRef(model, currentPkg, data);
            case 0x02:
                return resolveAttrRef(model, currentPkg, data);
            case 0x03:
                return (data >= 0 && data < globalStrs.size()) ? globalStrs.get(data) : "";
            case 0x04:
                return Float.toString(Float.intBitsToFloat(data));
            case 0x05:
                return formatComplex(data, DIMENSION_UNITS);
            case 0x06:
                return formatComplex(data, FRACTION_UNITS);
            case 0x10:
                return Integer.toString(data);
            case 0x11:
                return String.format(Locale.US, "0x%x", data);
            case 0x12:
                return data != 0 ? "true" : "false";
            case 0x1c:
            case 0x1e:
                return String.format(Locale.US, "#%08x", data);
            case 0x1d:
            case 0x1f:
                return ((data >>> 24) == 0xFF)
                    ? String.format(Locale.US, "#%06x", data & 0xFFFFFF)
                    : String.format(Locale.US, "#%08x", data);
            default:
                return String.format(Locale.US, "0x%x", data);
        }
    }

    private static String formatComplex(int data, String[] units) {
        int unitIdx = data & 0x0F;
        int radix = (data >> 4) & 0x03;
        int mantissa = data >> 8;
        double value = mantissa;
        switch (radix) {
            case 0: break;
            case 1: value *= (1.0 / (1 << 7)); break;
            case 2: value *= (1.0 / (1 << 15)); break;
            case 3: value *= (1.0 / (1 << 23)); break;
        }
        if (units == FRACTION_UNITS) value *= 100.0;
        String unit = (unitIdx >= 0 && unitIdx < units.length) ? units[unitIdx] : "";
        if (value == Math.rint(value) && Math.abs(value) < 1e9) {
            return ((long) value) + unit;
        }
        String s = String.format(Locale.US, "%.4f", value).replaceAll("0+$", "").replaceAll("\\.$", "");
        return s + unit;
    }

    private static String decodeConfigQualifier(byte[] data, ByteBuffer bb, int cfgStart, int hdrEnd) {
        if (cfgStart + 28 > hdrEnd) return "";
        int cfgSize = bb.getInt(cfgStart);
        int cfgEnd = Math.min(hdrEnd, cfgStart + Math.max(28, cfgSize));
        StringBuilder sb = new StringBuilder();

        int mcc = bb.getShort(cfgStart + 4) & 0xFFFF;
        int mnc = bb.getShort(cfgStart + 6) & 0xFFFF;
        if (mcc != 0) sb.append("-mcc").append(mcc);
        if (mnc != 0) sb.append("-mnc").append(mnc);

        String lang = decodeLangOrCountry(data[cfgStart + 8], data[cfgStart + 9], true);
        String region = decodeLangOrCountry(data[cfgStart + 10], data[cfgStart + 11], false);
        if (!lang.isEmpty()) sb.append('-').append(lang);
        if (!region.isEmpty()) sb.append("-r").append(region);

        int orientation = data[cfgStart + 12] & 0xFF;
        int touchscreen = data[cfgStart + 13] & 0xFF;
        int density = bb.getShort(cfgStart + 14) & 0xFFFF;
        int sdkVersion = (cfgStart + 26 <= cfgEnd) ? (bb.getShort(cfgStart + 24) & 0xFFFF) : 0;

        int screenLayout = (cfgStart + 29 <= cfgEnd) ? (data[cfgStart + 28] & 0xFF) : 0;
        int uiMode = (cfgStart + 30 <= cfgEnd) ? (data[cfgStart + 29] & 0xFF) : 0;
        int swDp = (cfgStart + 32 <= cfgEnd) ? (bb.getShort(cfgStart + 30) & 0xFFFF) : 0;
        int wDp = (cfgStart + 34 <= cfgEnd) ? (bb.getShort(cfgStart + 32) & 0xFFFF) : 0;
        int hDp = (cfgStart + 36 <= cfgEnd) ? (bb.getShort(cfgStart + 34) & 0xFFFF) : 0;

        int layoutDir = screenLayout & 0xC0;
        if (layoutDir == 0x80) sb.append("-ldrtl");
        else if (layoutDir == 0x40) sb.append("-ldltr");

        if (swDp != 0) sb.append("-sw").append(swDp).append("dp");
        if (wDp != 0) sb.append("-w").append(wDp).append("dp");
        if (hDp != 0) sb.append("-h").append(hDp).append("dp");

        int scrSize = screenLayout & 0x0F;
        if (scrSize == 1) sb.append("-small");
        else if (scrSize == 2) sb.append("-normal");
        else if (scrSize == 3) sb.append("-large");
        else if (scrSize == 4) sb.append("-xlarge");

        int scrLong = screenLayout & 0x30;
        if (scrLong == 0x20) sb.append("-long");
        else if (scrLong == 0x10) sb.append("-notlong");

        int uiType = uiMode & 0x0F;
        if (uiType == 2) sb.append("-desk");
        else if (uiType == 3) sb.append("-car");
        else if (uiType == 4) sb.append("-television");
        else if (uiType == 5) sb.append("-appliance");
        else if (uiType == 6) sb.append("-watch");
        else if (uiType == 7) sb.append("-vrheadset");

        int uiNight = uiMode & 0x30;
        if (uiNight == 0x20) sb.append("-night");
        else if (uiNight == 0x10) sb.append("-notnight");

        if (orientation == 1) sb.append("-port");
        else if (orientation == 2) sb.append("-land");
        else if (orientation == 3) sb.append("-square");

        if (density != 0) {
            switch (density) {
                case 120: sb.append("-ldpi"); break;
                case 160: sb.append("-mdpi"); break;
                case 213: sb.append("-tvdpi"); break;
                case 240: sb.append("-hdpi"); break;
                case 320: sb.append("-xhdpi"); break;
                case 480: sb.append("-xxhdpi"); break;
                case 640: sb.append("-xxxhdpi"); break;
                case 65534: sb.append("-anydpi"); break;
                case 65535: sb.append("-nodpi"); break;
                default: sb.append('-').append(density).append("dpi"); break;
            }
        }

        if (touchscreen == 1) sb.append("-notouch");
        else if (touchscreen == 2) sb.append("-stylus");
        else if (touchscreen == 3) sb.append("-finger");

        if (sdkVersion != 0) sb.append("-v").append(sdkVersion);
        return sb.toString();
    }

    private static String decodeLangOrCountry(byte b0, byte b1, boolean isLang) {
        if (b0 == 0 && b1 == 0) return "";
        if ((b0 & 0x80) == 0) {
            return new String(new byte[]{b0, b1}, StandardCharsets.US_ASCII).trim();
        }
        int base = isLang ? 'a' : '0';
        int c0 = base + (b1 & 0x1F);
        int c1 = base + (((b1 & 0xE0) >> 5) | ((b0 & 0x03) << 3));
        int c2 = base + ((b0 & 0x7C) >> 2);
        return new String(new char[]{(char) c0, (char) c1, (char) c2});
    }

    private static List<String> readSubPool(byte[] data, int offset) {
        List<String> list = new ArrayList<>();
        try {
            ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            if ((bb.getShort(offset) & 0xFFFF) != 0x0001) return list;
            int headerSize = bb.getShort(offset + 2) & 0xFFFF;
            int size = bb.getInt(offset + 4);
            int strCount = bb.getInt(offset + 8);
            int flags = bb.getInt(offset + 16);
            int stringsStart = bb.getInt(offset + 20);
            boolean utf8 = (flags & (1 << 8)) != 0;
            int offsetsStart = offset + headerSize;
            int dataStart = offset + stringsStart;

            for (int i = 0; i < strCount; i++) {
                int rel = bb.getInt(offsetsStart + i * 4);
                int p = dataStart + rel;
                if (p < 0 || p >= offset + size) { list.add(""); continue; }
                if (utf8) {
                    int u16 = data[p++] & 0xFF;
                    if ((u16 & 0x80) != 0) p++;
                    int u8 = data[p++] & 0xFF;
                    if ((u8 & 0x80) != 0) u8 = ((u8 & 0x7F) << 8) | (data[p++] & 0xFF);
                    if (p + u8 > offset + size) u8 = Math.max(0, (offset + size) - p);
                    list.add(new String(data, p, u8, StandardCharsets.UTF_8));
                } else {
                    int u16 = bb.getShort(p) & 0xFFFF;
                    p += 2;
                    if ((u16 & 0x8000) != 0) {
                        u16 = ((u16 & 0x7FFF) << 16) | (bb.getShort(p) & 0xFFFF);
                        p += 2;
                    }
                    int blen = u16 * 2;
                    if (p + blen > offset + size) blen = Math.max(0, (offset + size) - p);
                    list.add(new String(data, p, blen, StandardCharsets.UTF_16LE));
                }
            }
        } catch (Throwable ignored) {}
        return list;
    }

    private static String readUtf16Fixed(byte[] data, int off, int maxBytes) {
        int end = off;
        while (end + 1 < off + maxBytes && (data[end] != 0 || data[end + 1] != 0)) end += 2;
        return new String(data, off, end - off, StandardCharsets.UTF_16LE);
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
