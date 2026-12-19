package unshield.suvo.app.repack;

import org.antlr.runtime.CommonTokenStream;
import org.antlr.runtime.tree.CommonTree;
import org.antlr.runtime.tree.CommonTreeNodeStream;
import org.jf.baksmali.Adaptors.ClassDefinition;
import org.jf.baksmali.BaksmaliOptions;
import org.jf.baksmali.formatter.BaksmaliWriter;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ExceptionHandler;
import org.jf.dexlib2.iface.TryBlock;
import org.jf.dexlib2.iface.debug.DebugItem;
import org.jf.dexlib2.iface.instruction.SwitchPayload;
import org.jf.dexlib2.iface.instruction.formats.ArrayPayload;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodImplementation;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction10x;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.writer.builder.DexBuilder;
import org.jf.dexlib2.writer.io.MemoryDataStore;
import org.jf.dexlib2.writer.pool.DexPool;
import org.jf.smali.smaliFlexLexer;
import org.jf.smali.smaliParser;
import org.jf.smali.smaliTreeWalker;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * On-demand MultiDex editing session.
 * Disassembles only the single class the user/AI opens, compiles edited Smali back to ClassDef,
 * and rebuilds only modified classesN.dex into RepackWorkspace.
 */
public final class DexEditorSession {

    public static final class ClassSlot {
        public final String dexName;
        public final String descriptor;  // e.g. "Lcom/example/MainActivity;"
        public final String dottedName;  // e.g. "com.example.MainActivity"
        public ClassDef classDef;
        public boolean modified;

        ClassSlot(String dexName, ClassDef cd) {
            this.dexName = dexName;
            this.descriptor = cd.getType();
            this.dottedName = descriptor.substring(1, descriptor.length() - 1).replace('/', '.');
            this.classDef = cd;
        }
    }

    public static final class TreeItem {
        public final String name;
        public final String fullPath; // package path with trailing "/" for dir, or descriptor for class
        public final boolean isDir;
        public final boolean isModified;
        public final String dexName;

        TreeItem(String name, String fullPath, boolean isDir, boolean isModified, String dexName) {
            this.name = name;
            this.fullPath = fullPath;
            this.isDir = isDir;
            this.isModified = isModified;
            this.dexName = dexName;
        }
    }

    public static final class SearchHit {
        public final String descriptor;
        public final String dottedName;
        public final String dexName;
        public final String detail;

        SearchHit(String descriptor, String dottedName, String dexName, String detail) {
            this.descriptor = descriptor;
            this.dottedName = dottedName;
            this.dexName = dexName;
            this.detail = detail;
        }
    }

    private final RepackWorkspace workspace;
    private final Map<String, File> standaloneFiles = new LinkedHashMap<>();
    private final List<String> loadedDexNames = new ArrayList<>();
    private final Map<String, Opcodes> dexOpcodes = new LinkedHashMap<>();
    private final Map<String, List<ClassSlot>> classesByDex = new LinkedHashMap<>();
    private final Map<String, ClassSlot> slotByDescriptor = new LinkedHashMap<>();
    public interface ProgressCallback {
        void onProgress(int processed, int total, int found);
    }

    public static final class FlatRow {
        public final TreeItem item;
        public final int depth;

        public FlatRow(TreeItem item, int depth) {
            this.item = item;
            this.depth = depth;
        }
    }

    private final Set<String> dirtyDexes = new HashSet<>();
    private final LinkedList<String> history = new LinkedList<>();
    private volatile Map<String, List<TreeItem>> packageIndex = null;
    private volatile List<SearchHit> cachedStrings = null;

    private void invalidateCaches() {
        packageIndex = null;
        cachedStrings = null;
    }

    private Map<String, List<TreeItem>> ensurePackageIndex() {
        Map<String, List<TreeItem>> existing = packageIndex;
        if (existing != null) return existing;
        synchronized (this) {
            if (packageIndex != null) return packageIndex;
            Map<String, TreeMap<String, Boolean>> dirMap = new HashMap<>();
            Map<String, List<TreeItem>> classMap = new HashMap<>();
            dirMap.put("", new TreeMap<>(String.CASE_INSENSITIVE_ORDER));

            for (ClassSlot slot : slotByDescriptor.values()) {
                String slashName = slot.descriptor.substring(1, slot.descriptor.length() - 1);
                int lastSlash = slashName.lastIndexOf('/');
                String parentPrefix = lastSlash > 0 ? slashName.substring(0, lastSlash + 1) : "";
                String simpleName = lastSlash > 0 ? slashName.substring(lastSlash + 1) : slashName;

                classMap.computeIfAbsent(parentPrefix, k -> new ArrayList<>())
                    .add(new TreeItem(simpleName, slot.descriptor, false, slot.modified, slot.dexName));

                // Register every ancestor directory along the path
                String curPrefix = "";
                int pos = 0;
                while (true) {
                    int nextSlash = slashName.indexOf('/', pos);
                    if (nextSlash < 0) break;
                    String seg = slashName.substring(pos, nextSlash);
                    TreeMap<String, Boolean> kids = dirMap.computeIfAbsent(curPrefix, k -> new TreeMap<>(String.CASE_INSENSITIVE_ORDER));
                    Boolean prev = kids.get(seg);
                    if (prev == null || (!prev && slot.modified)) {
                        kids.put(seg, slot.modified);
                    }
                    curPrefix = curPrefix + seg + "/";
                    pos = nextSlash + 1;
                }
            }

            Set<String> allPrefixes = new HashSet<>(dirMap.keySet());
            allPrefixes.addAll(classMap.keySet());
            Map<String, List<TreeItem>> built = new HashMap<>(allPrefixes.size() * 2);
            for (String prefix : allPrefixes) {
                TreeMap<String, Boolean> dirs = dirMap.get(prefix);
                List<TreeItem> cls = classMap.get(prefix);
                int cap = (dirs != null ? dirs.size() : 0) + (cls != null ? cls.size() : 0);
                List<TreeItem> rowList = new ArrayList<>(cap);
                if (dirs != null) {
                    for (Map.Entry<String, Boolean> e : dirs.entrySet()) {
                        rowList.add(new TreeItem(e.getKey(), prefix + e.getKey() + "/", true, Boolean.TRUE.equals(e.getValue()), ""));
                    }
                }
                if (cls != null) {
                    cls.sort((a, b) -> a.name.compareToIgnoreCase(b.name));
                    rowList.addAll(cls);
                }
                built.put(prefix, Collections.unmodifiableList(rowList));
            }
            packageIndex = built;
            return built;
        }
    }

    /** Flattens only expanded branches in O(visible) using the pre-built package index. */
    public List<FlatRow> buildVisibleRows(Set<String> expandedPackages) {
        Map<String, List<TreeItem>> idx = ensurePackageIndex();
        List<FlatRow> out = new ArrayList<>(256);
        appendVisibleRows(idx, "", 0, expandedPackages, out);
        return out;
    }

    private static void appendVisibleRows(
            Map<String, List<TreeItem>> idx,
            String prefix,
            int depth,
            Set<String> expandedPackages,
            List<FlatRow> out) {
        List<TreeItem> children = idx.get(prefix);
        if (children == null) return;
        for (TreeItem item : children) {
            out.add(new FlatRow(item, depth));
            if (item.isDir && expandedPackages != null && expandedPackages.contains(item.fullPath)) {
                appendVisibleRows(idx, item.fullPath, depth + 1, expandedPackages, out);
            }
        }
    }

    public boolean hasStringCache() {
        return cachedStrings != null;
    }

    public DexEditorSession(RepackWorkspace ws, List<String> dexNames) throws IOException {
        this.workspace = ws;
        for (String dn : dexNames) {
            byte[] bytes = ws.readEntry(dn);
            if (bytes == null) continue;
            DexBackedDexFile df = new DexBackedDexFile(Opcodes.getDefault(), bytes);
            Opcodes op = df.getOpcodes() != null ? df.getOpcodes() : Opcodes.getDefault();
            loadedDexNames.add(dn);
            dexOpcodes.put(dn, op);

            List<ClassSlot> slots = new ArrayList<>();
            for (ClassDef cd : df.getClasses()) {
                ClassSlot slot = new ClassSlot(dn, cd);
                slots.add(slot);
                slotByDescriptor.put(slot.descriptor, slot);
            }
            classesByDex.put(dn, slots);
        }
    }

    public DexEditorSession(List<File> dexFiles) throws IOException {
        this.workspace = null;
        for (File f : dexFiles) {
            if (f == null || !f.isFile()) continue;
            byte[] bytes = readAllBytes(f);
            if (bytes.length < 112) {
                throw new IOException(f.getName() + " is not a valid DEX file (size=" + bytes.length + "B, min 112B)");
            }
            if (bytes[0] == 'c' && bytes[1] == 'd' && bytes[2] == 'e' && bytes[3] == 'x') {
                throw new IOException(f.getName() + " is a Compact DEX (cdex) file, not standard DEX");
            }
            String dn = f.getName();
            DexBackedDexFile df = new DexBackedDexFile(Opcodes.getDefault(), bytes);
            Opcodes op = df.getOpcodes() != null ? df.getOpcodes() : Opcodes.getDefault();
            loadedDexNames.add(dn);
            standaloneFiles.put(dn, f);
            dexOpcodes.put(dn, op);

            List<ClassSlot> slots = new ArrayList<>();
            for (ClassDef cd : df.getClasses()) {
                ClassSlot slot = new ClassSlot(dn, cd);
                slots.add(slot);
                slotByDescriptor.put(slot.descriptor, slot);
            }
            classesByDex.put(dn, slots);
        }
    }

    private static byte[] readAllBytes(File f) throws IOException {
        byte[] buf = new byte[(int) f.length()];
        try (FileInputStream fis = new FileInputStream(f)) {
            int off = 0;
            while (off < buf.length) {
                int r = fis.read(buf, off, buf.length - off);
                if (r < 0) break;
                off += r;
            }
        }
        return buf;
    }

    public byte[] readDexBytes(String dexName) throws IOException {
        if (workspace != null) {
            return workspace.readEntry(dexName);
        }
        File f = standaloneFiles.get(dexName);
        if (f == null || !f.isFile()) return null;
        return readAllBytes(f);
    }

    public List<String> getLoadedDexNames() { return Collections.unmodifiableList(loadedDexNames); }
    public int getClassCount() { return slotByDescriptor.size(); }
    public boolean hasChanges() { return !dirtyDexes.isEmpty(); }
    public List<String> getHistory() { return new ArrayList<>(history); }

    public void recordHistory(String descriptor) {
        history.remove(descriptor);
        history.addFirst(descriptor);
        if (history.size() > 50) history.removeLast();
    }

    public ClassSlot findSlot(String descriptorOrDotted) {
        if (descriptorOrDotted == null) return null;
        ClassSlot s = slotByDescriptor.get(descriptorOrDotted);
        if (s != null) return s;
        String desc = "L" + descriptorOrDotted.replace('.', '/') + ";";
        return slotByDescriptor.get(desc);
    }

    /** Lists packages (dirs) and classes inside pkgPrefix ("" for root, "com/example/" for com.example) in O(1). */
    public List<TreeItem> listPackage(String pkgPrefix) {
        String prefix = pkgPrefix == null ? "" : pkgPrefix;
        if (!prefix.isEmpty() && !prefix.endsWith("/")) prefix += "/";
        List<TreeItem> res = ensurePackageIndex().get(prefix);
        return res != null ? res : Collections.emptyList();
    }

    /** Searches across class names, method names, and const-string literals. */
    public List<SearchHit> search(String query, String mode, int maxResults) {
        return searchWithProgress(query, mode, maxResults, null, null);
    }

    /** Background-friendly, cancellable search with live progress callbacks (MT Manager style). */
    public List<SearchHit> searchWithProgress(
            String query,
            String mode,
            int maxResults,
            AtomicBoolean cancelled,
            ProgressCallback cb) {
        List<SearchHit> hits = new ArrayList<>();
        if (query == null || query.trim().isEmpty()) return hits;
        String q = query.trim().toLowerCase(Locale.US);

        List<ClassSlot> snapshot;
        synchronized (this) {
            snapshot = new ArrayList<>(slotByDescriptor.values());
        }
        int total = snapshot.size();
        int processed = 0;
        if (cb != null) cb.onProgress(0, total, 0);

        for (ClassSlot slot : snapshot) {
            if (cancelled != null && cancelled.get()) break;
            if (hits.size() >= maxResults) break;

            if ("class".equals(mode) || "all".equals(mode)) {
                if (slot.dottedName.toLowerCase(Locale.US).contains(q)) {
                    hits.add(new SearchHit(slot.descriptor, slot.dottedName, slot.dexName, "class"));
                    if (hits.size() >= maxResults) {
                        processed++;
                        break;
                    }
                }
            }
            if ("method".equals(mode) || "all".equals(mode)) {
                for (Method m : slot.classDef.getMethods()) {
                    if (cancelled != null && cancelled.get()) break;
                    if (m.getName().toLowerCase(Locale.US).contains(q)) {
                        hits.add(new SearchHit(slot.descriptor, slot.dottedName, slot.dexName,
                            "method: " + m.getName() + "()"));
                        break;
                    }
                }
            }
            if ("string".equals(mode) || "all".equals(mode)) {
                if (cancelled != null && cancelled.get()) break;
                String foundStr = findStringInClass(slot.classDef, q);
                if (foundStr != null) {
                    String preview = foundStr.length() > 70 ? foundStr.substring(0, 70) + "…" : foundStr;
                    hits.add(new SearchHit(slot.descriptor, slot.dottedName, slot.dexName, "\"" + preview + "\""));
                }
            }
            processed++;
            if (cb != null && (processed & 31) == 0) {
                cb.onProgress(processed, total, hits.size());
            }
        }
        if (cb != null) cb.onProgress(processed, total, hits.size());
        return hits;
    }

    /** Narrows an existing search result list in background with progress. */
    public List<SearchHit> filterHitsWithProgress(
            List<SearchHit> currentHits,
            String query,
            AtomicBoolean cancelled,
            ProgressCallback cb) {
        List<SearchHit> out = new ArrayList<>();
        if (currentHits == null || currentHits.isEmpty() || query == null || query.trim().isEmpty()) return out;
        String q = query.trim().toLowerCase(Locale.US);
        int total = currentHits.size();
        int processed = 0;
        if (cb != null) cb.onProgress(0, total, 0);
        for (SearchHit h : currentHits) {
            if (cancelled != null && cancelled.get()) break;
            if (h.dottedName.toLowerCase(Locale.US).contains(q) ||
                h.detail.toLowerCase(Locale.US).contains(q) ||
                h.dexName.toLowerCase(Locale.US).contains(q)) {
                out.add(h);
            }
            processed++;
            if (cb != null && (processed & 31) == 0) {
                cb.onProgress(processed, total, out.size());
            }
        }
        if (cb != null) cb.onProgress(processed, total, out.size());
        return out;
    }

    /** Loads and caches unique strings across loaded DEXes in background with progress. */
    public List<SearchHit> loadAllStringsWithProgress(
            int maxUnique,
            AtomicBoolean cancelled,
            ProgressCallback cb) {
        List<SearchHit> existing = cachedStrings;
        if (existing != null) {
            if (cb != null) cb.onProgress(1, 1, existing.size());
            return existing;
        }
        List<ClassSlot> snapshot;
        synchronized (this) {
            snapshot = new ArrayList<>(slotByDescriptor.values());
        }
        int total = snapshot.size();
        int processed = 0;
        List<SearchHit> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        if (cb != null) cb.onProgress(0, total, 0);

        for (ClassSlot slot : snapshot) {
            if (cancelled != null && cancelled.get()) break;
            if (out.size() >= maxUnique) break;
            for (Method m : slot.classDef.getMethods()) {
                MethodImplementation impl = m.getImplementation();
                if (impl == null) continue;
                for (Instruction in : impl.getInstructions()) {
                    if (in instanceof ReferenceInstruction) {
                        Reference ref = ((ReferenceInstruction) in).getReference();
                        if (ref instanceof StringReference) {
                            String s = ((StringReference) ref).getString();
                            if (s.isEmpty()) continue;
                            if (seen.add(s)) {
                                String preview = s.length() > 80 ? s.substring(0, 80) + "…" : s;
                                out.add(new SearchHit(slot.descriptor, slot.dottedName, slot.dexName, preview));
                                if (out.size() >= maxUnique) break;
                            }
                        }
                    }
                }
                if (out.size() >= maxUnique) break;
            }
            processed++;
            if (cb != null && (processed & 31) == 0) {
                cb.onProgress(processed, total, out.size());
            }
        }
        if (cb != null) cb.onProgress(processed, total, out.size());
        if (cancelled == null || !cancelled.get()) {
            cachedStrings = Collections.unmodifiableList(out);
        }
        return out;
    }

    /** Instant in-memory filter over cached DEX strings. */
    public List<SearchHit> filterCachedStrings(String query, int maxResults) {
        List<SearchHit> src = cachedStrings;
        if (src == null) return Collections.emptyList();
        String q = query == null ? "" : query.trim().toLowerCase(Locale.US);
        if (q.isEmpty()) {
            return src.size() <= maxResults ? src : src.subList(0, maxResults);
        }
        List<SearchHit> out = new ArrayList<>();
        for (SearchHit h : src) {
            if (h.detail.toLowerCase(Locale.US).contains(q) ||
                h.dottedName.toLowerCase(Locale.US).contains(q)) {
                out.add(h);
                if (out.size() >= maxResults) break;
            }
        }
        return out;
    }

    /** Lists unique strings across loaded DEXes (filtered by optional query). */
    public List<SearchHit> listStrings(String query, int maxResults) {
        List<SearchHit> out = new ArrayList<>();
        String q = query == null ? "" : query.trim().toLowerCase(Locale.US);
        Set<String> seen = new HashSet<>();

        for (ClassSlot slot : slotByDescriptor.values()) {
            for (Method m : slot.classDef.getMethods()) {
                MethodImplementation impl = m.getImplementation();
                if (impl == null) continue;
                for (Instruction in : impl.getInstructions()) {
                    if (in instanceof ReferenceInstruction) {
                        Reference ref = ((ReferenceInstruction) in).getReference();
                        if (ref instanceof StringReference) {
                            String s = ((StringReference) ref).getString();
                            if (s.isEmpty()) continue;
                            if (!q.isEmpty() && !s.toLowerCase(Locale.US).contains(q)) continue;
                            if (seen.add(s)) {
                                String preview = s.length() > 80 ? s.substring(0, 80) + "…" : s;
                                out.add(new SearchHit(slot.descriptor, slot.dottedName, slot.dexName, preview));
                                if (out.size() >= maxResults) return out;
                            }
                        }
                    }
                }
            }
        }
        return out;
    }

    private static String findStringInClass(ClassDef cd, String lowerQuery) {
        for (Method m : cd.getMethods()) {
            MethodImplementation impl = m.getImplementation();
            if (impl == null) continue;
            for (Instruction in : impl.getInstructions()) {
                if (in instanceof ReferenceInstruction) {
                    Reference ref = ((ReferenceInstruction) in).getReference();
                    if (ref instanceof StringReference) {
                        String s = ((StringReference) ref).getString();
                        if (s.toLowerCase(Locale.US).contains(lowerQuery)) return s;
                    }
                }
            }
        }
        return null;
    }

    /** Disassembles a single ClassDef to Smali on-demand. */
    public String disassembleClass(String descriptorOrDotted) throws IOException {
        ClassSlot slot = findSlot(descriptorOrDotted);
        if (slot == null) throw new IOException("Class not found: " + descriptorOrDotted);
        recordHistory(slot.descriptor);

        Opcodes op = dexOpcodes.getOrDefault(slot.dexName, Opcodes.getDefault());
        BaksmaliOptions opts = new BaksmaliOptions();
        opts.apiLevel = op.api;

        try {
            StringWriter sw = new StringWriter();
            BaksmaliWriter bw = new BaksmaliWriter(sw);
            ClassDefinition def = new ClassDefinition(opts, slot.classDef);
            def.writeTo(bw);
            bw.flush();
            return sw.toString();
        } catch (Throwable primaryErr) {
            // Smart recovery for anti-baksmali malformed payloads (e.g. "Invalid element width: <N>")
            int[] sanitizedCount = new int[]{ 0 };
            ClassDef safeCls = sanitizeClassForDisassembly(slot.classDef, sanitizedCount);
            StringWriter sw = new StringWriter();
            BaksmaliWriter bw = new BaksmaliWriter(sw);
            ClassDefinition def = new ClassDefinition(opts, safeCls);
            def.writeTo(bw);
            bw.flush();
            String header = "# [Fortify RePack] Auto-sanitized " + sanitizedCount[0]
                + " malformed anti-baksmali payload(s) for viewing (" + primaryErr.getMessage() + ")\n";
            return header + sw.toString();
        }
    }

    private static ClassDef sanitizeClassForDisassembly(ClassDef cls, int[] sanitizedCount) {
        List<Method> newDirect = new ArrayList<>();
        for (Method m : cls.getDirectMethods()) {
            newDirect.add(sanitizeMethodForDisassembly(m, sanitizedCount));
        }
        List<Method> newVirtual = new ArrayList<>();
        for (Method m : cls.getVirtualMethods()) {
            newVirtual.add(sanitizeMethodForDisassembly(m, sanitizedCount));
        }
        return new ImmutableClassDef(
            cls.getType(),
            cls.getAccessFlags(),
            cls.getSuperclass(),
            cls.getInterfaces(),
            cls.getSourceFile(),
            cls.getAnnotations(),
            cls.getStaticFields(),
            cls.getInstanceFields(),
            newDirect,
            newVirtual
        );
    }

    private static Method sanitizeMethodForDisassembly(Method m, int[] sanitizedCount) {
        MethodImplementation impl = m.getImplementation();
        if (impl == null) return m;

        List<Instruction> safeInsns = new ArrayList<>();
        int totalUnits = 0;
        boolean modified = false;
        boolean truncated = false;

        try {
            java.util.Iterator<? extends Instruction> it = impl.getInstructions().iterator();
            while (true) {
                Instruction insn;
                try {
                    if (!it.hasNext()) break;
                    insn = it.next();
                } catch (Throwable iterErr) {
                    modified = true;
                    truncated = true;
                    sanitizedCount[0]++;
                    break;
                }

                boolean badPayload = false;
                if (insn instanceof ArrayPayload) {
                    try {
                        List<Number> elems = ((ArrayPayload) insn).getArrayElements();
                        if (elems != null) {
                            for (Number ignored : elems) { /* trigger lazy validation */ }
                        }
                    } catch (Throwable t) {
                        badPayload = true;
                    }
                } else if (insn instanceof SwitchPayload) {
                    try {
                        List<?> elems = ((SwitchPayload) insn).getSwitchElements();
                        if (elems != null) {
                            for (Object ignored : elems) { /* trigger lazy validation */ }
                        }
                    } catch (Throwable t) {
                        badPayload = true;
                    }
                }

                if (badPayload) {
                    int units = 4;
                    try {
                        int u = insn.getCodeUnits();
                        if (u > 0 && u <= 4096) units = u;
                    } catch (Throwable ignored) {}
                    for (int k = 0; k < units; k++) {
                        safeInsns.add(new ImmutableInstruction10x(Opcode.NOP));
                    }
                    totalUnits += units;
                    modified = true;
                    sanitizedCount[0]++;
                } else {
                    safeInsns.add(insn);
                    totalUnits += insn.getCodeUnits();
                }
            }
        } catch (Throwable outerErr) {
            modified = true;
            truncated = true;
            sanitizedCount[0]++;
        }

        List<DebugItem> safeDebug = new ArrayList<>();
        try {
            for (DebugItem di : impl.getDebugItems()) {
                if (!truncated || di.getCodeAddress() <= totalUnits) {
                    safeDebug.add(di);
                }
            }
        } catch (Throwable t) {
            safeDebug.clear();
            modified = true;
        }

        if (!modified) return m;

        // Trim unreachable trailing NOPs left by sanitized tail payloads (only beyond all try blocks)
        int maxTryEnd = 0;
        try {
            for (TryBlock<? extends ExceptionHandler> tb : impl.getTryBlocks()) {
                int end = tb.getStartCodeAddress() + tb.getCodeUnitCount();
                if (end > maxTryEnd) maxTryEnd = end;
            }
        } catch (Throwable ignored) {}

        int trimIdx = safeInsns.size();
        int trimmedUnits = totalUnits;
        while (trimIdx > 1
                && safeInsns.get(trimIdx - 1).getOpcode() == Opcode.NOP
                && (trimmedUnits - 1) >= maxTryEnd) {
            trimIdx--;
            trimmedUnits--;
        }
        if (trimIdx < safeInsns.size()) {
            Opcode lastOp = safeInsns.get(trimIdx - 1).getOpcode();
            if (lastOp == Opcode.RETURN_VOID || lastOp == Opcode.RETURN
                    || lastOp == Opcode.RETURN_WIDE || lastOp == Opcode.RETURN_OBJECT
                    || lastOp == Opcode.THROW) {
                safeInsns = new ArrayList<>(safeInsns.subList(0, trimIdx));
                totalUnits = trimmedUnits;
                final int finalUnits = totalUnits;
                safeDebug.removeIf(di -> di.getCodeAddress() > finalUnits);
            }
        }

        List<TryBlock<? extends ExceptionHandler>> safeTries = new ArrayList<>();
        try {
            for (TryBlock<? extends ExceptionHandler> tb : impl.getTryBlocks()) {
                if (!truncated || (tb.getStartCodeAddress() + tb.getCodeUnitCount() <= totalUnits)) {
                    safeTries.add(tb);
                }
            }
        } catch (Throwable ignored) {}

        ImmutableMethodImplementation safeImpl = new ImmutableMethodImplementation(
            impl.getRegisterCount(),
            safeInsns,
            safeTries,
            safeDebug
        );
        return new ImmutableMethod(
            m.getDefiningClass(),
            m.getName(),
            m.getParameters(),
            m.getReturnType(),
            m.getAccessFlags(),
            m.getAnnotations(),
            m.getHiddenApiRestrictions(),
            safeImpl
        );
    }

    /** Compiles edited Smali back into a ClassDef and updates the in-memory DEX slot. */
    public void assembleAndSaveClass(String descriptorOrDotted, String smaliCode) throws Exception {
        ClassSlot slot = findSlot(descriptorOrDotted);
        if (slot == null) throw new IOException("Class not found: " + descriptorOrDotted);

        Opcodes op = dexOpcodes.getOrDefault(slot.dexName, Opcodes.getDefault());
        DexBuilder dexBuilder = new DexBuilder(op);

        smaliFlexLexer lexer = new smaliFlexLexer(new StringReader(smaliCode), op.api);
        CommonTokenStream tokens = new CommonTokenStream(lexer);
        smaliParser parser = new smaliParser(tokens);
        parser.setApiLevel(op.api);

        smaliParser.smali_file_return result = parser.smali_file();
        if (parser.getNumberOfSyntaxErrors() > 0 || lexer.getNumberOfSyntaxErrors() > 0) {
            throw new IllegalArgumentException("Smali syntax error ("
                + (parser.getNumberOfSyntaxErrors() + lexer.getNumberOfSyntaxErrors()) + " error(s))");
        }

        CommonTree tree = result.getTree();
        CommonTreeNodeStream treeStream = new CommonTreeNodeStream(tree);
        treeStream.setTokenStream(tokens);

        smaliTreeWalker dexGen = new smaliTreeWalker(treeStream);
        dexGen.setApiLevel(op.api);
        dexGen.setDexBuilder(dexBuilder);
        ClassDef compiled = dexGen.smali_file();
        if (dexGen.getNumberOfSyntaxErrors() > 0 || compiled == null) {
            throw new IllegalArgumentException("Smali compilation error");
        }

        slot.classDef = ImmutableClassDef.of(compiled);
        slot.modified = true;
        dirtyDexes.add(slot.dexName);
        invalidateCaches();
    }



    /**
     * Renames a class (and optionally its $ subclasses).
     * oldDescriptor e.g. Lcom/foo/Bar;  newSlash e.g. com/foo/Baz (no L/;).
     * Returns number of classes rewritten.
     */
    public int renameClass(String oldDescriptorOrDotted, String newSlashPath,
                           boolean alsoSubclasses, boolean modifyNameStrings) throws Exception {
        ClassSlot root = findSlot(oldDescriptorOrDotted);
        if (root == null) throw new IOException("Class not found");
        String oldDesc = root.descriptor;
        String oldSlash = oldDesc.substring(1, oldDesc.length() - 1);
        String newSlash = newSlashPath.replace('.', '/').replace("L", "").replace(";", "");
        if (newSlash.startsWith("L")) newSlash = newSlash.substring(1);
        if (newSlash.endsWith(";")) newSlash = newSlash.substring(0, newSlash.length() - 1);
        if (newSlash.isEmpty()) throw new IllegalArgumentException("Empty new name");
        if (oldSlash.equals(newSlash)) return 0;

        List<String> targets = new ArrayList<>();
        for (String desc : new ArrayList<>(slotByDescriptor.keySet())) {
            String slash = desc.substring(1, desc.length() - 1);
            if (slash.equals(oldSlash)) {
                targets.add(desc);
            } else if (alsoSubclasses && slash.startsWith(oldSlash + "$")) {
                targets.add(desc);
            }
        }
        if (targets.isEmpty()) targets.add(oldDesc);

        int count = 0;
        // Process longest first so inner classes don't collide oddly
        targets.sort((a, b) -> Integer.compare(b.length(), a.length()));
        for (String desc : targets) {
            String slash = desc.substring(1, desc.length() - 1);
            String suffix = slash.equals(oldSlash) ? "" : slash.substring(oldSlash.length()); // $1 etc
            String neuSlash = newSlash + suffix;
            String smali = disassembleClass(desc);
            String updated = smali
                .replace("L" + oldSlash + ";", "L" + neuSlash + ";")
                .replace(oldSlash, neuSlash);
            if (modifyNameStrings) {
                String oldSimple = oldSlash.substring(oldSlash.lastIndexOf('/') + 1);
                String newSimple = neuSlash.substring(neuSlash.lastIndexOf('/') + 1);
                if (!oldSimple.isEmpty() && !oldSimple.equals(newSimple)) {
                    updated = updated.replace("\"" + oldSimple + "\"", "\"" + newSimple + "\"");
                }
            }
            // remove old slot first if descriptor changes
            ClassSlot oldSlot = slotByDescriptor.get(desc);
            String dexName = oldSlot != null ? oldSlot.dexName : loadedDexNames.get(0);
            deleteClass(desc);
            addOrReplaceClassFromSmali(updated, dexName);
            count++;
        }
        return count;
    }

    /** Collect class descriptors under a package prefix for batch selection. */
    public List<String> listClassDescriptorsUnder(String pkgPrefix) {
        String prefix = pkgPrefix == null ? "" : pkgPrefix;
        if (!prefix.isEmpty() && !prefix.endsWith("/")) prefix += "/";
        List<String> out = new ArrayList<>();
        for (String desc : slotByDescriptor.keySet()) {
            String slash = desc.substring(1, desc.length() - 1);
            if (prefix.isEmpty() || slash.startsWith(prefix)) out.add(desc);
        }
        return out;
    }

    /** Removes a class from the in-memory DEX. Marks the parent DEX dirty. */
    public boolean deleteClass(String descriptorOrDotted) {
        ClassSlot slot = findSlot(descriptorOrDotted);
        if (slot == null) return false;
        slotByDescriptor.remove(slot.descriptor);
        List<ClassSlot> list = classesByDex.get(slot.dexName);
        if (list != null) list.remove(slot);
        dirtyDexes.add(slot.dexName);
        history.remove(slot.descriptor);
        invalidateCaches();
        return true;
    }

    /** Deletes every class whose slash path starts with pkgPrefix (e.g. "com/example/"). */
    public int deletePackage(String pkgPrefix) {
        String prefix = pkgPrefix == null ? "" : pkgPrefix;
        if (!prefix.isEmpty() && !prefix.endsWith("/")) prefix += "/";
        if (prefix.isEmpty()) return 0;
        List<String> victims = new ArrayList<>();
        for (String desc : new ArrayList<>(slotByDescriptor.keySet())) {
            String slash = desc.substring(1, desc.length() - 1);
            if (slash.startsWith(prefix) || (slash + "/").equals(prefix)) {
                victims.add(desc);
            }
        }
        int n = 0;
        for (String d : victims) {
            if (deleteClass(d)) n++;
        }
        return n;
    }

    /**
     * Compiles smali and inserts/replaces the class into targetDexName (or first loaded DEX).
     * Returns the class descriptor.
     */
    public String addOrReplaceClassFromSmali(String smaliCode, String targetDexName) throws Exception {
        String dexName = targetDexName;
        if (dexName == null || dexName.isEmpty()) {
            if (loadedDexNames.isEmpty()) throw new IOException("No DEX loaded");
            dexName = loadedDexNames.get(0);
        }
        if (!classesByDex.containsKey(dexName)) {
            throw new IOException("Unknown DEX: " + dexName);
        }

        Opcodes op = dexOpcodes.getOrDefault(dexName, Opcodes.getDefault());
        DexBuilder dexBuilder = new DexBuilder(op);

        smaliFlexLexer lexer = new smaliFlexLexer(new StringReader(smaliCode), op.api);
        CommonTokenStream tokens = new CommonTokenStream(lexer);
        smaliParser parser = new smaliParser(tokens);
        parser.setApiLevel(op.api);

        smaliParser.smali_file_return result = parser.smali_file();
        if (parser.getNumberOfSyntaxErrors() > 0 || lexer.getNumberOfSyntaxErrors() > 0) {
            throw new IllegalArgumentException("Smali syntax error ("
                + (parser.getNumberOfSyntaxErrors() + lexer.getNumberOfSyntaxErrors()) + " error(s))");
        }

        CommonTree tree = result.getTree();
        CommonTreeNodeStream treeStream = new CommonTreeNodeStream(tree);
        treeStream.setTokenStream(tokens);

        smaliTreeWalker dexGen = new smaliTreeWalker(treeStream);
        dexGen.setApiLevel(op.api);
        dexGen.setDexBuilder(dexBuilder);
        ClassDef compiled = dexGen.smali_file();
        if (dexGen.getNumberOfSyntaxErrors() > 0 || compiled == null) {
            throw new IllegalArgumentException("Smali compilation error");
        }

        ClassDef frozen = ImmutableClassDef.of(compiled);
        String descriptor = frozen.getType();

        ClassSlot existing = slotByDescriptor.get(descriptor);
        if (existing != null) {
            List<ClassSlot> oldList = classesByDex.get(existing.dexName);
            if (oldList != null) oldList.remove(existing);
            dirtyDexes.add(existing.dexName);
            slotByDescriptor.remove(descriptor);
        }

        ClassSlot neu = new ClassSlot(dexName, frozen);
        neu.modified = true;
        slotByDescriptor.put(descriptor, neu);
        classesByDex.get(dexName).add(neu);
        dirtyDexes.add(dexName);
        invalidateCaches();
        return descriptor;
    }

    /** Writes ONLY modified classesN.dex back into RepackWorkspace overlay. */
    public int commitToWorkspace() throws IOException {
        int written = 0;
        for (String dn : new ArrayList<>(dirtyDexes)) {
            List<ClassSlot> slots = classesByDex.get(dn);
            if (slots == null) continue;
            Opcodes op = dexOpcodes.getOrDefault(dn, Opcodes.getDefault());
            DexPool pool = new DexPool(op);
            for (ClassSlot s : slots) {
                pool.internClass(s.classDef);
            }
            MemoryDataStore store = new MemoryDataStore(256 * 1024);
            pool.writeTo(store);
            if (workspace != null) {
                workspace.putOverlay(dn, store.getData());
            } else {
                File outF = standaloneFiles.get(dn);
                if (outF != null) {
                    try (FileOutputStream fos = new FileOutputStream(outF)) {
                        fos.write(store.getData());
                    }
                }
            }
            written++;
        }
        dirtyDexes.clear();
        return written;
    }
}
