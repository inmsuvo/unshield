package unshield.suvo.app.repack;

import net.lingala.zip4j.ZipFile;
import net.lingala.zip4j.exception.ZipException;
import net.lingala.zip4j.model.FileHeader;

import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.iface.reference.TypeReference;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Fortify Kit Engine v3: independent, extensible developer scripting & mini-APK merge engine.
 *
 * Supports both ZIP kits (.zip, with or without top-level folder wrapper, optional password)
 * and standalone YAML scripts (.yml / .yaml) with strict line-numbered syntax validation.
 *
 * Supported fortify.yml sections:
 * - Metadata: name, version, author, description
 * - inputs: interactive user variables (${{KEY}}) + built-ins:
 *     ${{PACKAGE_NAME}}, ${{VERSION_NAME}}, ${{VERSION_CODE}}, ${{APP_CLASS}}, ${{LAUNCHER_ACTIVITY}}
 * - manifest: permissions, remove_permissions, manifest_attrs, application_attrs,
 *     activities/services/receivers/providers/meta_data, remove_components, xml_replace
 * - hooks: flexible targets (*, all, all_classes, all_components, launcher_activity, application,
 *     all_activities, all_services, all_receivers, all_providers, package:..., extends:...,
 *     implements:..., contains:..., method_contains:..., or explicit class names) + exclude
 *     + positions (entry, exit, before_call, after_call, replace_body) + call OR smali block
 * - method_patches: replace method body cleanly via return_value (true/false/null/void/int/"str") or smali block
 * - smali_patches: plain or regex find/replace across targeted classes (with fast DEX pre-filter & optional method filter)
 * - string_patches: literal string replacements inside DEX bytecode
 * - arsc_patches: resources.arsc string pool find/replace (substring, exact, or regex)
 * - files: delete, template, replace, regex_replace, create (with content block), copy, rename
 */
public final class FortifyKitEngine {

    public interface ProgressCallback {
        void onProgress(int step, int totalSteps, String message);
    }

    public static final class InputSpec {
        public String key = "";
        public String label = "";
        public String defaultValue = "";
        public int line = 0;
    }

    public static final class HookSpec {
        public String target = "launcher_activity";
        public String exclude = "";
        public String method = "onCreate";
        public String position = "entry";   // entry | exit | before_call | after_call | replace_body
        public String anchor = "";          // used with before_call / after_call
        public String call = "";            // shorthand static/virtual call
        public String smali = "";           // raw multi-line smali snippet (takes precedence if non-empty)
        public Boolean passThis = null;
        public int minLocals = 0;
        public int line = 0;

        public String summary() {
            String act = !smali.isEmpty() ? "[raw smali]" : call;
            return target + "." + method + " [" + position + "] -> " + act;
        }
    }

    public static final class MethodPatchSpec {
        public String target = "launcher_activity";
        public String exclude = "";
        public String method = "";
        public String returnValue = null;   // true | false | null | void | <int> | "<string>"
        public String smali = "";           // custom smali body (overrides returnValue if non-empty)
        public int minLocals = 0;
        public int line = 0;

        public String summary() {
            String act = !smali.isEmpty() ? "[custom smali]" : ("return " + returnValue);
            return target + "." + method + " -> " + act;
        }
    }

    public static final class SmaliPatchSpec {
        public String target = "*";
        public String exclude = "";
        public String method = "";          // optional method name scope
        public String find = "";
        public String replace = "";
        public boolean regex = false;
        public int line = 0;
    }

    public static final class StringPatchSpec {
        public String target = "";          // empty or "*" = all classes
        public String exclude = "";
        public String find = "";
        public String replace = "";
        public boolean exact = false;
        public int line = 0;
    }

    public static final class ArscPatchSpec {
        public String find = "";
        public String replace = "";
        public boolean exact = false;
        public boolean regex = false;
        public int line = 0;
    }

    public static final class FileOpSpec {
        public String action = "";          // delete | template | replace | regex_replace | create | copy | rename
        public String path = "";
        public String to = "";              // destination path for copy / rename
        public String content = "";         // inline text for create
        public String find = "";
        public String replace = "";
        public int line = 0;
    }

    public static final class ManifestComponentSpec {
        public String tag = "activity";
        public final Map<String, String> attrs = new LinkedHashMap<>();
        public int line = 0;
    }

    public static final class ManifestXmlReplaceSpec {
        public String find = "";
        public String replace = "";
        public boolean regex = false;
        public int line = 0;
    }

    public static final class KitScript {
        public String name = "";
        public String version = "";
        public String author = "";
        public String description = "";
        public final List<InputSpec> inputs = new ArrayList<>();
        public final List<String> permissions = new ArrayList<>();
        public final List<String> removePermissions = new ArrayList<>();
        public final Map<String, String> manifestAttrs = new LinkedHashMap<>();
        public final Map<String, String> applicationAttrs = new LinkedHashMap<>();
        public final List<ManifestComponentSpec> components = new ArrayList<>();
        public final List<String> removeComponents = new ArrayList<>();
        public final List<ManifestXmlReplaceSpec> manifestXmlReplaces = new ArrayList<>();
        public final List<HookSpec> hooks = new ArrayList<>();
        public final List<MethodPatchSpec> methodPatches = new ArrayList<>();
        public final List<SmaliPatchSpec> smaliPatches = new ArrayList<>();
        public final List<StringPatchSpec> stringPatches = new ArrayList<>();
        public final List<ArscPatchSpec> arscPatches = new ArrayList<>();
        public final List<FileOpSpec> fileOps = new ArrayList<>();

        public boolean hasManifestRules() {
            return !permissions.isEmpty()
                || !removePermissions.isEmpty()
                || !manifestAttrs.isEmpty()
                || !applicationAttrs.isEmpty()
                || !components.isEmpty()
                || !removeComponents.isEmpty()
                || !manifestXmlReplaces.isEmpty();
        }
    }

    public static final class KitPreview {
        public final String name;
        public final String version;
        public final String author;
        public final String description;
        public final int fileCount;
        public final int dexCount;
        public final boolean hasManifest;
        public final String manifestFormat;
        public final boolean hasScript;
        public final boolean isStandaloneScript;
        public final List<InputSpec> inputs;
        public final List<String> hookSummaries;
        public final List<String> permissions;
        public final List<String> removePermissions;
        public final int manifestRuleCount;
        public final int methodPatchCount;
        public final int smaliPatchCount;
        public final int stringPatchCount;
        public final int arscPatchCount;
        public final int fileOpCount;

        KitPreview(String name, String version, String author, String description,
                   int fileCount, int dexCount, boolean hasManifest, String manifestFormat,
                   boolean hasScript, boolean isStandaloneScript, List<InputSpec> inputs,
                   List<String> hookSummaries, List<String> permissions,
                   List<String> removePermissions, int manifestRuleCount,
                   int methodPatchCount, int smaliPatchCount, int stringPatchCount,
                   int arscPatchCount, int fileOpCount) {
            this.name = name;
            this.version = version;
            this.author = author;
            this.description = description;
            this.fileCount = fileCount;
            this.dexCount = dexCount;
            this.hasManifest = hasManifest;
            this.manifestFormat = manifestFormat;
            this.hasScript = hasScript;
            this.isStandaloneScript = isStandaloneScript;
            this.inputs = inputs;
            this.hookSummaries = hookSummaries;
            this.permissions = permissions;
            this.removePermissions = removePermissions;
            this.manifestRuleCount = manifestRuleCount;
            this.methodPatchCount = methodPatchCount;
            this.smaliPatchCount = smaliPatchCount;
            this.stringPatchCount = stringPatchCount;
            this.arscPatchCount = arscPatchCount;
            this.fileOpCount = fileOpCount;
        }
    }

    public static final class KitApplyResult {
        public final String kitName;
        public final int mergedFiles;
        public final List<String> addedDexes;
        public final int manifestChanges;
        public final int hooksApplied;
        public final int patchesApplied;
        public final int arscChanges;
        public final List<String> warnings;

        KitApplyResult(String kitName, int mergedFiles, List<String> addedDexes,
                       int manifestChanges, int hooksApplied, int patchesApplied,
                       int arscChanges, List<String> warnings) {
            this.kitName = kitName;
            this.mergedFiles = mergedFiles;
            this.addedDexes = addedDexes;
            this.manifestChanges = manifestChanges;
            this.hooksApplied = hooksApplied;
            this.patchesApplied = patchesApplied;
            this.arscChanges = arscChanges;
            this.warnings = warnings;
        }
    }

    public static final class WrongPasswordException extends IOException {
        public WrongPasswordException(String msg, Throwable cause) {
            super(msg, cause);
        }
    }

    public static final class KitSyntaxException extends IOException {
        public final List<String> errors;

        public KitSyntaxException(List<String> errors) {
            super(formatErrors(errors));
            this.errors = Collections.unmodifiableList(new ArrayList<>(errors));
        }

        private static String formatErrors(List<String> errors) {
            if (errors == null || errors.isEmpty()) return "Invalid fortify.yml syntax";
            StringBuilder sb = new StringBuilder();
            sb.append("Found ").append(errors.size()).append(" syntax error(s) in kit script:\n\n");
            for (int i = 0; i < errors.size(); i++) {
                sb.append(i + 1).append(". ").append(errors.get(i));
                if (i < errors.size() - 1) sb.append("\n");
            }
            return sb.toString();
        }
    }

    private FortifyKitEngine() {}

    // =========================================================================
    // File Detection: ZIP Kit vs Standalone YAML Script
    // =========================================================================

    private static boolean hasZipMagic(File file) {
        if (file == null || !file.isFile() || file.length() < 4) return false;
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] hdr = new byte[4];
            int n = fis.read(hdr);
            return n >= 4 && hdr[0] == 0x50 && hdr[1] == 0x4B
                && (hdr[2] == 0x03 || hdr[2] == 0x05 || hdr[2] == 0x07);
        } catch (IOException ignored) {
            return false;
        }
    }

    public static boolean isStandaloneYaml(File file, String displayName) {
        if (file == null || !file.isFile() || file.length() == 0) return false;
        if (hasZipMagic(file)) return false;
        String dn = displayName != null ? displayName.toLowerCase(Locale.US) : file.getName().toLowerCase(Locale.US);
        if (dn.endsWith(".yml") || dn.endsWith(".yaml")) return true;
        // Fallback: inspect first 4KB for plain UTF-8 YAML text (no NUL bytes)
        if (file.length() > 2 * 1024 * 1024) return false;
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] buf = new byte[(int) Math.min(4096, file.length())];
            int n = fis.read(buf);
            if (n <= 0) return false;
            for (int i = 0; i < n; i++) {
                if (buf[i] == 0) return false;
            }
            String sample = new String(buf, 0, n, StandardCharsets.UTF_8);
            return sample.contains(":");
        } catch (IOException ignored) {
            return false;
        }
    }

    private static String readFileUtf8(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = fis.read(buf)) > 0) baos.write(buf, 0, n);
            return new String(baos.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    public static boolean isPasswordProtected(File kitFile) throws IOException {
        return isPasswordProtected(kitFile, kitFile != null ? kitFile.getName() : "");
    }

    public static boolean isPasswordProtected(File kitFile, String displayName) throws IOException {
        if (isStandaloneYaml(kitFile, displayName)) {
            return false;
        }
        try (ZipFile zf = new ZipFile(kitFile)) {
            if (!zf.isValidZipFile()) {
                throw new IOException("Not a valid ZIP archive or YAML script (.yml / .yaml)");
            }
            return zf.isEncrypted();
        }
    }

    /** Detects a single shared top-level wrapper directory inside a ZIP (e.g. "mykit/fortify.yml"). */
    private static String detectCommonZipRoot(List<FileHeader> headers) {
        String commonRoot = null;
        for (FileHeader fh : headers) {
            if (fh.isDirectory()) continue;
            String name = normalizeEntryPath(fh.getFileName());
            if (name.isEmpty() || name.startsWith("META-INF/") || name.startsWith("__MACOSX/")) continue;
            int slash = name.indexOf('/');
            if (slash <= 0) {
                return ""; // File exists at root already
            }
            String root = name.substring(0, slash + 1);
            // Don't strip standard APK directories like assets/, res/, lib/
            String rootLow = root.toLowerCase(Locale.US);
            if (rootLow.equals("assets/") || rootLow.equals("res/") || rootLow.equals("lib/")
                    || rootLow.equals("kotlin/") || rootLow.equals("okhttp3/")) {
                return "";
            }
            if (commonRoot == null) {
                commonRoot = root;
            } else if (!commonRoot.equals(root)) {
                return "";
            }
        }
        return commonRoot != null ? commonRoot : "";
    }

    private static String stripZipRoot(String path, String rootPrefix) {
        if (rootPrefix != null && !rootPrefix.isEmpty() && path.startsWith(rootPrefix)) {
            return path.substring(rootPrefix.length());
        }
        return path;
    }

    private static boolean isFortifyYamlName(String path) {
        if (path == null || path.isEmpty()) return false;
        String base = path.contains("/") ? path.substring(path.lastIndexOf('/') + 1) : path;
        return base.equalsIgnoreCase("fortify.yml") || base.equalsIgnoreCase("fortify.yaml");
    }

    // =========================================================================
    // Inspect
    // =========================================================================

    public static KitPreview inspect(File kitFile, char[] password, String fallbackName) throws IOException {
        if (isStandaloneYaml(kitFile, fallbackName)) {
            String yamlText = readFileUtf8(kitFile);
            KitScript script = parseFortifyYaml(yamlText);
            String displayName = !script.name.isEmpty() ? script.name
                : (fallbackName != null && !fallbackName.isEmpty() ? fallbackName : kitFile.getName());
            List<String> hookSummaries = new ArrayList<>();
            for (HookSpec h : script.hooks) hookSummaries.add(h.summary());
            for (MethodPatchSpec mp : script.methodPatches) hookSummaries.add(mp.summary());
            int manifestRules = script.manifestAttrs.size() + script.applicationAttrs.size()
                + script.components.size() + script.removeComponents.size() + script.manifestXmlReplaces.size();
            return new KitPreview(
                displayName,
                script.version,
                script.author,
                script.description,
                0,
                0,
                false,
                "",
                true,
                true,
                new ArrayList<>(script.inputs),
                hookSummaries,
                new ArrayList<>(script.permissions),
                new ArrayList<>(script.removePermissions),
                manifestRules,
                script.methodPatches.size(),
                script.smaliPatches.size(),
                script.stringPatches.size(),
                script.arscPatches.size(),
                script.fileOps.size()
            );
        }

        try (ZipFile zf = openZip(kitFile, password)) {
            List<FileHeader> headers = zf.getFileHeaders();
            if (headers == null || headers.isEmpty()) {
                throw new IOException("Kit archive is empty");
            }

            String rootPrefix = detectCommonZipRoot(headers);
            int fileCount = 0;
            int dexCount = 0;
            boolean hasManifest = false;
            String manifestFormat = "";
            boolean hasScript = false;
            KitScript script = new KitScript();
            boolean verifiedPassword = (password == null || password.length == 0);

            for (FileHeader fh : headers) {
                if (fh.isDirectory()) continue;
                String rawName = normalizeEntryPath(fh.getFileName());
                if (rawName.isEmpty() || rawName.startsWith("META-INF/") || rawName.startsWith("__MACOSX/")) continue;
                String name = stripZipRoot(rawName, rootPrefix);
                if (name.isEmpty()) continue;

                if (isFortifyYamlName(name) && !hasScript) {
                    byte[] ymlBytes = readHeaderBytes(zf, fh);
                    verifiedPassword = true;
                    hasScript = true;
                    script = parseFortifyYaml(new String(ymlBytes, StandardCharsets.UTF_8));
                } else if (name.equals("AndroidManifest.xml")) {
                    byte[] mBytes = readHeaderBytes(zf, fh);
                    verifiedPassword = true;
                    hasManifest = true;
                    manifestFormat = isBinaryAxmlBytes(mBytes) ? "Binary AXML" : "Plain XML";
                } else if (isRootDex(name)) {
                    if (!verifiedPassword) { readHeaderBytes(zf, fh); verifiedPassword = true; }
                    dexCount++;
                } else {
                    if (!verifiedPassword) { readHeaderBytes(zf, fh); verifiedPassword = true; }
                    fileCount++;
                }
            }

            if (!hasScript && !hasManifest && dexCount == 0 && fileCount == 0) {
                throw new IOException("Kit archive contains no fortify.yml, DEX, Manifest, or assets");
            }

            String displayName = !script.name.isEmpty() ? script.name
                : (fallbackName != null && !fallbackName.isEmpty() ? fallbackName : kitFile.getName());
            List<String> hookSummaries = new ArrayList<>();
            for (HookSpec h : script.hooks) hookSummaries.add(h.summary());
            for (MethodPatchSpec mp : script.methodPatches) hookSummaries.add(mp.summary());
            int manifestRules = script.manifestAttrs.size() + script.applicationAttrs.size()
                + script.components.size() + script.removeComponents.size() + script.manifestXmlReplaces.size();

            return new KitPreview(
                displayName,
                script.version,
                script.author,
                script.description,
                fileCount,
                dexCount,
                hasManifest,
                manifestFormat,
                hasScript,
                false,
                new ArrayList<>(script.inputs),
                hookSummaries,
                new ArrayList<>(script.permissions),
                new ArrayList<>(script.removePermissions),
                manifestRules,
                script.methodPatches.size(),
                script.smaliPatches.size(),
                script.stringPatches.size(),
                script.arscPatches.size(),
                script.fileOps.size()
            );
        }
    }

    // =========================================================================
    // Apply
    // =========================================================================

    public static KitApplyResult apply(
            RepackWorkspace ws,
            File kitFile,
            char[] password,
            String fallbackName,
            Map<String, String> userInputs,
            ProgressCallback cb) throws Exception {
        List<String> warnings = new ArrayList<>();
        List<String> addedDexes = new ArrayList<>();
        int mergedFiles = 0;
        int manifestChanges = 0;
        int hooksApplied = 0;
        int patchesApplied = 0;
        int arscChanges = 0;

        report(cb, 0, 6, "Reading kit…");

        byte[] kitManifestBytes = null;
        KitScript script = new KitScript();
        List<byte[]> kitDexBytesList = new ArrayList<>();
        Map<String, byte[]> regularFiles = new LinkedHashMap<>();

        if (isStandaloneYaml(kitFile, fallbackName)) {
            script = parseFortifyYaml(readFileUtf8(kitFile));
        } else {
            boolean foundScript = false;
            try (ZipFile zf = openZip(kitFile, password)) {
                List<FileHeader> headers = zf.getFileHeaders();
                String rootPrefix = detectCommonZipRoot(headers);
                for (FileHeader fh : headers) {
                    if (fh.isDirectory()) continue;
                    String rawName = normalizeEntryPath(fh.getFileName());
                    if (rawName.isEmpty() || rawName.startsWith("META-INF/") || rawName.startsWith("__MACOSX/")) continue;
                    String name = stripZipRoot(rawName, rootPrefix);
                    if (name.isEmpty()) continue;

                    byte[] data = readHeaderBytes(zf, fh);
                    if (isFortifyYamlName(name) && !foundScript) {
                        script = parseFortifyYaml(new String(data, StandardCharsets.UTF_8));
                        foundScript = true;
                    } else if (name.equals("AndroidManifest.xml")) {
                        kitManifestBytes = data;
                    } else if (isRootDex(name)) {
                        kitDexBytesList.add(data);
                    } else {
                        regularFiles.put(name, data);
                    }
                }
            }
        }

        String kitName = !script.name.isEmpty() ? script.name
            : (fallbackName != null && !fallbackName.isEmpty() ? fallbackName : kitFile.getName());

        // Read target manifest early to expose built-in variables
        byte[] origTargetManifest = ws.readEntry("AndroidManifest.xml");
        boolean targetManifestBinary = isBinaryAxmlBytes(origTargetManifest);
        String targetManifestXml = null;
        if (origTargetManifest != null && origTargetManifest.length > 0) {
            targetManifestXml = targetManifestBinary
                ? BinaryXmlCodec.decompile(origTargetManifest)
                : new String(origTargetManifest, StandardCharsets.UTF_8);
        }
        String targetPkg = targetManifestXml != null ? findManifestPackage(targetManifestXml) : "";
        String targetVerName = targetManifestXml != null ? findManifestRootAttr(targetManifestXml, "versionName") : "";
        String targetVerCode = targetManifestXml != null ? findManifestRootAttr(targetManifestXml, "versionCode") : "";
        String initAppClass = targetManifestXml != null ? findApplicationClass(targetManifestXml) : "";
        String initLauncher = targetManifestXml != null ? findLauncherActivityClass(targetManifestXml) : "";

        // Build template variable map (${{KEY}} -> value)
        Map<String, String> vars = new LinkedHashMap<>();
        vars.put("PACKAGE_NAME", targetPkg != null ? targetPkg : "");
        vars.put("VERSION_NAME", targetVerName != null ? targetVerName : "");
        vars.put("VERSION_CODE", targetVerCode != null ? targetVerCode : "");
        vars.put("APP_CLASS", initAppClass != null ? initAppClass : "");
        vars.put("LAUNCHER_ACTIVITY", initLauncher != null ? initLauncher : "");
        for (InputSpec inp : script.inputs) {
            String val = (userInputs != null && userInputs.containsKey(inp.key))
                ? userInputs.get(inp.key)
                : inp.defaultValue;
            vars.put(inp.key, val != null ? val : "");
        }

        // Step 1: Merge regular files + run file_ops
        report(cb, 1, 6, "Processing files…");
        Set<String> templatePaths = new HashSet<>();
        for (FileOpSpec op : script.fileOps) {
            if ("template".equalsIgnoreCase(op.action) && !op.path.isEmpty()) {
                templatePaths.add(normalizeEntryPath(op.path));
            }
        }
        for (Map.Entry<String, byte[]> e : regularFiles.entrySet()) {
            byte[] payload = e.getValue();
            if (templatePaths.contains(e.getKey())) {
                String txt = applyVars(new String(payload, StandardCharsets.UTF_8), vars);
                payload = txt.getBytes(StandardCharsets.UTF_8);
            }
            ws.putOverlay(e.getKey(), payload);
            mergedFiles++;
        }
        for (FileOpSpec op : script.fileOps) {
            String targetPath = normalizeEntryPath(applyVars(op.path, vars));
            if (targetPath.isEmpty()) continue;
            String act = op.action.toLowerCase(Locale.US);
            if ("delete".equals(act)) {
                byte[] existing = ws.readEntry(targetPath);
                if (existing != null) {
                    ws.deleteEntry(targetPath);
                    patchesApplied++;
                } else {
                    warnings.add("File op delete: '" + targetPath + "' not found");
                }
            } else if ("create".equals(act)) {
                String txt = applyVars(op.content, vars);
                ws.putOverlay(targetPath, txt.getBytes(StandardCharsets.UTF_8));
                patchesApplied++;
            } else if ("copy".equals(act) || "rename".equals(act)) {
                String destPath = normalizeEntryPath(applyVars(op.to, vars));
                byte[] existing = ws.readEntry(targetPath);
                if (existing != null && !destPath.isEmpty()) {
                    ws.putOverlay(destPath, existing);
                    if ("rename".equals(act)) ws.deleteEntry(targetPath);
                    patchesApplied++;
                } else {
                    warnings.add("File op " + act + ": '" + targetPath + "' not found");
                }
            } else if (("replace".equals(act) || "regex_replace".equals(act)) && !op.find.isEmpty()) {
                byte[] existing = ws.readEntry(targetPath);
                if (existing != null) {
                    String findStr = applyVars(op.find, vars);
                    String repStr = applyVars(op.replace, vars);
                    String content = new String(existing, StandardCharsets.UTF_8);
                    String updated = "regex_replace".equals(act)
                        ? Pattern.compile(findStr, Pattern.DOTALL).matcher(content).replaceAll(repStr)
                        : content.replace(findStr, repStr);
                    if (!updated.equals(content)) {
                        ws.putOverlay(targetPath, updated.getBytes(StandardCharsets.UTF_8));
                        patchesApplied++;
                    } else {
                        warnings.add("File op " + act + " on '" + targetPath + "' matched 0 occurrences");
                    }
                } else {
                    warnings.add("File op " + act + ": '" + targetPath + "' not found");
                }
            }
        }

        // Step 2: Merge DEX files into next available classesN.dex slots
        report(cb, 2, 6, kitDexBytesList.isEmpty() ? "Checking DEX files…" : "Merging " + kitDexBytesList.size() + " DEX file(s)…");
        Set<String> kitAddedDexSet = new HashSet<>();
        if (!kitDexBytesList.isEmpty()) {
            Set<String> existingDex = new HashSet<>(ws.listDexEntries());
            int idx = 1;
            for (byte[] dexBytes : kitDexBytesList) {
                String slotName;
                while (true) {
                    slotName = (idx == 1) ? "classes.dex" : ("classes" + idx + ".dex");
                    idx++;
                    if (!existingDex.contains(slotName)) break;
                }
                existingDex.add(slotName);
                kitAddedDexSet.add(slotName);
                ws.putOverlay(slotName, dexBytes);
                addedDexes.add(slotName);
            }
        }

        // Step 3: Merge AndroidManifest.xml + fortify.yml manifest rules
        report(cb, 3, 6, "Updating AndroidManifest.xml…");
        if (targetManifestXml != null) {
            boolean needManifestUpdate = (kitManifestBytes != null) || script.hasManifestRules();
            if (needManifestUpdate) {
                String mergedXml = targetManifestXml;
                if (kitManifestBytes != null) {
                    String kitXml = isBinaryAxmlBytes(kitManifestBytes)
                        ? BinaryXmlCodec.decompile(kitManifestBytes)
                        : new String(kitManifestBytes, StandardCharsets.UTF_8);
                    kitXml = applyVars(kitXml, vars);
                    MergeXmlOutcome mo = mergeManifestXml(mergedXml, kitXml);
                    mergedXml = mo.xml;
                    manifestChanges += mo.addedCount;
                }
                if (script.hasManifestRules()) {
                    MergeXmlOutcome mo = mergeScriptManifest(mergedXml, script, vars, warnings);
                    mergedXml = mo.xml;
                    manifestChanges += mo.addedCount;
                }
                if (manifestChanges > 0) {
                    byte[] compiled = targetManifestBinary
                        ? BinaryXmlCodec.compile(mergedXml, origTargetManifest)
                        : mergedXml.getBytes(StandardCharsets.UTF_8);
                    ws.putOverlay("AndroidManifest.xml", compiled);
                    targetManifestXml = mergedXml;
                }
            }
        } else if (kitManifestBytes != null || script.hasManifestRules()) {
            warnings.add("Target APK has no AndroidManifest.xml; skipped manifest merge");
        }

        // Step 4: Apply ARSC patches (if any)
        report(cb, 4, 6, script.arscPatches.isEmpty() ? "Skipping ARSC…" : "Applying ARSC patches…");
        if (!script.arscPatches.isEmpty()) {
            byte[] arscBytes = ws.readEntry("resources.arsc");
            if (arscBytes != null && arscBytes.length > 0) {
                try {
                    ArscParser.ArscModel model = ArscParser.parse(arscBytes);
                    List<String> pool = model.globalPool.strings;
                    int patchIdx = 0;
                    for (ArscPatchSpec ap : script.arscPatches) {
                        patchIdx++;
                        String findStr = applyVars(ap.find, vars);
                        String repStr = applyVars(ap.replace, vars);
                        if (findStr.isEmpty()) continue;
                        Pattern pat = ap.regex ? Pattern.compile(findStr, Pattern.DOTALL) : null;
                        int matchedHere = 0;
                        for (int i = 0; i < pool.size(); i++) {
                            String cur = pool.get(i);
                            if (cur == null) continue;
                            String nxt = cur;
                            if (ap.regex) {
                                Matcher m = pat.matcher(cur);
                                if (m.find()) nxt = m.replaceAll(repStr);
                            } else if (ap.exact) {
                                if (cur.equals(findStr)) nxt = repStr;
                            } else if (cur.contains(findStr)) {
                                nxt = cur.replace(findStr, repStr);
                            }
                            if (!nxt.equals(cur)) {
                                pool.set(i, nxt);
                                arscChanges++;
                                matchedHere++;
                            }
                        }
                        if (matchedHere == 0) {
                            warnings.add("ARSC patch #" + patchIdx + " matched 0 strings (find: \"" + truncate(findStr, 40) + "\")");
                        }
                    }
                    if (arscChanges > 0) {
                        ws.putOverlay("resources.arsc", ArscParser.buildPatchedArsc(model));
                    }
                } catch (Throwable t) {
                    warnings.add("ARSC patch failed: " + t.getMessage());
                }
            } else {
                warnings.add("Target APK has no resources.arsc; skipped ARSC patches");
            }
        }

        // Step 5: Apply DEX Hooks, Method Patches, Smali Patches & String Patches
        boolean needDexWork = !script.hooks.isEmpty()
            || !script.methodPatches.isEmpty()
            || !script.smaliPatches.isEmpty()
            || !script.stringPatches.isEmpty();
        report(cb, 5, 6, needDexWork ? "Loading DEX files…" : "Finalizing…");
        if (needDexWork) {
            List<String> allDex = ws.listDexEntries();
            if (allDex.isEmpty()) {
                warnings.add("No DEX files found in target APK");
            } else {
                DexEditorSession session = new DexEditorSession(ws, allDex);
                String launcherClass = targetManifestXml != null ? findLauncherActivityClass(targetManifestXml) : null;
                String appClass = targetManifestXml != null ? findApplicationClass(targetManifestXml) : null;
                List<String> allActivities = targetManifestXml != null ? findComponentClasses(targetManifestXml, "activity") : Collections.emptyList();
                List<String> allServices = targetManifestXml != null ? findComponentClasses(targetManifestXml, "service") : Collections.emptyList();
                List<String> allReceivers = targetManifestXml != null ? findComponentClasses(targetManifestXml, "receiver") : Collections.emptyList();
                List<String> allProviders = targetManifestXml != null ? findComponentClasses(targetManifestXml, "provider") : Collections.emptyList();

                // 5a. Hooks
                for (HookSpec rawHook : script.hooks) {
                    HookSpec hook = resolveHookVars(rawHook, vars);
                    if (hook.call.isEmpty() && hook.smali.isEmpty()) {
                        warnings.add("Skipped hook with empty call/smali");
                        continue;
                    }
                    List<String> targets = resolveTargets(session, hook.target, hook.exclude,
                        launcherClass, appClass, allActivities, allServices, allReceivers, allProviders, kitAddedDexSet);
                    if (targets.isEmpty()) {
                        warnings.add("No classes matched hook target: " + hook.target);
                        continue;
                    }
                    boolean multi = targets.size() > 1;
                    int appliedHere = 0;
                    for (String descOrDotted : targets) {
                        DexEditorSession.ClassSlot slot = session.findSlot(descOrDotted);
                        if (slot == null) continue;
                        if (multi && !classHasMethodName(slot.classDef, hook.method)) continue;
                        try {
                            String smali = session.disassembleClass(slot.descriptor);
                            String patched = injectHookIntoSmali(smali, hook);
                            if (patched != null && !patched.equals(smali)) {
                                session.assembleAndSaveClass(slot.descriptor, patched);
                                hooksApplied++;
                                appliedHere++;
                            } else if (!multi) {
                                warnings.add("Method '" + hook.method + "' not found in " + slot.dottedName);
                            }
                        } catch (Throwable t) {
                            warnings.add("Hook failed on " + slot.dottedName + ": " + t.getMessage());
                        }
                    }
                    if (multi && appliedHere == 0) {
                        warnings.add("No matching '" + hook.method + "' across " + targets.size() + " target classes (" + hook.target + ")");
                    }
                }

                // 5b. Method Patches (return_value / custom smali body)
                for (MethodPatchSpec rawMp : script.methodPatches) {
                    String targetExpr = applyVars(rawMp.target, vars);
                    String excludeExpr = applyVars(rawMp.exclude, vars);
                    String methodName = applyVars(rawMp.method, vars);
                    String retVal = rawMp.returnValue != null ? applyVars(rawMp.returnValue, vars) : null;
                    String customSmali = applyVars(rawMp.smali, vars);
                    List<String> targets = resolveTargets(session, targetExpr, excludeExpr,
                        launcherClass, appClass, allActivities, allServices, allReceivers, allProviders, kitAddedDexSet);
                    if (targets.isEmpty()) {
                        warnings.add("No classes matched method_patch target: " + targetExpr);
                        continue;
                    }
                    int appliedHere = 0;
                    for (String descOrDotted : targets) {
                        DexEditorSession.ClassSlot slot = session.findSlot(descOrDotted);
                        if (slot == null) continue;
                        if (!classHasMethodName(slot.classDef, methodName)) continue;
                        try {
                            String smali = session.disassembleClass(slot.descriptor);
                            String patched = applyMethodPatchToSmali(smali, methodName, retVal, customSmali, rawMp.minLocals);
                            if (patched != null && !patched.equals(smali)) {
                                session.assembleAndSaveClass(slot.descriptor, patched);
                                patchesApplied++;
                                appliedHere++;
                            }
                        } catch (Throwable t) {
                            warnings.add("Method patch failed on " + slot.dottedName + "." + methodName + ": " + t.getMessage());
                        }
                    }
                    if (appliedHere == 0) {
                        warnings.add("Method patch '" + methodName + "' matched 0 classes (target: " + targetExpr + ")");
                    }
                }

                // 5c. Smali Patches (with fast bytecode pre-filter when scanning large target sets)
                int spIdx = 0;
                for (SmaliPatchSpec sp : script.smaliPatches) {
                    spIdx++;
                    String findStr = applyVars(sp.find, vars);
                    String repStr = applyVars(sp.replace, vars);
                    String targetExpr = applyVars(sp.target, vars);
                    String excludeExpr = applyVars(sp.exclude, vars);
                    String methodFilter = applyVars(sp.method, vars);
                    if (findStr.isEmpty()) continue;

                    List<String> targets = resolveTargets(session, targetExpr, excludeExpr,
                        launcherClass, appClass, allActivities, allServices, allReceivers, allProviders, kitAddedDexSet);
                    if (targets.isEmpty()) {
                        warnings.add("Smali patch #" + spIdx + ": no classes matched target '" + targetExpr + "'");
                        continue;
                    }

                    // Fast DEX-level pre-filter when scanning many classes for a plain-text pattern
                    List<String> candidates = targets;
                    if (!sp.regex && targets.size() > 60) {
                        report(cb, 5, 6, "Scanning " + targets.size() + " classes for Smali patch #" + spIdx + "…");
                        List<String> fast = prefilterSmaliCandidates(session, targets, findStr, methodFilter);
                        if (fast != null) {
                            candidates = fast;
                        }
                    } else if (!methodFilter.isEmpty() && targets.size() > 60) {
                        List<String> fast = new ArrayList<>();
                        for (String d : targets) {
                            DexEditorSession.ClassSlot s = session.findSlot(d);
                            if (s != null && classHasMethodName(s.classDef, methodFilter)) fast.add(d);
                        }
                        candidates = fast;
                    }

                    Pattern pat = sp.regex ? Pattern.compile(findStr, Pattern.DOTALL) : null;
                    int matchedHere = 0;
                    int scanned = 0;
                    int totalCand = candidates.size();
                    for (String descOrDotted : candidates) {
                        scanned++;
                        if (totalCand > 100 && (scanned == 1 || scanned % 200 == 0 || scanned == totalCand)) {
                            report(cb, 5, 6, "Smali patch #" + spIdx + " (" + scanned + "/" + totalCand + ")…");
                        }
                        DexEditorSession.ClassSlot slot = session.findSlot(descOrDotted);
                        if (slot == null) continue;
                        if (!methodFilter.isEmpty() && !classHasMethodName(slot.classDef, methodFilter)) continue;
                        try {
                            String smali = session.disassembleClass(slot.descriptor);
                            String patched;
                            if (!methodFilter.isEmpty()) {
                                patched = replaceInSmaliMethod(smali, methodFilter, findStr, repStr, pat);
                            } else {
                                patched = sp.regex
                                    ? pat.matcher(smali).replaceAll(repStr)
                                    : smali.replace(findStr, repStr);
                            }
                            if (!patched.equals(smali)) {
                                session.assembleAndSaveClass(slot.descriptor, patched);
                                patchesApplied++;
                                matchedHere++;
                            }
                        } catch (Throwable t) {
                            warnings.add("Smali patch failed on " + slot.dottedName + ": " + t.getMessage());
                        }
                    }
                    if (matchedHere == 0) {
                        warnings.add("Smali patch #" + spIdx + " matched 0 classes (find: \"" + truncate(findStr, 48) + "\")");
                    }
                }

                // 5d. String Patches
                int stIdx = 0;
                for (StringPatchSpec stp : script.stringPatches) {
                    stIdx++;
                    String findStr = applyVars(stp.find, vars);
                    String repStr = applyVars(stp.replace, vars);
                    if (findStr.isEmpty()) continue;
                    List<String> candidateDescs;
                    String tExpr = stp.target == null ? "" : applyVars(stp.target, vars).trim();
                    if (tExpr.isEmpty() || "*".equals(tExpr) || "all".equalsIgnoreCase(tExpr) || "all_classes".equalsIgnoreCase(tExpr)) {
                        List<DexEditorSession.SearchHit> hits = session.search(findStr, "string", 500);
                        candidateDescs = new ArrayList<>(hits.size());
                        for (DexEditorSession.SearchHit h : hits) {
                            if (!kitAddedDexSet.contains(h.dexName)) candidateDescs.add(h.descriptor);
                        }
                    } else {
                        candidateDescs = resolveTargets(session, tExpr, applyVars(stp.exclude, vars),
                            launcherClass, appClass, allActivities, allServices, allReceivers, allProviders, kitAddedDexSet);
                    }
                    String quotedFind = "\"" + escapeSmaliString(findStr) + "\"";
                    String quotedRep = "\"" + escapeSmaliString(repStr) + "\"";
                    int matchedHere = 0;
                    for (String desc : candidateDescs) {
                        DexEditorSession.ClassSlot slot = session.findSlot(desc);
                        if (slot == null) continue;
                        try {
                            String smali = session.disassembleClass(slot.descriptor);
                            String patched = stp.exact
                                ? smali.replace(quotedFind, quotedRep)
                                : smali.replace(escapeSmaliString(findStr), escapeSmaliString(repStr));
                            if (!patched.equals(smali)) {
                                session.assembleAndSaveClass(slot.descriptor, patched);
                                patchesApplied++;
                                matchedHere++;
                            }
                        } catch (Throwable t) {
                            warnings.add("String patch failed on " + slot.dottedName + ": " + t.getMessage());
                        }
                    }
                    if (matchedHere == 0) {
                        warnings.add("String patch #" + stIdx + " matched 0 classes (find: \"" + truncate(findStr, 40) + "\")");
                    }
                }

                if (session.hasChanges()) {
                    report(cb, 5, 6, "Rebuilding modified DEX files…");
                    session.commitToWorkspace();
                }
            }
        }

        report(cb, 6, 6, "Done");
        return new KitApplyResult(kitName, mergedFiles, addedDexes, manifestChanges, hooksApplied, patchesApplied, arscChanges, warnings);
    }

    // =========================================================================
    // Fast DEX-level Pre-filter for Smali Patches (avoids disassembling 10k+ classes)
    // =========================================================================

    private static final Pattern SMALI_MEMBER_REF_PAT =
        Pattern.compile("(L[A-Za-z0-9_/$]+;)->([A-Za-z0-9_<>$]+)");
    private static final Pattern SMALI_STRING_LIT_PAT =
        Pattern.compile("\"([^\"\\\\\\n]{3,})\"");
    private static final Pattern SMALI_TYPE_REF_PAT =
        Pattern.compile("(L[A-Za-z0-9_/$]+;)");

    /**
     * Scans bytecode references in-memory to shortlist only classes that can possibly contain
     * the plain-text smali `findStr`. Returns null if no reliable token could be extracted
     * (caller then falls back to full scan).
     */
    private static List<String> prefilterSmaliCandidates(
            DexEditorSession session,
            List<String> targets,
            String findStr,
            String methodFilter) {
        // 1. Prefer exact class->member reference (e.g. Lcom/foo/Bar;->baz)
        Matcher mm = SMALI_MEMBER_REF_PAT.matcher(findStr);
        if (mm.find()) {
            String refClass = mm.group(1);
            String refMember = mm.group(2);
            List<String> out = new ArrayList<>();
            for (String desc : targets) {
                DexEditorSession.ClassSlot slot = session.findSlot(desc);
                if (slot == null) continue;
                if (!methodFilter.isEmpty() && !classHasMethodName(slot.classDef, methodFilter)) continue;
                if (classMatchesMemberRef(slot.classDef, refClass, refMember)) {
                    out.add(desc);
                }
            }
            return out;
        }

        // 2. Quoted string literal inside smali
        Matcher sm = SMALI_STRING_LIT_PAT.matcher(findStr);
        if (sm.find()) {
            String lit = sm.group(1);
            List<String> out = new ArrayList<>();
            for (String desc : targets) {
                DexEditorSession.ClassSlot slot = session.findSlot(desc);
                if (slot == null) continue;
                if (!methodFilter.isEmpty() && !classHasMethodName(slot.classDef, methodFilter)) continue;
                if (classContainsString(slot.classDef, lit)) {
                    out.add(desc);
                }
            }
            return out;
        }

        // 3. Specific non-trivial class descriptor (e.g. Lcom/example/Foo;)
        Matcher tm = SMALI_TYPE_REF_PAT.matcher(findStr);
        String bestType = null;
        while (tm.find()) {
            String cand = tm.group(1);
            if (!cand.equals("Ljava/lang/Object;") && !cand.equals("Ljava/lang/String;")
                    && !cand.equals("Landroid/content/Context;")) {
                bestType = cand;
                break;
            }
            if (bestType == null) bestType = cand;
        }
        if (bestType != null) {
            List<String> out = new ArrayList<>();
            for (String desc : targets) {
                DexEditorSession.ClassSlot slot = session.findSlot(desc);
                if (slot == null) continue;
                if (!methodFilter.isEmpty() && !classHasMethodName(slot.classDef, methodFilter)) continue;
                if (classReferencesType(slot.classDef, bestType)) {
                    out.add(desc);
                }
            }
            return out;
        }

        return null;
    }

    private static boolean classHasMethodName(ClassDef cd, String methodName) {
        if (methodName == null || methodName.isEmpty()) return true;
        int paren = methodName.indexOf('(');
        String bare = paren > 0 ? methodName.substring(0, paren) : methodName;
        for (Method m : cd.getMethods()) {
            if (m.getName().equals(bare)) return true;
        }
        return false;
    }

    private static boolean classMatchesMemberRef(ClassDef cd, String refClass, String refMember) {
        if (refClass.equals(cd.getType())) return true;
        for (Method m : cd.getMethods()) {
            MethodImplementation impl = m.getImplementation();
            if (impl == null) continue;
            for (Instruction insn : impl.getInstructions()) {
                if (insn instanceof ReferenceInstruction) {
                    Reference ref = ((ReferenceInstruction) insn).getReference();
                    if (ref instanceof MethodReference) {
                        MethodReference mr = (MethodReference) ref;
                        if (refClass.equals(mr.getDefiningClass()) && refMember.equals(mr.getName())) {
                            return true;
                        }
                    } else if (ref instanceof FieldReference) {
                        FieldReference fr = (FieldReference) ref;
                        if (refClass.equals(fr.getDefiningClass()) && refMember.equals(fr.getName())) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static boolean classContainsString(ClassDef cd, String needle) {
        for (Method m : cd.getMethods()) {
            MethodImplementation impl = m.getImplementation();
            if (impl == null) continue;
            for (Instruction insn : impl.getInstructions()) {
                if (insn instanceof ReferenceInstruction) {
                    Reference ref = ((ReferenceInstruction) insn).getReference();
                    if (ref instanceof StringReference) {
                        String s = ((StringReference) ref).getString();
                        if (s != null && s.contains(needle)) return true;
                    }
                }
            }
        }
        return false;
    }

    private static boolean classReferencesType(ClassDef cd, String typeDesc) {
        if (typeDesc.equals(cd.getType()) || typeDesc.equals(cd.getSuperclass())) return true;
        for (String iface : cd.getInterfaces()) {
            if (typeDesc.equals(iface)) return true;
        }
        for (Field f : cd.getFields()) {
            if (typeDesc.equals(f.getType())) return true;
        }
        for (Method m : cd.getMethods()) {
            if (typeDesc.equals(m.getReturnType())) return true;
            for (CharSequence pt : m.getParameterTypes()) {
                if (typeDesc.equals(pt.toString())) return true;
            }
            MethodImplementation impl = m.getImplementation();
            if (impl == null) continue;
            for (Instruction insn : impl.getInstructions()) {
                if (insn instanceof ReferenceInstruction) {
                    Reference ref = ((ReferenceInstruction) insn).getReference();
                    if (ref instanceof TypeReference && typeDesc.equals(((TypeReference) ref).getType())) {
                        return true;
                    } else if (ref instanceof MethodReference) {
                        MethodReference mr = (MethodReference) ref;
                        if (typeDesc.equals(mr.getDefiningClass()) || typeDesc.equals(mr.getReturnType())) return true;
                    } else if (ref instanceof FieldReference) {
                        FieldReference fr = (FieldReference) ref;
                        if (typeDesc.equals(fr.getDefiningClass()) || typeDesc.equals(fr.getType())) return true;
                    }
                }
            }
        }
        return false;
    }

    // =========================================================================
    // Target Resolution (Creative Selectors)
    // =========================================================================

    private static List<String> resolveTargets(
            DexEditorSession session,
            String targetExpr,
            String excludeExpr,
            String launcherClass,
            String appClass,
            List<String> allActivities,
            List<String> allServices,
            List<String> allReceivers,
            List<String> allProviders,
            Set<String> kitAddedDexSet) {
        if (targetExpr == null || targetExpr.trim().isEmpty()) {
            return launcherClass != null ? Collections.singletonList(launcherClass) : Collections.emptyList();
        }
        String t = targetExpr.trim();
        List<String> raw = new ArrayList<>();

        if ("*".equals(t) || "all".equalsIgnoreCase(t) || "all_classes".equalsIgnoreCase(t)) {
            for (String desc : session.listClassDescriptorsUnder("")) {
                DexEditorSession.ClassSlot s = session.findSlot(desc);
                if (s != null && !kitAddedDexSet.contains(s.dexName)) raw.add(desc);
            }
        } else if ("all_components".equalsIgnoreCase(t) || "components".equalsIgnoreCase(t)) {
            Set<String> uniq = new HashSet<>();
            for (String c : allActivities) if (uniq.add(c)) raw.add(c);
            for (String c : allServices) if (uniq.add(c)) raw.add(c);
            for (String c : allReceivers) if (uniq.add(c)) raw.add(c);
            for (String c : allProviders) if (uniq.add(c)) raw.add(c);
        } else if ("all_activities".equalsIgnoreCase(t) || "activities".equalsIgnoreCase(t)
                || "all_activity".equalsIgnoreCase(t)) {
            raw.addAll(allActivities);
        } else if ("all_services".equalsIgnoreCase(t) || "services".equalsIgnoreCase(t)) {
            raw.addAll(allServices);
        } else if ("all_receivers".equalsIgnoreCase(t) || "receivers".equalsIgnoreCase(t)) {
            raw.addAll(allReceivers);
        } else if ("all_providers".equalsIgnoreCase(t) || "providers".equalsIgnoreCase(t)) {
            raw.addAll(allProviders);
        } else if ("launcher_activity".equalsIgnoreCase(t) || "main_activity".equalsIgnoreCase(t) || "launcher".equalsIgnoreCase(t)) {
            if (launcherClass != null) raw.add(launcherClass);
        } else if ("application".equalsIgnoreCase(t) || "app".equalsIgnoreCase(t)) {
            String chosen = appClass != null ? appClass : launcherClass;
            if (chosen != null) raw.add(chosen);
        } else if (t.toLowerCase(Locale.US).startsWith("package:")) {
            String pkg = t.substring("package:".length()).trim().replace("*", "").replace('.', '/');
            if (!pkg.isEmpty() && !pkg.endsWith("/")) pkg += "/";
            for (String desc : session.listClassDescriptorsUnder(pkg)) {
                DexEditorSession.ClassSlot s = session.findSlot(desc);
                if (s != null && !kitAddedDexSet.contains(s.dexName)) raw.add(desc);
            }
        } else if (t.toLowerCase(Locale.US).startsWith("extends:")) {
            String sup = t.substring("extends:".length()).trim();
            String supDesc = sup.startsWith("L") ? sup : ("L" + sup.replace('.', '/') + ";");
            for (String desc : session.listClassDescriptorsUnder("")) {
                DexEditorSession.ClassSlot s = session.findSlot(desc);
                if (s == null || kitAddedDexSet.contains(s.dexName)) continue;
                if (supDesc.equals(s.classDef.getSuperclass())) raw.add(desc);
            }
        } else if (t.toLowerCase(Locale.US).startsWith("implements:")) {
            String iface = t.substring("implements:".length()).trim();
            String ifaceDesc = iface.startsWith("L") ? iface : ("L" + iface.replace('.', '/') + ";");
            for (String desc : session.listClassDescriptorsUnder("")) {
                DexEditorSession.ClassSlot s = session.findSlot(desc);
                if (s == null || kitAddedDexSet.contains(s.dexName)) continue;
                for (String implemented : s.classDef.getInterfaces()) {
                    if (ifaceDesc.equals(implemented)) {
                        raw.add(desc);
                        break;
                    }
                }
            }
        } else if (t.toLowerCase(Locale.US).startsWith("method_contains:")) {
            String kw = t.substring("method_contains:".length()).trim();
            for (DexEditorSession.SearchHit h : session.search(kw, "method", 500)) {
                if (!kitAddedDexSet.contains(h.dexName)) raw.add(h.descriptor);
            }
        } else if (t.toLowerCase(Locale.US).startsWith("contains:")) {
            String kw = t.substring("contains:".length()).trim();
            for (DexEditorSession.SearchHit h : session.search(kw, "class", 500)) {
                if (!kitAddedDexSet.contains(h.dexName)) raw.add(h.descriptor);
            }
        } else {
            for (String part : t.split(",")) {
                String p = part.trim();
                if (!p.isEmpty()) raw.add(p);
            }
        }

        if (excludeExpr == null || excludeExpr.trim().isEmpty()) return raw;
        String[] excludes = excludeExpr.split(",");
        List<String> filtered = new ArrayList<>(raw.size());
        for (String item : raw) {
            String norm = item.startsWith("L") && item.endsWith(";")
                ? item.substring(1, item.length() - 1).replace('/', '.')
                : item;
            boolean skip = false;
            for (String ex : excludes) {
                String e = ex.trim().replace("*", "");
                if (!e.isEmpty() && norm.startsWith(e)) { skip = true; break; }
            }
            if (!skip) filtered.add(item);
        }
        return filtered;
    }

    // =========================================================================
    // fortify.yml Strict Parser & Validator (with line-numbered KitSyntaxException)
    // =========================================================================

    private static final Set<String> VALID_TOP_KEYS = new HashSet<>(Arrays.asList(
        "name", "version", "author", "description",
        "inputs", "manifest", "hooks", "method_patches",
        "smali_patches", "string_patches", "arsc_patches", "files"
    ));

    private static final Set<String> VALID_HOOK_POSITIONS = new HashSet<>(Arrays.asList(
        "entry", "exit", "before_call", "after_call", "replace_body"
    ));

    private static final Set<String> VALID_FILE_ACTIONS = new HashSet<>(Arrays.asList(
        "delete", "template", "replace", "regex_replace", "create", "copy", "rename"
    ));

    private enum BlockTarget {
        NONE, HOOK_SMALI, METHOD_PATCH_SMALI, SMALI_FIND, SMALI_REPLACE, FILE_CONTENT, FILE_FIND, FILE_REPLACE
    }

    public static KitScript parseFortifyYaml(String yaml) throws KitSyntaxException {
        KitScript script = new KitScript();
        if (yaml == null || yaml.trim().isEmpty()) {
            throw new KitSyntaxException(Collections.singletonList("Line 1: Script file is empty"));
        }

        // Strip UTF-8 BOM if present
        if (yaml.startsWith("\uFEFF")) {
            yaml = yaml.substring(1);
        }

        List<String> errors = new ArrayList<>();
        String[] lines = yaml.replace("\r\n", "\n").replace("\r", "\n").split("\n", -1);

        String topSection = "";
        String manifestSub = "";
        HookSpec curHook = null;
        MethodPatchSpec curMethodPatch = null;
        InputSpec curInput = null;
        SmaliPatchSpec curSmaliPatch = null;
        StringPatchSpec curStringPatch = null;
        ArscPatchSpec curArscPatch = null;
        FileOpSpec curFileOp = null;
        ManifestComponentSpec curComp = null;
        ManifestXmlReplaceSpec curXmlRep = null;

        // Multi-line block scalar tracking (`|`, `|-`, `>`, `>-`)
        BlockTarget blockTarget = BlockTarget.NONE;
        int blockBaseIndent = 0;
        int blockContentIndent = -1;
        StringBuilder blockBuf = null;

        for (int idx = 0; idx < lines.length; idx++) {
            int lineNum = idx + 1;
            String rawLine = lines[idx];

            if (blockTarget != BlockTarget.NONE) {
                int ind = countLeadingSpaces(rawLine);
                if (rawLine.trim().isEmpty()) {
                    blockBuf.append("\n");
                    continue;
                }
                if (ind > blockBaseIndent) {
                    if (blockContentIndent < 0) blockContentIndent = ind;
                    int strip = Math.min(rawLine.length(), blockContentIndent);
                    blockBuf.append(rawLine.substring(strip)).append("\n");
                    continue;
                } else {
                    flushBlockScalar(blockTarget, blockBuf, curHook, curMethodPatch, curSmaliPatch, curFileOp);
                    blockTarget = BlockTarget.NONE;
                    blockContentIndent = -1;
                    blockBuf = null;
                    // fall through to parse current line normally
                }
            }

            String strippedComment = stripYamlComment(rawLine);
            if (strippedComment.trim().isEmpty()) continue;

            int indent = countLeadingSpaces(strippedComment);
            String trimmed = strippedComment.trim();

            if (hasUnclosedQuote(trimmed)) {
                errors.add("Line " + lineNum + ": Unclosed quote in \"" + truncate(trimmed, 50) + "\"");
                continue;
            }

            if (indent == 0) {
                curHook = null; curMethodPatch = null; curInput = null; curSmaliPatch = null;
                curStringPatch = null; curArscPatch = null; curFileOp = null;
                curComp = null; curXmlRep = null; manifestSub = "";

                int colon = trimmed.indexOf(':');
                if (colon <= 0) {
                    errors.add("Line " + lineNum + ": Expected 'key: value' at top level, got \"" + truncate(trimmed, 40) + "\"");
                    continue;
                }
                String k = trimmed.substring(0, colon).trim().toLowerCase(Locale.US);
                String rawVal = trimmed.substring(colon + 1).trim();
                String v = unquote(rawVal);

                if (!VALID_TOP_KEYS.contains(k)) {
                    errors.add("Line " + lineNum + ": Unknown top-level key '" + k + "'. Valid keys: name, version, author, description, inputs, manifest, hooks, method_patches, smali_patches, string_patches, arsc_patches, files");
                    topSection = "";
                    continue;
                }

                if (k.equals("manifest") || k.equals("hooks") || k.equals("method_patches")
                        || k.equals("inputs") || k.equals("smali_patches")
                        || k.equals("string_patches") || k.equals("arsc_patches") || k.equals("files")) {
                    topSection = k;
                } else {
                    topSection = "";
                    if ("name".equals(k)) script.name = v;
                    else if ("version".equals(k)) script.version = v;
                    else if ("author".equals(k)) script.author = v;
                    else if ("description".equals(k)) script.description = v;
                }
                continue;
            }

            if (topSection.isEmpty()) {
                errors.add("Line " + lineNum + ": Unexpected indented line outside any section: \"" + truncate(trimmed, 40) + "\"");
                continue;
            }

            if ("inputs".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    curInput = new InputSpec();
                    curInput.line = lineNum;
                    script.inputs.add(curInput);
                    String rest = trimmed.substring(1).trim();
                    if (!rest.isEmpty()) applyInputKv(curInput, rest, lineNum, errors);
                } else if (curInput != null) {
                    applyInputKv(curInput, trimmed, lineNum, errors);
                } else {
                    errors.add("Line " + lineNum + ": Items under 'inputs:' must start with '-'");
                }
            } else if ("hooks".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    curHook = new HookSpec();
                    curHook.line = lineNum;
                    script.hooks.add(curHook);
                    String rest = trimmed.substring(1).trim();
                    if (!rest.isEmpty()) {
                        if (isBlockScalarKey(rest, "smali")) {
                            blockTarget = BlockTarget.HOOK_SMALI;
                            blockBaseIndent = indent;
                            blockContentIndent = -1;
                            blockBuf = new StringBuilder();
                        } else {
                            applyHookKv(curHook, rest, lineNum, errors);
                        }
                    }
                } else if (curHook != null) {
                    if (isBlockScalarKey(trimmed, "smali")) {
                        blockTarget = BlockTarget.HOOK_SMALI;
                        blockBaseIndent = indent;
                        blockContentIndent = -1;
                        blockBuf = new StringBuilder();
                    } else {
                        applyHookKv(curHook, trimmed, lineNum, errors);
                    }
                } else {
                    errors.add("Line " + lineNum + ": Items under 'hooks:' must start with '-'");
                }
            } else if ("method_patches".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    curMethodPatch = new MethodPatchSpec();
                    curMethodPatch.line = lineNum;
                    script.methodPatches.add(curMethodPatch);
                    String rest = trimmed.substring(1).trim();
                    if (!rest.isEmpty()) {
                        if (isBlockScalarKey(rest, "smali")) {
                            blockTarget = BlockTarget.METHOD_PATCH_SMALI;
                            blockBaseIndent = indent;
                            blockContentIndent = -1;
                            blockBuf = new StringBuilder();
                        } else {
                            applyMethodPatchKv(curMethodPatch, rest, lineNum, errors);
                        }
                    }
                } else if (curMethodPatch != null) {
                    if (isBlockScalarKey(trimmed, "smali")) {
                        blockTarget = BlockTarget.METHOD_PATCH_SMALI;
                        blockBaseIndent = indent;
                        blockContentIndent = -1;
                        blockBuf = new StringBuilder();
                    } else {
                        applyMethodPatchKv(curMethodPatch, trimmed, lineNum, errors);
                    }
                } else {
                    errors.add("Line " + lineNum + ": Items under 'method_patches:' must start with '-'");
                }
            } else if ("smali_patches".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    curSmaliPatch = new SmaliPatchSpec();
                    curSmaliPatch.line = lineNum;
                    script.smaliPatches.add(curSmaliPatch);
                    String rest = trimmed.substring(1).trim();
                    if (!rest.isEmpty()) {
                        if (isBlockScalarKey(rest, "find")) {
                            blockTarget = BlockTarget.SMALI_FIND;
                            blockBaseIndent = indent;
                            blockContentIndent = -1;
                            blockBuf = new StringBuilder();
                        } else if (isBlockScalarKey(rest, "replace")) {
                            blockTarget = BlockTarget.SMALI_REPLACE;
                            blockBaseIndent = indent;
                            blockContentIndent = -1;
                            blockBuf = new StringBuilder();
                        } else {
                            applySmaliPatchKv(curSmaliPatch, rest, lineNum, errors);
                        }
                    }
                } else if (curSmaliPatch != null) {
                    if (isBlockScalarKey(trimmed, "find")) {
                        blockTarget = BlockTarget.SMALI_FIND;
                        blockBaseIndent = indent;
                        blockContentIndent = -1;
                        blockBuf = new StringBuilder();
                    } else if (isBlockScalarKey(trimmed, "replace")) {
                        blockTarget = BlockTarget.SMALI_REPLACE;
                        blockBaseIndent = indent;
                        blockContentIndent = -1;
                        blockBuf = new StringBuilder();
                    } else {
                        applySmaliPatchKv(curSmaliPatch, trimmed, lineNum, errors);
                    }
                } else {
                    errors.add("Line " + lineNum + ": Items under 'smali_patches:' must start with '-'");
                }
            } else if ("string_patches".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    curStringPatch = new StringPatchSpec();
                    curStringPatch.line = lineNum;
                    script.stringPatches.add(curStringPatch);
                    String rest = trimmed.substring(1).trim();
                    if (!rest.isEmpty()) applyStringPatchKv(curStringPatch, rest, lineNum, errors);
                } else if (curStringPatch != null) {
                    applyStringPatchKv(curStringPatch, trimmed, lineNum, errors);
                } else {
                    errors.add("Line " + lineNum + ": Items under 'string_patches:' must start with '-'");
                }
            } else if ("arsc_patches".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    curArscPatch = new ArscPatchSpec();
                    curArscPatch.line = lineNum;
                    script.arscPatches.add(curArscPatch);
                    String rest = trimmed.substring(1).trim();
                    if (!rest.isEmpty()) applyArscPatchKv(curArscPatch, rest, lineNum, errors);
                } else if (curArscPatch != null) {
                    applyArscPatchKv(curArscPatch, trimmed, lineNum, errors);
                } else {
                    errors.add("Line " + lineNum + ": Items under 'arsc_patches:' must start with '-'");
                }
            } else if ("files".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    curFileOp = new FileOpSpec();
                    curFileOp.line = lineNum;
                    script.fileOps.add(curFileOp);
                    String rest = trimmed.substring(1).trim();
                    if (!rest.isEmpty()) {
                        if (isBlockScalarKey(rest, "content")) {
                            blockTarget = BlockTarget.FILE_CONTENT;
                            blockBaseIndent = indent;
                            blockContentIndent = -1;
                            blockBuf = new StringBuilder();
                        } else if (isBlockScalarKey(rest, "find")) {
                            blockTarget = BlockTarget.FILE_FIND;
                            blockBaseIndent = indent;
                            blockContentIndent = -1;
                            blockBuf = new StringBuilder();
                        } else if (isBlockScalarKey(rest, "replace")) {
                            blockTarget = BlockTarget.FILE_REPLACE;
                            blockBaseIndent = indent;
                            blockContentIndent = -1;
                            blockBuf = new StringBuilder();
                        } else {
                            applyFileOpKv(curFileOp, rest, lineNum, errors);
                        }
                    }
                } else if (curFileOp != null) {
                    if (isBlockScalarKey(trimmed, "content")) {
                        blockTarget = BlockTarget.FILE_CONTENT;
                        blockBaseIndent = indent;
                        blockContentIndent = -1;
                        blockBuf = new StringBuilder();
                    } else if (isBlockScalarKey(trimmed, "find")) {
                        blockTarget = BlockTarget.FILE_FIND;
                        blockBaseIndent = indent;
                        blockContentIndent = -1;
                        blockBuf = new StringBuilder();
                    } else if (isBlockScalarKey(trimmed, "replace")) {
                        blockTarget = BlockTarget.FILE_REPLACE;
                        blockBaseIndent = indent;
                        blockContentIndent = -1;
                        blockBuf = new StringBuilder();
                    } else {
                        applyFileOpKv(curFileOp, trimmed, lineNum, errors);
                    }
                } else {
                    errors.add("Line " + lineNum + ": Items under 'files:' must start with '-'");
                }
            } else if ("manifest".equals(topSection)) {
                if (trimmed.startsWith("-")) {
                    String rest = trimmed.substring(1).trim();
                    if ("permissions".equals(manifestSub)) {
                        String perm = unquote(rest);
                        if (!perm.isEmpty()) script.permissions.add(perm);
                    } else if ("remove_permissions".equals(manifestSub)) {
                        String perm = unquote(rest);
                        if (!perm.isEmpty()) script.removePermissions.add(perm);
                    } else if ("remove_components".equals(manifestSub)) {
                        String comp = unquote(rest);
                        if (!comp.isEmpty()) script.removeComponents.add(comp);
                    } else if ("xml_replace".equals(manifestSub)) {
                        curXmlRep = new ManifestXmlReplaceSpec();
                        curXmlRep.line = lineNum;
                        script.manifestXmlReplaces.add(curXmlRep);
                        if (!rest.isEmpty()) applyManifestXmlReplaceKv(curXmlRep, rest, lineNum, errors);
                    } else if (!manifestSub.isEmpty()) {
                        curComp = new ManifestComponentSpec();
                        curComp.tag = manifestSubToTag(manifestSub);
                        curComp.line = lineNum;
                        script.components.add(curComp);
                        if (!rest.isEmpty()) applyCompKv(curComp, rest, lineNum, errors);
                    } else {
                        errors.add("Line " + lineNum + ": List item under 'manifest:' needs a subsection (e.g. permissions, remove_permissions, activities, remove_components, xml_replace)");
                    }
                } else {
                    int colon = trimmed.indexOf(':');
                    if (colon <= 0) {
                        errors.add("Line " + lineNum + ": Expected 'key: value' inside 'manifest:'");
                        continue;
                    }
                    String rawK = trimmed.substring(0, colon).trim();
                    String k = rawK.toLowerCase(Locale.US);
                    String v = trimmed.substring(colon + 1).trim();
                    if (v.isEmpty() && isManifestSubKey(k)) {
                        manifestSub = k;
                        curComp = null;
                        curXmlRep = null;
                    } else if ("application_attrs".equals(manifestSub)) {
                        script.applicationAttrs.put(rawK, unquote(v));
                    } else if ("manifest_attrs".equals(manifestSub)) {
                        script.manifestAttrs.put(rawK, unquote(v));
                    } else if ("xml_replace".equals(manifestSub) && curXmlRep != null) {
                        applyManifestXmlReplaceKv(curXmlRep, trimmed, lineNum, errors);
                    } else if (curComp != null) {
                        applyCompKv(curComp, trimmed, lineNum, errors);
                    } else {
                        errors.add("Line " + lineNum + ": Unknown key '" + rawK + "' inside 'manifest:'");
                    }
                }
            }
        }

        if (blockTarget != BlockTarget.NONE) {
            flushBlockScalar(blockTarget, blockBuf, curHook, curMethodPatch, curSmaliPatch, curFileOp);
        }

        // Semantic & Regex Validation Pass
        validateScript(script, errors);

        if (!errors.isEmpty()) {
            throw new KitSyntaxException(errors);
        }
        return script;
    }

    private static void flushBlockScalar(
            BlockTarget target,
            StringBuilder buf,
            HookSpec hook,
            MethodPatchSpec mp,
            SmaliPatchSpec sp,
            FileOpSpec op) {
        if (buf == null) return;
        String text = buf.toString();
        // Strip single trailing newline from block scalar
        if (text.endsWith("\n")) text = text.substring(0, text.length() - 1);
        switch (target) {
            case HOOK_SMALI:
                if (hook != null) hook.smali = text.trim();
                break;
            case METHOD_PATCH_SMALI:
                if (mp != null) mp.smali = text.trim();
                break;
            case SMALI_FIND:
                if (sp != null) sp.find = text;
                break;
            case SMALI_REPLACE:
                if (sp != null) sp.replace = text;
                break;
            case FILE_CONTENT:
                if (op != null) op.content = text;
                break;
            case FILE_FIND:
                if (op != null) op.find = text;
                break;
            case FILE_REPLACE:
                if (op != null) op.replace = text;
                break;
            default:
                break;
        }
    }

    private static void validateScript(KitScript script, List<String> errors) {
        for (InputSpec inp : script.inputs) {
            if (inp.key.isEmpty()) {
                errors.add("Line " + inp.line + ": input item is missing required 'key'");
            }
        }
        for (HookSpec h : script.hooks) {
            if (h.call.isEmpty() && h.smali.isEmpty()) {
                errors.add("Line " + h.line + ": hook is missing required 'call' or 'smali'");
            }
            if (!VALID_HOOK_POSITIONS.contains(h.position)) {
                errors.add("Line " + h.line + ": invalid hook position '" + h.position + "' (use: entry, exit, before_call, after_call, replace_body)");
            }
            if (("before_call".equals(h.position) || "after_call".equals(h.position)) && h.anchor.isEmpty()) {
                errors.add("Line " + h.line + ": hook position '" + h.position + "' requires 'anchor'");
            }
        }
        for (MethodPatchSpec mp : script.methodPatches) {
            if (mp.method.isEmpty()) {
                errors.add("Line " + mp.line + ": method_patch is missing required 'method'");
            }
            if (mp.returnValue == null && mp.smali.isEmpty()) {
                errors.add("Line " + mp.line + ": method_patch requires 'return_value' or 'smali'");
            }
        }
        for (SmaliPatchSpec sp : script.smaliPatches) {
            if (sp.find.isEmpty()) {
                errors.add("Line " + sp.line + ": smali_patch is missing required 'find'");
            } else if (sp.regex && !sp.find.contains("${{")) {
                try {
                    Pattern.compile(sp.find, Pattern.DOTALL);
                } catch (PatternSyntaxException pse) {
                    errors.add("Line " + sp.line + ": invalid regex in smali_patch 'find': " + pse.getDescription());
                }
            }
        }
        for (StringPatchSpec stp : script.stringPatches) {
            if (stp.find.isEmpty()) {
                errors.add("Line " + stp.line + ": string_patch is missing required 'find'");
            }
        }
        for (ArscPatchSpec ap : script.arscPatches) {
            if (ap.find.isEmpty()) {
                errors.add("Line " + ap.line + ": arsc_patch is missing required 'find'");
            } else if (ap.regex && !ap.find.contains("${{")) {
                try {
                    Pattern.compile(ap.find, Pattern.DOTALL);
                } catch (PatternSyntaxException pse) {
                    errors.add("Line " + ap.line + ": invalid regex in arsc_patch 'find': " + pse.getDescription());
                }
            }
        }
        for (ManifestXmlReplaceSpec xr : script.manifestXmlReplaces) {
            if (xr.find.isEmpty()) {
                errors.add("Line " + xr.line + ": manifest.xml_replace is missing required 'find'");
            } else if (xr.regex && !xr.find.contains("${{")) {
                try {
                    Pattern.compile(xr.find, Pattern.DOTALL);
                } catch (PatternSyntaxException pse) {
                    errors.add("Line " + xr.line + ": invalid regex in manifest.xml_replace: " + pse.getDescription());
                }
            }
        }
        for (FileOpSpec op : script.fileOps) {
            if (op.action.isEmpty()) {
                errors.add("Line " + op.line + ": file op is missing required 'action'");
            } else if (!VALID_FILE_ACTIONS.contains(op.action.toLowerCase(Locale.US))) {
                errors.add("Line " + op.line + ": invalid file action '" + op.action + "' (use: delete, template, replace, regex_replace, create, copy, rename)");
            }
            if (op.path.isEmpty()) {
                errors.add("Line " + op.line + ": file op is missing required 'path'");
            }
            String act = op.action.toLowerCase(Locale.US);
            if (("copy".equals(act) || "rename".equals(act)) && op.to.isEmpty()) {
                errors.add("Line " + op.line + ": file action '" + act + "' requires 'to'");
            }
            if ("regex_replace".equals(act) && !op.find.isEmpty() && !op.find.contains("${{")) {
                try {
                    Pattern.compile(op.find, Pattern.DOTALL);
                } catch (PatternSyntaxException pse) {
                    errors.add("Line " + op.line + ": invalid regex in file op 'find': " + pse.getDescription());
                }
            }
        }
    }

    private static boolean isBlockScalarKey(String kv, String expectedKey) {
        int colon = kv.indexOf(':');
        if (colon <= 0) return false;
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = kv.substring(colon + 1).trim();
        return expectedKey.equals(k) && (v.equals("|") || v.equals("|-") || v.equals(">") || v.equals(">-"));
    }

    private static boolean isManifestSubKey(String k) {
        return "permissions".equals(k) || "remove_permissions".equals(k)
            || "manifest_attrs".equals(k) || "application_attrs".equals(k)
            || "activities".equals(k) || "services".equals(k)
            || "receivers".equals(k) || "providers".equals(k)
            || "meta_data".equals(k) || "meta-data".equals(k)
            || "remove_components".equals(k) || "xml_replace".equals(k);
    }

    private static String manifestSubToTag(String sub) {
        if ("activities".equals(sub)) return "activity";
        if ("services".equals(sub)) return "service";
        if ("receivers".equals(sub)) return "receiver";
        if ("providers".equals(sub)) return "provider";
        if ("meta_data".equals(sub) || "meta-data".equals(sub)) return "meta-data";
        return "activity";
    }

    private static boolean parseBoolStrict(String v, int line, String key, List<String> errors) {
        if ("true".equalsIgnoreCase(v) || "1".equals(v) || "yes".equalsIgnoreCase(v)) return true;
        if ("false".equalsIgnoreCase(v) || "0".equals(v) || "no".equalsIgnoreCase(v)) return false;
        errors.add("Line " + line + ": '" + key + "' must be true or false, got '" + v + "'");
        return false;
    }

    private static void applyInputKv(InputSpec inp, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in inputs"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = unquote(kv.substring(colon + 1).trim());
        if ("key".equals(k) || "id".equals(k)) inp.key = v;
        else if ("label".equals(k) || "title".equals(k)) inp.label = v;
        else if ("default".equals(k) || "value".equals(k)) inp.defaultValue = v;
        else errors.add("Line " + line + ": Unknown key '" + k + "' in inputs (valid: key, label, default)");
    }

    private static void applyHookKv(HookSpec hook, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in hooks"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = unquote(kv.substring(colon + 1).trim());
        if ("target".equals(k) || "class".equals(k)) hook.target = v;
        else if ("exclude".equals(k)) hook.exclude = v;
        else if ("method".equals(k)) hook.method = v;
        else if ("position".equals(k) || "at".equals(k)) hook.position = v.toLowerCase(Locale.US);
        else if ("anchor".equals(k) || "match".equals(k)) hook.anchor = v;
        else if ("call".equals(k) || "invoke".equals(k)) hook.call = v;
        else if ("smali".equals(k)) hook.smali = v;
        else if ("pass_this".equals(k) || "pass_context".equals(k)) {
            hook.passThis = parseBoolStrict(v, line, k, errors);
        } else if ("min_locals".equals(k)) {
            try { hook.minLocals = Integer.parseInt(v); }
            catch (Exception e) { errors.add("Line " + line + ": 'min_locals' must be an integer, got '" + v + "'"); }
        } else {
            errors.add("Line " + line + ": Unknown key '" + k + "' in hooks");
        }
    }

    private static void applyMethodPatchKv(MethodPatchSpec mp, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in method_patches"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String rawV = kv.substring(colon + 1).trim();
        String v = unquote(rawV);
        if ("target".equals(k) || "class".equals(k)) mp.target = v;
        else if ("exclude".equals(k)) mp.exclude = v;
        else if ("method".equals(k)) mp.method = v;
        else if ("return_value".equals(k) || "return".equals(k)) mp.returnValue = rawV;
        else if ("smali".equals(k)) mp.smali = v;
        else if ("min_locals".equals(k)) {
            try { mp.minLocals = Integer.parseInt(v); }
            catch (Exception e) { errors.add("Line " + line + ": 'min_locals' must be an integer, got '" + v + "'"); }
        } else {
            errors.add("Line " + line + ": Unknown key '" + k + "' in method_patches (valid: target, exclude, method, return_value, smali, min_locals)");
        }
    }

    private static void applySmaliPatchKv(SmaliPatchSpec sp, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in smali_patches"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = unquote(kv.substring(colon + 1).trim());
        if ("target".equals(k) || "class".equals(k)) sp.target = v;
        else if ("exclude".equals(k)) sp.exclude = v;
        else if ("method".equals(k)) sp.method = v;
        else if ("find".equals(k)) sp.find = v;
        else if ("replace".equals(k)) sp.replace = v;
        else if ("regex".equals(k)) sp.regex = parseBoolStrict(v, line, k, errors);
        else errors.add("Line " + line + ": Unknown key '" + k + "' in smali_patches (valid: target, exclude, method, find, replace, regex)");
    }

    private static void applyStringPatchKv(StringPatchSpec sp, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in string_patches"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = unquote(kv.substring(colon + 1).trim());
        if ("target".equals(k) || "class".equals(k)) sp.target = v;
        else if ("exclude".equals(k)) sp.exclude = v;
        else if ("find".equals(k)) sp.find = v;
        else if ("replace".equals(k)) sp.replace = v;
        else if ("exact".equals(k)) sp.exact = parseBoolStrict(v, line, k, errors);
        else errors.add("Line " + line + ": Unknown key '" + k + "' in string_patches (valid: target, exclude, find, replace, exact)");
    }

    private static void applyArscPatchKv(ArscPatchSpec ap, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in arsc_patches"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = unquote(kv.substring(colon + 1).trim());
        if ("find".equals(k)) ap.find = v;
        else if ("replace".equals(k)) ap.replace = v;
        else if ("exact".equals(k)) ap.exact = parseBoolStrict(v, line, k, errors);
        else if ("regex".equals(k)) ap.regex = parseBoolStrict(v, line, k, errors);
        else errors.add("Line " + line + ": Unknown key '" + k + "' in arsc_patches (valid: find, replace, exact, regex)");
    }

    private static void applyFileOpKv(FileOpSpec op, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in files"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = unquote(kv.substring(colon + 1).trim());
        if ("action".equals(k)) op.action = v;
        else if ("path".equals(k) || "from".equals(k)) op.path = v;
        else if ("to".equals(k) || "dest".equals(k)) op.to = v;
        else if ("content".equals(k)) op.content = v;
        else if ("find".equals(k)) op.find = v;
        else if ("replace".equals(k)) op.replace = v;
        else errors.add("Line " + line + ": Unknown key '" + k + "' in files (valid: action, path, to, content, find, replace)");
    }

    private static void applyManifestXmlReplaceKv(ManifestXmlReplaceSpec xr, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'key: value' in manifest.xml_replace"); return; }
        String k = kv.substring(0, colon).trim().toLowerCase(Locale.US);
        String v = unquote(kv.substring(colon + 1).trim());
        if ("find".equals(k)) xr.find = v;
        else if ("replace".equals(k)) xr.replace = v;
        else if ("regex".equals(k)) xr.regex = parseBoolStrict(v, line, k, errors);
        else errors.add("Line " + line + ": Unknown key '" + k + "' in manifest.xml_replace (valid: find, replace, regex)");
    }

    private static void applyCompKv(ManifestComponentSpec comp, String kv, int line, List<String> errors) {
        int colon = kv.indexOf(':');
        if (colon <= 0) { errors.add("Line " + line + ": Expected 'attr: value' in manifest component"); return; }
        String k = kv.substring(0, colon).trim();
        String v = unquote(kv.substring(colon + 1).trim());
        if (!k.isEmpty()) comp.attrs.put(k, v);
    }

    private static String applyVars(String s, Map<String, String> vars) {
        if (s == null || s.isEmpty() || vars == null || vars.isEmpty()) return s == null ? "" : s;
        String out = s;
        for (Map.Entry<String, String> e : vars.entrySet()) {
            out = out.replace("${{" + e.getKey() + "}}", e.getValue());
        }
        return out;
    }

    private static HookSpec resolveHookVars(HookSpec src, Map<String, String> vars) {
        HookSpec h = new HookSpec();
        h.target = applyVars(src.target, vars);
        h.exclude = applyVars(src.exclude, vars);
        h.method = applyVars(src.method, vars);
        h.position = applyVars(src.position, vars);
        h.anchor = applyVars(src.anchor, vars);
        h.call = applyVars(src.call, vars);
        h.smali = applyVars(src.smali, vars);
        h.passThis = src.passThis;
        h.minLocals = src.minLocals;
        return h;
    }

    // =========================================================================
    // ZIP & Text Helpers
    // =========================================================================

    private static ZipFile openZip(File file, char[] password) throws IOException {
        ZipFile zf = (password != null && password.length > 0)
            ? new ZipFile(file, password)
            : new ZipFile(file);
        if (!zf.isValidZipFile()) {
            zf.close();
            throw new IOException("Not a valid ZIP archive");
        }
        return zf;
    }

    private static byte[] readHeaderBytes(ZipFile zf, FileHeader fh) throws IOException {
        try (InputStream is = zf.getInputStream(fh);
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) > 0) baos.write(buf, 0, n);
            return baos.toByteArray();
        } catch (ZipException ze) {
            if (ze.getType() == ZipException.Type.WRONG_PASSWORD) {
                throw new WrongPasswordException("Wrong kit password", ze);
            }
            String m = ze.getMessage() != null ? ze.getMessage().toLowerCase(Locale.US) : "";
            if (m.contains("password") || m.contains("wrong") || m.contains("mac")) {
                throw new WrongPasswordException("Wrong kit password", ze);
            }
            throw ze;
        }
    }

    private static String normalizeEntryPath(String raw) {
        if (raw == null) return "";
        String p = raw.replace('\\', '/');
        while (p.startsWith("/")) p = p.substring(1);
        if (p.contains("..")) return "";
        return p;
    }

    private static boolean isRootDex(String path) {
        if (path.contains("/")) return false;
        String lower = path.toLowerCase(Locale.US);
        return lower.startsWith("classes") && lower.endsWith(".dex");
    }

    private static boolean isBinaryAxmlBytes(byte[] data) {
        return data != null && data.length >= 8
            && data[0] == 0x03 && data[1] == 0x00 && data[2] == 0x08 && data[3] == 0x00;
    }

    private static void report(ProgressCallback cb, int step, int total, String msg) {
        if (cb != null) cb.onProgress(step, total, msg);
    }

    private static String stripYamlComment(String line) {
        boolean inSingle = false, inDouble = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '\\' && inDouble && i + 1 < line.length()) {
                i++;
                continue;
            }
            if (c == '\'' && !inDouble) inSingle = !inSingle;
            else if (c == '"' && !inSingle) inDouble = !inDouble;
            else if (c == '#' && !inSingle && !inDouble) {
                // Only treat '#' as a comment at start of line or preceded by whitespace
                if (i == 0 || Character.isWhitespace(line.charAt(i - 1))) {
                    return line.substring(0, i);
                }
            }
        }
        return line;
    }

    private static boolean hasUnclosedQuote(String trimmed) {
        int colon = trimmed.indexOf(':');
        String val = colon > 0 ? trimmed.substring(colon + 1).trim() : trimmed;
        if (val.startsWith("-")) val = val.substring(1).trim();
        if (val.isEmpty()) return false;
        char first = val.charAt(0);
        if (first != '"' && first != '\'') return false;
        boolean escaped = false;
        for (int i = 1; i < val.length(); i++) {
            char c = val.charAt(i);
            if (first == '"' && c == '\\' && !escaped) {
                escaped = true;
                continue;
            }
            if (c == first && !escaped) {
                return false; // closed cleanly
            }
            escaped = false;
        }
        return true;
    }

    private static int countLeadingSpaces(String s) {
        int c = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == ' ') c++;
            else if (s.charAt(i) == '\t') c += 2;
            else break;
        }
        return c;
    }

    private static String unquote(String s) {
        if (s == null) return "";
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            String inner = s.substring(1, s.length() - 1);
            StringBuilder sb = new StringBuilder(inner.length());
            for (int i = 0; i < inner.length(); i++) {
                char c = inner.charAt(i);
                if (c == '\\' && i + 1 < inner.length()) {
                    char nxt = inner.charAt(++i);
                    if (nxt == 'n') sb.append('\n');
                    else if (nxt == 'r') sb.append('\r');
                    else if (nxt == 't') sb.append('\t');
                    else if (nxt == '"') sb.append('"');
                    else if (nxt == '\\') sb.append('\\');
                    else { sb.append('\\').append(nxt); }
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }
        if (s.length() >= 2 && s.startsWith("'") && s.endsWith("'")) {
            return s.substring(1, s.length() - 1).replace("''", "'");
        }
        return s;
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        String clean = s.replace("\n", "\\n");
        return clean.length() <= max ? clean : (clean.substring(0, max) + "…");
    }

    // =========================================================================
    // AndroidManifest.xml Merging & Component Discovery
    // =========================================================================

    private static final class MergeXmlOutcome {
        final String xml;
        final int addedCount;
        MergeXmlOutcome(String xml, int addedCount) {
            this.xml = xml;
            this.addedCount = addedCount;
        }
    }

    private static MergeXmlOutcome mergeManifestXml(String targetXml, String kitXml) {
        int added = 0;
        StringBuilder permInsert = new StringBuilder();
        StringBuilder appInsert = new StringBuilder();

        Pattern permPat = Pattern.compile("<uses-permission(?:-sdk-23)?\\b(?:[^>]*?/>|[^>]*?>\\s*</uses-permission(?:-sdk-23)?>)", Pattern.DOTALL);
        Matcher pm = permPat.matcher(kitXml);
        while (pm.find()) {
            String tag = pm.group();
            String permName = extractAttr(tag, "name");
            if (permName != null && !targetXml.contains("\"" + permName + "\"")) {
                permInsert.append("    ").append(tag.trim()).append("\n");
                added++;
            }
        }

        String appBody = extractTagBody(kitXml, "application");
        if (appBody != null) {
            String[] compTags = {"activity", "service", "receiver", "provider", "meta-data"};
            for (String ct : compTags) {
                Pattern cp = Pattern.compile("<" + ct + "\\b(?:[^>]*?/>|[^>]*?>.*?</" + ct + ">)", Pattern.DOTALL);
                Matcher cm = cp.matcher(appBody);
                while (cm.find()) {
                    String block = cm.group();
                    String compName = extractAttr(block, "name");
                    if (compName != null && !targetXml.contains("\"" + compName + "\"")) {
                        appInsert.append("        ").append(block.trim()).append("\n");
                        added++;
                    }
                }
            }
        }

        String out = targetXml;
        if (permInsert.length() > 0) {
            int appIdx = out.indexOf("<application");
            if (appIdx > 0) out = out.substring(0, appIdx) + permInsert + out.substring(appIdx);
        }
        if (appInsert.length() > 0) {
            int endApp = out.lastIndexOf("</application>");
            if (endApp > 0) out = out.substring(0, endApp) + appInsert + out.substring(endApp);
        }
        return new MergeXmlOutcome(out, added);
    }

    private static MergeXmlOutcome mergeScriptManifest(
            String targetXml,
            KitScript script,
            Map<String, String> vars,
            List<String> warnings) {
        int changes = 0;
        String out = targetXml;
        String pkg = findManifestPackage(out);

        // 1. Remove unwanted permissions (both <uses-permission> and <uses-permission-sdk-23>)
        for (String rawPerm : script.removePermissions) {
            String perm = applyVars(rawPerm, vars);
            Pattern rp = Pattern.compile(
                "[ \\t]*<uses-permission(?:-sdk-23)?\\b[^>]*?[\"']" + Pattern.quote(perm) + "[\"'](?:[^>]*?/>|[^>]*?>\\s*</uses-permission(?:-sdk-23)?>)[ \\t]*\\r?\\n?",
                Pattern.DOTALL
            );
            Matcher rm = rp.matcher(out);
            if (rm.find()) {
                out = rm.replaceAll("");
                changes++;
            } else {
                warnings.add("Manifest permission not found to remove: " + perm);
            }
        }

        // 2. Remove unwanted components (activity / service / receiver / provider / meta-data)
        String[] compTags = {"activity", "service", "receiver", "provider", "meta-data"};
        for (String rawComp : script.removeComponents) {
            String comp = applyVars(rawComp, vars).trim();
            if (comp.isEmpty()) continue;
            String shortName = (!pkg.isEmpty() && comp.startsWith(pkg + ".")) ? comp.substring(pkg.length()) : null;
            boolean removed = false;
            for (String ct : compTags) {
                String nameAlternation = shortName != null
                    ? "(?:" + Pattern.quote(comp) + "|" + Pattern.quote(shortName) + ")"
                    : Pattern.quote(comp);
                Pattern cp = Pattern.compile(
                    "[ \\t]*<" + ct + "\\b[^>]*?\\bandroid:name\\s*=\\s*[\"']" + nameAlternation + "[\"'](?:[^>]*?/>|[^>]*?>.*?</" + ct + ">)[ \\t]*\\r?\\n?",
                    Pattern.DOTALL
                );
                Matcher cm = cp.matcher(out);
                if (cm.find()) {
                    out = cm.replaceAll("");
                    changes++;
                    removed = true;
                }
            }
            if (!removed) {
                warnings.add("Manifest component not found to remove: " + comp);
            }
        }

        // 3. Patch <manifest ...> root attributes
        if (!script.manifestAttrs.isEmpty()) {
            Pattern manOpen = Pattern.compile("<manifest\\b([^>]*)>", Pattern.DOTALL);
            Matcher mm = manOpen.matcher(out);
            if (mm.find()) {
                String updatedAttrs = patchTagAttributes(mm.group(1), script.manifestAttrs, vars, false);
                out = out.substring(0, mm.start()) + "<manifest" + updatedAttrs + ">" + out.substring(mm.end());
                changes += script.manifestAttrs.size();
            }
        }

        // 4. Patch <application ...> attributes
        if (!script.applicationAttrs.isEmpty()) {
            Pattern appOpen = Pattern.compile("<application\\b([^>]*)>", Pattern.DOTALL);
            Matcher am = appOpen.matcher(out);
            if (am.find()) {
                String updatedAttrs = patchTagAttributes(am.group(1), script.applicationAttrs, vars, true);
                out = out.substring(0, am.start()) + "<application" + updatedAttrs + ">" + out.substring(am.end());
                changes += script.applicationAttrs.size();
            }
        }

        // 5. Add permissions & components
        StringBuilder permInsert = new StringBuilder();
        StringBuilder appInsert = new StringBuilder();

        for (String rawPerm : script.permissions) {
            String perm = applyVars(rawPerm, vars);
            if (!out.contains("\"" + perm + "\"")) {
                permInsert.append("    <uses-permission android:name=\"").append(escXml(perm)).append("\" />\n");
                changes++;
            }
        }
        for (ManifestComponentSpec comp : script.components) {
            String name = comp.attrs.get("name");
            if (name != null && out.contains("\"" + applyVars(name, vars) + "\"")) continue;
            StringBuilder tag = new StringBuilder("        <").append(comp.tag);
            for (Map.Entry<String, String> a : comp.attrs.entrySet()) {
                String attrName = a.getKey().contains(":") ? a.getKey() : ("android:" + a.getKey());
                tag.append(" ").append(attrName).append("=\"").append(escXml(applyVars(a.getValue(), vars))).append("\"");
            }
            tag.append(" />\n");
            appInsert.append(tag);
            changes++;
        }

        if (permInsert.length() > 0) {
            int appIdx = out.indexOf("<application");
            if (appIdx > 0) out = out.substring(0, appIdx) + permInsert + out.substring(appIdx);
        }
        if (appInsert.length() > 0) {
            int endApp = out.lastIndexOf("</application>");
            if (endApp > 0) out = out.substring(0, endApp) + appInsert + out.substring(endApp);
        }

        // 6. Direct XML find/replace rules
        for (ManifestXmlReplaceSpec xr : script.manifestXmlReplaces) {
            String findStr = applyVars(xr.find, vars);
            String repStr = applyVars(xr.replace, vars);
            if (findStr.isEmpty()) continue;
            String updated = xr.regex
                ? Pattern.compile(findStr, Pattern.DOTALL).matcher(out).replaceAll(repStr)
                : out.replace(findStr, repStr);
            if (!updated.equals(out)) {
                out = updated;
                changes++;
            } else {
                warnings.add("Manifest xml_replace matched 0 occurrences (find: \"" + truncate(findStr, 40) + "\")");
            }
        }

        return new MergeXmlOutcome(out, changes);
    }

    private static String patchTagAttributes(
            String attrsText,
            Map<String, String> newAttrs,
            Map<String, String> vars,
            boolean defaultAndroidNs) {
        String updated = attrsText;
        for (Map.Entry<String, String> a : newAttrs.entrySet()) {
            String key = a.getKey();
            String attrName;
            if (key.contains(":") || (!defaultAndroidNs && ("package".equals(key) || "platformBuildVersionCode".equals(key) || "platformBuildVersionName".equals(key)))) {
                attrName = key;
            } else {
                attrName = "android:" + key;
            }
            String attrVal = escXml(applyVars(a.getValue(), vars));
            Pattern existingAttr = Pattern.compile("\\b" + Pattern.quote(attrName) + "\\s*=\\s*\"[^\"]*\"");
            Matcher em = existingAttr.matcher(updated);
            if (em.find()) {
                updated = em.replaceFirst(Matcher.quoteReplacement(attrName + "=\"" + attrVal + "\""));
            } else {
                updated = updated + " " + attrName + "=\"" + attrVal + "\"";
            }
        }
        return updated;
    }

    private static String extractTagBody(String xml, String tag) {
        Pattern p = Pattern.compile("<" + tag + "\\b[^>]*>(.*?)</" + tag + ">", Pattern.DOTALL);
        Matcher m = p.matcher(xml);
        return m.find() ? m.group(1) : null;
    }

    private static String extractAttr(String tagText, String attrLocalName) {
        Pattern p = Pattern.compile("(?:android:)?" + Pattern.quote(attrLocalName) + "\\s*=\\s*\"([^\"]+)\"");
        Matcher m = p.matcher(tagText);
        return m.find() ? m.group(1) : null;
    }

    private static String findManifestPackage(String xml) {
        Pattern p = Pattern.compile("<manifest\\b[^>]*?\\bpackage\\s*=\\s*\"([^\"]+)\"", Pattern.DOTALL);
        Matcher m = p.matcher(xml);
        return m.find() ? m.group(1) : "";
    }

    private static String findManifestRootAttr(String xml, String localName) {
        Pattern p = Pattern.compile("<manifest\\b[^>]*>", Pattern.DOTALL);
        Matcher m = p.matcher(xml);
        if (m.find()) {
            String v = extractAttr(m.group(), localName);
            return v != null ? v : "";
        }
        return "";
    }

    private static String resolveRelativeClass(String pkg, String raw) {
        if (raw == null || raw.isEmpty()) return null;
        if (raw.startsWith(".")) return pkg + raw;
        if (!raw.contains(".") && !pkg.isEmpty()) return pkg + "." + raw;
        return raw;
    }

    private static String findApplicationClass(String xml) {
        String pkg = findManifestPackage(xml);
        Pattern p = Pattern.compile("<application\\b[^>]*>", Pattern.DOTALL);
        Matcher m = p.matcher(xml);
        if (m.find()) {
            String name = extractAttr(m.group(), "name");
            if (name != null && !name.isEmpty()) return resolveRelativeClass(pkg, name);
        }
        return null;
    }

    private static String findLauncherActivityClass(String xml) {
        String pkg = findManifestPackage(xml);
        Pattern actPat = Pattern.compile("<activity\\b[^>]*?>.*?</activity>", Pattern.DOTALL);
        Matcher m = actPat.matcher(xml);
        String firstAct = null;
        while (m.find()) {
            String block = m.group();
            String name = extractAttr(block, "name");
            if (firstAct == null && name != null) firstAct = resolveRelativeClass(pkg, name);
            if (block.contains("android.intent.action.MAIN") && block.contains("android.intent.category.LAUNCHER")) {
                if (name != null) return resolveRelativeClass(pkg, name);
            }
        }
        return firstAct;
    }

    private static List<String> findComponentClasses(String xml, String tagName) {
        String pkg = findManifestPackage(xml);
        List<String> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        Pattern p = Pattern.compile("<" + tagName + "\\b[^>]*>", Pattern.DOTALL);
        Matcher m = p.matcher(xml);
        while (m.find()) {
            String name = extractAttr(m.group(), "name");
            String resolved = resolveRelativeClass(pkg, name);
            if (resolved != null && !resolved.isEmpty() && seen.add(resolved)) {
                out.add(resolved);
            }
        }
        return out;
    }

    // =========================================================================
    // Smali Hook Injection, Method Patching & Scoped Smali Replacement
    // =========================================================================

    private static String replaceInSmaliMethod(
            String smali,
            String methodName,
            String findStr,
            String repStr,
            Pattern regexPat) {
        String[] lines = smali.split("\n", -1);
        String sigPrefix = " " + methodName + (methodName.contains("(") ? "" : "(");
        StringBuilder out = new StringBuilder(smali.length());
        int i = 0;
        while (i < lines.length) {
            String tr = lines[i].trim();
            if (tr.startsWith(".method ") && tr.contains(sigPrefix)) {
                int end = i + 1;
                while (end < lines.length && !lines[end].trim().equals(".end method")) end++;
                StringBuilder methodBlock = new StringBuilder();
                for (int k = i; k <= Math.min(end, lines.length - 1); k++) {
                    methodBlock.append(lines[k]);
                    if (k < Math.min(end, lines.length - 1)) methodBlock.append("\n");
                }
                String origBlock = methodBlock.toString();
                String newBlock = regexPat != null
                    ? regexPat.matcher(origBlock).replaceAll(repStr)
                    : origBlock.replace(findStr, repStr);
                out.append(newBlock);
                if (end < lines.length - 1) out.append("\n");
                i = end + 1;
            } else {
                out.append(lines[i]);
                if (i < lines.length - 1) out.append("\n");
                i++;
            }
        }
        return out.toString();
    }

    private static String applyMethodPatchToSmali(
            String smali,
            String methodName,
            String rawReturnVal,
            String customSmali,
            int minLocals) {
        String[] lines = smali.split("\n", -1);
        String sigPrefix = " " + methodName + (methodName.contains("(") ? "" : "(");
        int methodStart = -1;
        int methodEnd = -1;
        for (int i = 0; i < lines.length; i++) {
            String tr = lines[i].trim();
            if (tr.startsWith(".method ") && tr.contains(sigPrefix)) {
                methodStart = i;
                for (int j = i + 1; j < lines.length; j++) {
                    if (lines[j].trim().equals(".end method")) {
                        methodEnd = j;
                        break;
                    }
                }
                break;
            }
        }
        if (methodStart < 0 || methodEnd < 0) return null;

        String methodHeader = lines[methodStart].trim();
        int closeParen = methodHeader.lastIndexOf(')');
        String retType = (closeParen > 0 && closeParen + 1 < methodHeader.length())
            ? methodHeader.substring(closeParen + 1).trim()
            : "V";

        String bodySmali;
        int requiredLocals = Math.max(1, minLocals);
        if (customSmali != null && !customSmali.trim().isEmpty()) {
            bodySmali = customSmali.trim();
        } else {
            String rv = rawReturnVal == null ? "void" : rawReturnVal.trim();
            if ("V".equals(retType) || "void".equalsIgnoreCase(rv)) {
                bodySmali = "return-void";
                requiredLocals = Math.max(0, minLocals);
            } else if ("null".equalsIgnoreCase(rv)) {
                bodySmali = "const/4 v0, 0x0\nreturn-object v0";
            } else if ("true".equalsIgnoreCase(rv)) {
                bodySmali = "const/4 v0, 0x1\nreturn v0";
            } else if ("false".equalsIgnoreCase(rv)) {
                bodySmali = "const/4 v0, 0x0\nreturn v0";
            } else if (rv.startsWith("\"") || rv.startsWith("'") || "Ljava/lang/String;".equals(retType)) {
                String unq = unquote(rv);
                bodySmali = "const-string v0, \"" + escapeSmaliString(unq) + "\"\nreturn-object v0";
            } else if ("J".equals(retType)) {
                long lv = Long.parseLong(unquote(rv));
                requiredLocals = Math.max(2, minLocals);
                bodySmali = "const-wide v0, " + lv + "L\nreturn-wide v0";
            } else {
                int iv = Integer.parseInt(unquote(rv));
                String constOp = (iv >= -8 && iv <= 7)
                    ? ("const/4 v0, " + iv)
                    : ((iv >= -32768 && iv <= 32767) ? ("const/16 v0, " + iv) : ("const v0, " + iv));
                bodySmali = constOp + "\nreturn v0";
            }
        }

        StringBuilder sb = new StringBuilder(smali.length());
        for (int i = 0; i < lines.length; i++) {
            if (i == methodStart) {
                sb.append(lines[i]).append("\n");
                sb.append("    .locals ").append(requiredLocals).append("\n\n");
                sb.append(indentBlock(bodySmali)).append("\n");
                continue;
            }
            if (i > methodStart && i < methodEnd) continue;
            sb.append(lines[i]);
            if (i < lines.length - 1) sb.append("\n");
        }
        return sb.toString();
    }

    private static String injectHookIntoSmali(String smali, HookSpec hook) {
        String methodName = (hook.method == null || hook.method.isEmpty()) ? "onCreate" : hook.method.trim();
        String injectCode = buildInjectBlock(hook);
        String[] lines = smali.split("\n", -1);

        int methodStart = -1;
        int methodEnd = -1;
        String methodSigPrefix = " " + methodName + (methodName.contains("(") ? "" : "(");

        for (int i = 0; i < lines.length; i++) {
            String tr = lines[i].trim();
            if (tr.startsWith(".method ") && tr.contains(methodSigPrefix)) {
                methodStart = i;
                for (int j = i + 1; j < lines.length; j++) {
                    if (lines[j].trim().equals(".end method")) {
                        methodEnd = j;
                        break;
                    }
                }
                break;
            }
        }
        if (methodStart < 0 || methodEnd < 0) return null;

        if (hook.minLocals > 0) {
            for (int i = methodStart + 1; i < methodEnd; i++) {
                String tr = lines[i].trim();
                if (tr.startsWith(".locals ")) {
                    try {
                        int cur = Integer.parseInt(tr.substring(8).trim());
                        if (cur < hook.minLocals) {
                            lines[i] = "    .locals " + hook.minLocals;
                        }
                    } catch (Exception ignored) {}
                    break;
                }
            }
        }

        String pos = hook.position == null ? "entry" : hook.position.toLowerCase(Locale.US);

        if ("replace_body".equals(pos)) {
            int headerEnd = findMethodHeaderEnd(lines, methodStart, methodEnd);
            StringBuilder sb = new StringBuilder(smali.length());
            for (int i = 0; i < lines.length; i++) {
                if (i == headerEnd) {
                    sb.append(indentBlock(injectCode)).append("\n");
                }
                if (i >= headerEnd && i < methodEnd) continue;
                sb.append(lines[i]);
                if (i < lines.length - 1) sb.append("\n");
            }
            return sb.toString();
        }

        List<Integer> insertPoints = new ArrayList<>();
        if ("exit".equals(pos)) {
            for (int i = methodStart + 1; i < methodEnd; i++) {
                if (lines[i].trim().startsWith("return")) {
                    insertPoints.add(i);
                }
            }
        } else if (("before_call".equals(pos) || "after_call".equals(pos)) && !hook.anchor.isEmpty()) {
            for (int i = methodStart + 1; i < methodEnd; i++) {
                if (lines[i].contains(hook.anchor)) {
                    insertPoints.add("before_call".equals(pos) ? i : (i + 1));
                }
            }
        } else {
            int superIdx = -1;
            int headerEnd = findMethodHeaderEnd(lines, methodStart, methodEnd);
            for (int i = headerEnd; i < Math.min(methodEnd, headerEnd + 8); i++) {
                String tr = lines[i].trim();
                if (tr.startsWith("invoke-super") && tr.contains("->" + methodName + "(")) {
                    superIdx = i + 1;
                    break;
                }
            }
            insertPoints.add(superIdx > 0 ? superIdx : headerEnd);
        }

        if (insertPoints.isEmpty()) return null;
        Set<Integer> pointSet = new HashSet<>(insertPoints);
        String indented = indentBlock(injectCode);

        StringBuilder sb = new StringBuilder(smali.length() + indented.length() * insertPoints.size() + 32);
        for (int i = 0; i < lines.length; i++) {
            if (pointSet.contains(i)) {
                sb.append(indented).append("\n");
            }
            sb.append(lines[i]);
            if (i < lines.length - 1) sb.append("\n");
        }
        return sb.toString();
    }

    private static int findMethodHeaderEnd(String[] lines, int methodStart, int methodEnd) {
        int headerEnd = methodStart + 1;
        boolean inAnnotation = false;
        for (int i = methodStart + 1; i < methodEnd; i++) {
            String tr = lines[i].trim();
            if (inAnnotation) {
                headerEnd = i + 1;
                if (tr.equals(".end annotation")) inAnnotation = false;
                continue;
            }
            if (tr.startsWith(".annotation ")) {
                inAnnotation = true;
                headerEnd = i + 1;
                continue;
            }
            if (tr.isEmpty() || tr.startsWith(".locals") || tr.startsWith(".registers")
                    || tr.startsWith(".param") || tr.startsWith(".end param")
                    || tr.startsWith(".prologue") || tr.startsWith(".line")) {
                headerEnd = i + 1;
                continue;
            }
            break;
        }
        return headerEnd;
    }

    private static String buildInjectBlock(HookSpec hook) {
        if (hook.smali != null && !hook.smali.trim().isEmpty()) {
            return hook.smali.trim();
        }
        String raw = hook.call.trim();
        if (raw.startsWith("invoke-")) return raw;
        boolean passThis = (hook.passThis != null) ? hook.passThis : !raw.contains("()");
        return passThis ? ("invoke-static {p0}, " + raw) : ("invoke-static {}, " + raw);
    }

    private static String indentBlock(String block) {
        String[] parts = block.split("\n", -1);
        StringBuilder sb = new StringBuilder(block.length() + parts.length * 4);
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i].trim();
            if (!p.isEmpty()) sb.append("    ").append(p);
            if (i < parts.length - 1) sb.append("\n");
        }
        return sb.toString();
    }

    private static String escapeSmaliString(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    private static String escXml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}
