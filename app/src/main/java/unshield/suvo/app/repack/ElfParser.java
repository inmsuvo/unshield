package unshield.suvo.app.repack;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Lightweight pure-Java ELF parser for Android .so libraries.
 * Extracts header, sections, program headers, dynamic symbols and printable strings.
 * Supports ELF32 / ELF64 little-endian (the only variants used by Android ABIs).
 */
public final class ElfParser {

    public static final class Header {
        public final boolean is64;
        public final boolean littleEndian;
        public final int eiClass;       // 1=32, 2=64
        public final int eiData;        // 1=LE, 2=BE
        public final int eiVersion;
        public final int eiOsAbi;
        public final int eType;
        public final int eMachine;
        public final long eVersion;
        public final long eEntry;
        public final long ePhoff;
        public final long eShoff;
        public final int eFlags;
        public final int eEhsize;
        public final int ePhentsize;
        public final int ePhnum;
        public final int eShentsize;
        public final int eShnum;
        public final int eShstrndx;
        public final String machineName;
        public final String typeName;
        public final String osAbiName;
        public final String abiHint;    // arm64-v8a / armeabi-v7a / x86 / x86_64 / unknown

        Header(boolean is64, boolean le, int eiClass, int eiData, int eiVersion, int eiOsAbi,
               int eType, int eMachine, long eVersion, long eEntry, long ePhoff, long eShoff,
               int eFlags, int eEhsize, int ePhentsize, int ePhnum, int eShentsize, int eShnum,
               int eShstrndx) {
            this.is64 = is64;
            this.littleEndian = le;
            this.eiClass = eiClass;
            this.eiData = eiData;
            this.eiVersion = eiVersion;
            this.eiOsAbi = eiOsAbi;
            this.eType = eType;
            this.eMachine = eMachine;
            this.eVersion = eVersion;
            this.eEntry = eEntry;
            this.ePhoff = ePhoff;
            this.eShoff = eShoff;
            this.eFlags = eFlags;
            this.eEhsize = eEhsize;
            this.ePhentsize = ePhentsize;
            this.ePhnum = ePhnum;
            this.eShentsize = eShentsize;
            this.eShnum = eShnum;
            this.eShstrndx = eShstrndx;
            this.machineName = machineToString(eMachine);
            this.typeName = typeToString(eType);
            this.osAbiName = osAbiToString(eiOsAbi);
            this.abiHint = guessAbi(eMachine, is64);
        }
    }

    public static final class Section {
        public final int index;
        public final String name;
        public final int type;
        public final String typeName;
        public final long flags;
        public final long addr;
        public final long offset;
        public final long size;
        public final int link;
        public final int info;
        public final long addralign;
        public final long entsize;

        Section(int index, String name, int type, long flags, long addr, long offset, long size,
                int link, int info, long addralign, long entsize) {
            this.index = index;
            this.name = name != null ? name : "";
            this.type = type;
            this.typeName = sectionTypeName(type);
            this.flags = flags;
            this.addr = addr;
            this.offset = offset;
            this.size = size;
            this.link = link;
            this.info = info;
            this.addralign = addralign;
            this.entsize = entsize;
        }
    }

    public static final class ProgramHeader {
        public final int index;
        public final int type;
        public final String typeName;
        public final long flags;
        public final long offset;
        public final long vaddr;
        public final long paddr;
        public final long filesz;
        public final long memsz;
        public final long align;

        ProgramHeader(int index, int type, long flags, long offset, long vaddr, long paddr,
                      long filesz, long memsz, long align) {
            this.index = index;
            this.type = type;
            this.typeName = phTypeName(type);
            this.flags = flags;
            this.offset = offset;
            this.vaddr = vaddr;
            this.paddr = paddr;
            this.filesz = filesz;
            this.memsz = memsz;
            this.align = align;
        }
    }

    public static final class Symbol {
        public final String name;
        public final long value;
        public final long size;
        public final int info;
        public final int other;
        public final int shndx;
        public final boolean isFunction;
        public final boolean isObject;
        public final boolean isWeak;
        public final boolean isGlobal;
        public final boolean isLocal;
        public final String bindName;
        public final String typeName;
        public final boolean isDynamic;

        Symbol(String name, long value, long size, int info, int other, int shndx, boolean isDynamic) {
            this.name = name != null ? name : "";
            this.value = value;
            this.size = size;
            this.info = info;
            this.other = other;
            this.shndx = shndx;
            this.isDynamic = isDynamic;
            int bind = (info >>> 4) & 0xF;
            int typ = info & 0xF;
            this.isFunction = typ == 2;
            this.isObject = typ == 1;
            this.isWeak = bind == 2;
            this.isGlobal = bind == 1;
            this.isLocal = bind == 0;
            this.bindName = bindName(bind);
            this.typeName = symTypeName(typ);
        }
    }

    public static final class Result {
        public final Header header;
        public final List<Section> sections;
        public final List<ProgramHeader> programHeaders;
        public final List<Symbol> symbols;          // sorted: functions first, then by name
        public final List<String> strings;          // printable strings (min length 4)
        public final byte[] raw;
        public final String error;

        Result(Header header, List<Section> sections, List<ProgramHeader> phs,
               List<Symbol> symbols, List<String> strings, byte[] raw, String error) {
            this.header = header;
            this.sections = sections != null ? sections : Collections.emptyList();
            this.programHeaders = phs != null ? phs : Collections.emptyList();
            this.symbols = symbols != null ? symbols : Collections.emptyList();
            this.strings = strings != null ? strings : Collections.emptyList();
            this.raw = raw;
            this.error = error;
        }

        public boolean ok() { return error == null && header != null; }
    }

    private ElfParser() {}

    public static Result parse(byte[] data) {
        if (data == null || data.length < 52) {
            return new Result(null, null, null, null, null, data, "File too small or empty");
        }
        if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
            return new Result(null, null, null, null, null, data, "Not a valid ELF file");
        }

        int eiClass = data[4] & 0xFF;
        int eiData  = data[5] & 0xFF;
        int eiVersion = data[6] & 0xFF;
        int eiOsAbi = data[7] & 0xFF;

        if (eiClass != 1 && eiClass != 2) {
            return new Result(null, null, null, null, null, data, "Unsupported ELF class: " + eiClass);
        }
        if (eiData != 1 && eiData != 2) {
            return new Result(null, null, null, null, null, data, "Unsupported endianness");
        }

        boolean is64 = eiClass == 2;
        boolean le = eiData == 1;
        ByteOrder order = le ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;
        ByteBuffer bb = ByteBuffer.wrap(data).order(order);

        try {
            int eType, eMachine, eEhsize, ePhentsize, ePhnum, eShentsize, eShnum, eShstrndx;
            long eVersion, eEntry, ePhoff, eShoff;
            int eFlags;

            if (!is64) {
                eType      = bb.getShort(16) & 0xFFFF;
                eMachine   = bb.getShort(18) & 0xFFFF;
                eVersion   = bb.getInt(20) & 0xFFFFFFFFL;
                eEntry     = bb.getInt(24) & 0xFFFFFFFFL;
                ePhoff     = bb.getInt(28) & 0xFFFFFFFFL;
                eShoff     = bb.getInt(32) & 0xFFFFFFFFL;
                eFlags     = bb.getInt(36);
                eEhsize    = bb.getShort(40) & 0xFFFF;
                ePhentsize = bb.getShort(42) & 0xFFFF;
                ePhnum     = bb.getShort(44) & 0xFFFF;
                eShentsize = bb.getShort(46) & 0xFFFF;
                eShnum     = bb.getShort(48) & 0xFFFF;
                eShstrndx  = bb.getShort(50) & 0xFFFF;
            } else {
                eType      = bb.getShort(16) & 0xFFFF;
                eMachine   = bb.getShort(18) & 0xFFFF;
                eVersion   = bb.getInt(20) & 0xFFFFFFFFL;
                eEntry     = bb.getLong(24);
                ePhoff     = bb.getLong(32);
                eShoff     = bb.getLong(40);
                eFlags     = bb.getInt(48);
                eEhsize    = bb.getShort(52) & 0xFFFF;
                ePhentsize = bb.getShort(54) & 0xFFFF;
                ePhnum     = bb.getShort(56) & 0xFFFF;
                eShentsize = bb.getShort(58) & 0xFFFF;
                eShnum     = bb.getShort(60) & 0xFFFF;
                eShstrndx  = bb.getShort(62) & 0xFFFF;
            }

            Header header = new Header(is64, le, eiClass, eiData, eiVersion, eiOsAbi,
                    eType, eMachine, eVersion, eEntry, ePhoff, eShoff,
                    eFlags, eEhsize, ePhentsize, ePhnum, eShentsize, eShnum, eShstrndx);

            List<Section> sections = parseSections(bb, data, header);
            List<ProgramHeader> phs = parseProgramHeaders(bb, data, header);
            List<Symbol> symbols = parseSymbols(bb, data, header, sections);
            List<String> strings = extractStrings(data, 4);

            // Prefer dynamic symbols; if none, keep static
            List<Symbol> dyn = new ArrayList<>();
            List<Symbol> rest = new ArrayList<>();
            for (Symbol s : symbols) {
                if (s.isDynamic) dyn.add(s); else rest.add(s);
            }
            List<Symbol> ordered = new ArrayList<>(dyn.size() + rest.size());
            ordered.addAll(dyn);
            ordered.addAll(rest);

            // Sort: functions first, then by name
            ordered.sort((a, b) -> {
                if (a.isFunction != b.isFunction) return a.isFunction ? -1 : 1;
                int c = a.name.compareToIgnoreCase(b.name);
                if (c != 0) return c;
                return Long.compare(a.value, b.value);
            });

            return new Result(header, sections, phs, ordered, strings, data, null);
        } catch (Throwable t) {
            return new Result(null, null, null, null, null, data, "Parse error: " + t.getMessage());
        }
    }

    private static List<Section> parseSections(ByteBuffer bb, byte[] data, Header h) {
        List<Section> list = new ArrayList<>();
        if (h.eShoff <= 0 || h.eShnum <= 0 || h.eShentsize <= 0) return list;
        long end = h.eShoff + (long) h.eShnum * h.eShentsize;
        if (end > data.length) return list;

        // Read section name string table first
        byte[] shstr = null;
        if (h.eShstrndx > 0 && h.eShstrndx < h.eShnum) {
            int sh = (int) (h.eShoff + (long) h.eShstrndx * h.eShentsize);
            long off, sz;
            if (!h.is64) {
                off = bb.getInt(sh + 16) & 0xFFFFFFFFL;
                sz  = bb.getInt(sh + 20) & 0xFFFFFFFFL;
            } else {
                off = bb.getLong(sh + 24);
                sz  = bb.getLong(sh + 32);
            }
            if (off > 0 && sz > 0 && off + sz <= data.length) {
                shstr = new byte[(int) sz];
                System.arraycopy(data, (int) off, shstr, 0, (int) sz);
            }
        }

        for (int i = 0; i < h.eShnum; i++) {
            int sh = (int) (h.eShoff + (long) i * h.eShentsize);
            int nameOff, type, link, info;
            long flags, addr, offset, size, addralign, entsize;
            if (!h.is64) {
                nameOff   = bb.getInt(sh);
                type      = bb.getInt(sh + 4);
                flags     = bb.getInt(sh + 8) & 0xFFFFFFFFL;
                addr      = bb.getInt(sh + 12) & 0xFFFFFFFFL;
                offset    = bb.getInt(sh + 16) & 0xFFFFFFFFL;
                size      = bb.getInt(sh + 20) & 0xFFFFFFFFL;
                link      = bb.getInt(sh + 24);
                info      = bb.getInt(sh + 28);
                addralign = bb.getInt(sh + 32) & 0xFFFFFFFFL;
                entsize   = bb.getInt(sh + 36) & 0xFFFFFFFFL;
            } else {
                nameOff   = bb.getInt(sh);
                type      = bb.getInt(sh + 4);
                flags     = bb.getLong(sh + 8);
                addr      = bb.getLong(sh + 16);
                offset    = bb.getLong(sh + 24);
                size      = bb.getLong(sh + 32);
                link      = bb.getInt(sh + 40);
                info      = bb.getInt(sh + 44);
                addralign = bb.getLong(sh + 48);
                entsize   = bb.getLong(sh + 56);
            }
            String name = readCString(shstr, nameOff);
            list.add(new Section(i, name, type, flags, addr, offset, size, link, info, addralign, entsize));
        }
        return list;
    }

    private static List<ProgramHeader> parseProgramHeaders(ByteBuffer bb, byte[] data, Header h) {
        List<ProgramHeader> list = new ArrayList<>();
        if (h.ePhoff <= 0 || h.ePhnum <= 0 || h.ePhentsize <= 0) return list;
        long end = h.ePhoff + (long) h.ePhnum * h.ePhentsize;
        if (end > data.length) return list;

        for (int i = 0; i < h.ePhnum; i++) {
            int ph = (int) (h.ePhoff + (long) i * h.ePhentsize);
            int type;
            long flags, offset, vaddr, paddr, filesz, memsz, align;
            if (!h.is64) {
                type   = bb.getInt(ph);
                offset = bb.getInt(ph + 4) & 0xFFFFFFFFL;
                vaddr  = bb.getInt(ph + 8) & 0xFFFFFFFFL;
                paddr  = bb.getInt(ph + 12) & 0xFFFFFFFFL;
                filesz = bb.getInt(ph + 16) & 0xFFFFFFFFL;
                memsz  = bb.getInt(ph + 20) & 0xFFFFFFFFL;
                flags  = bb.getInt(ph + 24) & 0xFFFFFFFFL;
                align  = bb.getInt(ph + 28) & 0xFFFFFFFFL;
            } else {
                type   = bb.getInt(ph);
                flags  = bb.getInt(ph + 4) & 0xFFFFFFFFL;
                offset = bb.getLong(ph + 8);
                vaddr  = bb.getLong(ph + 16);
                paddr  = bb.getLong(ph + 24);
                filesz = bb.getLong(ph + 32);
                memsz  = bb.getLong(ph + 40);
                align  = bb.getLong(ph + 48);
            }
            list.add(new ProgramHeader(i, type, flags, offset, vaddr, paddr, filesz, memsz, align));
        }
        return list;
    }

    private static List<Symbol> parseSymbols(ByteBuffer bb, byte[] data, Header h, List<Section> sections) {
        List<Symbol> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        // Prefer .dynsym + .dynstr, then .symtab + .strtab
        Section dynsym = null, dynstr = null, symtab = null, strtab = null;
        for (Section s : sections) {
            if (".dynsym".equals(s.name) || s.type == 11 /* SHT_DYNSYM */) {
                if (dynsym == null) dynsym = s;
            } else if (".dynstr".equals(s.name)) {
                dynstr = s;
            } else if (".symtab".equals(s.name) || s.type == 2 /* SHT_SYMTAB */) {
                if (symtab == null) symtab = s;
            } else if (".strtab".equals(s.name) && s.type == 3) {
                if (strtab == null) strtab = s;
            }
        }

        // Resolve linked string tables if names missing
        if (dynsym != null && dynstr == null && dynsym.link > 0 && dynsym.link < sections.size()) {
            dynstr = sections.get(dynsym.link);
        }
        if (symtab != null && strtab == null && symtab.link > 0 && symtab.link < sections.size()) {
            strtab = sections.get(symtab.link);
        }

        if (dynsym != null && dynstr != null) {
            readSymTable(bb, data, h, dynsym, dynstr, true, out, seen);
        }
        if (symtab != null && strtab != null) {
            readSymTable(bb, data, h, symtab, strtab, false, out, seen);
        }
        return out;
    }

    private static void readSymTable(ByteBuffer bb, byte[] data, Header h,
                                     Section symSec, Section strSec,
                                     boolean isDynamic, List<Symbol> out, Set<String> seen) {
        if (symSec.size <= 0 || symSec.offset <= 0 || strSec.offset <= 0 || strSec.size <= 0) return;
        if (symSec.offset + symSec.size > data.length) return;
        if (strSec.offset + strSec.size > data.length) return;

        int ent = (int) (symSec.entsize > 0 ? symSec.entsize : (h.is64 ? 24 : 16));
        int count = (int) (symSec.size / ent);
        byte[] strBytes = new byte[(int) strSec.size];
        System.arraycopy(data, (int) strSec.offset, strBytes, 0, strBytes.length);

        for (int i = 0; i < count; i++) {
            int off = (int) (symSec.offset + (long) i * ent);
            int nameOff, info, other, shndx;
            long value, size;
            if (!h.is64) {
                nameOff = bb.getInt(off);
                value   = bb.getInt(off + 4) & 0xFFFFFFFFL;
                size    = bb.getInt(off + 8) & 0xFFFFFFFFL;
                info    = data[off + 12] & 0xFF;
                other   = data[off + 13] & 0xFF;
                shndx   = bb.getShort(off + 14) & 0xFFFF;
            } else {
                nameOff = bb.getInt(off);
                info    = data[off + 4] & 0xFF;
                other   = data[off + 5] & 0xFF;
                shndx   = bb.getShort(off + 6) & 0xFFFF;
                value   = bb.getLong(off + 8);
                size    = bb.getLong(off + 16);
            }
            String name = readCString(strBytes, nameOff);
            if (name.isEmpty()) continue;
            // Dedup by name+value
            String key = name + "@" + value;
            if (!seen.add(key)) continue;
            out.add(new Symbol(name, value, size, info, other, shndx, isDynamic));
        }
    }

    /** Extract printable ASCII / UTF-8-ish strings of minimum length. */
    public static List<String> extractStrings(byte[] data, int minLen) {
        List<String> list = new ArrayList<>();
        if (data == null) return list;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i++) {
            int b = data[i] & 0xFF;
            if (b >= 32 && b < 127) {
                sb.append((char) b);
            } else {
                if (sb.length() >= minLen) {
                    list.add(sb.toString());
                }
                sb.setLength(0);
            }
        }
        if (sb.length() >= minLen) list.add(sb.toString());

        // Dedup while preserving order
        Set<String> seen = new LinkedHashSet<>();
        List<String> unique = new ArrayList<>();
        for (String s : list) {
            if (seen.add(s)) unique.add(s);
        }
        return unique;
    }

    private static String readCString(byte[] buf, int offset) {
        if (buf == null || offset < 0 || offset >= buf.length) return "";
        int end = offset;
        while (end < buf.length && buf[end] != 0) end++;
        if (end == offset) return "";
        return new String(buf, offset, end - offset, StandardCharsets.UTF_8);
    }

    // ---------- name helpers ----------

    private static String machineToString(int m) {
        switch (m) {
            case 3: return "x86";
            case 8: return "MIPS";
            case 40: return "ARM";
            case 62: return "x86-64";
            case 183: return "AArch64";
            case 243: return "RISC-V";
            default: return "Unknown(" + m + ")";
        }
    }

    private static String guessAbi(int machine, boolean is64) {
        if (machine == 183) return "arm64-v8a";
        if (machine == 40) return is64 ? "arm64 (unusual)" : "armeabi-v7a";
        if (machine == 62) return "x86_64";
        if (machine == 3) return "x86";
        return "unknown";
    }

    private static String typeToString(int t) {
        switch (t) {
            case 0: return "NONE";
            case 1: return "REL";
            case 2: return "EXEC";
            case 3: return "DYN (Shared Object)";
            case 4: return "CORE";
            default: return "Other(" + t + ")";
        }
    }

    private static String osAbiToString(int a) {
        switch (a) {
            case 0: return "System V / Unix";
            case 3: return "Linux";
            case 97: return "ARM";
            default: return "Other(" + a + ")";
        }
    }

    private static String sectionTypeName(int t) {
        switch (t) {
            case 0: return "NULL";
            case 1: return "PROGBITS";
            case 2: return "SYMTAB";
            case 3: return "STRTAB";
            case 4: return "RELA";
            case 5: return "HASH";
            case 6: return "DYNAMIC";
            case 7: return "NOTE";
            case 8: return "NOBITS";
            case 9: return "REL";
            case 11: return "DYNSYM";
            case 14: return "INIT_ARRAY";
            case 15: return "FINI_ARRAY";
            case 0x6ffffff6: return "GNU_HASH";
            case 0x6fffffff: return "GNU_versym";
            case 0x6ffffffe: return "GNU_verneed";
            default: return String.format(Locale.US, "0x%X", t);
        }
    }

    private static String phTypeName(int t) {
        switch (t) {
            case 0: return "NULL";
            case 1: return "LOAD";
            case 2: return "DYNAMIC";
            case 3: return "INTERP";
            case 4: return "NOTE";
            case 6: return "PHDR";
            case 7: return "TLS";
            case 0x6474e550: return "GNU_EH_FRAME";
            case 0x6474e551: return "GNU_STACK";
            case 0x6474e552: return "GNU_RELRO";
            default: return String.format(Locale.US, "0x%X", t);
        }
    }

    private static String bindName(int b) {
        switch (b) {
            case 0: return "LOCAL";
            case 1: return "GLOBAL";
            case 2: return "WEAK";
            default: return String.valueOf(b);
        }
    }

    private static String symTypeName(int t) {
        switch (t) {
            case 0: return "NOTYPE";
            case 1: return "OBJECT";
            case 2: return "FUNC";
            case 3: return "SECTION";
            case 4: return "FILE";
            case 5: return "COMMON";
            case 6: return "TLS";
            default: return String.valueOf(t);
        }
    }

    public static String hex(long v) {
        return "0x" + Long.toHexString(v);
    }

    public static String humanSize(long n) {
        if (n < 1024) return n + " B";
        if (n < 1024 * 1024) return String.format(Locale.US, "%.1f KB", n / 1024.0);
        return String.format(Locale.US, "%.2f MB", n / (1024.0 * 1024.0));
    }
}
