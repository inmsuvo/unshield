package unshield.suvo.app.repack;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Direct binary RES_STRING_POOL_TYPE (0x0001) reader & patcher for both
 * binary AXML (0x0003) and resources.arsc (0x0002).
 * Untouched chunks after the string pool are preserved byte-for-byte.
 */
public final class BinaryStringPoolCodec {

    public static final class PoolData {
        public final int containerType;     // 0x0003 (AXML) or 0x0002 (ARSC)
        public final int poolOffset;        // offset of RES_STRING_POOL_TYPE chunk
        public final int poolSize;          // original chunk size
        public final int flags;
        public final int styleCount;
        public final byte[] rawStyleSection;
        public final List<String> strings;

        PoolData(int containerType, int poolOffset, int poolSize, int flags,
                 int styleCount, byte[] rawStyleSection, List<String> strings) {
            this.containerType = containerType;
            this.poolOffset = poolOffset;
            this.poolSize = poolSize;
            this.flags = flags;
            this.styleCount = styleCount;
            this.rawStyleSection = rawStyleSection;
            this.strings = strings;
        }
    }

    private BinaryStringPoolCodec() {}

    public static PoolData read(byte[] data) throws IOException {
        if (data == null || data.length < 32) throw new IOException("Binary resource too small");
        ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int containerType = bb.getShort(0) & 0xFFFF;
        int containerHeader = bb.getShort(2) & 0xFFFF;
        if (containerType != 0x0003 && containerType != 0x0002) {
            throw new IOException("Not a binary AXML or ARSC file (type=0x" + Integer.toHexString(containerType) + ")");
        }

        int pos = containerHeader;
        while (pos + 28 <= data.length) {
            int type = bb.getShort(pos) & 0xFFFF;
            int headerSize = bb.getShort(pos + 2) & 0xFFFF;
            int size = bb.getInt(pos + 4);
            if (size <= 0 || pos + size > data.length) break;

            if (type == 0x0001) {
                int strCount = bb.getInt(pos + 8);
                int styleCount = bb.getInt(pos + 12);
                int flags = bb.getInt(pos + 16);
                int stringsStart = bb.getInt(pos + 20);
                int stylesStart = bb.getInt(pos + 24);
                boolean utf8 = (flags & (1 << 8)) != 0;

                int offsetsStart = pos + headerSize;
                int dataStart = pos + stringsStart;
                List<String> list = new ArrayList<>(strCount);

                for (int i = 0; i < strCount; i++) {
                    int rel = bb.getInt(offsetsStart + i * 4);
                    int p = dataStart + rel;
                    if (p < 0 || p >= pos + size) {
                        list.add("");
                        continue;
                    }
                    if (utf8) {
                        int u16 = data[p++] & 0xFF;
                        if ((u16 & 0x80) != 0) p++;
                        int u8 = data[p++] & 0xFF;
                        if ((u8 & 0x80) != 0) u8 = ((u8 & 0x7F) << 8) | (data[p++] & 0xFF);
                        if (p + u8 > pos + size) u8 = Math.max(0, (pos + size) - p);
                        list.add(new String(data, p, u8, StandardCharsets.UTF_8));
                    } else {
                        int u16 = bb.getShort(p) & 0xFFFF;
                        p += 2;
                        if ((u16 & 0x8000) != 0) {
                            u16 = ((u16 & 0x7FFF) << 16) | (bb.getShort(p) & 0xFFFF);
                            p += 2;
                        }
                        int byteLen = u16 * 2;
                        if (p + byteLen > pos + size) byteLen = Math.max(0, (pos + size) - p);
                        list.add(new String(data, p, byteLen, StandardCharsets.UTF_16LE));
                    }
                }

                byte[] styleRaw = new byte[0];
                if (styleCount > 0 && stylesStart > 0 && pos + stylesStart < pos + size) {
                    int stLen = (pos + size) - (pos + stylesStart);
                    styleRaw = new byte[stLen];
                    System.arraycopy(data, pos + stylesStart, styleRaw, 0, stLen);
                }

                return new PoolData(containerType, pos, size, flags, styleCount, styleRaw, list);
            }
            pos += size;
        }
        throw new IOException("RES_STRING_POOL_TYPE chunk not found");
    }

    /** Rebuilds ONLY the string pool chunk and updates container total size; keeps all other chunks intact. */
    public static byte[] patch(byte[] original, PoolData pool, List<String> newStrings) throws IOException {
        boolean utf8 = (pool.flags & (1 << 8)) != 0;
        byte[] newChunk = buildStringPoolChunk(newStrings, utf8, pool.flags, pool.styleCount, pool.rawStyleSection);

        int tailStart = pool.poolOffset + pool.poolSize;
        int tailLen = original.length - tailStart;
        int newTotal = pool.poolOffset + newChunk.length + tailLen;

        byte[] out = new byte[newTotal];
        System.arraycopy(original, 0, out, 0, pool.poolOffset);
        System.arraycopy(newChunk, 0, out, pool.poolOffset, newChunk.length);
        System.arraycopy(original, tailStart, out, pool.poolOffset + newChunk.length, tailLen);

        // Update outer container fileSize at offset 4
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(4, newTotal);
        return out;
    }

    public static byte[] buildStringPoolChunk(List<String> strings, boolean utf8,
                                              int origFlags, int styleCount, byte[] styleData) {
        int strCount = strings.size();
        int[] offsets = new int[strCount];
        ByteArrayOutputStream strBuf = new ByteArrayOutputStream();

        for (int i = 0; i < strCount; i++) {
            offsets[i] = strBuf.size();
            String s = strings.get(i) != null ? strings.get(i) : "";
            if (utf8) {
                int u16Len = s.length();
                byte[] bytes = s.getBytes(StandardCharsets.UTF_8);
                writeLen8(strBuf, u16Len);
                writeLen8(strBuf, bytes.length);
                strBuf.write(bytes, 0, bytes.length);
                strBuf.write(0);
            } else {
                int u16Len = s.length();
                writeLen16(strBuf, u16Len);
                byte[] bytes = s.getBytes(StandardCharsets.UTF_16LE);
                strBuf.write(bytes, 0, bytes.length);
                strBuf.write(0);
                strBuf.write(0);
            }
        }
        while ((strBuf.size() & 3) != 0) strBuf.write(0);
        byte[] strBytes = strBuf.toByteArray();

        int headerSize = 28;
        int styleOffsetsSize = styleCount * 4;
        int stringsStart = headerSize + strCount * 4 + styleOffsetsSize;
        int stylesStart = (styleCount > 0 && styleData != null && styleData.length > 0)
            ? (stringsStart + strBytes.length) : 0;
        int styleLen = (stylesStart > 0) ? styleData.length : 0;

        int rawSize = stringsStart + strBytes.length + styleLen;
        int alignedSize = (rawSize + 3) & ~3;

        ByteBuffer bb = ByteBuffer.allocate(alignedSize).order(ByteOrder.LITTLE_ENDIAN);
        bb.putShort((short) 0x0001);
        bb.putShort((short) headerSize);
        bb.putInt(alignedSize);
        bb.putInt(strCount);
        bb.putInt(styleCount);
        int flags = utf8 ? (origFlags | (1 << 8)) : (origFlags & ~(1 << 8));
        bb.putInt(flags & ~1); // clear SORTED flag since user may have modified strings
        bb.putInt(stringsStart);
        bb.putInt(stylesStart);

        for (int off : offsets) bb.putInt(off);
        for (int i = 0; i < styleCount; i++) bb.putInt(0);
        bb.put(strBytes);
        if (styleLen > 0) bb.put(styleData);

        return bb.array();
    }

    private static void writeLen8(ByteArrayOutputStream bo, int len) {
        if (len > 0x7F) {
            bo.write(((len >> 8) & 0x7F) | 0x80);
            bo.write(len & 0xFF);
        } else {
            bo.write(len & 0x7F);
        }
    }

    private static void writeLen16(ByteArrayOutputStream bo, int len) {
        if (len > 0x7FFF) {
            int hi = ((len >> 16) & 0x7FFF) | 0x8000;
            int lo = len & 0xFFFF;
            bo.write(hi & 0xFF); bo.write((hi >> 8) & 0xFF);
            bo.write(lo & 0xFF); bo.write((lo >> 8) & 0xFF);
        } else {
            bo.write(len & 0xFF); bo.write((len >> 8) & 0xFF);
        }
    }
}
