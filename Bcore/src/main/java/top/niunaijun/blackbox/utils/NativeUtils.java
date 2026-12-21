package top.niunaijun.blackbox.utils;

import android.os.Build;
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;


public class NativeUtils {
    public static final String TAG = "VirtualM";

    public static void copyNativeLib(File apk, File nativeLibDir) throws Exception {
        long startTime = System.currentTimeMillis();
        if (!nativeLibDir.exists()) {
            nativeLibDir.mkdirs();
        }
        try (ZipFile zipfile = new ZipFile(apk.getAbsolutePath())) {
            boolean is64 = top.niunaijun.blackbox.BlackBoxCore.is64Bit();
            String[] abis = Build.SUPPORTED_ABIS;
            if (abis != null) {
                for (String abi : abis) {
                    if (abi == null) continue;
                    boolean abi64 = abi.contains("64");
                    if (abi64 != is64) continue;
                    if (findAndCopyNativeLib(zipfile, abi, nativeLibDir)) {
                        return;
                    }
                }
            }
            if (findAndCopyNativeLib(zipfile, Build.CPU_ABI, nativeLibDir)) {
                return;
            }
            if (!is64) {
                if (findAndCopyNativeLib(zipfile, "armeabi-v7a", nativeLibDir)) {
                    return;
                }
                findAndCopyNativeLib(zipfile, "armeabi", nativeLibDir);
            }
        } finally {
            Log.d(TAG, "Done! +" + (System.currentTimeMillis() - startTime) + "ms");
        }
    }

    private static boolean findAndCopyNativeLib(ZipFile zipfile, String cpuArch, File nativeLibDir) throws Exception {
        if (cpuArch == null || cpuArch.isEmpty()) return false;
        Log.d(TAG, "Try to copy plugin's cpu arch: " + cpuArch);
        boolean findLib = false;
        boolean findSo = false;
        byte[] buffer = null;
        String libPrefix = "lib/" + cpuArch + "/";
        Enumeration<? extends ZipEntry> e = zipfile.entries();

        while (e.hasMoreElements()) {
            ZipEntry entry = e.nextElement();
            String entryName = entry.getName();
            if (!findLib && !entryName.startsWith("lib/")) {
                continue;
            }
            findLib = true;
            if (!entryName.endsWith(".so") || !entryName.startsWith(libPrefix)) {
                continue;
            }

            if (buffer == null) {
                findSo = true;
                Log.d(TAG, "Found plugin's cpu arch dir: " + cpuArch);
                buffer = new byte[16384];
            }

            String libName = entryName.substring(entryName.lastIndexOf('/') + 1);
            File libFile = new File(nativeLibDir, libName);
            if (libFile.exists() && libFile.length() == entry.getSize()) {
                libFile.setReadable(true, false);
                libFile.setExecutable(true, false);
                continue;
            }
            File tmpFile = new File(nativeLibDir, libName + ".tmp");
            try {
                try (InputStream is = zipfile.getInputStream(entry);
                     OutputStream os = new FileOutputStream(tmpFile)) {
                    copySo(buffer, is, os);
                }
                if (libFile.exists()) {
                    libFile.setWritable(true, true);
                    libFile.delete();
                }
                if (!tmpFile.renameTo(libFile)) {
                    FileUtils.copyFile(tmpFile, libFile);
                    tmpFile.delete();
                }
                libFile.setReadable(true, false);
                libFile.setExecutable(true, false);
            } catch (IOException ex) {
                if (tmpFile.exists()) tmpFile.delete();
                throw ex;
            }
        }

        if (!findLib) {
            Log.d(TAG, "Fast skip all!");
            return true;
        }
        return findSo;
    }

    private static void copySo(byte[] buffer, InputStream input, OutputStream output) throws IOException {
        BufferedInputStream bufferedInput = new BufferedInputStream(input);
        BufferedOutputStream bufferedOutput = new BufferedOutputStream(output);
        int count;
        while ((count = bufferedInput.read(buffer)) > 0) {
            bufferedOutput.write(buffer, 0, count);
        }
        bufferedOutput.flush();
    }
}
