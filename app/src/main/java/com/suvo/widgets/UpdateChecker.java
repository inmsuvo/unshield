package com.suvo.widgets;

import android.app.Activity;
import android.content.pm.PackageInfo;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

import unshield.suvo.app.FortifyExecutors;

/**
 * Checks GitHub Releases (/releases/latest) on the shared IO pool and notifies
 * the caller on the UI thread so Fortify's own Compose dialog can display it.
 */
public final class UpdateChecker {

    public interface Callback {
        void onUpdateAvailable(String title, String tag, String changelog, String pageUrl);
    }

    private UpdateChecker() {}

    public static void check(final Activity activity, final String repoUrl, final Callback callback) {
        if (activity == null || repoUrl == null || callback == null) return;
        FortifyExecutors.IO.execute(() -> {
            HttpURLConnection conn = null;
            try {
                String[] parts = parseRepo(repoUrl);
                if (parts == null) return;

                String api = "https://api.github.com/repos/" + parts[0] + "/" + parts[1] + "/releases/latest";
                conn = (HttpURLConnection) new URL(api).openConnection();
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(10000);
                conn.setReadTimeout(10000);
                conn.setRequestProperty("Accept", "application/vnd.github+json");
                conn.setRequestProperty("User-Agent", "Fortify-UpdateChecker");

                if (conn.getResponseCode() != 200) return;

                StringBuilder sb = new StringBuilder();
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) sb.append(line);
                }

                JSONObject json = new JSONObject(sb.toString());
                final String tag = json.optString("tag_name", "").trim();
                final String rawName = json.optString("name", "").trim();
                final String body = json.optString("body", "").trim();
                final String pageUrl = json.optString("html_url", repoUrl).trim();

                if (tag.isEmpty()) return;

                PackageInfo pi = activity.getPackageManager().getPackageInfo(activity.getPackageName(), 0);
                String current = pi.versionName == null ? "0" : pi.versionName;

                if (compareVersions(current, tag) < 0) {
                    final String title = rawName.isEmpty() ? ("Fortify " + tag) : rawName;
                    final String notes = body.isEmpty() ? "A newer version of Fortify is available." : body;
                    final String targetUrl = pageUrl.isEmpty() ? repoUrl : pageUrl;
                    activity.runOnUiThread(() -> {
                        if (!activity.isFinishing() && !activity.isDestroyed()) {
                            callback.onUpdateAvailable(title, tag, notes, targetUrl);
                        }
                    });
                }
            } catch (Exception ignored) {
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }

    private static String[] parseRepo(String url) {
        if (url == null) return null;
        String u = url.trim();
        int i = u.indexOf("github.com/");
        if (i < 0) return null;
        u = u.substring(i + "github.com/".length());
        String[] p = u.split("/");
        if (p.length < 2) return null;
        String repo = p[1];
        if (repo.endsWith(".git")) repo = repo.substring(0, repo.length() - 4);
        if (p[0].isEmpty() || repo.isEmpty()) return null;
        return new String[]{p[0], repo};
    }

    // returns <0 if a < b, 0 if equal, >0 if a > b
    public static int compareVersions(String a, String b) {
        String[] pa = clean(a).split("\\.");
        String[] pb = clean(b).split("\\.");
        int len = Math.max(pa.length, pb.length);
        for (int i = 0; i < len; i++) {
            int na = i < pa.length ? toInt(pa[i]) : 0;
            int nb = i < pb.length ? toInt(pb[i]) : 0;
            if (na != nb) return na < nb ? -1 : 1;
        }
        return 0;
    }

    private static String clean(String v) {
        if (v == null) return "0";
        v = v.trim();
        if (v.startsWith("v") || v.startsWith("V")) v = v.substring(1);
        int dash = v.indexOf('-');
        if (dash > 0) v = v.substring(0, dash);
        return v;
    }

    private static int toInt(String s) {
        StringBuilder d = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (Character.isDigit(c)) d.append(c);
            else break;
        }
        if (d.length() == 0) return 0;
        try {
            return Integer.parseInt(d.toString());
        } catch (Exception e) {
            return 0;
        }
    }
}
