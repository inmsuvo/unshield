package com.suvo.widgets;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Outline;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.graphics.drawable.GradientDrawable;
import android.media.MediaPlayer;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.util.AttributeSet;
import android.util.LruCache;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.TextureView;
import android.view.VelocityTracker;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.view.ViewOutlineProvider;
import android.widget.FrameLayout;
import android.widget.ImageView;

import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class PromotingSlider extends FrameLayout {

    private static final String DB_URL = "https://aizenx-1973f-default-rtdb.asia-southeast1.firebasedatabase.app/slider/data";
    private static final int PAGE_SIZE = 5;
    private static final long VIDEO_MAX_MS = 45000;
    private static final String PREFS = "suvo_slider";
    private static final long READY_TIMEOUT_MS = 15000;
    private static final boolean SHOW_DOTS = false;

    private static final LruCache<String, Bitmap> BITMAPS = new LruCache<String, Bitmap>((int) (Runtime.getRuntime().maxMemory() / 1024 / 10)) {
        @Override
        protected int sizeOf(String key, Bitmap b) { return b.getByteCount() / 1024; }
    };
    private static final ExecutorService POOL = Executors.newFixedThreadPool(4);

    private static class Item {
        String key, type, media, link;
        int order;
        boolean isVideo() { return "video".equals(type); }
    }

    private static class Slide {
        Item item;
        FrameLayout root;
        ImageView image;
        TextureView texture;
        View soundIcon;
        MediaPlayer player;
        Surface surface;
        boolean alive = true, prepared, wantPlay, failed;
        boolean sizeKnown;   // real height mil gayi
        boolean ready;       // media load ho chuka -> ab dikhana safe hai
        boolean completed;   // video poora chal chuka
        Runnable timeout;    // watchdog: load atak jaye to skip
        int height;
    }

    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private String baseUrl = "";
    private long autoMs = 5000;
    private int radius;

    private final List<Item> shown = new ArrayList<>();
    private final List<Item> allPool = new ArrayList<>();
    private int allCursor = 0;

    private int index = 0;
    private Slide cur, prev, next;   // current + pichla + agla (dono preloaded)
    private int commitDir = 1;
    private float dragX;
    private int curH = 0;            // slider ki height: 0 jab tak media ready na ho
    private boolean muted = true;
    private boolean attached, dragging, animating;

    private ValueAnimator dragAnim, heightAnim;
    private VelocityTracker velocity;
    private float downX, downY, dragStartX;
    private int touchSlop;

    private final Paint dotPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF rect = new RectF();

    private final Runnable autoRun = new Runnable() {
        @Override
        public void run() { advance(); }
    };

    public PromotingSlider(Context c) { super(c); init(c); }
    public PromotingSlider(Context c, AttributeSet a) { super(c, a); init(c); }
    public PromotingSlider(Context c, AttributeSet a, int s) { super(c, a, s); init(c); }

    private void init(Context c) {
        prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        touchSlop = ViewConfiguration.get(c).getScaledTouchSlop();
        radius = dp(0);
        setWillNotDraw(false);
        setClipChildren(true);
        setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View v, Outline o) { o.setRoundRect(0, 0, v.getWidth(), v.getHeight(), radius); }
        });
        dotPaint.setColor(Color.WHITE);
        pillPaint.setColor(Color.parseColor("#55000000"));
        if (isInEditMode()) return;
        String u = DB_URL.trim();
        while (u.endsWith("/")) u = u.substring(0, u.length() - 1);
        if (u.endsWith(".json")) u = u.substring(0, u.length() - 5);
        baseUrl = u;
        refresh();
    }

    public void setAutoSlideMillis(long ms) { autoMs = Math.max(1500, ms); }
    public void setCornerRadiusDp(int dp) { radius = dp(dp); invalidateOutline(); }

    private String keyOf(String node) { return node + "_" + baseUrl.hashCode(); }

    // ------------------------------------------------------------------ data

    private void refresh() {
        POOL.execute(new Runnable() {
            @Override
            public void run() {
                final String l = httpText(baseUrl + "/latest.json");
                final String a = httpText(baseUrl + "/all.json");
                ui.post(new Runnable() {
                    @Override
                    public void run() { onFetched(l, a); }
                });
            }
        });
    }

    private void onFetched(String l, String a) {
        if (l == null && a == null) {
            if (shown.isEmpty()) {
                String cl = prefs.getString(keyOf("latest"), null);
                String ca = prefs.getString(keyOf("all"), null);
                if (cl != null || ca != null) build(cl, ca);
            }
            return;
        }
        String oldL = prefs.getString(keyOf("latest"), null);
        String oldA = prefs.getString(keyOf("all"), null);
        String newL = l != null ? l : oldL;
        String newA = a != null ? a : oldA;
        boolean changed = !same(newL, oldL) || !same(newA, oldA);
        SharedPreferences.Editor ed = prefs.edit();
        if (newL != null) ed.putString(keyOf("latest"), newL);
        if (newA != null) ed.putString(keyOf("all"), newA);
        ed.apply();
        if (changed || shown.isEmpty()) build(newL, newA);
    }

    private static boolean same(String a, String b) { return a == null ? b == null : a.equals(b); }

    private List<Item> parse(String json) {
        final List<Item> out = new ArrayList<>();
        if (json == null) return out;
        try {
            Object v = new JSONTokener(json).nextValue();
            if (v instanceof JSONObject) {
                JSONObject o = (JSONObject) v;
                Iterator<String> it = o.keys();
                while (it.hasNext()) {
                    String k = it.next();
                    addItem(out, o.optJSONObject(k), k);
                }
            } else if (v instanceof JSONArray) {
                JSONArray arr = (JSONArray) v;
                for (int i = 0; i < arr.length(); i++) addItem(out, arr.optJSONObject(i), String.format("%08d", i));
            }
        } catch (Exception ignored) { }
        Collections.sort(out, new Comparator<Item>() {
            @Override
            public int compare(Item x, Item y) {
                if (x.order != y.order) return x.order < y.order ? -1 : 1;
                return x.key.compareTo(y.key);
            }
        });
        return out;
    }

    private void addItem(List<Item> out, JSONObject j, String key) {
        if (j == null) return;
        if (!j.optBoolean("active", true)) return;
        String media = j.optString("media", "").trim();
        if (media.length() == 0) return;
        Item it = new Item();
        it.key = key;
        it.media = media;
        it.link = j.optString("link", "").trim();
        it.order = j.optInt("order", 1000000);
        String t = j.optString("type", "").trim().toLowerCase();
        if (t.length() == 0) {
            String m = media.toLowerCase();
            boolean vid = m.contains(".mp4") || m.contains(".webm") || m.contains(".3gp") || m.contains(".mkv") || m.contains(".m3u8") || m.contains(".mov");
            t = vid ? "video" : "image";
        }
        it.type = t;
        out.add(it);
    }

    private void build(String latestJson, String allJson) {
        ui.removeCallbacks(autoRun);
        cancelAnims();
        discardAll();
        dragging = false;
        animating = false;

        List<Item> latest = parse(latestJson);
        List<Item> all = parse(allJson);
        Set<String> seen = new HashSet<>();
        for (Item i : latest) seen.add(i.media);
        shown.clear();
        allPool.clear();
        allCursor = 0;
        shown.addAll(latest);
        for (Item i : all) if (!seen.contains(i.media)) allPool.add(i);
        Collections.shuffle(allPool);
        if (latest.isEmpty()) loadNextPage();
        index = 0;
        curH = 0;
        if (shown.isEmpty()) {
            setVisibility(GONE);
            requestLayout();
            return;
        }
        setVisibility(VISIBLE);
        requestLayout();
        if (attached) showIndex(0);
    }

    private void loadNextPage() {
        int end = Math.min(allCursor + PAGE_SIZE, allPool.size());
        for (int i = allCursor; i < end; i++) shown.add(allPool.get(i));
        allCursor = end;
        invalidate();
    }

    private void maybeLoadMore() {
        if (index >= shown.size() - 2 && allCursor < allPool.size()) loadNextPage();
    }

    private int getWidthSafe() {
        int w = getWidth();
        if (w <= 0) w = getResources().getDisplayMetrics().widthPixels;
        return w;
    }

    private int defaultHeight() { return getWidthSafe() * 9 / 16; }

    // ------------------------------------------------------- slide lifecycle

    private void discard(Slide s) {
        if (s == null) return;
        stopSlide(s);
        if (s.root != null && s.root.getParent() == this) removeView(s.root);
    }

    private void discardAll() {
        discard(cur);
        discard(prev);
        discard(next);
        cur = null;
        prev = null;
        next = null;
        removeAllViews();
    }

    private Slide slotFor(int dir) { return dir == 1 ? next : prev; }

    private void showIndex(int i) {
        cancelAnims();
        discardAll();
        index = i;
        cur = createSlide(shown.get(i));
        addView(cur.root, new LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Ready nahi hai to height 0 rahegi, ready hote hi badhegi
        curH = cur.ready ? cur.height : 0;
        requestLayout();

        playSlide(cur);
        if (cur.ready) scheduleAuto();
        maybeLoadMore();
        ensureNeighbors();
    }

    // Pichla aur agla slide pehle se load karke ready rakho
    private void ensureNeighbors() {
        int n = shown.size();
        if (cur == null || n < 2) {
            discard(prev);
            discard(next);
            prev = null;
            next = null;
            return;
        }
        next = ensureSlot(next, 1);
        prev = ensureSlot(prev, -1);
    }

    private Slide ensureSlot(Slide s, int dir) {
        int n = shown.size();
        Item want = shown.get(((index + dir) % n + n) % n);
        if (s != null && s.alive && s.item == want) return s;
        discard(s);
        Slide ns = createSlide(want);
        addView(ns.root, new LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        ns.root.setTranslationX(dir * getWidthSafe());
        return ns;
    }

    private void resetNeighborPositions() {
        int w = getWidthSafe();
        if (next != null) next.root.setTranslationX(w);
        if (prev != null) prev.root.setTranslationX(-w);
    }

    private Slide createSlide(Item item) {
        final Slide s = new Slide();
        s.item = item;
        s.height = defaultHeight();
        s.root = new FrameLayout(getContext());
        s.root.setBackgroundColor(Color.TRANSPARENT);

        if (item.isVideo()) {
            s.texture = new TextureView(getContext());
            s.texture.setOpaque(false);
            s.root.addView(s.texture, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, s.height, Gravity.TOP));
            s.texture.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
                @Override
                public void onSurfaceTextureAvailable(SurfaceTexture st, int w, int h) {
                    if (!s.alive) return;
                    Surface sf = new Surface(st);
                    s.surface = sf;
                    if (s.player != null) {
                        try { s.player.setSurface(sf); } catch (Exception ignored) { }
                        maybeStart(s);
                    }
                }
                @Override
                public void onSurfaceTextureSizeChanged(SurfaceTexture st, int w, int h) { }
                @Override
                public boolean onSurfaceTextureDestroyed(SurfaceTexture st) {
                    if (s.player != null) { try { s.player.setSurface(null); } catch (Exception ignored) { } }
                    if (s.surface != null) { s.surface.release(); s.surface = null; }
                    return true;
                }
                @Override
                public void onSurfaceTextureUpdated(SurfaceTexture st) { }
            });
            // Player surface ka wait nahi karta: turant prepare shuru
            startPlayer(s);
            s.soundIcon = createSoundIcon();
            FrameLayout.LayoutParams sLp = new FrameLayout.LayoutParams(dp(34), dp(34), Gravity.TOP | Gravity.END);
            sLp.setMargins(dp(10), dp(10), dp(10), dp(10));
            s.root.addView(s.soundIcon, sLp);
            s.soundIcon.setOnClickListener(new OnClickListener() {
                @Override
                public void onClick(View v) {
                    muted = !muted;
                    float vol = muted ? 0f : 1f;
                    if (cur != null && cur.player != null) {
                        try { cur.player.setVolume(vol, vol); } catch (Exception ignored) { }
                    }
                    updateSoundIcon(cur);
                    updateSoundIcon(prev);
                    updateSoundIcon(next);
                }
            });
        } else {
            s.image = new ImageView(getContext());
            s.image.setBackgroundColor(Color.TRANSPARENT);
            s.image.setScaleType(ImageView.ScaleType.FIT_XY);
            s.root.addView(s.image, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, s.height, Gravity.TOP));
            loadImage(s);
        }
        if (!s.ready) armTimeout(s);
        return s;
    }

    private View createSoundIcon() {
        View v = new View(getContext()) {
            private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG) {{ setColor(Color.WHITE); setStyle(Paint.Style.FILL); }};
            private final Paint stroke = new Paint(Paint.ANTI_ALIAS_FLAG) {{ setColor(Color.WHITE); setStyle(Paint.Style.STROKE); setStrokeWidth(dpF(2f)); setStrokeCap(Paint.Cap.ROUND); setStrokeJoin(Paint.Join.ROUND); }};
            private final Path speaker = new Path();
            @Override
            protected void onDraw(Canvas canvas) {
                super.onDraw(canvas);
                float w = getWidth(), h = getHeight();
                float cx = w * 0.5f, cy = h * 0.5f;
                float sp = Math.min(w, h) * 0.62f;
                speaker.reset();
                float leftX = cx - sp * 0.42f;
                float boxTop = cy - sp * 0.15f;
                float boxBot = cy + sp * 0.15f;
                float coneX = cx - sp * 0.08f;
                speaker.moveTo(leftX, boxTop);
                speaker.lineTo(coneX - sp * 0.10f, boxTop);
                speaker.lineTo(coneX + sp * 0.02f, cy - sp * 0.42f);
                speaker.lineTo(coneX + sp * 0.02f, cy + sp * 0.42f);
                speaker.lineTo(coneX - sp * 0.10f, boxBot);
                speaker.lineTo(leftX, boxBot);
                speaker.close();
                canvas.drawPath(speaker, fill);
                float startX = cx + sp * 0.05f;
                if (!muted) {
                    float r1 = sp * 0.20f;
                    canvas.drawArc(startX - r1, cy - r1, startX + r1, cy + r1, -55, 110, false, stroke);
                    float r2 = sp * 0.38f;
                    canvas.drawArc(startX - r2, cy - r2, startX + r2, cy + r2, -55, 110, false, stroke);
                } else {
                    float d = sp * 0.18f;
                    float mx = cx + sp * 0.30f;
                    canvas.drawLine(mx - d, cy - d, mx + d, cy + d, stroke);
                    canvas.drawLine(mx - d, cy + d, mx + d, cy - d, stroke);
                }
            }
        };
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#99000000"));
        bg.setCornerRadius(dpF(17f));
        v.setBackground(bg);
        return v;
    }

    private void updateSoundIcon(Slide s) { if (s != null && s.soundIcon != null) s.soundIcon.invalidate(); }

    // ------------------------------------------------------- ready / failed

    private void armTimeout(final Slide s) {
        s.timeout = new Runnable() {
            @Override
            public void run() { if (s.alive && !s.ready) onSlideFailed(s); }
        };
        ui.postDelayed(s.timeout, READY_TIMEOUT_MS);
    }

    private void onSlideReady(Slide s) {
        if (!s.alive || s.failed) return;
        boolean first = !s.ready;
        s.ready = true;
        if (s.timeout != null) { ui.removeCallbacks(s.timeout); s.timeout = null; }
        if (s == cur) {
            if (!dragging && !animating) animateHeightTo(s.height);
            if (first) scheduleAuto();
        }
    }

    // Media fail hua -> list se hata do, aage badho
    private void onSlideFailed(final Slide s) {
        if (!s.alive || s.failed) return;
        s.failed = true;
        s.ready = false;
        ui.post(new Runnable() {
            @Override
            public void run() {
                if (!s.alive) return;
                if (dragging || animating) { ui.postDelayed(this, 300); return; }
                int pos = shown.indexOf(s.item);
                if (pos < 0) return;
                boolean wasCur = (s == cur);
                shown.remove(pos);
                if (shown.isEmpty()) {
                    ui.removeCallbacks(autoRun);
                    cancelAnims();
                    discardAll();
                    curH = 0;
                    setVisibility(GONE);
                    requestLayout();
                    return;
                }
                if (pos < index) index--;
                if (index >= shown.size()) index = 0;
                if (wasCur) {
                    showIndex(index);
                } else {
                    maybeLoadMore();
                    ensureNeighbors();
                }
            }
        });
    }

    // ------------------------------------------------------------------ video

    private void startPlayer(final Slide s) {
        if (!s.alive) return;
        try {
            MediaPlayer mp = new MediaPlayer();
            s.player = mp;
            mp.setDataSource(s.item.media);
            if (s.surface != null) mp.setSurface(s.surface);
            float vol = muted ? 0f : 1f;
            mp.setVolume(vol, vol);
            mp.setOnVideoSizeChangedListener(new MediaPlayer.OnVideoSizeChangedListener() {
                @Override
                public void onVideoSizeChanged(MediaPlayer m, int vw, int vh) { applyVideoSize(s, vw, vh); }
            });
            mp.setOnPreparedListener(new MediaPlayer.OnPreparedListener() {
                @Override
                public void onPrepared(MediaPlayer m) {
                    if (!s.alive) return;
                    s.prepared = true;
                    if (!s.sizeKnown) applyVideoSize(s, m.getVideoWidth(), m.getVideoHeight());
                    if (!s.sizeKnown) { onSlideFailed(s); return; }
                    onSlideReady(s);
                    maybeStart(s);
                }
            });
            mp.setOnCompletionListener(new MediaPlayer.OnCompletionListener() {
                @Override
                public void onCompletion(MediaPlayer m) { s.completed = true; if (s == cur) advance(); }
            });
            mp.setOnErrorListener(new MediaPlayer.OnErrorListener() {
                @Override
                public boolean onError(MediaPlayer m, int what, int extra) {
                    onSlideFailed(s);
                    return true;
                }
            });
            mp.prepareAsync();
        } catch (Exception e) {
            onSlideFailed(s);
        }
    }

    // Surface + prepared dono ho tabhi play / pehla frame dikhao
    private void maybeStart(Slide s) {
        if (s == null || s.player == null || !s.prepared || s.surface == null) return;
        try {
            if (s.wantPlay && attached) { if (!s.player.isPlaying()) s.player.start(); }
            else s.player.seekTo(1);
        } catch (Exception ignored) { }
    }

    private void applyVideoSize(Slide s, int vw, int vh) {
        if (!s.alive || vw <= 0 || vh <= 0) return;
        int h = getWidthSafe() * vh / vw;
        s.height = h;
        s.sizeKnown = true;
        ViewGroup.LayoutParams lp = s.texture.getLayoutParams();
        lp.height = h;
        s.texture.setLayoutParams(lp);
        if (s.ready) onSlideReady(s);   // size baad me badli to height update
    }

    private void playSlide(Slide s) {
        if (s == null) return;
        s.wantPlay = true;
        maybeStart(s);
    }

    private void pauseSlide(Slide s) {
        if (s == null) return;
        s.wantPlay = false;
        if (s.player != null && s.prepared) { try { if (s.player.isPlaying()) s.player.pause(); } catch (Exception ignored) { } }
    }

    private void stopSlide(Slide s) {
        if (s == null) return;
        s.alive = false;
        if (s.timeout != null) { ui.removeCallbacks(s.timeout); s.timeout = null; }
        if (s.player != null) {
            try { s.player.stop(); } catch (Exception ignored) { }
            try { s.player.release(); } catch (Exception ignored) { }
            s.player = null;
        }
        if (s.surface != null) { s.surface.release(); s.surface = null; }
    }

    // ------------------------------------------------------------------ image

    private void loadImage(final Slide s) {
        final String url = s.item.media;
        Bitmap cached = BITMAPS.get(url);
        if (cached != null) { setImage(s, cached); return; }
        final int target = Math.max(getWidthSafe(), 720);
        POOL.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    byte[] data = httpBytes(url);
                    BitmapFactory.Options o = new BitmapFactory.Options();
                    o.inJustDecodeBounds = true;
                    BitmapFactory.decodeByteArray(data, 0, data.length, o);
                    int sample = 1;
                    while (o.outWidth / (sample * 2) >= target) sample *= 2;
                    BitmapFactory.Options o2 = new BitmapFactory.Options();
                    o2.inSampleSize = sample;
                    final Bitmap b = BitmapFactory.decodeByteArray(data, 0, data.length, o2);
                    if (b == null) {
                        ui.post(new Runnable() {
                            @Override public void run() { onSlideFailed(s); }
                        });
                        return;
                    }
                    ui.post(new Runnable() {
                        @Override
                        public void run() {
                            BITMAPS.put(url, b);
                            setImage(s, b);
                        }
                    });
                } catch (Exception e) {
                    ui.post(new Runnable() {
                        @Override public void run() { onSlideFailed(s); }
                    });
                }
            }
        });
    }

    private void setImage(Slide s, Bitmap b) {
        if (!s.alive || b.getWidth() <= 0) return;
        s.image.setImageBitmap(b);
        int h = getWidthSafe() * b.getHeight() / b.getWidth();
        s.height = h;
        s.sizeKnown = true;
        ViewGroup.LayoutParams lp = s.image.getLayoutParams();
        lp.height = h;
        s.image.setLayoutParams(lp);
        onSlideReady(s);
    }

    // ----------------------------------------------------------- height / auto

    private void animateHeightTo(int to) {
        if (to == curH) return;
        if (heightAnim != null) heightAnim.cancel();
        heightAnim = ValueAnimator.ofInt(curH, to);
        heightAnim.setDuration(220);
        heightAnim.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator a) { curH = (Integer) a.getAnimatedValue(); requestLayout(); }
        });
        heightAnim.start();
    }

    private void scheduleAuto() {
        ui.removeCallbacks(autoRun);
        if (!attached || cur == null || !cur.ready || shown.size() < 2 || dragging || animating) return;
        long d = cur.completed ? 300 : (cur.item.isVideo() ? VIDEO_MAX_MS : autoMs);
        ui.postDelayed(autoRun, d);
    }

    // ------------------------------------------------------------- navigation

    private void advance() {
        if (!attached || cur == null || shown.size() < 2) return;
        if (dragging || animating) {
            ui.removeCallbacks(autoRun);
            ui.postDelayed(autoRun, 500);
            return;
        }
        // Agla slide ready nahi hai to thoda ruk kar dobara try karo
        if (next == null || !next.ready) {
            ui.removeCallbacks(autoRun);
            ui.postDelayed(autoRun, 400);
            return;
        }
        dragging = true;
        commitDir = 1;
        dragX = 0;
        animateDrag(-getWidthSafe(), true);
    }

    private void applyDrag(float dx) {
        if (cur == null) return;
        int w = getWidthSafe();
        dx = Math.max(-w, Math.min(w, dx));
        dragX = dx;
        int dir = dx < 0 ? 1 : -1;
        Slide t = dx == 0 ? null : slotFor(dir);
        Slide other = slotFor(-dir);
        if (other != null) other.root.setTranslationX(-dir * w);

        if (t == null || !t.ready) {
            // us side ka slide ready nahi -> halka sa rubber-band, slide nahi hoga
            cur.root.setTranslationX(dx * 0.15f);
            if (t != null) t.root.setTranslationX(dir * w);
            curH = cur.height;
            requestLayout();
            return;
        }
        cur.root.setTranslationX(dx);
        t.root.setTranslationX(dx + dir * w);
        float f = Math.abs(dx) / (float) w;
        curH = (int) (cur.height + (t.height - cur.height) * f);
        requestLayout();
    }

    private void animateDrag(final float to, final boolean commit) {
        animating = true;
        if (dragAnim != null) dragAnim.cancel();
        final boolean[] cancelled = {false};
        dragAnim = ValueAnimator.ofFloat(dragX, to);
        dragAnim.setDuration(250);
        dragAnim.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override
            public void onAnimationUpdate(ValueAnimator a) { applyDrag((Float) a.getAnimatedValue()); }
        });
        dragAnim.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationCancel(Animator a) { cancelled[0] = true; }
            @Override
            public void onAnimationEnd(Animator a) {
                if (cancelled[0] || cur == null) return;
                animating = false;
                dragging = false;
                if (commit) commitSlot(commitDir); else dropDrag();
            }
        });
        dragAnim.start();
    }

    private void commitSlot(int dir) {
        Slide t = slotFor(dir);
        if (t == null || !t.ready) { dropDrag(); return; }
        Slide old = cur;
        Slide oldOpp = slotFor(-dir);
        int n = shown.size();

        cur = t;
        // image wala purana slide wapas neighbor ban sakta hai (video nahi)
        boolean reuse = old != null && !old.item.isVideo();
        if (dir == 1) { next = null; prev = reuse ? old : null; }
        else { prev = null; next = reuse ? old : null; }
        if (!reuse) discard(old);
        discard(oldOpp);

        index = ((index + dir) % n + n) % n;
        cur.root.setTranslationX(0);
        dragX = 0;
        curH = cur.height;
        requestLayout();
        playSlide(cur);
        scheduleAuto();
        maybeLoadMore();
        ensureNeighbors();
        resetNeighborPositions();
    }

    private void dropDrag() {
        if (cur != null) { cur.root.setTranslationX(0); curH = cur.height; }
        resetNeighborPositions();
        dragX = 0;
        requestLayout();
        scheduleAuto();
    }

    private void finishDrag(float vx) {
        int w = getWidthSafe();
        int dir = dragX < 0 ? 1 : -1;
        Slide t = slotFor(dir);
        boolean commit = t != null && t.ready && (Math.abs(dragX) > w / 4f || (Math.abs(vx) > 1200 && (vx < 0) == (dragX < 0)));
        commitDir = dir;
        animateDrag(commit ? dir * -w : 0, commit);
    }

    // ------------------------------------------------------------------ touch

    @Override
    public boolean dispatchTouchEvent(MotionEvent e) {
        if (e.getActionMasked() == MotionEvent.ACTION_DOWN) {
            if (velocity != null) velocity.recycle();
            velocity = VelocityTracker.obtain();
            downX = e.getX();
            downY = e.getY();
            ui.removeCallbacks(autoRun);
        }
        if (velocity != null) velocity.addMovement(e);
        boolean handled = super.dispatchTouchEvent(e);
        int act = e.getActionMasked();
        // child (sound icon) ne touch le liya ho tab bhi auto-slide wapas chalu
        if ((act == MotionEvent.ACTION_UP || act == MotionEvent.ACTION_CANCEL) && !dragging && !animating) scheduleAuto();
        return handled;
    }

    @Override
    public boolean onInterceptTouchEvent(MotionEvent e) {
        if (animating) return true;
        if (shown.size() < 2) return false;
        if (e.getActionMasked() == MotionEvent.ACTION_MOVE) {
            float dx = e.getX() - downX;
            float dy = e.getY() - downY;
            if (Math.abs(dx) > touchSlop && Math.abs(dx) > Math.abs(dy)) {
                dragging = true;
                dragStartX = e.getX();
                if (getParent() != null) getParent().requestDisallowInterceptTouchEvent(true);
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean onTouchEvent(MotionEvent e) {
        if (animating) return true;
        switch (e.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                return true;
            case MotionEvent.ACTION_MOVE:
                if (!dragging && shown.size() > 1) {
                    float dx = e.getX() - downX;
                    float dy = e.getY() - downY;
                    if (Math.abs(dx) > touchSlop && Math.abs(dx) > Math.abs(dy)) {
                        dragging = true;
                        dragStartX = e.getX();
                        if (getParent() != null) getParent().requestDisallowInterceptTouchEvent(true);
                    }
                }
                if (dragging) applyDrag(e.getX() - dragStartX);
                return true;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_CANCEL:
                if (dragging) {
                    float vx = 0;
                    if (velocity != null) { velocity.computeCurrentVelocity(1000); vx = velocity.getXVelocity(); }
                    finishDrag(vx);
                } else {
                    if (e.getActionMasked() == MotionEvent.ACTION_UP && Math.abs(e.getX() - downX) < touchSlop && Math.abs(e.getY() - downY) < touchSlop && cur != null && cur.ready) openLink(cur.item);
                    scheduleAuto();
                }
                return true;
        }
        return true;
    }

    private void openLink(Item it) {
        if (it == null || it.link.length() == 0) return;
        try {
            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(it.link));
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            getContext().startActivity(i);
        } catch (Exception ignored) { }
    }

    // ----------------------------------------------------------------- layout

    @Override
    protected void onMeasure(int wSpec, int hSpec) {
        int w = MeasureSpec.getSize(wSpec);
        int count = getChildCount();
        for (int i = 0; i < count; i++) {
            getChildAt(i).measure(MeasureSpec.makeMeasureSpec(w, MeasureSpec.EXACTLY), MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED));
        }
        // curH 0 hai to widget bilkul nahi dikhega (loading bhi nahi)
        setMeasuredDimension(w, Math.max(0, curH));
    }

    @Override
    protected void onLayout(boolean changed, int l, int t, int r, int b) {
        int w = r - l;
        for (int i = 0; i < getChildCount(); i++) {
            View c = getChildAt(i);
            c.layout(0, 0, w, c.getMeasuredHeight());
        }
    }

    @Override
    protected void onSizeChanged(int w, int h, int ow, int oh) {
        super.onSizeChanged(w, h, ow, oh);
        if (w != ow && !dragging && !animating) resetNeighborPositions();
    }

    @Override
    protected void dispatchDraw(Canvas canvas) {
        super.dispatchDraw(canvas);
        int n = shown.size();
        if (!SHOW_DOTS || n < 2 || curH <= 0 || cur == null || !cur.ready) return;
        int vis = Math.min(n, 7);
        int start = Math.max(0, Math.min(index - 3, n - vis));
        float r = dp(3);
        float gap = dp(6);
        float activeW = dp(14);
        float total = (vis - 1) * (2 * r + gap) + activeW;
        float pad = dp(8);
        float cx = (getWidth() - total) / 2f;
        float cy = getHeight() - dp(14);
        rect.set(cx - pad, cy - r - dp(4), cx + total + pad, cy + r + dp(4));
        canvas.drawRoundRect(rect, dp(10), dp(10), pillPaint);
        float x = cx;
        for (int k = 0; k < vis; k++) {
            boolean on = (start + k) == index;
            float width = on ? activeW : 2 * r;
            dotPaint.setAlpha(on ? 255 : 130);
            rect.set(x, cy - r, x + width, cy + r);
            canvas.drawRoundRect(rect, r, r, dotPaint);
            x += width + gap;
        }
    }

    
    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        attached = true;
        if (!shown.isEmpty() && cur == null) showIndex(index);
    }

    @Override
    protected void onDetachedFromWindow() {
        attached = false;
        ui.removeCallbacks(autoRun);
        cancelAnims();
        discardAll();
        animating = false;
        dragging = false;
        super.onDetachedFromWindow();
    }

    @Override
    protected void onWindowVisibilityChanged(int visibility) {
        super.onWindowVisibilityChanged(visibility);
        if (visibility != VISIBLE) { ui.removeCallbacks(autoRun); pauseSlide(cur); }
        else if (cur != null) { playSlide(cur); scheduleAuto(); }
    }

    private void cancelAnims() { if (dragAnim != null) dragAnim.cancel(); if (heightAnim != null) heightAnim.cancel(); }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    private float dpF(float v) { return v * getResources().getDisplayMetrics().density; }

    private static String httpText(String u) {
        try { return new String(httpBytes(u), "UTF-8"); } catch (Exception e) { return null; }
    }

    private static byte[] httpBytes(String u) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection();
        c.setConnectTimeout(10000);
        c.setReadTimeout(15000);
        c.setUseCaches(false);
        if (c.getResponseCode() != 200) { c.disconnect(); throw new Exception("HTTP " + c.getResponseCode()); }
        InputStream in = c.getInputStream();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        in.close();
        c.disconnect();
        return out.toByteArray();
    }
}
