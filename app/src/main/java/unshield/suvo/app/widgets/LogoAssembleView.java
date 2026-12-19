package unshield.suvo.app.widgets;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.content.Context;
import android.content.res.TypedArray;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;
import android.view.animation.DecelerateInterpolator;
import android.view.animation.LinearInterpolator;
import android.view.animation.OvershootInterpolator;

import unshield.suvo.app.R;

public class LogoAssembleView extends View {

    public interface OnFinishListener { void onFinish(); }

    private static final float VIEWPORT = 108f;
    private static final int DEFAULT_PRIMARY = 0xFFF4F1EA;
    private static final int DEFAULT_ORANGE = 0xFFFF4D2E;
    private static final long TOTAL_MS = 1800;

    private static class Piece {
        final RectF rect;
        final int color;
        final float fromDx, fromDy, fromRot;
        final float start, dur; // 0..1 of total timeline

        Piece(float l, float t, float r, float b, int color,
              float fromDx, float fromDy, float fromRot,
              float start, float dur) {
            this.rect = new RectF(l, t, r, b);
            this.color = color;
            this.fromDx = fromDx;
            this.fromDy = fromDy;
            this.fromRot = fromRot;
            this.start = start;
            this.dur = dur;
        }
    }

    private final int primaryColor;
    private final int accentColor;
    private final Piece[] pieces;

    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final OvershootInterpolator overshoot = new OvershootInterpolator(1.6f);
    private final DecelerateInterpolator decel = new DecelerateInterpolator(2f);

    private float progress = 0f;
    private ValueAnimator animator;
    private OnFinishListener finishListener;

    public LogoAssembleView(Context c) {
        this(c, null);
    }

    public LogoAssembleView(Context c, AttributeSet a) {
        this(c, a, 0);
    }

    public LogoAssembleView(Context c, AttributeSet a, int s) {
        super(c, a, s);
        int pColor = DEFAULT_PRIMARY;
        int aColor = DEFAULT_ORANGE;
        if (a != null) {
            TypedArray ta = c.obtainStyledAttributes(a, R.styleable.LogoAssembleView, s, 0);
            try {
                pColor = ta.getColor(R.styleable.LogoAssembleView_logoPrimaryColor, DEFAULT_PRIMARY);
                aColor = ta.getColor(R.styleable.LogoAssembleView_logoAccentColor, DEFAULT_ORANGE);
            } finally {
                ta.recycle();
            }
        }
        this.primaryColor = pColor;
        this.accentColor = aColor;
        this.pieces = new Piece[]{
                new Piece(29f, 27f, 42f, 81f, primaryColor, -80, 0, 0, 0.00f, 0.38f),
                new Piece(66f, 27f, 79f, 81f, primaryColor, 80, 0, 0, 0.08f, 0.38f),
                new Piece(29f, 68f, 79f, 81f, primaryColor, 0, 75, 0, 0.20f, 0.36f),
                new Piece(29f, 27f, 47f, 36f, primaryColor, -35, -60, -18, 0.40f, 0.28f),
                new Piece(61f, 27f, 79f, 36f, primaryColor, 35, -60, 18, 0.48f, 0.28f),
                new Piece(48f, 45f, 60f, 59f, accentColor, 0, 0, 90, 0.66f, 0.34f),
        };
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int desired = Math.round(320f * getResources().getDisplayMetrics().density);
        int w = resolveSize(desired, widthMeasureSpec);
        int h = resolveSize(desired, heightMeasureSpec);
        int size = Math.min(w, h);
        setMeasuredDimension(size, size);
    }

    public void setOnFinishListener(OnFinishListener l) { this.finishListener = l; }

    public void startAnimation(long startDelayMs) {
        if (animator != null) {
            animator.removeAllListeners();
            animator.cancel();
        }
        progress = 0f;
        animator = ValueAnimator.ofFloat(0f, 1f);
        animator.setDuration(TOTAL_MS);
        animator.setStartDelay(startDelayMs);
        animator.setInterpolator(new LinearInterpolator());
        animator.addUpdateListener(a -> {
            progress = (float) a.getAnimatedValue();
            invalidate();
        });
        animator.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animation) {
                if (finishListener != null) finishListener.onFinish();
            }
        });
        animator.start();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);

        float scale = Math.min(getWidth(), getHeight()) / VIEWPORT;
        float offX = (getWidth() - VIEWPORT * scale) / 2f;
        float offY = (getHeight() - VIEWPORT * scale) / 2f;

        canvas.save();
        canvas.translate(offX, offY);
        canvas.scale(scale, scale);

        for (Piece p : pieces) {
            float local = (progress - p.start) / p.dur;
            local = Math.max(0f, Math.min(1f, local));
            if (local <= 0f) continue;

            float move = decel.getInterpolation(local);
            float pop = overshoot.getInterpolation(local);

            float dx = p.fromDx * (1f - move);
            float dy = p.fromDy * (1f - move);
            float rot = p.fromRot * (1f - pop);
            float s = 0.4f + 0.6f * pop;

            paint.setColor(p.color);
            paint.setAlpha((int) (255 * Math.min(1f, local * 2.5f)));

            canvas.save();
            canvas.translate(dx, dy);
            canvas.rotate(rot, p.rect.centerX(), p.rect.centerY());
            canvas.scale(s, s, p.rect.centerX(), p.rect.centerY());
            canvas.drawRect(p.rect, paint);
            canvas.restore();
        }

        canvas.restore();
    }

    @Override
    protected void onDetachedFromWindow() {
        if (animator != null) {
            animator.removeAllListeners();
            animator.cancel();
        }
        super.onDetachedFromWindow();
    }
}
