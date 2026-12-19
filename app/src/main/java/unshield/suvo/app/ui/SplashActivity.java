package unshield.suvo.app.ui;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.os.Bundle;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.splashscreen.SplashScreen;
import androidx.core.view.WindowCompat;
import androidx.core.view.WindowInsetsControllerCompat;

import unshield.suvo.app.R;
import unshield.suvo.app.widgets.LogoAssembleView;

public class SplashActivity extends AppCompatActivity {

    @Override
    protected void attachBaseContext(Context newBase) {
        SharedPreferences sp = newBase.getSharedPreferences("fortify_theme_prefs", Context.MODE_PRIVATE);
        String saved = sp.getString("theme_mode", "system");
        if ("dark".equals(saved) || "light".equals(saved)) {
            Configuration cfg = new Configuration(newBase.getResources().getConfiguration());
            int nightBit = "dark".equals(saved) ? Configuration.UI_MODE_NIGHT_YES : Configuration.UI_MODE_NIGHT_NO;
            cfg.uiMode = (cfg.uiMode & ~Configuration.UI_MODE_NIGHT_MASK) | nightBit;
            super.attachBaseContext(newBase.createConfigurationContext(cfg));
        } else {
            super.attachBaseContext(newBase);
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        FortifyThemeState.INSTANCE.ensureLoaded(this);
        SplashScreen.installSplashScreen(this);

        boolean dark = FortifyThemeState.INSTANCE.isDark(this);
        setTheme(dark ? R.style.Theme_Fortify_Dark : R.style.Theme_Fortify_Light);

        super.onCreate(savedInstanceState);
        WindowCompat.setDecorFitsSystemWindows(getWindow(), false);

        WindowInsetsControllerCompat insetsCtrl =
                WindowCompat.getInsetsController(getWindow(), getWindow().getDecorView());
        if (insetsCtrl != null) {
            insetsCtrl.setAppearanceLightStatusBars(!dark);
            insetsCtrl.setAppearanceLightNavigationBars(!dark);
        }

        setContentView(R.layout.activity_splash);

        LogoAssembleView logo = findViewById(R.id.logo_assemble);
        logo.setOnFinishListener(() -> {
            if (isFinishing() || isDestroyed()) return;
            startActivity(new Intent(this, MainActivity.class));
            overridePendingTransition(android.R.anim.fade_in, android.R.anim.fade_out);
            finish();
        });
        logo.startAnimation(200);
    }
}
