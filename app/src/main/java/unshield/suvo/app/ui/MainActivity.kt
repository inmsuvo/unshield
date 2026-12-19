package unshield.suvo.app.ui

import android.Manifest
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.layout.wrapContentWidth
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.MenuBook
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInParent
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.suvo.widgets.PromotingSlider
import com.suvo.widgets.UpdateChecker
import kotlinx.coroutines.launch
import unshield.suvo.app.FortifyExecutors
import unshield.suvo.app.R
import unshield.suvo.app.license.LicenseManager

class MainActivity : ComponentActivity() {

    private val main = Handler(Looper.getMainLooper())

    private enum class AppMode(val label: String) {
        REPACK("RePack"),
        PVM("PVM"),
        MITM("MITM"),
        KEYSTORE("KeyStore")
    }

    override fun onStop() {
        super.onStop()
        FortifyThemeState.syncPlatformNightMode(this)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }

        setContent {
            FortifyTheme { Screen() }
        }
    }

    @Composable
    private fun Screen() {
        val licenseMgr = remember { LicenseManager(this@MainActivity) }
        var tokenLabel by remember { mutableStateOf(licenseMgr.availableTokens()) }
        var showLogoutConfirm by remember { mutableStateOf(false) }
        var showLoginScreen by remember { mutableStateOf(false) }
        var authenticated by remember {
            mutableStateOf(!licenseMgr.savedKey().isNullOrBlank())
        }

        val eulaPrefs = remember { getSharedPreferences("unshield_ui_prefs", MODE_PRIVATE) }
        var eulaAccepted by remember { mutableStateOf(eulaPrefs.getBoolean("eula_accepted_v1", false)) }
        val eulaText = remember {
            try {
                assets.open("legal/user_agreement.txt").bufferedReader().use { it.readText() }
            } catch (_: Throwable) {
                "Use Unshield only on applications you own or have explicit permission to test."
            }
        }

        var updateTitle by remember { mutableStateOf<String?>(null) }
        var updateTag by remember { mutableStateOf("") }
        var updateNotes by remember { mutableStateOf("") }
        var updateUrl by remember { mutableStateOf("") }

        LaunchedEffect(Unit) {
            UpdateChecker.check(
                this@MainActivity,
                getString(R.string.repo_url)
            ) { title, tag, notes, url ->
                updateTitle = title
                updateTag = tag
                updateNotes = notes
                updateUrl = url
            }
        }

        if (showLoginScreen) {
            LoginScreen(
                onAuthenticated = {
                    tokenLabel = licenseMgr.availableTokens()
                    authenticated = true
                    showLoginScreen = false
                },
                onClose = { showLoginScreen = false }
            )
            return
        }

        val activeUpdateTitle = updateTitle
        if (activeUpdateTitle != null) {
            FortifyDialogFrame(
                title = activeUpdateTitle,
                tag = if (updateTag.isNotEmpty()) "UPDATE $updateTag" else "UPDATE",
                cancelable = true,
                onDismiss = { updateTitle = null },
                actions = {
                    FortifyGhostBtn(label = "Later", onClick = { updateTitle = null })
                    FortifyPrimaryBtn(
                        label = "Update",
                        onClick = {
                            val target = updateUrl
                            updateTitle = null
                            if (target.isNotEmpty()) {
                                InAppBrowse.open(this@MainActivity, target)
                            }
                        }
                    )
                }
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 280.dp)
                        .verticalFadingEdge()
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = updateNotes,
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }

        if (showLogoutConfirm) {
            FortifyConfirmDialog(
                title = "Switch License Key",
                tag = "LICENSE",
                message = "You will need to authenticate with a valid key to continue.",
                confirmLabel = "Switch",
                onDismiss = { showLogoutConfirm = false },
                onConfirm = {
                    showLogoutConfirm = false
                    licenseMgr.logout()
                    authenticated = false
                }
            )
        }

        if (!eulaAccepted) {
            val eulaScroll = rememberScrollState()
            var reachedBottom by remember { mutableStateOf(false) }
            LaunchedEffect(eulaScroll.value, eulaScroll.maxValue) {
                if (eulaScroll.maxValue == 0 || eulaScroll.value >= eulaScroll.maxValue - 24) {
                    reachedBottom = true
                }
            }
            Dialog(
                onDismissRequest = {},
                properties = DialogProperties(
                    dismissOnBackPress = false,
                    dismissOnClickOutside = false,
                    usePlatformDefaultWidth = false
                )
            ) {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp),
                    shape = RoundedCornerShape(FortifyUi.rXl),
                    color = FortifyUi.cSurface
                ) {
                    Column(Modifier.padding(20.dp)) {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "User Agreement",
                                color = FortifyUi.cBone,
                                style = MaterialTheme.typography.titleLarge
                            )
                            Surface(
                                shape = RoundedCornerShape(FortifyUi.rSm),
                                color = FortifyUi.cBg
                            ) {
                                Text(
                                    text = "READ ALL",
                                    color = FortifyUi.cAccent,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FortifyMonoFont,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                )
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 240.dp, max = 380.dp),
                            shape = RoundedCornerShape(FortifyUi.rMd),
                            color = FortifyUi.cBg
                        ) {
                            Column(
                                Modifier
                                    .verticalFadingEdge(14.dp)
                                    .verticalScroll(eulaScroll)
                                    .padding(14.dp)
                            ) {
                                Text(
                                    text = eulaText,
                                    color = FortifyUi.cTextDim,
                                    style = MaterialTheme.typography.bodySmall,
                                    lineHeight = 19.sp
                                )
                            }
                        }
                        Spacer(Modifier.height(14.dp))
                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            OutlinedButton(
                                onClick = { finishAffinity() },
                                shape = RoundedCornerShape(FortifyUi.rSm),
                                modifier = Modifier.height(40.dp)
                            ) {
                                Text("Decline", color = FortifyUi.cTextDim, style = MaterialTheme.typography.labelMedium)
                            }
                            Spacer(Modifier.width(10.dp))
                            Button(
                                onClick = {
                                    eulaPrefs.edit().putBoolean("eula_accepted_v1", true).apply()
                                    eulaAccepted = true
                                },
                                enabled = reachedBottom,
                                shape = RoundedCornerShape(FortifyUi.rSm),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = FortifyUi.cAccent,
                                    contentColor = FortifyUi.cOnAccent,
                                    disabledContainerColor = FortifyUi.cBg,
                                    disabledContentColor = FortifyUi.cTextDim
                                ),
                                modifier = Modifier.height(40.dp)
                            ) {
                                Text(
                                    text = "Read & Agree",
                                    fontWeight = FontWeight.SemiBold,
                                    style = MaterialTheme.typography.labelMedium
                                )
                            }
                        }
                    }
                }
            }
        }

        val modesList = remember { AppMode.values().toList() }
        var appMode by remember { mutableStateOf(AppMode.REPACK) }
        val modePagerState = rememberPagerState(
            initialPage = 0,
            pageCount = { modesList.size }
        )
        val pagerScope = rememberCoroutineScope()
        val navHistory = remember { mutableStateListOf<AppMode>() }
        var skipHistoryPush by remember { mutableStateOf(false) }
        var lastRecordedMode by remember { mutableStateOf(appMode) }

        val currentMode = modesList[modePagerState.targetPage.coerceIn(0, modesList.lastIndex)]

        LaunchedEffect(currentMode) {
            appMode = currentMode
            if (currentMode != lastRecordedMode) {
                if (!skipHistoryPush) {
                    navHistory.add(lastRecordedMode)
                    if (navHistory.size > 24) navHistory.removeAt(0)
                }
                skipHistoryPush = false
                lastRecordedMode = currentMode
            }
        }

        fun selectMode(m: AppMode) {
            val idx = modesList.indexOf(m).coerceAtLeast(0)
            pagerScope.launch {
                modePagerState.animateScrollToPage(
                    idx,
                    animationSpec = tween(
                        durationMillis = 220,
                        easing = FastOutSlowInEasing
                    )
                )
            }
        }

        BackHandler(enabled = navHistory.isNotEmpty() || currentMode != AppMode.REPACK) {
            if (navHistory.isNotEmpty()) {
                val prevMode = navHistory.removeAt(navHistory.lastIndex)
                skipHistoryPush = true
                selectMode(prevMode)
            } else {
                skipHistoryPush = true
                selectMode(AppMode.REPACK)
            }
        }

        var headerCollapsed by remember { mutableStateOf(false) }
        val collapseScroll = remember {
            object : NestedScrollConnection {
                override fun onPreScroll(available: Offset, source: NestedScrollSource): Offset {
                    if (available.y < -14f) headerCollapsed = true
                    else if (available.y > 14f) headerCollapsed = false
                    return Offset.Zero
                }
            }
        }
        LaunchedEffect(appMode) {
            headerCollapsed = false
        }

        Scaffold(
            containerColor = FortifyUi.cBg,
            topBar = {
                Column(
                    Modifier
                        .fillMaxWidth()
                        .background(FortifyUi.cBg)
                        .statusBarsPadding()
                ) {
                    AnimatedVisibility(
                        visible = !headerCollapsed,
                        enter = expandVertically(spring(stiffness = Spring.StiffnessMediumLow)) + fadeIn(),
                        exit = shrinkVertically(spring(stiffness = Spring.StiffnessMediumLow)) + fadeOut()
                    ) {
                        Column(Modifier.fillMaxWidth()) {
                            TopBar(
                                authenticated = authenticated,
                                tokenLabel = tokenLabel,
                                onDocs = {
                                    InAppBrowse.open(
                                        this@MainActivity,
                                        getString(R.string.docs_site_url)
                                    )
                                },
                                onSwitchKey = {
                                    if (authenticated) showLogoutConfirm = true else showLoginScreen = true
                                },
                                onAbout = {
                                    InAppBrowse.open(
                                        this@MainActivity,
                                        getString(R.string.about_site_url)
                                    )
                                }
                            )
                            AndroidView(
                                factory = { ctx -> PromotingSlider(ctx) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .wrapContentHeight()
                            )
                            ModeSwitchBar(
                                mode = currentMode,
                                pageProgress = (modePagerState.currentPage + modePagerState.currentPageOffsetFraction)
                                    .coerceIn(0f, (modesList.size - 1).toFloat()),
                                onSelect = { selectMode(it) }
                            )
                        }
                    }
                    FortifyDivider(0.55f)
                }
            }
        ) { pad ->
            Box(
                Modifier
                    .fillMaxSize()
                    .padding(pad)
                    .nestedScroll(collapseScroll)
            ) {
                HorizontalPager(
                    state = modePagerState,
                    beyondViewportPageCount = 1,
                    modifier = Modifier.fillMaxSize()
                ) { page ->
                    when (modesList[page]) {
                        AppMode.REPACK -> RepackWorkspaceScreen()
                        AppMode.PVM -> PvmWorkspaceScreen()
                        AppMode.MITM -> MitmWorkspaceScreen()
                        AppMode.KEYSTORE -> KeystoreWorkspaceScreen()
                    }
                }
            }
        }
    }

    @Composable
    private fun UnshieldMark(size: Dp) {
        val fgColor = FortifyUi.cBone
        val accentColor = FortifyUi.cAccent
        Canvas(
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(10.dp))
                .background(FortifyUi.cSurface)
        ) {
            val w = this.size.width
            val h = this.size.height
            fun sx(v: Float) = w * (v / 108f)
            fun sy(v: Float) = h * (v / 108f)

            drawRect(fgColor, Offset(sx(29f), sy(27f)), Size(sx(13f), sy(54f)))
            drawRect(fgColor, Offset(sx(66f), sy(27f)), Size(sx(13f), sy(54f)))
            drawRect(fgColor, Offset(sx(29f), sy(68f)), Size(sx(50f), sy(13f)))
            drawRect(fgColor, Offset(sx(29f), sy(27f)), Size(sx(18f), sy(9f)))
            drawRect(fgColor, Offset(sx(61f), sy(27f)), Size(sx(18f), sy(9f)))
            drawRect(accentColor, Offset(sx(48f), sy(45f)), Size(sx(12f), sy(14f)))
        }
    }

    @Composable
    private fun TopBar(
        authenticated: Boolean,
        tokenLabel: String,
        onDocs: () -> Unit,
        onSwitchKey: () -> Unit,
        onAbout: () -> Unit
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(FortifyUi.headerHeight)
                .padding(horizontal = FortifyUi.padH),
            verticalAlignment = Alignment.CenterVertically
        ) {
            UnshieldMark(size = FortifyUi.iconBtnSize)
            Spacer(Modifier.width(12.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    text = "Unshield",
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(if (authenticated) FortifyUi.cGreen else FortifyUi.cWarning)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (authenticated) "$tokenLabel tokens" else "Ready",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FortifyMonoFont,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
            ) {
                FortifyThemeToggleBtn()
                TopIconBtn(Icons.AutoMirrored.Filled.MenuBook, "Docs", onDocs)
                TopIconBtn(Icons.Filled.SwapHoriz, "Switch Key", onSwitchKey)
                TopIconBtn(Icons.Filled.Info, "About", onAbout)
            }
        }
    }

    @Composable
    private fun ModeSwitchBar(
        mode: AppMode,
        pageProgress: Float,
        onSelect: (AppMode) -> Unit
    ) {
        val modes = AppMode.values()
        val selectedIndex = modes.indexOf(mode).coerceAtLeast(0)
        val scrollState = rememberScrollState()
        val density = LocalDensity.current
        val tabBounds = remember { mutableStateMapOf<Int, Pair<Float, Int>>() }

        LaunchedEffect(selectedIndex, tabBounds[selectedIndex]) {
            val b = tabBounds[selectedIndex]
            if (b != null) {
                val center = (b.first + b.second / 2f).toInt()
                val vp = scrollState.viewportSize
                if (vp > 0) {
                    val targetScroll = (center - vp / 2).coerceIn(0, scrollState.maxValue)
                    scrollState.animateScrollTo(targetScroll)
                }
            }
        }

        val clamped = pageProgress.coerceIn(0f, (modes.size - 1).toFloat())
        val leftIdx = kotlin.math.floor(clamped.toDouble()).toInt().coerceIn(0, modes.size - 1)
        val rightIdx = kotlin.math.ceil(clamped.toDouble()).toInt().coerceIn(0, modes.size - 1)
        val frac = clamped - leftIdx
        val bLeft = tabBounds[leftIdx]
        val bRight = tabBounds[rightIdx]
        val curBound = bLeft ?: tabBounds[selectedIndex]
        val interpX = if (bLeft != null && bRight != null) {
            bLeft.first + (bRight.first - bLeft.first) * frac
        } else {
            curBound?.first ?: 0f
        }
        val interpW = if (bLeft != null && bRight != null) {
            bLeft.second + (bRight.second - bLeft.second) * frac
        } else {
            (curBound?.second ?: 0).toFloat()
        }
        val slideX = with(density) { interpX.toDp() }
        val slideW = with(density) { interpW.toDp() }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(FortifyUi.cBg)
                .horizontalFadingEdge(18.dp)
                .horizontalScroll(scrollState)
                .padding(horizontal = FortifyUi.padH, vertical = 6.dp)
        ) {
            Box(modifier = Modifier.wrapContentWidth()) {
                if (curBound != null) {
                    Box(
                        modifier = Modifier
                            .offset(x = slideX)
                            .width(slideW)
                            .height(34.dp)
                            .clip(RoundedCornerShape(FortifyUi.rPill))
                            .background(FortifyUi.cAccent)
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    modes.forEachIndexed { idx, m ->
                        val selected = idx == selectedIndex
                        Box(
                            modifier = Modifier
                                .height(34.dp)
                                .onGloballyPositioned { coords ->
                                    tabBounds[idx] = coords.positionInParent().x to coords.size.width
                                }
                                .clip(RoundedCornerShape(FortifyUi.rPill))
                                .clickable { onSelect(m) }
                                .padding(horizontal = 14.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = m.label,
                                color = if (selected) FortifyUi.cOnAccent else FortifyUi.cTextDim,
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                maxLines = 1
                            )
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun TopIconBtn(icon: ImageVector, desc: String, onClick: () -> Unit) {
        FortifyIconBtn(icon, desc, tint = FortifyUi.cTextDim, onClick = onClick)
    }

    @Composable
    private fun LoginScreen(
        onAuthenticated: () -> Unit,
        onClose: () -> Unit
    ) {
        var key by remember { mutableStateOf("") }
        var loading by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf("") }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(FortifyUi.cBg)
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(horizontal = 24.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 12.dp),
                horizontalArrangement = Arrangement.Start,
                verticalAlignment = Alignment.CenterVertically
            ) {
                FortifyIconBtn(
                    icon = Icons.AutoMirrored.Filled.ArrowBack,
                    desc = "Back",
                    tint = FortifyUi.cBone,
                    onClick = onClose
                )
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .align(Alignment.Center),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                UnshieldMark(size = 56.dp)
                Spacer(Modifier.height(14.dp))
                Text(
                    text = "Unshield",
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Enter your license key",
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.bodyMedium
                )
                Spacer(Modifier.height(24.dp))

                Surface(
                    shape = RoundedCornerShape(FortifyUi.rLg),
                    color = FortifyUi.cSurface,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(18.dp)) {
                        FortifyTextField(
                            value = key,
                            label = "License Key",
                            enabled = !loading,
                            onValueChange = {
                                key = it
                                error = ""
                            }
                        )

                        if (error.isNotEmpty()) {
                            Spacer(Modifier.height(10.dp))
                            FortifyAlertStrip(text = error)
                        }

                        Spacer(Modifier.height(16.dp))

                        Button(
                            onClick = {
                                if (key.trim().isEmpty()) {
                                    error = "Please enter your license key"
                                    return@Button
                                }
                                loading = true
                                error = ""
                                FortifyExecutors.IO.execute {
                                    val result = LicenseManager(this@MainActivity)
                                        .authenticate(key.trim())
                                    main.post {
                                        loading = false
                                        if (result.ok) {
                                            onAuthenticated()
                                            toast("Login successful")
                                        } else {
                                            error = result.message
                                        }
                                    }
                                }
                            },
                            enabled = !loading,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(FortifyUi.dockBtnH),
                            shape = RoundedCornerShape(FortifyUi.rMd),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = FortifyUi.cAccent,
                                contentColor = FortifyUi.cOnAccent,
                                disabledContainerColor = FortifyUi.cSurfaceAlt,
                                disabledContentColor = FortifyUi.cTextMuted
                            )
                        ) {
                            if (loading) {
                                CircularProgressIndicator(
                                    color = FortifyUi.cOnAccent,
                                    strokeWidth = 2.dp,
                                    modifier = Modifier.size(18.dp)
                                )
                            } else {
                                Text(
                                    text = "Authenticate",
                                    style = MaterialTheme.typography.labelLarge
                                )
                            }
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))

                FortifySecondaryBtn(
                    label = "Get License Key",
                    icon = Icons.Filled.OpenInBrowser,
                    highlight = false
                ) {
                    InAppBrowse.open(
                        this@MainActivity,
                        getString(R.string.get_key_site_url)
                    )
                }
            }
        }
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}