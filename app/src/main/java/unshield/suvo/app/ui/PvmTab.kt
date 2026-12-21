package unshield.suvo.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import kotlinx.coroutines.launch
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.ViewList
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CleaningServices
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.GridView
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.StopCircle
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import unshield.suvo.app.FortifyExecutors
import unshield.suvo.app.pvm.PvmEngine
import unshield.suvo.app.pvm.PvmFridaManager
import unshield.suvo.app.pvm.PvmInspector
import top.niunaijun.blackbox.core.stealth.StealthManager
import unshield.suvo.app.pvm.PvmLogBus
import unshield.suvo.app.repack.DexEditorSession
import kotlinx.coroutines.delay
import java.io.BufferedOutputStream
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

import androidx.activity.compose.BackHandler
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.text.font.FontFamily

private data class PvmUiApp(
val entry: PvmEngine.AppEntry,
val icon: ImageBitmap?
)

private data class DeviceCloneCandidate(
val label: String,
val pkg: String,
val versionName: String,
val splitCount: Int,
val icon: ImageBitmap?
)

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun PvmWorkspaceScreen() {
	val ctx = LocalContext.current
	val main = remember { Handler(Looper.getMainLooper()) }
	
	// 0 = HOME, 1 = INSPECTOR, 2 = ROOTFS
	var subTab by remember { mutableStateOf(0) }
	var loading by remember { mutableStateOf(true) }
	var installingMsg by remember { mutableStateOf<String?>(null) }
	var statusBanner by remember { mutableStateOf<Pair<String, FortifyBannerTone>?>(null) }
	var apps by remember { mutableStateOf<List<PvmUiApp>>(emptyList()) }
	var query by remember { mutableStateOf("") }
	var gridMode by remember { mutableStateOf(true) }
	
	val uiPrefs = remember(ctx) { ctx.getSharedPreferences("fortify_pvm_ui_prefs", Context.MODE_PRIVATE) }
	var selectedInspectorPkg by remember {
		mutableStateOf<String?>(uiPrefs.getString("last_selected_pkg", null))
	}
	LaunchedEffect(selectedInspectorPkg) {
		if (!selectedInspectorPkg.isNullOrEmpty()) {
			uiPrefs.edit().putString("last_selected_pkg", selectedInspectorPkg).apply()
		}
	}
	
	var actionTarget by remember { mutableStateOf<PvmUiApp?>(null) }
	var infoTarget by remember { mutableStateOf<PvmUiApp?>(null) }
	var uninstallTarget by remember { mutableStateOf<PvmUiApp?>(null) }
	var clearDataTarget by remember { mutableStateOf<PvmUiApp?>(null) }
	var showCloneDialog by remember { mutableStateOf(false) }
	var activeCrash by remember { mutableStateOf<PvmLogBus.CrashReport?>(null) }
	var showCrashDialog by remember { mutableStateOf(false) }

	LaunchedEffect(selectedInspectorPkg) {
		while (true) {
			val targetPkg = selectedInspectorPkg
			if (targetPkg != null) {
				FortifyExecutors.IO.execute {
					val polled = PvmEngine.pollProcessExitCrash(ctx, targetPkg)
					val c = polled ?: PvmLogBus.readLastCrash(ctx, targetPkg) ?: PvmLogBus.readMostRecentCrash(ctx)
					main.post { activeCrash = c }
				}
			} else {
				activeCrash = PvmLogBus.readMostRecentCrash(ctx)
			}
			delay(1200L)
		}
	}
	
	fun reloadApps() {
		loading = true
		FortifyExecutors.IO.execute {
			val list = PvmEngine.listInstalledApps(ctx)
			val mapped = list.map { e ->
				PvmUiApp(
				entry = e,
				icon = e.icon?.asImageBitmap()
				)
			}
			main.post {
				apps = mapped
				if (selectedInspectorPkg == null || mapped.none { it.entry.packageName == selectedInspectorPkg }) {
					selectedInspectorPkg = mapped.firstOrNull { it.entry.running }?.entry?.packageName
					?: mapped.firstOrNull()?.entry?.packageName
				}
				loading = false
			}
		}
	}
	
	fun launchApp(item: PvmUiApp) {
		selectedInspectorPkg = item.entry.packageName
		PvmLogBus.clearLastCrash(ctx, item.entry.packageName)
		activeCrash = null
		PvmFridaManager.syncConfigMirrorForUi(ctx, item.entry.packageName)
		FortifyExecutors.IO.execute {
			val ok = try {
				PvmEngine.launch(item.entry.packageName)
			} catch (t: Throwable) {
				main.post { statusBanner = "Launch failed: ${t.message}" to FortifyBannerTone.ERROR }
				false
			}
			main.post {
				if (!ok && statusBanner == null) {
					statusBanner = "Unable to launch ${item.entry.label}" to FortifyBannerTone.WARNING
				}
				main.postDelayed({ reloadApps() }, 900L)
			}
		}
	}
	
	LaunchedEffect(Unit) { reloadApps() }
	val rootLifecycleOwner = LocalLifecycleOwner.current
	DisposableEffect(rootLifecycleOwner) {
		val obs = LifecycleEventObserver { _, ev ->
			if (ev == Lifecycle.Event.ON_RESUME) {
				reloadApps()
			}
		}
		rootLifecycleOwner.lifecycle.addObserver(obs)
		onDispose { rootLifecycleOwner.lifecycle.removeObserver(obs) }
	}
	
	val apkPicker = rememberLauncherForActivityResult(
	contract = ActivityResultContracts.OpenDocument()
	) { uri ->
		if (uri != null) {
			statusBanner = null
			installingMsg = "Installing APK into PVM…"
			FortifyExecutors.IO.execute {
				try {
					val res = PvmEngine.installFromUri(ctx, uri)
					main.post {
						installingMsg = null
						if (res != null && res.success) {
							selectedInspectorPkg = res.packageName
							statusBanner = "Installed ${res.packageName}" to FortifyBannerTone.SUCCESS
							reloadApps()
						} else {
							statusBanner = "Install failed: ${res?.msg ?: "Unknown error"}" to FortifyBannerTone.ERROR
						}
					}
				} catch (t: Throwable) {
					main.post {
						installingMsg = null
						statusBanner = "Install failed: ${t.message ?: t.javaClass.simpleName}" to FortifyBannerTone.ERROR
					}
				}
			}
		}
	}
	
	val runningCount = remember(apps) { apps.count { it.entry.running } }
	
	Column(modifier = Modifier.fillMaxSize()) {
		val pvmPagerState = rememberPagerState(initialPage = subTab, pageCount = { 5 })
		val pvmScope = rememberCoroutineScope()
		val activePvmTab = pvmPagerState.targetPage.coerceIn(0, 4)
		LaunchedEffect(activePvmTab) {
			subTab = activePvmTab
		}
		LaunchedEffect(subTab) {
			if (!pvmPagerState.isScrollInProgress && pvmPagerState.currentPage != subTab) {
				pvmPagerState.animateScrollToPage(
					subTab,
					animationSpec = androidx.compose.animation.core.tween(
						durationMillis = 220,
						easing = androidx.compose.animation.core.FastOutSlowInEasing
					)
				)
			}
		}
		FortifyTabBar(
			labels = listOf(
				"HOME (${apps.size})",
				"INSPECTOR",
				"ROOTFS",
				"MEMSCAN",
				"FRIDA"
			),
			selectedIndex = activePvmTab,
			pageProgress = (pvmPagerState.currentPage + pvmPagerState.currentPageOffsetFraction).coerceIn(0f, 4f),
			onSelect = { idx ->
				pvmScope.launch {
					pvmPagerState.animateScrollToPage(
						idx,
						animationSpec = androidx.compose.animation.core.tween(
							durationMillis = 220,
							easing = androidx.compose.animation.core.FastOutSlowInEasing
						)
					)
				}
			}
		)
		
		activeCrash?.let { crash ->
			Surface(
				modifier = Modifier
					.fillMaxWidth()
					.padding(horizontal = FortifyUi.padH, vertical = 6.dp),
				shape = RoundedCornerShape(14.dp),
				color = FortifyUi.cDanger.copy(alpha = 0.12f),
				border = BorderStroke(1.dp, FortifyUi.cDanger.copy(alpha = 0.45f))
			) {
				Row(
					modifier = Modifier
						.fillMaxWidth()
						.clickable { showCrashDialog = true }
						.padding(horizontal = 12.dp, vertical = 10.dp),
					verticalAlignment = Alignment.CenterVertically
				) {
					Icon(
						imageVector = Icons.Filled.ErrorOutline,
						contentDescription = null,
						tint = FortifyUi.cDanger,
						modifier = Modifier.size(20.dp)
					)
					Spacer(Modifier.width(10.dp))
					Column(modifier = Modifier.weight(1f)) {
						Text(
							text = "PVM Crash · ${crash.packageName}",
							fontSize = 12.sp,
							fontWeight = FontWeight.Bold,
							color = FortifyUi.cDanger,
							maxLines = 1,
							overflow = TextOverflow.Ellipsis
						)
						Text(
							text = crash.exceptionTitle,
							fontSize = 11.5.sp,
							color = FortifyUi.cBone,
							maxLines = 2,
							overflow = TextOverflow.Ellipsis
						)
					}
					Spacer(Modifier.width(6.dp))
					TextButton(
						onClick = { showCrashDialog = true },
						contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
					) {
						Text("Trace", fontSize = 11.5.sp, fontWeight = FontWeight.SemiBold, color = FortifyUi.cDanger)
					}
					IconButton(
						onClick = {
							PvmLogBus.clearLastCrash(ctx, crash.packageName)
							activeCrash = null
						},
						modifier = Modifier.size(28.dp)
					) {
						Icon(Icons.Filled.Close, contentDescription = "Dismiss", tint = FortifyUi.cTextMuted, modifier = Modifier.size(16.dp))
					}
				}
			}
		}
		HorizontalPager(
			state = pvmPagerState,
			modifier = Modifier.fillMaxSize(),
			beyondViewportPageCount = 4
		) { page ->
		when (page) {
			0 -> PvmHomeSubTab(
			apps = apps,
			loading = loading,
			runningCount = runningCount,
			query = query,
			onQuery = { query = it },
			gridMode = gridMode,
			onToggleGrid = { gridMode = !gridMode },
			installingMsg = installingMsg,
			statusBanner = statusBanner,
			onRefresh = { reloadApps() },
			onInstallApk = {
				apkPicker.launch(arrayOf("application/vnd.android.package-archive", "*/*"))
			},
			onCloneApp = { showCloneDialog = true },
			onLaunch = { launchApp(it) },
			onMenu = { actionTarget = it }
			)
			1 -> PvmInspectorSubTab(
			apps = apps,
			selectedPkg = selectedInspectorPkg,
			onSelectPkg = { selectedInspectorPkg = it },
			onLaunchPkg = { pkg ->
				apps.firstOrNull { it.entry.packageName == pkg }?.let { launchApp(it) }
			},
			onStopPkg = { pkg ->
				FortifyExecutors.IO.execute {
					PvmEngine.forceStop(ctx, pkg)
					main.post { reloadApps() }
				}
			}
			)
			2 -> PvmRootFsSubTab(
			apps = apps,
			runningCount = runningCount
			)
			3 -> PvmMemScanSubTab(
			apps = apps,
			onLaunchPkg = { pkg -> apps.firstOrNull { it.entry.packageName == pkg }?.let { launchApp(it) } },
			onStopPkg = { pkg ->
				FortifyExecutors.IO.execute {
					PvmEngine.forceStop(ctx, pkg)
					main.post { reloadApps() }
				}
			}
			)
			else -> PvmFridaSubTab(
			apps = apps,
			selectedPkg = selectedInspectorPkg,
			onSelectPkg = { selectedInspectorPkg = it },
			onLaunchPkg = { pkg -> apps.firstOrNull { it.entry.packageName == pkg }?.let { launchApp(it) } },
			onStopPkg = { pkg ->
				FortifyExecutors.IO.execute {
					PvmEngine.forceStop(ctx, pkg)
					main.post { reloadApps() }
				}
			}
			)
		}
		}
	}
	
	if (showCrashDialog) {
		activeCrash?.let { crash ->
			AlertDialog(
				onDismissRequest = { showCrashDialog = false },
				title = {
					Column {
						Text(
							text = "PVM App Crashed",
							fontWeight = FontWeight.Bold,
							color = FortifyUi.cDanger,
							fontSize = 16.sp
						)
						Text(
							text = "${crash.packageName} · thread=${crash.threadName}",
							fontSize = 11.5.sp,
							color = FortifyUi.cTextMuted
						)
					}
				},
				text = {
					Column(
						modifier = Modifier
							.fillMaxWidth()
							.heightIn(max = 360.dp)
							.verticalScroll(rememberScrollState())
					) {
						Text(
							text = crash.stackTrace.ifBlank { crash.exceptionTitle },
							fontFamily = FontFamily.Monospace,
							fontSize = 10.5.sp,
							lineHeight = 14.sp,
							color = FortifyUi.cBone
						)
					}
				},
				confirmButton = {
					TextButton(onClick = {
						val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
						cm?.setPrimaryClip(ClipData.newPlainText("pvm_crash", crash.stackTrace.ifBlank { crash.exceptionTitle }))
						Toast.makeText(ctx, "Crash trace copied", Toast.LENGTH_SHORT).show()
					}) {
						Text("Copy Trace")
					}
				},
				dismissButton = {
					TextButton(onClick = {
						PvmLogBus.clearLastCrash(ctx, crash.packageName)
						activeCrash = null
						showCrashDialog = false
					}) {
						Text("Clear & Close")
					}
				}
			)
		}
	}

	actionTarget?.let { target ->
		val items = buildList {
			add(
			FortifyActionItem(
			title = "Launch in PVM",
			subtitle = "Open ${target.entry.label} inside isolated engine",
			icon = Icons.Filled.PlayArrow,
			onClick = {
				actionTarget = null
				launchApp(target)
			}
			)
			)
			add(
			FortifyActionItem(
			title = "Open Inspector",
			subtitle = "Live execution log, memory, threads & maps",
			icon = Icons.Filled.Terminal,
			onClick = {
				actionTarget = null
				selectedInspectorPkg = target.entry.packageName
				subTab = 1
			}
			)
			)
			add(
			FortifyActionItem(
			title = "Frida Instrumentation",
			subtitle = if (PvmFridaManager.isEnabled(ctx, target.entry.packageName)) "Enabled · Edit hook script or mode" else "Hook Java/Native methods inside PVM",
			icon = Icons.Filled.Code,
			onClick = {
				actionTarget = null
				selectedInspectorPkg = target.entry.packageName
				subTab = 4
			}
			)
			)
			add(
			FortifyActionItem(
			title = "App Details",
			subtitle = target.entry.packageName,
			icon = Icons.Filled.Info,
			onClick = {
				actionTarget = null
				infoTarget = target
			}
			)
			)
			add(
			FortifyActionItem(
			title = "Force Stop",
			subtitle = "Terminate active PVM process",
			icon = Icons.Filled.StopCircle,
			onClick = {
				actionTarget = null
				FortifyExecutors.IO.execute {
					PvmEngine.forceStop(ctx, target.entry.packageName)
					main.post {
						Toast.makeText(ctx, "Stopped ${target.entry.label}", Toast.LENGTH_SHORT).show()
						reloadApps()
					}
				}
			}
			)
			)
			add(
			FortifyActionItem(
			title = "Clear Virtual Data",
			subtitle = "Wipe isolated files, prefs & databases (${formatPvmSize(target.entry.dataSizeBytes)})",
			icon = Icons.Filled.CleaningServices,
			onClick = {
				actionTarget = null
				clearDataTarget = target
			}
			)
			)
			add(
			FortifyActionItem(
			title = "Uninstall from PVM",
			subtitle = "Remove APK and all sandbox data",
			icon = Icons.Filled.DeleteOutline,
			destructive = true,
			onClick = {
				actionTarget = null
				uninstallTarget = target
			}
			)
			)
		}
		FortifyActionDialog(
		title = target.entry.label,
		tag = if (target.entry.running) "RUNNING" else "PVM",
		subtitle = target.entry.packageName,
		items = items,
		onDismiss = { actionTarget = null }
		)
	}
	
	infoTarget?.let { target ->
		FortifyDialogFrame(
		title = target.entry.label,
		tag = "PVM INFO",
		subtitle = target.entry.packageName,
		scrollable = true,
		onDismiss = { infoTarget = null },
		actions = {
			FortifyGhostBtn(label = "Close", onClick = { infoTarget = null })
			FortifyPrimaryBtn(
			label = "Launch",
			icon = Icons.Filled.PlayArrow,
			height = 36.dp,
			onClick = {
				infoTarget = null
				launchApp(target)
			}
			)
		}
		) {
			FortifyKeyValueRow(
			"Status",
			if (target.entry.running) "Running" else "Stopped",
			valueColor = if (target.entry.running) FortifyUi.cGreen else FortifyUi.cTextDim
			)
			FortifyKeyValueRow("Version", "${target.entry.versionName.ifEmpty { "-" }} (${target.entry.versionCode})")
			FortifyKeyValueRow("APK Size", formatPvmSize(target.entry.apkSizeBytes))
			FortifyKeyValueRow("Virtual Data", formatPvmSize(target.entry.dataSizeBytes))
		}
	}
	
	clearDataTarget?.let { target ->
		FortifyConfirmDialog(
		title = "Clear Virtual Data",
		tag = "PVM",
		message = "Delete all isolated files, databases, and preferences for ${target.entry.label} inside PVM?",
		confirmLabel = "Clear Data",
		destructive = true,
		onDismiss = { clearDataTarget = null },
		onConfirm = {
			clearDataTarget = null
			FortifyExecutors.IO.execute {
				PvmEngine.clearData(target.entry.packageName)
				main.post {
					Toast.makeText(ctx, "Cleared data for ${target.entry.label}", Toast.LENGTH_SHORT).show()
					reloadApps()
				}
			}
		}
		)
	}
	
	uninstallTarget?.let { target ->
		FortifyConfirmDialog(
		title = "Uninstall from PVM",
		tag = "REMOVE",
		message = "Remove ${target.entry.label} (${target.entry.packageName}) and its virtual data from PVM? Your device's own copy (if any) will not be affected.",
		confirmLabel = "Uninstall",
		destructive = true,
		onDismiss = { uninstallTarget = null },
		onConfirm = {
			uninstallTarget = null
			FortifyExecutors.IO.execute {
				PvmEngine.uninstall(ctx, target.entry.packageName)
				main.post {
					statusBanner = "Uninstalled ${target.entry.label}" to FortifyBannerTone.INFO
					reloadApps()
				}
			}
		}
		)
	}
	
	if (showCloneDialog) {
		CloneDeviceAppDialog(
		onDismiss = { showCloneDialog = false },
		onPick = { pkg ->
			showCloneDialog = false
			statusBanner = null
			installingMsg = "Cloning $pkg into PVM…"
			FortifyExecutors.IO.execute {
				try {
					val res = PvmEngine.installFromInstalledApp(pkg)
					main.post {
						installingMsg = null
						if (res != null && res.success) {
							selectedInspectorPkg = pkg
							statusBanner = "Cloned $pkg into PVM" to FortifyBannerTone.SUCCESS
							reloadApps()
						} else {
							statusBanner = "Clone failed: ${res?.msg ?: "Unknown error"}" to FortifyBannerTone.ERROR
						}
					}
				} catch (t: Throwable) {
					main.post {
						installingMsg = null
						statusBanner = "Clone failed: ${t.message ?: t.javaClass.simpleName}" to FortifyBannerTone.ERROR
					}
				}
			}
		}
		)
	}
}

@Composable
private fun PvmHomeSubTab(
apps: List<PvmUiApp>,
loading: Boolean,
runningCount: Int,
query: String,
onQuery: (String) -> Unit,
gridMode: Boolean,
onToggleGrid: () -> Unit,
installingMsg: String?,
statusBanner: Pair<String, FortifyBannerTone>?,
onRefresh: () -> Unit,
onInstallApk: () -> Unit,
onCloneApp: () -> Unit,
onLaunch: (PvmUiApp) -> Unit,
onMenu: (PvmUiApp) -> Unit
) {
	val filtered = remember(apps, query) {
		val q = query.trim().lowercase(Locale.US)
		if (q.isEmpty()) apps
		else apps.filter {
			it.entry.label.lowercase(Locale.US).contains(q) ||
			it.entry.packageName.lowercase(Locale.US).contains(q)
		}
	}
	
	Column(
	modifier = Modifier
	.fillMaxSize()
	.padding(horizontal = FortifyUi.padH, vertical = 10.dp),
	verticalArrangement = Arrangement.spacedBy(10.dp)
	) {
		Surface(
		modifier = Modifier.fillMaxWidth(),
		shape = RoundedCornerShape(FortifyUi.rMd),
		color = FortifyUi.cSurface,
		border = BorderStroke(1.dp, FortifyUi.cBorder)
		) {
			Row(
			modifier = Modifier
			.fillMaxWidth()
			.padding(horizontal = 12.dp, vertical = 10.dp),
			verticalAlignment = Alignment.CenterVertically
			) {
				Box(
				modifier = Modifier
				.size(8.dp)
				.clip(CircleShape)
				.background(if (runningCount > 0) FortifyUi.cGreen else FortifyUi.cAccent)
				)
				Spacer(Modifier.width(8.dp))
				Column(Modifier.weight(1f)) {
					Text(
					text = "PVM ENGINE  ·  FORTIFY CORE",
					color = FortifyUi.cBone,
					style = MaterialTheme.typography.labelSmall,
					fontFamily = FortifyMonoFont,
					fontWeight = FontWeight.Bold
					)
					Spacer(Modifier.height(2.dp))
					Text(
					text = "${apps.size} installed  ·  $runningCount running  ·  1-tap launch",
					color = FortifyUi.cTextDim,
					style = MaterialTheme.typography.bodySmall,
					maxLines = 1,
					overflow = TextOverflow.Ellipsis
					)
				}
				FortifyIconBtn(
				icon = if (gridMode) Icons.AutoMirrored.Filled.ViewList else Icons.Filled.GridView,
				desc = if (gridMode) "Switch to List View" else "Switch to Home Grid",
				onClick = onToggleGrid
				)
				Spacer(Modifier.width(6.dp))
				FortifyIconBtn(
				icon = Icons.Filled.Refresh,
				desc = "Refresh PVM",
				onClick = onRefresh
				)
			}
		}
		
		Row(
		modifier = Modifier.fillMaxWidth(),
		horizontalArrangement = Arrangement.spacedBy(8.dp)
		) {
			FortifyPrimaryBtn(
			label = "Install APK",
			icon = Icons.Filled.Add,
			enabled = installingMsg == null,
			modifier = Modifier.weight(1f),
			onClick = onInstallApk
			)
			FortifySecondaryBtn(
			label = "Clone App",
			icon = Icons.Filled.ContentCopy,
			enabled = installingMsg == null,
			height = FortifyUi.actionBtnH,
			modifier = Modifier.weight(1f),
			onClick = onCloneApp
			)
		}
		
		if (installingMsg != null) {
			Surface(
			modifier = Modifier.fillMaxWidth(),
			shape = RoundedCornerShape(FortifyUi.rMd),
			color = FortifyUi.cSurfaceAlt,
			border = BorderStroke(1.dp, FortifyUi.cAccent.copy(alpha = 0.5f))
			) {
				Row(
				modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
				verticalAlignment = Alignment.CenterVertically
				) {
					CircularProgressIndicator(
					modifier = Modifier.size(16.dp),
					strokeWidth = 2.dp,
					color = FortifyUi.cAccent
					)
					Spacer(Modifier.width(10.dp))
					Text(
					text = installingMsg,
					color = FortifyUi.cBone,
					style = MaterialTheme.typography.bodySmall
					)
				}
			}
		}
		
		statusBanner?.let { (msg, tone) ->
			FortifyStatusBanner(text = msg, tone = tone)
		}
		
		if (apps.isNotEmpty()) {
			FortifySearchField(
			value = query,
			placeholder = "Search ${apps.size} PVM apps…",
			onValueChange = onQuery
			)
		}
		
		Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
			when {
				loading -> {
					Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
						CircularProgressIndicator(color = FortifyUi.cAccent, strokeWidth = 2.dp)
					}
				}
				apps.isEmpty() -> {
					FortifyEmptyState(
					title = "PVM Home Screen",
					description = "Install any APK or clone an app from your device into PVM's isolated virtual engine. Installed apps appear here for 1-tap launch.",
					icon = Icons.Filled.Apps,
					actionLabel = "Install APK",
					onAction = onInstallApk
					)
				}
				filtered.isEmpty() -> {
					FortifyEmptyState(
					title = "No matching apps",
					description = "No PVM app matches \"$query\".",
					icon = Icons.Filled.Apps
					)
				}
				gridMode -> {
					LazyVerticalGrid(
					columns = GridCells.Fixed(4),
					modifier = Modifier.fillMaxSize(),
					contentPadding = PaddingValues(vertical = 4.dp),
					horizontalArrangement = Arrangement.spacedBy(8.dp),
					verticalArrangement = Arrangement.spacedBy(12.dp)
					) {
						items(filtered, key = { it.entry.packageName }) { item ->
							PvmHomeTile(
							item = item,
							onLaunch = { onLaunch(item) },
							onMenu = { onMenu(item) }
							)
						}
					}
				}
				else -> {
					LazyColumn(
					modifier = Modifier.fillMaxSize().verticalFadingEdge(),
					contentPadding = PaddingValues(vertical = 2.dp),
					verticalArrangement = Arrangement.spacedBy(8.dp)
					) {
						items(filtered, key = { it.entry.packageName }) { item ->
							PvmListRow(
							item = item,
							onLaunch = { onLaunch(item) },
							onMenu = { onMenu(item) }
							)
						}
					}
				}
			}
		}
	}
}

@Composable
private fun PvmInspectorSubTab(
apps: List<PvmUiApp>,
selectedPkg: String?,
onSelectPkg: (String) -> Unit,
onLaunchPkg: (String) -> Unit,
onStopPkg: (String) -> Unit
) {
	val ctx = LocalContext.current
	val main = remember { Handler(Looper.getMainLooper()) }
	
	var mode by remember { mutableStateOf(0) } // 0=EXEC, 1=LOGCAT, 2=MEM, 3=STACK, 4=MAPS
	var paused by remember { mutableStateOf(false) }
	var search by remember { mutableStateOf("") }
	var execFilter by remember { mutableStateOf("ALL") }
	var logcatFilter by remember { mutableStateOf("ALL") }
	var pendingDiagPkg by remember { mutableStateOf<String?>(null) }
	var execLogs by remember { mutableStateOf<List<String>>(emptyList()) }
	var logcatLogs by remember { mutableStateOf<List<String>>(emptyList()) }
	var snapshot by remember { mutableStateOf<PvmInspector.Snapshot?>(null) }

	val diagExportLauncher = rememberLauncherForActivityResult(
		contract = ActivityResultContracts.CreateDocument("application/zip")
	) { uri ->
		val pkg = pendingDiagPkg
		pendingDiagPkg = null
		if (uri != null && !pkg.isNullOrEmpty()) {
			FortifyExecutors.IO.execute {
				try {
					ctx.contentResolver.openOutputStream(uri)?.use { os ->
						PvmInspector.exportDiagnosticZip(ctx, pkg, os)
					}
					main.post {
						Toast.makeText(ctx, "Diagnostic report exported (.zip)", Toast.LENGTH_SHORT).show()
					}
				} catch (t: Throwable) {
					main.post {
						Toast.makeText(ctx, "Export failed: ${t.message}", Toast.LENGTH_SHORT).show()
					}
				}
			}
		}
	}
	
	val selectedApp = remember(apps, selectedPkg) {
		apps.firstOrNull { it.entry.packageName == selectedPkg } ?: apps.firstOrNull()
	}
	val activePkg = selectedApp?.entry?.packageName
	
	LaunchedEffect(activePkg, paused) {
		if (activePkg == null) {
			execLogs = emptyList()
			logcatLogs = emptyList()
			snapshot = null
			return@LaunchedEffect
		}
		while (true) {
			if (!paused) {
				FortifyExecutors.IO.execute {
					val lines = PvmLogBus.readTailLines(ctx, activePkg)
					val lcLines = PvmLogBus.readLogcatTailLines(ctx, activePkg)
					val snap = PvmInspector.readSnapshot(ctx, activePkg)
					main.post {
						execLogs = lines
						logcatLogs = lcLines
						snapshot = snap
					}
				}
			}
			delay(850L)
		}
	}
	
	if (apps.isEmpty()) {
		Box(
		modifier = Modifier.fillMaxSize().padding(FortifyUi.padH),
		contentAlignment = Alignment.Center
		) {
			FortifyEmptyState(
			title = "No Apps Installed",
			description = "Install an app in PVM Home first to inspect its live execution, memory, threads, and native maps.",
			icon = Icons.Filled.Memory
			)
		}
		return
	}
	
	Column(
	modifier = Modifier
	.fillMaxSize()
	.padding(horizontal = FortifyUi.padH, vertical = 10.dp),
	verticalArrangement = Arrangement.spacedBy(8.dp)
	) {
		LazyRow(
		modifier = Modifier.fillMaxWidth(),
		horizontalArrangement = Arrangement.spacedBy(6.dp)
		) {
			items(apps, key = { it.entry.packageName }) { item ->
				val sel = item.entry.packageName == activePkg
				Surface(
				onClick = { onSelectPkg(item.entry.packageName) },
				shape = RoundedCornerShape(FortifyUi.rSm),
				color = if (sel) FortifyUi.cAccentContainer else FortifyUi.cSurface,
				border = BorderStroke(
				1.dp,
				if (sel) FortifyUi.cAccent else FortifyUi.cBorder
				)
				) {
					Row(
					modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
					verticalAlignment = Alignment.CenterVertically
					) {
						Box(
						modifier = Modifier
						.size(7.dp)
						.clip(CircleShape)
						.background(if (item.entry.running) FortifyUi.cGreen else FortifyUi.cTextMuted)
						)
						Spacer(Modifier.width(6.dp))
						Text(
						text = item.entry.label,
						color = if (sel) FortifyUi.cOnAccentContainer else FortifyUi.cBone,
						style = MaterialTheme.typography.labelSmall,
						fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
						maxLines = 1
						)
					}
				}
			}
		}
		
		if (selectedApp != null && activePkg != null) {
			Surface(
			modifier = Modifier.fillMaxWidth(),
			shape = RoundedCornerShape(FortifyUi.rMd),
			color = FortifyUi.cSurface,
			border = BorderStroke(1.dp, FortifyUi.cBorder)
			) {
				Row(
				modifier = Modifier
				.fillMaxWidth()
				.padding(horizontal = 12.dp, vertical = 8.dp),
				verticalAlignment = Alignment.CenterVertically
				) {
					Column(Modifier.weight(1f)) {
						Text(
						text = selectedApp.entry.packageName,
						color = FortifyUi.cBone,
						fontFamily = FortifyMonoFont,
						style = MaterialTheme.typography.labelSmall,
						fontWeight = FontWeight.Bold,
						maxLines = 1,
						overflow = TextOverflow.Ellipsis
						)
						Spacer(Modifier.height(2.dp))
						val snap = snapshot
						Text(
						text = if (selectedApp.entry.running && snap != null)
						"PID ${snap.pid}  ·  ${snap.cpuPercent}% CPU  ·  ${snap.totalPssKb / 1024} MB PSS  ·  ${snap.threadCount} thr"
						else if (selectedApp.entry.running) "Running in Fortify PVM process"
						else "Stopped · Launch to stream live telemetry",
						color = if (selectedApp.entry.running) FortifyUi.cGreen else FortifyUi.cTextDim,
						style = MaterialTheme.typography.bodySmall,
						maxLines = 1,
						overflow = TextOverflow.Ellipsis
						)
					}
					FortifyIconBtn(
					icon = if (selectedApp.entry.running) Icons.Filled.StopCircle else Icons.Filled.PlayArrow,
					desc = if (selectedApp.entry.running) "Force stop" else "Launch",
					tint = if (selectedApp.entry.running) FortifyUi.cDanger else FortifyUi.cGreen,
					onClick = {
						if (selectedApp.entry.running) onStopPkg(activePkg) else onLaunchPkg(activePkg)
					}
					)
					Spacer(Modifier.width(6.dp))
					FortifyIconBtn(
					icon = if (paused) Icons.Filled.PlayArrow else Icons.Filled.Pause,
					desc = if (paused) "Resume" else "Pause",
					highlight = paused,
					onClick = { paused = !paused }
					)
					Spacer(Modifier.width(6.dp))
					FortifyIconBtn(
					icon = Icons.Filled.ContentCopy,
					desc = "Copy console",
					onClick = {
						val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
						val payload = if (mode == 1) logcatLogs.joinToString("\n") else execLogs.joinToString("\n")
						cm?.setPrimaryClip(ClipData.newPlainText(activePkg, payload))
						Toast.makeText(
						ctx,
						if (mode == 1) "Copied ${selectedApp.entry.label} logcat" else "Copied ${selectedApp.entry.label} log",
						Toast.LENGTH_SHORT
						).show()
					}
					)
					Spacer(Modifier.width(6.dp))
					FortifyIconBtn(
					icon = Icons.Filled.Download,
					desc = "Export diagnostic ZIP",
					tint = FortifyUi.cAccent,
					onClick = {
						val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
						pendingDiagPkg = activePkg
						diagExportLauncher.launch("fortify_diag_${PvmLogBus.safeDirName(activePkg)}_${ts}.zip")
					}
					)
					Spacer(Modifier.width(6.dp))
					FortifyIconBtn(
					icon = Icons.Filled.DeleteOutline,
					desc = "Clear console",
					onClick = {
						if (mode == 1) {
							PvmLogBus.clearLogcat(ctx, activePkg)
							logcatLogs = emptyList()
						} else {
							PvmLogBus.clear(ctx, activePkg)
							execLogs = emptyList()
						}
					}
					)
				}
			}
		}
		
		LazyRow(
		modifier = Modifier.fillMaxWidth(),
		horizontalArrangement = Arrangement.spacedBy(6.dp)
		) {
			item { FortifySegmentChip("EXEC", mode == 0) { mode = 0 } }
			item { FortifySegmentChip("LOGCAT", mode == 1) { mode = 1 } }
			item { FortifySegmentChip("MEM", mode == 2) { mode = 2 } }
			item { FortifySegmentChip("STACK", mode == 3) { mode = 3 } }
			item { FortifySegmentChip("MAPS", mode == 4) { mode = 4 } }
		}
		
		when (mode) {
			0 -> {
				FortifySearchField(
				value = search,
				placeholder = "Filter ${selectedApp?.entry?.label ?: "app"} execution…",
				onValueChange = { search = it }
				)
				LazyRow(
				modifier = Modifier.fillMaxWidth(),
				horizontalArrangement = Arrangement.spacedBy(6.dp)
				) {
					val filters = listOf(
						"ALL" to "All",
						"ERR" to "Crash/Err",
						"ANR" to "ANR/Warn",
						"ACT" to "Activity",
						"INTENT" to "Intent",
						"PERF" to "Startup ms"
					)
					items(filters) { (key, label) ->
						FortifySegmentChip(label, execFilter == key) { execFilter = key }
					}
				}
				val filteredLogs = remember(execLogs, search, execFilter) {
					val q = search.trim().lowercase(Locale.US)
					execLogs.filter { line ->
						val catOk = when (execFilter) {
							"ERR" -> line.contains("[ERR]") || line.contains("[CRASH]")
							"ANR" -> line.contains("[ANR]") || line.contains("[WARN]")
							"ACT" -> line.contains("[ACT]") || line.contains("[APP]") || line.contains("[PROC]")
							"INTENT" -> line.contains("[INTENT]") || line.contains("[IPC]")
							"PERF" -> line.contains("ms)")
							else -> true
						}
						catOk && (q.isEmpty() || line.lowercase(Locale.US).contains(q))
					}
				}
				val listState = rememberLazyListState()
				LaunchedEffect(filteredLogs.size, paused) {
					if (!paused && filteredLogs.isNotEmpty()) {
						listState.scrollToItem(filteredLogs.size - 1)
					}
				}
				Surface(
				modifier = Modifier.fillMaxWidth().weight(1f),
				shape = RoundedCornerShape(FortifyUi.rMd),
				color = FortifyUi.cConsoleBg,
				border = BorderStroke(1.dp, FortifyUi.cBorder)
				) {
					if (filteredLogs.isEmpty()) {
						Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
							Text(
							text = "No execution events yet for ${selectedApp?.entry?.label ?: "this app"}.",
							color = FortifyUi.cTextMuted,
							fontFamily = FortifyMonoFont,
							style = MaterialTheme.typography.bodySmall,
							textAlign = TextAlign.Center,
							modifier = Modifier.padding(24.dp)
							)
						}
					} else {
						LazyColumn(
						state = listState,
						modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp, vertical = 8.dp),
						verticalArrangement = Arrangement.spacedBy(4.dp)
						) {
							items(filteredLogs) { line ->
								Text(
								text = line,
								color = colorForLogLine(line),
								fontFamily = FortifyMonoFont,
								fontSize = 11.sp,
								lineHeight = 15.sp
								)
							}
						}
					}
				}
			}
			1 -> {
				FortifySearchField(
				value = search,
				placeholder = "Filter ${selectedApp?.entry?.label ?: "app"} PID logcat…",
				onValueChange = { search = it }
				)
				LazyRow(
				modifier = Modifier.fillMaxWidth(),
				horizontalArrangement = Arrangement.spacedBy(6.dp)
				) {
					val lcFilters = listOf("ALL" to "All", "E" to "E/F", "W" to "Warn", "I" to "Info", "D" to "Debug")
					items(lcFilters) { (key, label) ->
						FortifySegmentChip(label, logcatFilter == key) { logcatFilter = key }
					}
				}
				val filteredLogcat = remember(logcatLogs, search, logcatFilter) {
					val q = search.trim().lowercase(Locale.US)
					logcatLogs.filter { line ->
						val lvlOk = when (logcatFilter) {
							"E" -> line.contains(" E/") || line.contains(" F/") || line.contains("FATAL") || line.contains("SIGSEGV") || line.contains("SIGABRT")
							"W" -> line.contains(" W/")
							"I" -> line.contains(" I/")
							"D" -> line.contains(" D/")
							else -> true
						}
						lvlOk && (q.isEmpty() || line.lowercase(Locale.US).contains(q))
					}
				}
				val lcListState = rememberLazyListState()
				LaunchedEffect(filteredLogcat.size, paused) {
					if (!paused && filteredLogcat.isNotEmpty()) {
						lcListState.scrollToItem(filteredLogcat.size - 1)
					}
				}
				Surface(
				modifier = Modifier.fillMaxWidth().weight(1f),
				shape = RoundedCornerShape(FortifyUi.rMd),
				color = FortifyUi.cConsoleBg,
				border = BorderStroke(1.dp, FortifyUi.cBorder)
				) {
					if (filteredLogcat.isEmpty()) {
						Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
							Text(
							text = "Launch ${selectedApp?.entry?.label ?: "app"} to stream its isolated PID logcat.",
							color = FortifyUi.cTextMuted,
							fontFamily = FortifyMonoFont,
							style = MaterialTheme.typography.bodySmall,
							textAlign = TextAlign.Center,
							modifier = Modifier.padding(24.dp)
							)
						}
					} else {
						LazyColumn(
						state = lcListState,
						modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp, vertical = 8.dp),
						verticalArrangement = Arrangement.spacedBy(3.dp)
						) {
							items(filteredLogcat) { line ->
								Text(
								text = line,
								color = colorForLogcatLine(line),
								fontFamily = FortifyMonoFont,
								fontSize = 10.5.sp,
								lineHeight = 14.sp
								)
							}
						}
					}
				}
			}
			2 -> {
				val snap = snapshot
				if (snap == null) {
					Box(Modifier.fillMaxWidth().weight(1f), contentAlignment = Alignment.Center) {
						Text(
						text = "Launch ${selectedApp?.entry?.label ?: "app"} to capture live memory & process telemetry.",
						color = FortifyUi.cTextMuted,
						fontFamily = FortifyMonoFont,
						style = MaterialTheme.typography.bodySmall,
						textAlign = TextAlign.Center
						)
					}
				} else {
					val heapRatio = if (snap.javaMaxKb > 0) {
						(snap.javaUsedKb.toFloat() / snap.javaMaxKb.toFloat()).coerceIn(0f, 1f)
					} else 0f
					LazyColumn(
					modifier = Modifier.fillMaxWidth().weight(1f),
					verticalArrangement = Arrangement.spacedBy(8.dp)
					) {
						item {
							Surface(
							modifier = Modifier.fillMaxWidth(),
							shape = RoundedCornerShape(FortifyUi.rMd),
							color = FortifyUi.cSurface,
							border = BorderStroke(1.dp, FortifyUi.cBorder)
							) {
								Column(
								modifier = Modifier.padding(FortifyUi.cardPad),
								verticalArrangement = Arrangement.spacedBy(6.dp)
								) {
									Text(
									text = "JAVA & NATIVE MEMORY",
									color = FortifyUi.cBone,
									fontFamily = FortifyMonoFont,
									style = MaterialTheme.typography.labelSmall,
									fontWeight = FontWeight.Bold
									)
									FortifyKeyValueRow(
									"Java Heap",
									"${formatKb(snap.javaUsedKb)} / ${formatKb(snap.javaMaxKb)}"
									)
									LinearProgressIndicator(
									progress = { heapRatio },
									modifier = Modifier
									.fillMaxWidth()
									.height(6.dp)
									.clip(RoundedCornerShape(FortifyUi.rXs)),
									color = if (heapRatio > 0.8f) FortifyUi.cDanger else FortifyUi.cAccent,
									trackColor = FortifyUi.cSurfaceAlt
									)
									FortifyKeyValueRow(
									"Native Heap",
									"${formatKb(snap.nativeAllocKb)} / ${formatKb(snap.nativeSizeKb)}"
									)
									FortifyKeyValueRow("Total PSS", formatKb(snap.totalPssKb.toLong()), valueColor = FortifyUi.cGreen)
									FortifyKeyValueRow("Peak PSS / Peak Java", "${formatKb(snap.peakPssKb.toLong())} · ${formatKb(snap.peakJavaUsedKb)}")
									FortifyKeyValueRow("Private Dirty", formatKb(snap.privateDirtyKb.toLong()))
								}
							}
						}
						if (snap.pssHistoryMb.size >= 2) {
							item {
								val hist = snap.pssHistoryMb
								val minMb = hist.minOrNull() ?: 0
								val maxMb = (hist.maxOrNull() ?: 1).coerceAtLeast(minMb + 1)
								Surface(
								modifier = Modifier.fillMaxWidth(),
								shape = RoundedCornerShape(FortifyUi.rMd),
								color = FortifyUi.cSurface,
								border = BorderStroke(1.dp, FortifyUi.cBorder)
								) {
									Column(
									modifier = Modifier.padding(FortifyUi.cardPad),
									verticalArrangement = Arrangement.spacedBy(6.dp)
									) {
										Row(
										modifier = Modifier.fillMaxWidth(),
										horizontalArrangement = Arrangement.SpaceBetween,
										verticalAlignment = Alignment.CenterVertically
										) {
											Text(
											text = "LIVE PSS TREND (${hist.size} SAMPLES)",
											color = FortifyUi.cBone,
											fontFamily = FortifyMonoFont,
											style = MaterialTheme.typography.labelSmall,
											fontWeight = FontWeight.Bold
											)
											Text(
											text = "${minMb}MB – ${maxMb}MB",
											color = FortifyUi.cTextDim,
											fontFamily = FortifyMonoFont,
											style = MaterialTheme.typography.labelSmall
											)
										}
										val sparkGreen = FortifyUi.cGreen
										val sparkAccent = FortifyUi.cAccent
										androidx.compose.foundation.Canvas(
										modifier = Modifier
										.fillMaxWidth()
										.height(54.dp)
										.clip(RoundedCornerShape(FortifyUi.rXs))
										.background(FortifyUi.cConsoleBg)
										.padding(horizontal = 6.dp, vertical = 6.dp)
										) {
											val span = (maxMb - minMb).coerceAtLeast(1).toFloat()
											val stepX = if (hist.size > 1) size.width / (hist.size - 1) else size.width
											val linePath = Path()
											hist.forEachIndexed { idx, v ->
												val x = idx * stepX
												val norm = ((v - minMb).toFloat() / span).coerceIn(0f, 1f)
												val y = size.height - (norm * size.height)
												if (idx == 0) linePath.moveTo(x, y) else linePath.lineTo(x, y)
											}
											drawPath(
											path = linePath,
											color = sparkGreen,
											style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
											)
											val lastVal = hist.last()
											val lastY = size.height - (((lastVal - minMb).toFloat() / span).coerceIn(0f, 1f) * size.height)
											drawCircle(
											color = sparkAccent,
											radius = 3.dp.toPx(),
											center = Offset(size.width, lastY)
											)
										}
									}
								}
							}
						}
						item {
							Surface(
							modifier = Modifier.fillMaxWidth(),
							shape = RoundedCornerShape(FortifyUi.rMd),
							color = FortifyUi.cSurface,
							border = BorderStroke(1.dp, FortifyUi.cBorder)
							) {
								Column(
								modifier = Modifier.padding(FortifyUi.cardPad),
								verticalArrangement = Arrangement.spacedBy(6.dp)
								) {
									Text(
									text = "CPU, GC & ANR WATCHDOG",
									color = FortifyUi.cBone,
									fontFamily = FortifyMonoFont,
									style = MaterialTheme.typography.labelSmall,
									fontWeight = FontWeight.Bold
									)
									FortifyKeyValueRow(
									"Process CPU",
									"${snap.cpuPercent}%",
									valueColor = if (snap.cpuPercent >= 70) FortifyUi.cWarning else FortifyUi.cGreen
									)
									FortifyKeyValueRow(
									"ART GC Activity",
									"${snap.gcCount} runs · ${snap.gcTimeMs} ms"
									)
									FortifyKeyValueRow(
									"Main-Thread ANR Stalls",
									if (snap.anrStallCount == 0) "0 stalls (healthy)"
									else "${snap.anrStallCount} stall(s) · max ${snap.lastAnrDurationMs}ms",
									valueColor = if (snap.anrStallCount == 0) FortifyUi.cGreen else FortifyUi.cDanger
									)
									FortifyKeyValueRow(
									"Jank / Max Delay",
									"${snap.jankCount} jank · max ${snap.maxMainDelayMs} ms",
									valueColor = if (snap.jankCount == 0) FortifyUi.cGreen else FortifyUi.cWarning
									)
									FortifyKeyValueRow(
									"Activity Leaks",
									if (snap.retainedLeakCount == 0) "0 retained (${snap.trackedDestroyedCount} tracked)"
									else "${snap.retainedLeakCount} suspected leak(s)",
									valueColor = if (snap.retainedLeakCount == 0) FortifyUi.cGreen else FortifyUi.cDanger
									)
									snap.suspectedLeaks.take(4).forEach { leak ->
										Text(
										text = "LEAK: $leak",
										color = FortifyUi.cDanger,
										fontFamily = FortifyMonoFont,
										fontSize = 10.sp
										)
									}
									snap.slowOps.takeLast(4).forEach { op ->
										Text(
										text = "SLOW: $op",
										color = FortifyUi.cWarning,
										fontFamily = FortifyMonoFont,
										fontSize = 10.sp
										)
									}
								}
							}
						}
						item {
							Surface(
							modifier = Modifier.fillMaxWidth(),
							shape = RoundedCornerShape(FortifyUi.rMd),
							color = FortifyUi.cSurface,
							border = BorderStroke(1.dp, FortifyUi.cBorder)
							) {
								Column(
								modifier = Modifier.padding(FortifyUi.cardPad),
								verticalArrangement = Arrangement.spacedBy(6.dp)
								) {
									Text(
									text = "VM PROCESS STATE",
									color = FortifyUi.cBone,
									fontFamily = FortifyMonoFont,
									style = MaterialTheme.typography.labelSmall,
									fontWeight = FontWeight.Bold
									)
									FortifyKeyValueRow("Process", "${snap.processName.ifEmpty { "-" }} (PID ${snap.pid})")
									FortifyKeyValueRow("Uptime", "${snap.uptimeMs / 1000L}s")
									FortifyKeyValueRow("Active Threads", "${snap.threadCount}")
									FortifyKeyValueRow("Open FDs / Sockets", "${snap.openFdCount} total · ${snap.socketFdCount} sockets")
									FortifyKeyValueRow("Top Activity", snap.topActivity.ifEmpty { "-" })
								}
							}
						}
						if (snap.sockets.isNotEmpty()) {
							item {
								Surface(
								modifier = Modifier.fillMaxWidth(),
								shape = RoundedCornerShape(FortifyUi.rMd),
								color = FortifyUi.cSurface,
								border = BorderStroke(1.dp, FortifyUi.cBorder)
								) {
									Column(
									modifier = Modifier.padding(FortifyUi.cardPad),
									verticalArrangement = Arrangement.spacedBy(4.dp)
									) {
										Text(
										text = "ACTIVE TCP SOCKETS (${snap.sockets.size})",
										color = FortifyUi.cBone,
										fontFamily = FortifyMonoFont,
										style = MaterialTheme.typography.labelSmall,
										fontWeight = FontWeight.Bold
										)
										snap.sockets.forEach { sock ->
											Text(
											text = sock,
											color = FortifyUi.cTeal,
											fontFamily = FortifyMonoFont,
											fontSize = 10.5.sp,
											lineHeight = 14.sp
											)
										}
									}
								}
							}
						}
						if (snap.openFiles.isNotEmpty()) {
							item {
								Surface(
								modifier = Modifier.fillMaxWidth(),
								shape = RoundedCornerShape(FortifyUi.rMd),
								color = FortifyUi.cSurface,
								border = BorderStroke(1.dp, FortifyUi.cBorder)
								) {
									Column(
									modifier = Modifier.padding(FortifyUi.cardPad),
									verticalArrangement = Arrangement.spacedBy(4.dp)
									) {
										Text(
										text = "OPEN SANDBOX FILES (${snap.openFiles.size})",
										color = FortifyUi.cBone,
										fontFamily = FortifyMonoFont,
										style = MaterialTheme.typography.labelSmall,
										fontWeight = FontWeight.Bold
										)
										snap.openFiles.forEach { path ->
											Text(
											text = path,
											color = FortifyUi.cTextDim,
											fontFamily = FortifyMonoFont,
											fontSize = 10.5.sp,
											lineHeight = 14.sp
											)
										}
									}
								}
							}
						}
					}
				}
			}
			3 -> {
				val rawThreads = snapshot?.threads ?: emptyList()
				val tracingActive = snapshot?.methodTracingActive == true
				val appRunning = selectedApp?.entry?.running == true
				val filteredThreads = remember(rawThreads, search) {
					val q = search.trim().lowercase(Locale.US)
					if (q.isEmpty()) rawThreads else rawThreads.filter { it.lowercase(Locale.US).contains(q) }
				}
				Surface(
				modifier = Modifier.fillMaxWidth(),
				shape = RoundedCornerShape(FortifyUi.rMd),
				color = FortifyUi.cSurface,
				border = BorderStroke(1.dp, if (tracingActive) FortifyUi.cGreen else FortifyUi.cBorder)
				) {
					Row(
					modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp),
					verticalAlignment = Alignment.CenterVertically,
					horizontalArrangement = Arrangement.spacedBy(8.dp)
					) {
						Column(Modifier.weight(1f)) {
							Text(
							text = if (tracingActive) "● ART TRACING ACTIVE" else "ART METHOD TRACER (.trace)",
							color = if (tracingActive) FortifyUi.cGreen else FortifyUi.cBone,
							fontFamily = FortifyMonoFont,
							style = MaterialTheme.typography.labelSmall,
							fontWeight = FontWeight.Bold,
							maxLines = 1,
							overflow = TextOverflow.Ellipsis
							)
							Text(
							text = if (tracingActive) "Sampling live method calls · Stop to save in Dumps"
							else "Read-only Android sampling profiler (open .trace in Android Studio)",
							color = FortifyUi.cTextDim,
							style = MaterialTheme.typography.bodySmall,
							maxLines = 1,
							overflow = TextOverflow.Ellipsis
							)
						}
						OutlinedButton(
						onClick = {
							val pkg = activePkg ?: return@OutlinedButton
							val nextMode = if (tracingActive) PvmInspector.SCAN_MODE_TRACE_STOP else PvmInspector.SCAN_MODE_TRACE_START
							FortifyExecutors.IO.execute {
								PvmInspector.requestMemScan(ctx, pkg, nextMode)
							}
							Toast.makeText(
							ctx,
							if (tracingActive) "Stopping trace… check MemScan Dumps for .trace"
							else "Started ART method sampling trace",
							Toast.LENGTH_SHORT
							).show()
						},
						enabled = appRunning && activePkg != null,
						modifier = Modifier.height(34.dp),
						shape = RoundedCornerShape(FortifyUi.rPill),
						contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
						border = BorderStroke(1.dp, if (tracingActive) FortifyUi.cDanger else FortifyUi.cBorder),
						colors = ButtonDefaults.outlinedButtonColors(
						contentColor = if (tracingActive) FortifyUi.cDanger else FortifyUi.cBone
						)
						) {
							Icon(
							if (tracingActive) Icons.Filled.StopCircle else Icons.Filled.PlayArrow,
							null,
							modifier = Modifier.size(16.dp)
							)
							Spacer(Modifier.width(5.dp))
							Text(
							text = if (tracingActive) "Stop" else "Trace",
							style = MaterialTheme.typography.labelMedium,
							maxLines = 1
							)
						}
						if (filteredThreads.isNotEmpty()) {
							FortifyIconBtn(
							icon = Icons.Filled.ContentCopy,
							desc = "Copy stacks",
							onClick = {
								val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
								cm?.setPrimaryClip(ClipData.newPlainText("pvm_stacks", filteredThreads.joinToString("\n\n")))
								Toast.makeText(ctx, "Copied ${filteredThreads.size} thread stack(s)", Toast.LENGTH_SHORT).show()
							}
							)
						}
					}
				}
				FortifySearchField(
				value = search,
				placeholder = "Filter threads, classes, or methods (e.g. RUNNABLE)…",
				onValueChange = { search = it }
				)
				Surface(
				modifier = Modifier.fillMaxWidth().weight(1f),
				shape = RoundedCornerShape(FortifyUi.rMd),
				color = FortifyUi.cConsoleBg,
				border = BorderStroke(1.dp, FortifyUi.cBorder)
				) {
					if (filteredThreads.isEmpty()) {
						Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
							Text(
							text = if (rawThreads.isEmpty()) "Launch ${selectedApp?.entry?.label ?: "app"} to inspect live executing thread stacks."
							else "No thread stacks match '$search'.",
							color = FortifyUi.cTextMuted,
							fontFamily = FortifyMonoFont,
							style = MaterialTheme.typography.bodySmall,
							textAlign = TextAlign.Center,
							modifier = Modifier.padding(24.dp)
							)
						}
					} else {
						LazyColumn(
						modifier = Modifier.fillMaxSize().padding(10.dp),
						verticalArrangement = Arrangement.spacedBy(8.dp)
						) {
							items(filteredThreads) { block ->
								val isRunnable = block.contains("[RUNNABLE]")
								Surface(
								modifier = Modifier.fillMaxWidth(),
								shape = RoundedCornerShape(FortifyUi.rSm),
								color = FortifyUi.cSurface,
								border = BorderStroke(1.dp, if (isRunnable) FortifyUi.cGreen.copy(alpha = 0.55f) else FortifyUi.cBorder)
								) {
									Text(
									text = block,
									color = FortifyUi.cBone,
									fontFamily = FortifyMonoFont,
									fontSize = 10.5.sp,
									lineHeight = 14.sp,
									modifier = Modifier.padding(8.dp)
									)
								}
							}
						}
					}
				}
			}
			else -> {
				FortifySearchField(
				value = search,
				placeholder = "Filter .so / .apk / .dex memory maps…",
				onValueChange = { search = it }
				)
				val maps = remember(snapshot, search) {
					val raw = snapshot?.maps ?: emptyList()
					val q = search.trim().lowercase(Locale.US)
					if (q.isEmpty()) raw else raw.filter { it.lowercase(Locale.US).contains(q) }
				}
				Surface(
				modifier = Modifier.fillMaxWidth().weight(1f),
				shape = RoundedCornerShape(FortifyUi.rMd),
				color = FortifyUi.cConsoleBg,
				border = BorderStroke(1.dp, FortifyUi.cBorder)
				) {
					if (maps.isEmpty()) {
						Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
							Text(
							text = "Launch ${selectedApp?.entry?.label ?: "app"} to inspect loaded .so & DEX memory maps.",
							color = FortifyUi.cTextMuted,
							fontFamily = FortifyMonoFont,
							style = MaterialTheme.typography.bodySmall,
							textAlign = TextAlign.Center,
							modifier = Modifier.padding(24.dp)
							)
						}
					} else {
						LazyColumn(
						modifier = Modifier.fillMaxSize().padding(horizontal = 10.dp, vertical = 8.dp),
						verticalArrangement = Arrangement.spacedBy(4.dp)
						) {
							items(maps) { line ->
								Text(
								text = line,
								color = if (line.contains("/blackbox/")) FortifyUi.cGreen else FortifyUi.cTextDim,
								fontFamily = FortifyMonoFont,
								fontSize = 10.5.sp,
								lineHeight = 14.sp
								)
							}
						}
					}
				}
			}
		}
	}
}

private data class RootFsClipboard(val files: List<File>, val cut: Boolean)

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun PvmRootFsSubTab(
apps: List<PvmUiApp>,
runningCount: Int
) {
	val appCount = apps.size
	val ctx = LocalContext.current
	val main = remember { Handler(Looper.getMainLooper()) }
	val rootDir = remember { PvmEngine.getVirtualRootDir(ctx) }
	var currentDir by remember { mutableStateOf(rootDir) }
	var entries by remember { mutableStateOf<List<File>>(emptyList()) }
	var totalBytes by remember { mutableStateOf(0L) }
	var hideRoot by remember { mutableStateOf(PvmEngine.isHideRoot(ctx)) }
	var stealthMaster by remember { mutableStateOf(StealthManager.isMasterEnabled(ctx)) }
	var stealthTick by remember { mutableStateOf(0) }
	
	var selectionMode by remember { mutableStateOf(false) }
	var selectedPaths by remember { mutableStateOf<Set<String>>(emptySet()) }
	var clipboard by remember { mutableStateOf<RootFsClipboard?>(null) }
	
	var actionFileTarget by remember { mutableStateOf<File?>(null) }
	var renameTarget by remember { mutableStateOf<File?>(null) }
	var deleteTargets by remember { mutableStateOf<List<File>?>(null) }
	var previewFile by remember { mutableStateOf<Triple<String, String, String>?>(null) }
	var exportTarget by remember { mutableStateOf<File?>(null) }
	var batchExportTargets by remember { mutableStateOf<List<File>?>(null) }
	var showCreateChooser by remember { mutableStateOf(false) }
	var createMode by remember { mutableStateOf<String?>(null) } // "file" or "folder"
	
	fun loadDir(dir: File) {
		FortifyExecutors.IO.execute {
			val list = dir.listFiles()?.sortedWith(
			compareBy<File> { !it.isDirectory }.thenBy { it.name.lowercase(Locale.US) }
			) ?: emptyList()
			val sz = PvmEngine.folderSize(rootDir)
			main.post {
				entries = list
				totalBytes = sz
			}
		}
	}
	
	fun deleteFiles(files: List<File>) {
		FortifyExecutors.IO.execute {
			files.forEach { it.deleteRecursively() }
			main.post {
				selectedPaths = emptySet()
				selectionMode = false
				loadDir(currentDir)
			}
		}
	}
	
	fun renameFile(f: File, newName: String) {
		FortifyExecutors.IO.execute {
			val dest = File(f.parentFile, newName)
			val ok = f.renameTo(dest)
			main.post {
				if (!ok) Toast.makeText(ctx, "Rename failed", Toast.LENGTH_SHORT).show()
				loadDir(currentDir)
			}
		}
	}
	
	fun pasteClipboard() {
		val cb = clipboard ?: return
		FortifyExecutors.IO.execute {
			cb.files.forEach { src ->
				try {
					val dest = File(currentDir, src.name)
					src.copyRecursively(dest, overwrite = true)
					if (cb.cut) src.deleteRecursively()
				} catch (_: Throwable) {}
			}
			main.post {
				clipboard = null
				loadDir(currentDir)
				Toast.makeText(ctx, "Paste complete", Toast.LENGTH_SHORT).show()
			}
		}
	}
	
	LaunchedEffect(currentDir) { loadDir(currentDir) }
	
	BackHandler(enabled = selectionMode || currentDir.absolutePath != rootDir.absolutePath) {
		when {
			selectionMode -> {
				selectionMode = false
				selectedPaths = emptySet()
			}
			else -> {
				val parent = currentDir.parentFile
				currentDir = if (parent != null && parent.absolutePath.startsWith(rootDir.absolutePath)) parent else rootDir
			}
		}
	}
	
	val exportLauncher = rememberLauncherForActivityResult(
	contract = ActivityResultContracts.CreateDocument("*/*")
	) { uri ->
		val src = exportTarget
		exportTarget = null
		if (uri != null && src != null) {
			FortifyExecutors.IO.execute {
				try {
					ctx.contentResolver.openOutputStream(uri)?.use { os ->
						src.inputStream().use { it.copyTo(os) }
					}
					main.post { Toast.makeText(ctx, "Exported ${src.name}", Toast.LENGTH_SHORT).show() }
				} catch (t: Throwable) {
					main.post { Toast.makeText(ctx, "Export failed: ${t.message}", Toast.LENGTH_SHORT).show() }
				}
			}
		}
	}
	
	val batchExportLauncher = rememberLauncherForActivityResult(
	contract = ActivityResultContracts.CreateDocument("application/zip")
	) { uri ->
		val targets = batchExportTargets
		batchExportTargets = null
		if (uri != null && !targets.isNullOrEmpty()) {
			FortifyExecutors.IO.execute {
				try {
					val usedEntries = HashSet<String>()
					fun addToZip(zos: ZipOutputStream, file: File, basePrefix: String) {
						val entryName = if (basePrefix.isEmpty()) file.name else "$basePrefix/${file.name}"
						if (file.isDirectory) {
							val kids = file.listFiles()
							if (kids.isNullOrEmpty()) {
								val dirEntry = "$entryName/"
								if (usedEntries.add(dirEntry)) {
									zos.putNextEntry(ZipEntry(dirEntry))
									zos.closeEntry()
								}
							} else {
								kids.forEach { addToZip(zos, it, entryName) }
							}
						} else if (file.isFile) {
							if (!usedEntries.add(entryName)) return
							zos.putNextEntry(ZipEntry(entryName))
							file.inputStream().use { it.copyTo(zos) }
							zos.closeEntry()
						}
					}
					val outStream = ctx.contentResolver.openOutputStream(uri, "wt")
					?: ctx.contentResolver.openOutputStream(uri)
					?: throw IllegalStateException("Cannot open output stream")
					outStream.use { rawOs ->
						BufferedOutputStream(rawOs).use { bos ->
							ZipOutputStream(bos).use { zos ->
								targets.forEach { addToZip(zos, it, "") }
								zos.finish()
								zos.flush()
							}
						}
					}
					main.post {
						Toast.makeText(ctx, "Exported ${targets.size} item(s) as ZIP", Toast.LENGTH_SHORT).show()
					}
				} catch (t: Throwable) {
					main.post { Toast.makeText(ctx, "Export failed: ${t.message}", Toast.LENGTH_SHORT).show() }
				}
			}
		}
	}
	
	val relPath = remember(currentDir, rootDir) {
		val full = currentDir.absolutePath
		val base = rootDir.absolutePath
		if (full == base) "/" else full.removePrefix(base)
	}
	
	Column(
	modifier = Modifier
	.fillMaxSize()
	.verticalScroll(rememberScrollState())
	.padding(horizontal = FortifyUi.padH, vertical = 10.dp),
	verticalArrangement = Arrangement.spacedBy(10.dp)
	) {
		Surface(
		modifier = Modifier.fillMaxWidth(),
		shape = RoundedCornerShape(FortifyUi.rMd),
		color = FortifyUi.cSurface,
		border = BorderStroke(1.dp, FortifyUi.cBorder)
		) {
			Column(
			modifier = Modifier
			.fillMaxWidth()
			.padding(FortifyUi.cardPad),
			verticalArrangement = Arrangement.spacedBy(6.dp)
			) {
				Text(
				text = "VIRTUAL ANDROID ROOTFS",
				color = FortifyUi.cBone,
				style = MaterialTheme.typography.labelSmall,
				fontFamily = FortifyMonoFont,
				fontWeight = FontWeight.Bold
				)
				FortifyKeyValueRow("Mount Point", "/fortify-pvm")
				FortifyKeyValueRow("Total Sandbox Storage", formatPvmSize(totalBytes))
				FortifyKeyValueRow("Installed / Running", "$appCount apps · $runningCount active")
				FortifyDivider()
				FortifyCheckToggle(
				label = "Hide Root from Virtualized Apps",
				checked = hideRoot,
				modifier = Modifier.fillMaxWidth(),
				onChange = { enabled ->
					hideRoot = enabled
					PvmEngine.setHideRoot(ctx, enabled)
				}
				)
			}
		}
		
		Surface(
		modifier = Modifier.fillMaxWidth(),
		shape = RoundedCornerShape(FortifyUi.rMd),
		color = FortifyUi.cSurface,
		border = BorderStroke(1.dp, FortifyUi.cBorder)
		) {
			Column(
			modifier = Modifier
			.fillMaxWidth()
			.padding(FortifyUi.cardPad),
			verticalArrangement = Arrangement.spacedBy(6.dp)
			) {
				Text(
				text = "STEALTH / ANTI-DETECTION",
				color = FortifyUi.cBone,
				style = MaterialTheme.typography.labelSmall,
				fontFamily = FortifyMonoFont,
				fontWeight = FontWeight.Bold
				)
				Text(
				text = "Independent layers. Changes apply on next app launch.",
				color = FortifyUi.cTextDim,
				style = MaterialTheme.typography.bodySmall
				)
				FortifyCheckToggle(
				label = "Master Stealth Engine (all layers)",
				checked = stealthMaster,
				modifier = Modifier.fillMaxWidth(),
				onChange = { enabled ->
					stealthMaster = enabled
					StealthManager.setMasterEnabled(ctx, enabled)
					stealthTick++
				}
				)
				FortifyDivider()
				StealthManager.OPTION_LABELS.forEach { entry ->
					val key = entry[0]
					val label = entry[1]
					val checked = remember(stealthTick, stealthMaster) {
						StealthManager.isEnabled(ctx, key)
					}
					FortifyCheckToggle(
					label = label,
					checked = checked,
					modifier = Modifier.fillMaxWidth(),
					onChange = { enabled ->
						StealthManager.setEnabled(ctx, key, enabled)
						stealthTick++
					}
					)
				}
			}
		}
		
		if (apps.isNotEmpty()) {
			LazyRow(
			modifier = Modifier.fillMaxWidth(),
			horizontalArrangement = Arrangement.spacedBy(6.dp)
			) {
				item {
					FortifySegmentChip("/", currentDir.absolutePath == rootDir.absolutePath) {
						currentDir = rootDir
					}
				}
				items(apps, key = { it.entry.packageName }) { item ->
					val appDataDir = remember(item.entry.packageName) {
						PvmEngine.getAppDataDir(ctx, item.entry.packageName)
					}
					val active = currentDir.absolutePath.startsWith(appDataDir.absolutePath) &&
					appDataDir.absolutePath != rootDir.absolutePath
					FortifySegmentChip(item.entry.label, active) {
						currentDir = appDataDir
					}
				}
			}
		}
		
		Surface(
		modifier = Modifier.fillMaxWidth(),
		shape = RoundedCornerShape(FortifyUi.rMd),
		color = FortifyUi.cSurfaceAlt,
		border = BorderStroke(1.dp, FortifyUi.cBorder)
		) {
			if (selectionMode) {
				Row(
				modifier = Modifier
				.fillMaxWidth()
				.padding(horizontal = 10.dp, vertical = 6.dp),
				verticalAlignment = Alignment.CenterVertically
				) {
					FortifyIconBtn(
					icon = Icons.Filled.Close,
					desc = "Cancel selection",
					onClick = { selectionMode = false; selectedPaths = emptySet() }
					)
					Spacer(Modifier.width(8.dp))
					Text(
					text = "${selectedPaths.size} selected",
					color = FortifyUi.cBone,
					style = MaterialTheme.typography.labelSmall,
					modifier = Modifier.weight(1f)
					)
					FortifyIconBtn(
					icon = Icons.Filled.Download,
					desc = "Export selected",
					tint = FortifyUi.cAccent,
					onClick = {
						val chosen = entries.filter { selectedPaths.contains(it.absolutePath) }
						if (chosen.isNotEmpty()) {
							selectionMode = false
							selectedPaths = emptySet()
							if (chosen.size == 1 && chosen[0].isFile) {
								exportTarget = chosen[0]
								exportLauncher.launch(chosen[0].name)
							} else {
								batchExportTargets = chosen
								val zipName = if (chosen.size == 1) "${chosen[0].name}.zip"
								else "${currentDir.name.ifBlank { "rootfs" }}_export.zip"
								batchExportLauncher.launch(zipName)
							}
						}
					}
					)
					Spacer(Modifier.width(4.dp))
					FortifyIconBtn(
					icon = Icons.Filled.ContentCopy,
					desc = "Copy selected",
					onClick = {
						val chosen = entries.filter { selectedPaths.contains(it.absolutePath) }
						clipboard = RootFsClipboard(chosen, cut = false)
						selectionMode = false
						selectedPaths = emptySet()
					}
					)
					Spacer(Modifier.width(4.dp))
					FortifyIconBtn(
					icon = Icons.Filled.DeleteOutline,
					desc = "Delete selected",
					tint = FortifyUi.cDanger,
					onClick = {
						deleteTargets = entries.filter { selectedPaths.contains(it.absolutePath) }
					}
					)
				}
			} else {
				Row(
				modifier = Modifier
				.fillMaxWidth()
				.padding(horizontal = 10.dp, vertical = 6.dp),
				verticalAlignment = Alignment.CenterVertically
				) {
					if (currentDir.absolutePath != rootDir.absolutePath) {
						FortifyIconBtn(
						icon = Icons.AutoMirrored.Filled.ArrowBack,
						desc = "Parent directory",
						onClick = {
							val parent = currentDir.parentFile
							currentDir = if (parent != null && parent.absolutePath.startsWith(rootDir.absolutePath)) parent else rootDir
						}
						)
						Spacer(Modifier.width(8.dp))
					}
					Text(
					text = relPath,
					color = FortifyUi.cBone,
					fontFamily = FortifyMonoFont,
					style = MaterialTheme.typography.labelSmall,
					maxLines = 1,
					overflow = TextOverflow.Ellipsis,
					modifier = Modifier.weight(1f)
					)
					if (clipboard != null) {
						FortifyIconBtn(
						icon = Icons.Filled.ContentPaste,
						desc = "Paste here",
						tint = FortifyUi.cAccent,
						onClick = { pasteClipboard() }
						)
						Spacer(Modifier.width(4.dp))
					}
					FortifyIconBtn(
					icon = Icons.Filled.Add,
					desc = "Create file or folder",
					onClick = { showCreateChooser = true }
					)
					Spacer(Modifier.width(4.dp))
					FortifyIconBtn(
					icon = Icons.Filled.Refresh,
					desc = "Refresh folder",
					onClick = { loadDir(currentDir) }
					)
				}
			}
		}
		
		Surface(
		modifier = Modifier.fillMaxWidth().height(360.dp),
		shape = RoundedCornerShape(FortifyUi.rMd),
		color = FortifyUi.cSurface,
		border = BorderStroke(1.dp, FortifyUi.cBorder)
		) {
			if (entries.isEmpty()) {
				Box(
				modifier = Modifier.fillMaxSize(),
				contentAlignment = Alignment.Center
				) {
					Text(
					text = "Empty directory",
					color = FortifyUi.cTextMuted,
					style = MaterialTheme.typography.bodySmall,
					fontFamily = FortifyMonoFont
					)
				}
			} else {
				LazyColumn(modifier = Modifier.fillMaxSize()) {
					items(entries, key = { it.absolutePath }) { f ->
						val isDir = f.isDirectory
						val childCount = remember(f.absolutePath) {
							if (isDir) (f.list()?.size ?: 0) else -1
						}
						val isSelected = selectedPaths.contains(f.absolutePath)
						Column(modifier = Modifier.fillMaxWidth()) {
							Row(
							modifier = Modifier
							.fillMaxWidth()
							.combinedClickable(
							onClick = {
								if (selectionMode) {
									selectedPaths = if (isSelected) selectedPaths - f.absolutePath else selectedPaths + f.absolutePath
								} else if (isDir) {
									currentDir = f
								} else {
									actionFileTarget = f
								}
							},
							onLongClick = {
								if (!selectionMode) {
									if (isDir) {
										actionFileTarget = f
									} else {
										selectionMode = true
										selectedPaths = setOf(f.absolutePath)
									}
								}
							}
							)
							.padding(horizontal = 12.dp, vertical = 10.dp),
							verticalAlignment = Alignment.CenterVertically
							) {
								if (selectionMode) {
									Checkbox(
									checked = isSelected,
									onCheckedChange = { checked ->
										selectedPaths = if (checked) selectedPaths + f.absolutePath else selectedPaths - f.absolutePath
									}
									)
									Spacer(Modifier.width(4.dp))
								} else {
									Icon(
									imageVector = if (isDir) Icons.Filled.Folder else Icons.Filled.Description,
									contentDescription = null,
									tint = if (isDir) FortifyUi.cAccent else FortifyUi.cTextDim,
									modifier = Modifier.size(18.dp)
									)
									Spacer(Modifier.width(10.dp))
								}
								Text(
								text = f.name,
								color = FortifyUi.cBone,
								fontFamily = FortifyMonoFont,
								style = MaterialTheme.typography.bodySmall,
								maxLines = 1,
								overflow = TextOverflow.Ellipsis,
								modifier = Modifier.weight(1f)
								)
								Spacer(Modifier.width(8.dp))
								Text(
								text = if (isDir) "$childCount items" else formatPvmSize(f.length()),
								color = FortifyUi.cTextMuted,
								fontFamily = FortifyMonoFont,
								style = MaterialTheme.typography.labelSmall,
								fontWeight = FontWeight.Normal
								)
							}
							FortifyDivider(alpha = 0.55f)
						}
					}
				}
			}
		}
		
		actionFileTarget?.let { target ->
			val isDir = target.isDirectory
			val items = buildList {
				add(FortifyActionItem(
				title = "Open",
				subtitle = if (isDir) "Browse folder" else "Preview contents",
				icon = Icons.Filled.Description,
				onClick = {
					actionFileTarget = null
					if (isDir) {
						currentDir = target
					} else {
						FortifyExecutors.IO.execute {
							if (PvmInspector.isSqliteFile(target)) {
								val dump = PvmInspector.inspectSqliteFile(target)
								main.post { previewFile = Triple(target.name, "SQLITE", dump) }
							} else if (target.length() <= 256 * 1024L) {
								val txt = try {
									target.readText(Charsets.UTF_8)
								} catch (_: Throwable) {
									"(Binary or unreadable file)"
								}
								val tag = if (target.name.endsWith(".xml", ignoreCase = true)) "PREFS / XML" else "FILE"
								main.post { previewFile = Triple(target.name, tag, txt) }
							} else {
								main.post {
									Toast.makeText(
									ctx,
									"File too large for inline preview (${formatPvmSize(target.length())})",
									Toast.LENGTH_SHORT
									).show()
								}
							}
						}
					}
				}
				))
				if (!isDir) {
					add(FortifyActionItem(
					title = "Open in Text Editor",
					subtitle = "Edit and save back into the sandbox",
					icon = Icons.Filled.Edit,
					onClick = {
						actionFileTarget = null
						FortifyExecutors.IO.execute {
							val txt = try { target.readText(Charsets.UTF_8) } catch (_: Throwable) { "" }
							main.post {
								SoraEditorActivity.launch(
								ctx = ctx,
								title = target.name,
								subtitle = target.absolutePath.removePrefix(rootDir.absolutePath),
								content = txt,
								mode = "text"
								) { newContent ->
									try {
										target.writeText(newContent, Charsets.UTF_8)
										null
									} catch (t: Throwable) {
										t.message ?: "Save failed"
									}
								}
							}
						}
					}
					))
				}
				add(FortifyActionItem(
				title = if (isDir) "Export as ZIP" else "Export",
				subtitle = if (isDir) "Archive folder outside the sandbox" else "Save a copy outside the sandbox",
				icon = Icons.Filled.Download,
				onClick = {
					actionFileTarget = null
					if (isDir) {
						batchExportTargets = listOf(target)
						batchExportLauncher.launch("${target.name}.zip")
					} else {
						exportTarget = target
						exportLauncher.launch(target.name)
					}
				}
				))
				add(FortifyActionItem(
				title = "Rename",
				subtitle = target.name,
				icon = Icons.Filled.Edit,
				onClick = {
					actionFileTarget = null
					renameTarget = target
				}
				))
				add(FortifyActionItem(
				title = "Copy",
				subtitle = "Paste into another folder",
				icon = Icons.Filled.ContentCopy,
				onClick = {
					actionFileTarget = null
					clipboard = RootFsClipboard(listOf(target), cut = false)
				}
				))
				add(FortifyActionItem(
				title = "Move",
				subtitle = "Cut and paste into another folder",
				icon = Icons.Filled.ContentCopy,
				onClick = {
					actionFileTarget = null
					clipboard = RootFsClipboard(listOf(target), cut = true)
				}
				))
				add(FortifyActionItem(
				title = "Select Multiple",
				subtitle = "Choose several items to act on together",
				icon = Icons.Filled.CheckCircle,
				onClick = {
					actionFileTarget = null
					selectionMode = true
					selectedPaths = setOf(target.absolutePath)
				}
				))
				add(FortifyActionItem(
				title = "Delete",
				subtitle = if (isDir) "Delete folder and its contents" else "Delete this file",
				icon = Icons.Filled.DeleteOutline,
				destructive = true,
				onClick = {
					actionFileTarget = null
					deleteTargets = listOf(target)
				}
				))
			}
			FortifyActionDialog(
			title = target.name,
			tag = if (isDir) "FOLDER" else "FILE",
			subtitle = target.absolutePath.removePrefix(rootDir.absolutePath),
			items = items,
			onDismiss = { actionFileTarget = null }
			)
		}
		
		renameTarget?.let { target ->
			FortifyInputDialog(
			title = "Rename",
			initialValue = target.name,
			tag = if (target.isDirectory) "FOLDER" else "FILE",
			label = "Name",
			confirmLabel = "Rename",
			onDismiss = { renameTarget = null },
			onConfirm = { newName ->
				renameTarget = null
				if (newName.isNotBlank() && newName != target.name) {
					renameFile(target, newName)
				}
			}
			)
		}
		
		deleteTargets?.let { targets ->
			FortifyConfirmDialog(
			title = "Delete",
			tag = "REMOVE",
			message = "Delete ${targets.size} item(s) permanently? This cannot be undone.",
			confirmLabel = "Delete",
			destructive = true,
			onDismiss = { deleteTargets = null },
			onConfirm = {
				val list = targets
				deleteTargets = null
				deleteFiles(list)
			}
			)
		}
		
		if (showCreateChooser) {
			FortifyActionDialog(
			title = "Create in $relPath",
			tag = "ROOTFS",
			items = listOf(
			FortifyActionItem(
			title = "New File",
			subtitle = "Create an empty file in this folder",
			icon = Icons.Filled.Description,
			onClick = {
				showCreateChooser = false
				createMode = "file"
			}
			),
			FortifyActionItem(
			title = "New Folder",
			subtitle = "Create a new subfolder here",
			icon = Icons.Filled.Folder,
			onClick = {
				showCreateChooser = false
				createMode = "folder"
			}
			)
			),
			onDismiss = { showCreateChooser = false }
			)
		}
		
		createMode?.let { kind ->
			val isFolder = kind == "folder"
			FortifyInputDialog(
			title = if (isFolder) "New Folder" else "New File",
			label = if (isFolder) "Folder name" else "File name",
			initialValue = "",
			placeholder = if (isFolder) "e.g. configs" else "e.g. notes.txt",
			confirmLabel = "Create",
			onDismiss = { createMode = null },
			onConfirm = { rawName ->
				val clean = rawName.trim().replace("/", "")
				createMode = null
				if (clean.isNotEmpty()) {
					FortifyExecutors.IO.execute {
						try {
							val target = File(currentDir, clean)
							val ok = if (isFolder) target.mkdirs() else target.createNewFile()
							main.post {
								if (ok) {
									Toast.makeText(ctx, "Created $clean", Toast.LENGTH_SHORT).show()
									loadDir(currentDir)
								} else {
									Toast.makeText(ctx, "Already exists or failed", Toast.LENGTH_SHORT).show()
								}
							}
						} catch (t: Throwable) {
							main.post { Toast.makeText(ctx, "Create failed: ${t.message}", Toast.LENGTH_SHORT).show() }
						}
					}
				}
			}
			)
		}
		
		previewFile?.let { (name, tag, content) ->
			FortifyDialogFrame(
			title = name,
			tag = tag,
			scrollable = true,
			onDismiss = { previewFile = null },
			actions = {
				FortifyGhostBtn(
				label = "Copy",
				onClick = {
					val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
					cm?.setPrimaryClip(ClipData.newPlainText(name, content))
					Toast.makeText(ctx, "Copied $name", Toast.LENGTH_SHORT).show()
				}
				)
				FortifyGhostBtn(label = "Close", onClick = { previewFile = null })
			}
			) {
				Text(
				text = content.take(14000),
				color = FortifyUi.cBone,
				fontFamily = FortifyMonoFont,
				fontSize = 11.sp,
				lineHeight = 15.sp
				)
			}
		}
	}
}

@Composable
private fun PvmMemScanSubTab(
apps: List<PvmUiApp>,
onLaunchPkg: (String) -> Unit,
onStopPkg: (String) -> Unit
) {
	val ctx = LocalContext.current
	val main = remember { Handler(Looper.getMainLooper()) }
	val dateFmt = remember { SimpleDateFormat("yy-MM-dd HH:mm", Locale.US) }
	
	val runningApps = remember(apps) { apps.filter { it.entry.running } }
	var selectedPkg by remember {
		mutableStateOf(
		apps.firstOrNull { it.entry.running }?.entry?.packageName
		?: apps.firstOrNull()?.entry?.packageName
		)
	}
	var snapshots by remember { mutableStateOf<Map<String, PvmInspector.Snapshot>>(emptyMap()) }
	var scanning by remember { mutableStateOf(false) }
	var openingDex by remember { mutableStateOf(false) }
	var banner by remember { mutableStateOf<Pair<String, FortifyBannerTone>?>(null) }
	var diagnostics by remember { mutableStateOf<List<String>>(emptyList()) }
	var dumpedFiles by remember { mutableStateOf<List<File>>(emptyList()) }
	var mode by remember { mutableStateOf(0) } // 0 = DUMPS, 1 = LOG, 2 = RUNNING
	var exportTarget by remember { mutableStateOf<File?>(null) }
	var actionDumpTarget by remember { mutableStateOf<File?>(null) }
	var showMultiDexPicker by remember { mutableStateOf(false) }
	var selectedDexNames by remember { mutableStateOf<Set<String>>(emptySet()) }
	var confirmClearAll by remember { mutableStateOf(false) }
	var previewResult by remember { mutableStateOf<PvmInspector.TextPreview?>(null) }
	var previewSearch by remember { mutableStateOf("") }
	
	val selectedApp = remember(apps, selectedPkg) {
		apps.firstOrNull { it.entry.packageName == selectedPkg }
		?: apps.firstOrNull { it.entry.running }
		?: apps.firstOrNull()
	}
	val activePkg = selectedApp?.entry?.packageName
	val activeSnap = activePkg?.let { snapshots[it] }
	val activeRunning = selectedApp?.entry?.running == true
	val allDexFiles = remember(dumpedFiles) {
		dumpedFiles.filter { it.name.endsWith(".dex", ignoreCase = true) }
	}
	
	fun refreshState() {
		FortifyExecutors.IO.execute {
			val snapMap = LinkedHashMap<String, PvmInspector.Snapshot>()
			for (item in apps) {
				if (item.entry.running) {
					val s = PvmInspector.readSnapshot(ctx, item.entry.packageName)
					if (s != null) snapMap[item.entry.packageName] = s
				}
			}
			val files = mutableListOf<File>()
			var diag = emptyList<String>()
			if (activePkg != null) {
				val seenNames = HashSet<String>()
				val appDumpDir = PvmEngine.getAppMemScanDir(ctx, activePkg)
				appDumpDir.listFiles()?.filter { it.isFile }?.forEach { f ->
					if (seenNames.add(f.name)) files.add(f)
				}
				val lastRes = PvmInspector.readMemScanResult(ctx, activePkg)
				if (lastRes != null) {
					diag = lastRes.diagnostics
					if (lastRes.outDir.isNotBlank()) {
						File(lastRes.outDir).listFiles()?.filter { it.isFile }?.forEach { f ->
							if (seenNames.add(f.name)) files.add(f)
						}
					}
				}
				files.sortByDescending { it.lastModified() }
			}
			main.post {
				snapshots = snapMap
				dumpedFiles = files
				if (diag.isNotEmpty() || diagnostics.isEmpty()) {
					diagnostics = diag
				}
			}
		}
	}
	
	LaunchedEffect(activePkg, apps) {
		refreshState()
	}
	
	val exportLauncher = rememberLauncherForActivityResult(
	contract = ActivityResultContracts.CreateDocument("*/*")
	) { uri ->
		val src = exportTarget
		exportTarget = null
		if (uri != null && src != null) {
			FortifyExecutors.IO.execute {
				try {
					ctx.contentResolver.openOutputStream(uri)?.use { os ->
						src.inputStream().use { it.copyTo(os) }
					}
					main.post { Toast.makeText(ctx, "Exported ${src.name}", Toast.LENGTH_SHORT).show() }
				} catch (t: Throwable) {
					main.post { Toast.makeText(ctx, "Export failed: ${t.message}", Toast.LENGTH_SHORT).show() }
				}
			}
		}
	}
	
	val exportAllZipLauncher = rememberLauncherForActivityResult(
	contract = ActivityResultContracts.CreateDocument("application/zip")
	) { uri ->
		val list = dumpedFiles.toList()
		if (uri != null && list.isNotEmpty()) {
			FortifyExecutors.IO.execute {
				try {
					val usedNames = HashSet<String>()
					var writtenCount = 0
					val outStream = ctx.contentResolver.openOutputStream(uri, "wt")
					?: ctx.contentResolver.openOutputStream(uri)
					?: throw IllegalStateException("Cannot open output stream")
					outStream.use { rawOs ->
						BufferedOutputStream(rawOs).use { bos ->
							ZipOutputStream(bos).use { zos ->
								for (f in list) {
									if (!f.isFile || !f.canRead()) continue
									var name = f.name
									var suffix = 1
									while (!usedNames.add(name)) {
										val dot = f.name.lastIndexOf('.')
										name = if (dot > 0) "${f.name.substring(0, dot)}_$suffix${f.name.substring(dot)}"
										else "${f.name}_$suffix"
										suffix++
									}
									zos.putNextEntry(ZipEntry(name))
									f.inputStream().use { it.copyTo(zos) }
									zos.closeEntry()
									writtenCount++
								}
								zos.finish()
								zos.flush()
							}
						}
					}
					main.post { Toast.makeText(ctx, "Exported $writtenCount dump(s) as ZIP", Toast.LENGTH_SHORT).show() }
				} catch (t: Throwable) {
					main.post { Toast.makeText(ctx, "ZIP export failed: ${t.message}", Toast.LENGTH_LONG).show() }
				}
			}
		}
	}
	
	fun openDexEditor(pickedFiles: List<File>) {
		if (pickedFiles.isEmpty()) return
		openingDex = true
		FortifyExecutors.IO.execute {
			try {
				val sess = DexEditorSession(pickedFiles)
				main.post {
					openingDex = false
					DexEditorActivity.launch(ctx, sess)
				}
			} catch (t: Throwable) {
				main.post {
					openingDex = false
					Toast.makeText(ctx, "DEX load failed: ${t.message}", Toast.LENGTH_LONG).show()
				}
			}
		}
	}
	
	fun runScan(scanMode: String) {
		val pkg = activePkg ?: return
		if (!activeRunning) {
			banner = "Launch ${selectedApp?.entry?.label ?: pkg} first before scanning" to FortifyBannerTone.WARNING
			return
		}
		scanning = true
		banner = null
		FortifyExecutors.IO.execute {
			try {
				val reqId = PvmInspector.requestMemScan(ctx, pkg, scanMode)
				var res: PvmInspector.MemScanResponse? = null
				val deadline = System.currentTimeMillis() + 10_000L
				while (System.currentTimeMillis() < deadline) {
					val candidate = PvmInspector.readMemScanResult(ctx, pkg)
					if (candidate != null && candidate.reqId == reqId) {
						res = candidate
						break
					}
					Thread.sleep(250L)
				}
				if (res == null) {
					val targetPid = activeSnap?.pid?.takeIf { it > 0 }
						?: PvmInspector.readSnapshot(ctx, pkg)?.pid?.takeIf { it > 0 }
						?: 0
					if (targetPid > 0) {
						res = PvmInspector.scanHostFallback(ctx, pkg, targetPid, reqId, scanMode)
					}
				}
				main.post {
					scanning = false
					if (res == null) {
						banner = "Scan timed out — ensure app is still running in PVM" to FortifyBannerTone.ERROR
					} else if (res.error.isNotBlank()) {
						diagnostics = res.diagnostics
						banner = "Scan failed: ${res.error}" to FortifyBannerTone.ERROR
						mode = 1
					} else {
						diagnostics = res.diagnostics
						if (res.files.isNotEmpty()) {
							val soCount = res.files.count { it.endsWith(".so", ignoreCase = true) }
							val dexCount = res.files.count { it.endsWith(".dex", ignoreCase = true) }
							val summary = when (scanMode) {
								PvmInspector.SCAN_MODE_SO -> "Dumped $soCount loaded .so library(ies) from PID ${res.pid}"
								PvmInspector.SCAN_MODE_RAW -> if (soCount > 0) "Dumped ${res.files.size} file(s) ($soCount .so) from PID ${res.pid}" else "Dumped ${res.files.size} file(s) from PID ${res.pid}"
								else -> if (dexCount > 0) "Dumped $dexCount DEX file(s) from PID ${res.pid}" else "Dumped ${res.files.size} file(s) from PID ${res.pid}"
							}
							banner = summary to FortifyBannerTone.SUCCESS
							mode = 0
						} else {
							val emptyMsg = when (scanMode) {
								PvmInspector.SCAN_MODE_SO -> "Scan .so finished on PID ${res.pid} (no app .so loaded)"
								PvmInspector.SCAN_MODE_RAW -> "Raw dump finished on PID ${res.pid} (no readable regions)"
								else -> "Scan finished on PID ${res.pid} (no DEX blobs found)"
							}
							banner = emptyMsg to FortifyBannerTone.WARNING
							mode = 1
						}
					}
					refreshState()
				}
			} catch (t: Throwable) {
				main.post {
					scanning = false
					banner = "Scan failed: ${t.message ?: t.javaClass.simpleName}" to FortifyBannerTone.ERROR
				}
			}
		}
	}
	
	if (apps.isEmpty()) {
		Box(
		modifier = Modifier.fillMaxSize().padding(FortifyUi.padH),
		contentAlignment = Alignment.Center
		) {
			FortifyEmptyState(
			title = "No Apps Installed",
			description = "Install and launch an app in PVM Home first to scan its process memory.",
			icon = Icons.Filled.Memory
			)
		}
		return
	}
	
	Column(
	modifier = Modifier.fillMaxSize(),
	verticalArrangement = Arrangement.spacedBy(8.dp)
	) {
		Column(
		modifier = Modifier
		.fillMaxWidth()
		.padding(start = FortifyUi.padH, end = FortifyUi.padH, top = 10.dp),
		verticalArrangement = Arrangement.spacedBy(8.dp)
		) {
			LazyRow(
			modifier = Modifier.fillMaxWidth(),
			horizontalArrangement = Arrangement.spacedBy(6.dp)
			) {
				items(apps, key = { it.entry.packageName }) { item ->
					val sel = item.entry.packageName == activePkg
					Surface(
					onClick = {
						selectedPkg = item.entry.packageName
						banner = null
					},
					shape = RoundedCornerShape(FortifyUi.rSm),
					color = if (sel) FortifyUi.cAccentContainer else FortifyUi.cSurface,
					border = BorderStroke(1.dp, if (sel) FortifyUi.cAccent else FortifyUi.cBorder)
					) {
						Row(
						modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
						verticalAlignment = Alignment.CenterVertically
						) {
							Box(
							modifier = Modifier
							.size(7.dp)
							.clip(CircleShape)
							.background(if (item.entry.running) FortifyUi.cGreen else FortifyUi.cTextMuted)
							)
							Spacer(Modifier.width(6.dp))
							Text(
							text = item.entry.label,
							color = if (sel) FortifyUi.cOnAccentContainer else FortifyUi.cBone,
							style = MaterialTheme.typography.labelSmall,
							fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
							maxLines = 1
							)
						}
					}
				}
			}
			
			Surface(
			modifier = Modifier.fillMaxWidth(),
			shape = RoundedCornerShape(FortifyUi.rMd),
			color = FortifyUi.cSurface,
			border = BorderStroke(1.dp, FortifyUi.cBorder)
			) {
				Column(
				modifier = Modifier
				.fillMaxWidth()
				.padding(FortifyUi.cardPad),
				verticalArrangement = Arrangement.spacedBy(8.dp)
				) {
					Row(
					modifier = Modifier.fillMaxWidth(),
					verticalAlignment = Alignment.CenterVertically
					) {
						Column(Modifier.weight(1f)) {
							Text(
							text = when {
								activeRunning && activeSnap != null && activeSnap.pid > 0 -> "TARGET PID ${activeSnap.pid}"
								activeRunning -> "RUNNING IN PVM"
								else -> "APP STOPPED"
							},
							color = FortifyUi.cBone,
							fontFamily = FortifyMonoFont,
							style = MaterialTheme.typography.labelSmall,
							fontWeight = FontWeight.Bold,
							maxLines = 1,
							overflow = TextOverflow.Ellipsis
							)
							Spacer(Modifier.height(2.dp))
							Text(
							text = when {
								activeRunning && activePkg != null -> activePkg
								activePkg != null -> "$activePkg · Launch to scan"
								else -> "Select an installed PVM app"
							},
							color = if (activeRunning) FortifyUi.cGreen else FortifyUi.cTextDim,
							style = MaterialTheme.typography.bodySmall,
							maxLines = 1,
							overflow = TextOverflow.Ellipsis
							)
						}
						if (selectedApp != null && activePkg != null) {
							FortifyIconBtn(
							icon = if (activeRunning) Icons.Filled.StopCircle else Icons.Filled.PlayArrow,
							desc = if (activeRunning) "Force stop" else "Launch",
							tint = if (activeRunning) FortifyUi.cDanger else FortifyUi.cGreen,
							onClick = {
								if (activeRunning) onStopPkg(activePkg) else onLaunchPkg(activePkg)
								main.postDelayed({ refreshState() }, 1200L)
							}
							)
							Spacer(Modifier.width(6.dp))
						}
						FortifyIconBtn(
						icon = Icons.Filled.Refresh,
						desc = "Refresh",
						onClick = { refreshState() }
						)
					}
					Row(
					modifier = Modifier.fillMaxWidth(),
					horizontalArrangement = Arrangement.spacedBy(8.dp)
					) {
						FortifyPrimaryBtn(
						label = if (scanning) "Scanning…" else "Scan DEX",
						icon = Icons.Filled.Code,
						enabled = !scanning && activeRunning,
						modifier = Modifier.weight(1f),
						onClick = { runScan(PvmInspector.SCAN_MODE_DEX) }
						)
						FortifySecondaryBtn(
						label = "Scan .so",
						icon = Icons.Filled.Memory,
						enabled = !scanning && activeRunning,
						modifier = Modifier.weight(1f),
						onClick = { runScan(PvmInspector.SCAN_MODE_SO) }
						)
					}
					FortifySecondaryBtn(
					label = "Raw Dump",
					icon = Icons.Filled.Terminal,
					enabled = !scanning && activeRunning,
					modifier = Modifier.fillMaxWidth(),
					onClick = { runScan(PvmInspector.SCAN_MODE_RAW) }
					)
				}
			}
			
			banner?.let { (msg, tone) ->
				FortifyStatusBanner(text = msg, tone = tone)
			}
			
			if (openingDex) {
				LinearProgressIndicator(
				modifier = Modifier.fillMaxWidth().height(3.dp),
				color = FortifyUi.cAccent,
				trackColor = FortifyUi.cSurfaceAlt
				)
			}
			
			Row(
			modifier = Modifier.fillMaxWidth(),
			horizontalArrangement = Arrangement.spacedBy(6.dp),
			verticalAlignment = Alignment.CenterVertically
			) {
				LazyRow(
				modifier = Modifier.weight(1f),
				horizontalArrangement = Arrangement.spacedBy(6.dp)
				) {
					item { FortifySegmentChip("DUMPS (${dumpedFiles.size})", mode == 0) { mode = 0 } }
					item { FortifySegmentChip("LOG (${diagnostics.size})", mode == 1) { mode = 1 } }
					item { FortifySegmentChip("RUNNING (${runningApps.size})", mode == 2) { mode = 2 } }
				}
				if (mode == 0 && dumpedFiles.isNotEmpty()) {
					FortifyIconBtn(
					icon = Icons.Filled.Download,
					desc = "Export ZIP",
					tint = FortifyUi.cAccent,
					onClick = {
						val safe = (activePkg ?: "memscan").replace(".", "_")
						exportAllZipLauncher.launch("${safe}_dumps.zip")
					}
					)
					Spacer(Modifier.width(4.dp))
					FortifyIconBtn(
					icon = Icons.Filled.DeleteOutline,
					desc = "Clear dumps",
					tint = FortifyUi.cDanger,
					onClick = { confirmClearAll = true }
					)
				} else if (mode == 1 && diagnostics.isNotEmpty()) {
					FortifyIconBtn(
					icon = Icons.Filled.ContentCopy,
					desc = "Copy log",
					onClick = {
						val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
						cm?.setPrimaryClip(ClipData.newPlainText("memscan", diagnostics.joinToString("\n")))
						Toast.makeText(ctx, "Copied scan log", Toast.LENGTH_SHORT).show()
					}
					)
				}
			}
		}
		
		Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
			when (mode) {
				0 -> {
					if (dumpedFiles.isEmpty()) {
						Box(Modifier.fillMaxSize().padding(horizontal = FortifyUi.padH), contentAlignment = Alignment.Center) {
							FortifyEmptyState(
							title = "No Dumps Yet",
							description = "Launch the app and run Scan DEX or Raw Dump to save into its private cache/dex_dumps folder.",
							icon = Icons.Filled.Memory
							)
						}
					} else {
						LazyColumn(modifier = Modifier.fillMaxSize()) {
							items(dumpedFiles, key = { it.absolutePath }) { file ->
								val isDex = file.name.endsWith(".dex", ignoreCase = true)
								val isSo = file.name.endsWith(".so", ignoreCase = true)
								val isTrace = file.name.endsWith(".trace", ignoreCase = true)
								val tint = when {
									isDex -> FortifyUi.cTeal
									isSo -> FortifyUi.cAccent
									isTrace -> FortifyUi.cGreen
									else -> FortifyUi.cTextDim
								}
								val icon = when {
									isDex -> Icons.Filled.Code
									isSo -> Icons.Filled.Memory
									isTrace -> Icons.Filled.PlayArrow
									else -> Icons.Filled.Description
								}
								val dateStr = remember(file.lastModified()) {
									dateFmt.format(Date(file.lastModified()))
								}
								Row(
								modifier = Modifier
								.fillMaxWidth()
								.clickable {
									when {
										isDex -> {
											selectedDexNames = setOf(file.name)
											showMultiDexPicker = true
										}
										isSo -> {
											SoViewerActivity.launchFile(ctx, file)
										}
										isTrace -> {
											openingDex = true
											FortifyExecutors.IO.execute {
												val res = PvmInspector.inspectTraceFile(file)
												main.post {
													openingDex = false
													previewSearch = ""
													previewResult = res
												}
											}
										}
										else -> actionDumpTarget = file
									}
								}
								.padding(horizontal = FortifyUi.padH, vertical = FortifyUi.rowPadV),
								verticalAlignment = Alignment.CenterVertically
								) {
									Surface(
									modifier = Modifier.size(FortifyUi.iconBtnSize),
									shape = RoundedCornerShape(FortifyUi.rMd),
									color = tint.copy(alpha = 0.14f)
									) {
										Box(contentAlignment = Alignment.Center) {
											Icon(icon, null, tint = tint, modifier = Modifier.size(FortifyUi.iconSizeMd))
										}
									}
									Spacer(Modifier.width(12.dp))
									Column(Modifier.weight(1f)) {
										Text(
										text = file.name,
										color = FortifyUi.cBone,
										style = MaterialTheme.typography.bodyMedium,
										maxLines = 1,
										overflow = TextOverflow.Ellipsis
										)
										Spacer(Modifier.height(2.dp))
										Text(
										text = "$dateStr  ${formatPvmSize(file.length())}",
										color = FortifyUi.cTextMuted,
										style = MaterialTheme.typography.bodySmall,
										fontFamily = FortifyMonoFont
										)
									}
									IconButton(
									onClick = { actionDumpTarget = file },
									modifier = Modifier.size(FortifyUi.iconBtnSize)
									) {
										Icon(
										Icons.Filled.MoreVert,
										"Actions",
										tint = FortifyUi.cTextDim,
										modifier = Modifier.size(FortifyUi.iconSizeMd)
										)
									}
								}
								FortifyDivider(0.45f)
							}
						}
					}
				}
				1 -> {
					Surface(
					modifier = Modifier.fillMaxSize().padding(horizontal = FortifyUi.padH, vertical = 4.dp),
					shape = RoundedCornerShape(FortifyUi.rMd),
					color = FortifyUi.cConsoleBg,
					border = BorderStroke(1.dp, FortifyUi.cBorder)
					) {
						if (diagnostics.isEmpty()) {
							Box(Modifier.fillMaxSize().padding(16.dp), contentAlignment = Alignment.Center) {
								Text(
								text = "Run a scan to inspect memory diagnostics.",
								color = FortifyUi.cTextDim,
								fontFamily = FortifyMonoFont,
								fontSize = 11.sp
								)
							}
						} else {
							LazyColumn(
							modifier = Modifier.fillMaxSize().padding(10.dp),
							verticalArrangement = Arrangement.spacedBy(3.dp)
							) {
								items(diagnostics) { line ->
									Text(
									text = line,
									color = when {
										line.contains("ERR", ignoreCase = true) || line.contains("fail", ignoreCase = true) -> FortifyUi.cDanger
										line.contains("DEX", ignoreCase = true) -> FortifyUi.cGreen
										else -> FortifyUi.cBone
									},
									fontFamily = FortifyMonoFont,
									fontSize = 10.5.sp,
									lineHeight = 14.sp
									)
								}
							}
						}
					}
				}
				else -> {
					if (runningApps.isEmpty()) {
						Box(Modifier.fillMaxSize().padding(horizontal = FortifyUi.padH), contentAlignment = Alignment.Center) {
							FortifyEmptyState(
							title = "No Running PVM Apps",
							description = "Launch an app in PVM to see its live target process here.",
							icon = Icons.Filled.Terminal
							)
						}
					} else {
						LazyColumn(
						modifier = Modifier.fillMaxSize().padding(horizontal = FortifyUi.padH),
						verticalArrangement = Arrangement.spacedBy(6.dp)
						) {
							items(runningApps, key = { it.entry.packageName }) { item ->
								val sel = item.entry.packageName == activePkg
								val snap = snapshots[item.entry.packageName]
								Surface(
								onClick = {
									selectedPkg = item.entry.packageName
									banner = null
								},
								modifier = Modifier.fillMaxWidth(),
								shape = RoundedCornerShape(FortifyUi.rSm),
								color = if (sel) FortifyUi.cAccentContainer else FortifyUi.cSurface,
								border = BorderStroke(1.dp, if (sel) FortifyUi.cAccent else FortifyUi.cBorder)
								) {
									Row(
									modifier = Modifier
									.fillMaxWidth()
									.padding(horizontal = 10.dp, vertical = 8.dp),
									verticalAlignment = Alignment.CenterVertically
									) {
										Text(
										text = if (snap != null && snap.pid > 0) "PID ${snap.pid}" else "LIVE",
										color = if (sel) FortifyUi.cOnAccentContainer else FortifyUi.cGreen,
										fontFamily = FortifyMonoFont,
										style = MaterialTheme.typography.labelSmall,
										fontWeight = FontWeight.Bold
										)
										Spacer(Modifier.width(10.dp))
										Column(Modifier.weight(1f)) {
											Text(
											text = item.entry.label,
											color = if (sel) FortifyUi.cOnAccentContainer else FortifyUi.cBone,
											style = MaterialTheme.typography.labelSmall,
											fontWeight = FontWeight.Bold,
											maxLines = 1,
											overflow = TextOverflow.Ellipsis
											)
											Text(
											text = item.entry.packageName,
											color = if (sel) FortifyUi.cOnAccentContainer else FortifyUi.cTextDim,
											fontFamily = FortifyMonoFont,
											style = MaterialTheme.typography.bodySmall,
											maxLines = 1,
											overflow = TextOverflow.Ellipsis
											)
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	
	previewResult?.let { prev ->
		val filteredLines = remember(prev, previewSearch) {
			val q = previewSearch.trim().lowercase(Locale.US)
			if (q.isEmpty()) prev.lines else prev.lines.filter { it.lowercase(Locale.US).contains(q) }
		}
		AlertDialog(
		onDismissRequest = { previewResult = null },
		containerColor = FortifyUi.cSurface,
		shape = RoundedCornerShape(FortifyUi.rXl),
		title = {
			Column {
				Text(
				prev.title,
				color = FortifyUi.cBone,
				style = MaterialTheme.typography.titleSmall,
				fontFamily = FortifyMonoFont,
				maxLines = 1,
				overflow = TextOverflow.Ellipsis
				)
				Spacer(Modifier.height(2.dp))
				Text(
				prev.subtitle,
				color = FortifyUi.cGreen,
				style = MaterialTheme.typography.bodySmall,
				fontFamily = FortifyMonoFont
				)
			}
		},
		text = {
			Column(
			modifier = Modifier.fillMaxWidth(),
			verticalArrangement = Arrangement.spacedBy(8.dp)
			) {
				FortifySearchField(
				value = previewSearch,
				placeholder = "Filter sampled methods or threads…",
				onValueChange = { previewSearch = it }
				)
				Surface(
				modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp, max = 360.dp),
				shape = RoundedCornerShape(FortifyUi.rMd),
				color = FortifyUi.cConsoleBg,
				border = BorderStroke(1.dp, FortifyUi.cBorder)
				) {
					if (filteredLines.isEmpty()) {
						Box(Modifier.fillMaxSize().padding(16.dp), contentAlignment = Alignment.Center) {
							Text(
							text = "No matching entries.",
							color = FortifyUi.cTextMuted,
							fontFamily = FortifyMonoFont,
							fontSize = 11.sp
							)
						}
					} else {
						LazyColumn(
						modifier = Modifier.fillMaxSize().padding(8.dp),
						verticalArrangement = Arrangement.spacedBy(3.dp)
						) {
							items(filteredLines) { line ->
								Text(
								text = line,
								color = when {
									line.startsWith("Java_") || line == "JNI_OnLoad" -> FortifyUi.cGreen
									line.startsWith("[THREAD") -> FortifyUi.cTeal
									else -> FortifyUi.cBone
								},
								fontFamily = FortifyMonoFont,
								fontSize = 10.sp,
								lineHeight = 13.5.sp
								)
							}
						}
					}
				}
			}
		},
		dismissButton = {
			TextButton(onClick = {
				val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
				cm?.setPrimaryClip(ClipData.newPlainText(prev.title, filteredLines.take(500).joinToString("\n")))
				Toast.makeText(ctx, "Copied ${minOf(filteredLines.size, 500)} line(s)", Toast.LENGTH_SHORT).show()
			}) { Text("Copy", color = FortifyUi.cBone) }
		},
		confirmButton = {
			TextButton(onClick = { previewResult = null }) {
				Text("Close", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold)
			}
		}
		)
	}
	
	if (showMultiDexPicker) {
		AlertDialog(
		onDismissRequest = { showMultiDexPicker = false },
		containerColor = FortifyUi.cSurface,
		shape = RoundedCornerShape(FortifyUi.rXl),
		title = { Text("MultiDex", color = FortifyUi.cBone, style = MaterialTheme.typography.titleMedium) },
		text = {
			LazyColumn(
			modifier = Modifier
			.fillMaxWidth()
			.heightIn(max = 360.dp),
			verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
			) {
				items(allDexFiles, key = { it.absolutePath }) { df ->
					val dn = df.name
					val checked = selectedDexNames.contains(dn)
					Surface(
					onClick = { selectedDexNames = if (checked) selectedDexNames - dn else selectedDexNames + dn },
					modifier = Modifier.fillMaxWidth(),
					shape = RoundedCornerShape(FortifyUi.rMd),
					color = if (checked) FortifyUi.cAccentContainer.copy(alpha = 0.5f) else FortifyUi.cBg,
					border = BorderStroke(1.dp, if (checked) FortifyUi.cAccent else FortifyUi.cBorder)
					) {
						Row(
						modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
						verticalAlignment = Alignment.CenterVertically
						) {
							Checkbox(
							checked = checked,
							onCheckedChange = { selectedDexNames = if (it) selectedDexNames + dn else selectedDexNames - dn },
							colors = CheckboxDefaults.colors(
							checkedColor = FortifyUi.cAccent,
							checkmarkColor = FortifyUi.cOnAccent
							)
							)
							Spacer(Modifier.width(8.dp))
							Text(
							dn,
							color = FortifyUi.cBone,
							style = MaterialTheme.typography.bodyMedium,
							fontFamily = FortifyMonoFont,
							maxLines = 1,
							overflow = TextOverflow.Ellipsis
							)
						}
					}
				}
			}
		},
		dismissButton = {
			val allSelected = allDexFiles.isNotEmpty() && selectedDexNames.size == allDexFiles.size
			Row {
				TextButton(onClick = {
					selectedDexNames = if (allSelected) emptySet() else allDexFiles.map { it.name }.toSet()
				}) {
					Text(if (allSelected) "Deselect All" else "Select All", color = FortifyUi.cBone)
				}
				TextButton(onClick = { showMultiDexPicker = false }) {
					Text("Cancel", color = FortifyUi.cTextDim)
				}
			}
		},
		confirmButton = {
			TextButton(onClick = {
				val picked = allDexFiles.filter { selectedDexNames.contains(it.name) }
				if (picked.isEmpty()) {
					Toast.makeText(ctx, "Select at least one DEX", Toast.LENGTH_SHORT).show()
				} else {
					showMultiDexPicker = false
					openDexEditor(picked)
				}
			}) { Text("OK", color = FortifyUi.cAccent, fontWeight = FontWeight.Bold) }
		}
		)
	}
	
	actionDumpTarget?.let { target ->
		val isDex = target.name.endsWith(".dex", ignoreCase = true)
		val items = buildList {
			if (isDex) {
				add(FortifyActionItem(
				title = "Open in DEX Editor",
				subtitle = "Inspect or edit Smali classes directly",
				icon = Icons.Filled.Code,
				onClick = {
					actionDumpTarget = null
					selectedDexNames = setOf(target.name)
					showMultiDexPicker = true
				}
				))
			}
			add(FortifyActionItem(
			title = "Export",
			subtitle = "Save a copy outside the sandbox",
			icon = Icons.Filled.Download,
			onClick = {
				actionDumpTarget = null
				exportTarget = target
				exportLauncher.launch(target.name)
			}
			))
			add(FortifyActionItem(
			title = "Delete",
			subtitle = formatPvmSize(target.length()),
			icon = Icons.Filled.DeleteOutline,
			destructive = true,
			onClick = {
				actionDumpTarget = null
				FortifyExecutors.IO.execute {
					target.delete()
					main.post { refreshState() }
				}
			}
			))
		}
		FortifyActionDialog(
		title = target.name,
		tag = if (isDex) "DEX" else "DUMP",
		subtitle = formatPvmSize(target.length()),
		items = items,
		onDismiss = { actionDumpTarget = null }
		)
	}
	
	if (confirmClearAll && activePkg != null) {
		FortifyConfirmDialog(
		title = "Clear All Dumps?",
		message = "Delete all ${dumpedFiles.size} dumped file(s) for $activePkg?",
		confirmLabel = "Delete All",
		destructive = true,
		onDismiss = { confirmClearAll = false },
		onConfirm = {
			confirmClearAll = false
			FortifyExecutors.IO.execute {
				dumpedFiles.forEach { it.delete() }
				main.post { refreshState() }
			}
		}
		)
	}
}

@Composable
private fun colorForLogLine(line: String): Color {
	return when {
		line.contains("[ERR]") -> FortifyUi.cDanger
		line.contains("[WARN]") -> FortifyUi.cWarning
		line.contains("[EXEC]") -> FortifyUi.cGreen
		line.contains("[IO]") -> FortifyUi.cTeal
		line.contains("[IPC]") -> FortifyUi.cBlue
		else -> FortifyUi.cBone
	}
}

@Composable
private fun colorForLogcatLine(line: String): Color {
	return when {
		line.contains(" E/") || line.contains(" F/") || line.contains("FATAL EXCEPTION") -> FortifyUi.cDanger
		line.contains(" W/") -> FortifyUi.cWarning
		line.contains(" I/") -> FortifyUi.cGreen
		line.contains(" D/") -> FortifyUi.cTeal
		else -> FortifyUi.cTextDim
	}
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun PvmHomeTile(
item: PvmUiApp,
onLaunch: () -> Unit,
onMenu: () -> Unit
) {
	Column(
	modifier = Modifier
	.fillMaxWidth()
	.clip(RoundedCornerShape(FortifyUi.rMd))
	.combinedClickable(
	onClick = onLaunch,
	onLongClick = onMenu
	)
	.padding(vertical = 6.dp, horizontal = 2.dp),
	horizontalAlignment = Alignment.CenterHorizontally
	) {
		Box(modifier = Modifier.size(56.dp)) {
			Surface(
			modifier = Modifier.fillMaxSize(),
			shape = RoundedCornerShape(FortifyUi.rLg),
			color = FortifyUi.cSurface,
			border = BorderStroke(
			1.dp,
			if (item.entry.running) FortifyUi.cGreen.copy(alpha = 0.7f) else FortifyUi.cBorder
			)
			) {
				Box(contentAlignment = Alignment.Center) {
					if (item.icon != null) {
						Image(
						bitmap = item.icon,
						contentDescription = item.entry.label,
						modifier = Modifier
						.fillMaxSize()
						.padding(6.dp)
						.clip(RoundedCornerShape(FortifyUi.rSm))
						)
					} else {
						Icon(
						imageVector = Icons.Filled.Android,
						contentDescription = item.entry.label,
						tint = FortifyUi.cAccent,
						modifier = Modifier.size(28.dp)
						)
					}
				}
			}
			if (item.entry.running) {
				Box(
				modifier = Modifier
				.align(Alignment.TopEnd)
				.padding(3.dp)
				.size(10.dp)
				.clip(CircleShape)
				.background(FortifyUi.cGreen)
				.border(1.5.dp, FortifyUi.cBg, CircleShape)
				)
			}
		}
		Spacer(Modifier.height(6.dp))
		Text(
		text = item.entry.label,
		color = FortifyUi.cBone,
		style = MaterialTheme.typography.bodySmall,
		fontWeight = FontWeight.Medium,
		maxLines = 1,
		overflow = TextOverflow.Ellipsis,
		textAlign = TextAlign.Center,
		modifier = Modifier.fillMaxWidth()
		)
	}
}

@Composable
private fun PvmListRow(
item: PvmUiApp,
onLaunch: () -> Unit,
onMenu: () -> Unit
) {
	Surface(
	onClick = onLaunch,
	modifier = Modifier.fillMaxWidth(),
	shape = RoundedCornerShape(FortifyUi.rMd),
	color = FortifyUi.cSurface,
	border = BorderStroke(
	1.dp,
	if (item.entry.running) FortifyUi.cGreen.copy(alpha = 0.55f) else FortifyUi.cBorder
	)
	) {
		Row(
		modifier = Modifier
		.fillMaxWidth()
		.padding(horizontal = 12.dp, vertical = 10.dp),
		verticalAlignment = Alignment.CenterVertically
		) {
			Surface(
			modifier = Modifier.size(42.dp),
			shape = RoundedCornerShape(FortifyUi.rMd),
			color = FortifyUi.cSurfaceAlt,
			border = BorderStroke(1.dp, FortifyUi.cBorder)
			) {
				Box(contentAlignment = Alignment.Center) {
					if (item.icon != null) {
						Image(
						bitmap = item.icon,
						contentDescription = item.entry.label,
						modifier = Modifier
						.fillMaxSize()
						.padding(4.dp)
						.clip(RoundedCornerShape(FortifyUi.rSm))
						)
					} else {
						Icon(
						imageVector = Icons.Filled.Android,
						contentDescription = item.entry.label,
						tint = FortifyUi.cAccent,
						modifier = Modifier.size(22.dp)
						)
					}
				}
			}
			Spacer(Modifier.width(12.dp))
			Column(Modifier.weight(1f)) {
				Row(verticalAlignment = Alignment.CenterVertically) {
					Text(
					text = item.entry.label,
					color = FortifyUi.cBone,
					style = MaterialTheme.typography.titleSmall,
					maxLines = 1,
					overflow = TextOverflow.Ellipsis,
					modifier = Modifier.weight(1f, fill = false)
					)
					if (item.entry.running) {
						Spacer(Modifier.width(6.dp))
						FortifyBadge("RUN", FortifyUi.cGreen)
					}
				}
				Spacer(Modifier.height(2.dp))
				Text(
				text = item.entry.packageName,
				color = FortifyUi.cTextDim,
				style = MaterialTheme.typography.labelSmall,
				fontFamily = FortifyMonoFont,
				fontWeight = FontWeight.Normal,
				maxLines = 1,
				overflow = TextOverflow.Ellipsis
				)
				Spacer(Modifier.height(2.dp))
				Text(
				text = "v${item.entry.versionName.ifEmpty { "1.0" }}  ·  ${formatPvmSize(item.entry.apkSizeBytes)}",
				color = FortifyUi.cTextMuted,
				style = MaterialTheme.typography.labelSmall,
				fontWeight = FontWeight.Normal
				)
			}
			Spacer(Modifier.width(6.dp))
			FortifyIconBtn(
			icon = Icons.Filled.MoreVert,
			desc = "Options",
			tint = FortifyUi.cTextDim,
			onClick = onMenu
			)
		}
	}
}

@Composable
private fun CloneDeviceAppDialog(
onDismiss: () -> Unit,
onPick: (String) -> Unit
) {
	val ctx = LocalContext.current
	val main = remember { Handler(Looper.getMainLooper()) }
	var loading by remember { mutableStateOf(true) }
	var query by remember { mutableStateOf("") }
	var items by remember { mutableStateOf<List<DeviceCloneCandidate>>(emptyList()) }
	
	LaunchedEffect(Unit) {
		FortifyExecutors.IO.execute {
			val pm = ctx.packageManager
			val hostPkg = ctx.packageName
			val installed = try {
				if (Build.VERSION.SDK_INT >= 33) {
					pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
				} else {
					@Suppress("DEPRECATION")
					pm.getInstalledPackages(0)
				}
			} catch (_: Throwable) {
				emptyList()
			}
			val list = ArrayList<DeviceCloneCandidate>()
			for (pi in installed) {
				if (pi.packageName == hostPkg) continue
				val ai = pi.applicationInfo ?: continue
				val src = ai.sourceDir ?: continue
				if (!File(src).exists()) continue
				val isSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
				if (isSys) continue
				val lbl = try { pm.getApplicationLabel(ai).toString() } catch (_: Throwable) { pi.packageName }
				val bmp = try { pvmDrawableToBitmap(pm.getApplicationIcon(ai))?.asImageBitmap() } catch (_: Throwable) { null }
				val splits = ai.splitSourceDirs?.size ?: 0
				list.add(
				DeviceCloneCandidate(
				label = lbl,
				pkg = pi.packageName,
				versionName = pi.versionName ?: "",
				splitCount = splits,
				icon = bmp
				)
				)
			}
			list.sortBy { it.label.lowercase(Locale.US) }
			main.post {
				items = list
				loading = false
			}
		}
	}
	
	val filtered = remember(items, query) {
		val q = query.trim().lowercase(Locale.US)
		if (q.isEmpty()) items
		else items.filter {
			it.label.lowercase(Locale.US).contains(q) || it.pkg.lowercase(Locale.US).contains(q)
		}
	}
	
	FortifyDialogFrame(
	title = "Clone Installed App",
	tag = "DEVICE",
	subtitle = "Select a user app to install in PVM",
	onDismiss = onDismiss,
	actions = {
		FortifyGhostBtn(label = "Cancel", onClick = onDismiss)
	}
	) {
		FortifySearchField(
		value = query,
		placeholder = "Search device apps…",
		onValueChange = { query = it }
		)
		Spacer(Modifier.height(10.dp))
		Box(
		modifier = Modifier
		.fillMaxWidth()
		.height(340.dp)
		) {
			when {
				loading -> {
					Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
						CircularProgressIndicator(color = FortifyUi.cAccent, strokeWidth = 2.dp)
					}
				}
				filtered.isEmpty() -> {
					Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
						Text(
						text = "No apps found",
						color = FortifyUi.cTextDim,
						style = MaterialTheme.typography.bodyMedium
						)
					}
				}
				else -> {
					LazyColumn(
					modifier = Modifier.fillMaxSize().verticalFadingEdge(),
					verticalArrangement = Arrangement.spacedBy(6.dp)
					) {
						items(filtered, key = { it.pkg }) { cand ->
							Surface(
							onClick = { onPick(cand.pkg) },
							modifier = Modifier.fillMaxWidth(),
							shape = RoundedCornerShape(FortifyUi.rMd),
							color = FortifyUi.cBg,
							border = BorderStroke(1.dp, FortifyUi.cBorder)
							) {
								Row(
								modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
								verticalAlignment = Alignment.CenterVertically
								) {
									if (cand.icon != null) {
										Image(
										bitmap = cand.icon,
										contentDescription = cand.label,
										modifier = Modifier
										.size(34.dp)
										.clip(RoundedCornerShape(FortifyUi.rSm))
										)
									} else {
										Icon(
										Icons.Filled.Android,
										null,
										tint = FortifyUi.cAccent,
										modifier = Modifier.size(28.dp)
										)
									}
									Spacer(Modifier.width(10.dp))
									Column(Modifier.weight(1f)) {
										Text(
										text = cand.label,
										color = FortifyUi.cBone,
										style = MaterialTheme.typography.titleSmall,
										maxLines = 1,
										overflow = TextOverflow.Ellipsis
										)
										Text(
										text = cand.pkg + if (cand.splitCount > 0) " · ${cand.splitCount} splits" else "",
										color = FortifyUi.cTextDim,
										style = MaterialTheme.typography.labelSmall,
										fontFamily = FortifyMonoFont,
										fontWeight = FontWeight.Normal,
										maxLines = 1,
										overflow = TextOverflow.Ellipsis
										)
									}
								}
							}
						}
					}
				}
			}
		}
	}
}

private fun pvmDrawableToBitmap(drawable: Drawable): Bitmap? {
	if (drawable is BitmapDrawable && drawable.bitmap != null) {
		return drawable.bitmap
	}
	val w = drawable.intrinsicWidth.takeIf { it > 0 }?.coerceAtMost(144) ?: 96
	val h = drawable.intrinsicHeight.takeIf { it > 0 }?.coerceAtMost(144) ?: 96
	val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
	val canvas = Canvas(bmp)
	drawable.setBounds(0, 0, canvas.width, canvas.height)
	drawable.draw(canvas)
	return bmp
}

private fun formatKb(kb: Long): String {
	if (kb < 1024L) return "$kb KB"
	return String.format(Locale.US, "%.1f MB", kb / 1024.0)
}

private fun formatPvmSize(bytes: Long): String {
	if (bytes < 1024L) return "$bytes B"
	val kb = bytes / 1024.0
	if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
	val mb = kb / 1024.0
	if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
	return String.format(Locale.US, "%.2f GB", mb / 1024.0)
}


@Composable
private fun PvmFridaSubTab(
    apps: List<PvmUiApp>,
    selectedPkg: String?,
    onSelectPkg: (String) -> Unit,
    onLaunchPkg: (String) -> Unit,
    onStopPkg: (String) -> Unit
) {
    val ctx = LocalContext.current
    val main = remember { Handler(Looper.getMainLooper()) }
    val presets = remember { PvmFridaManager.getPresets() }

    val selectedApp = remember(apps, selectedPkg) {
        apps.firstOrNull { it.entry.packageName == selectedPkg }
            ?: apps.firstOrNull { it.entry.running }
            ?: apps.firstOrNull()
    }
    val activePkg = selectedApp?.entry?.packageName

    var gadgetLabel by remember { mutableStateOf(PvmFridaManager.getGadgetStatusLabel(ctx)) }
    var hasCustomGadget by remember { mutableStateOf(PvmFridaManager.hasCustomGadget(ctx)) }
    var banner by remember { mutableStateOf<Pair<String, FortifyBannerTone>?>(null) }

    var enabled by remember(activePkg) {
        mutableStateOf(activePkg?.let { PvmFridaManager.isEnabled(ctx, it) } ?: false)
    }
    var mode by remember(activePkg) {
        mutableStateOf(activePkg?.let { PvmFridaManager.getMode(ctx, it) } ?: PvmFridaManager.MODE_SCRIPT)
    }
    var waitOnStart by remember(activePkg) {
        mutableStateOf(activePkg?.let { PvmFridaManager.isWaitOnStart(ctx, it) } ?: false)
    }
    var listenWait by remember(activePkg) {
        mutableStateOf(activePkg?.let { PvmFridaManager.isListenWait(ctx, it) } ?: false)
    }
    var listenPort by remember(activePkg) {
        mutableStateOf((activePkg?.let { PvmFridaManager.getListenPort(ctx, it) } ?: 27042).toString())
    }
    var savedScripts by remember(activePkg) {
        mutableStateOf(activePkg?.let { PvmFridaManager.listSavedScripts(ctx, it) } ?: listOf("main.js"))
    }
    var activeScriptName by remember(activePkg) {
        mutableStateOf(activePkg?.let { PvmFridaManager.getActiveScriptName(ctx, it) } ?: "main.js")
    }
    var scriptText by remember(activePkg, activeScriptName) {
        mutableStateOf(
            if (activePkg != null) PvmFridaManager.loadNamedScript(ctx, activePkg, activeScriptName)
            else PvmFridaManager.DEFAULT_SCRIPT
        )
    }
    var replInput by remember { mutableStateOf("") }
    var logLines by remember(activePkg) { mutableStateOf<List<String>>(emptyList()) }
    var session by remember(activePkg) {
        mutableStateOf(
            if (activePkg != null) PvmFridaManager.readSessionStatus(ctx, activePkg)
            else PvmFridaManager.SessionStatus(PvmFridaManager.STATE_IDLE, 0, 0L)
        )
    }

    var showNewScriptDialog by remember { mutableStateOf(false) }
    var newScriptNameInput by remember { mutableStateOf("") }
    var pendingTemplate by remember { mutableStateOf<Pair<String, String>?>(null) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner, activePkg) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && activePkg != null) {
                val diskScripts = PvmFridaManager.listSavedScripts(ctx, activePkg)
                val diskActive = PvmFridaManager.getActiveScriptName(ctx, activePkg)
                savedScripts = diskScripts
                activeScriptName = if (diskScripts.contains(diskActive)) diskActive else "main.js"
                scriptText = PvmFridaManager.loadNamedScript(ctx, activePkg, activeScriptName)
                gadgetLabel = PvmFridaManager.getGadgetStatusLabel(ctx)
                hasCustomGadget = PvmFridaManager.hasCustomGadget(ctx)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    var showDexPicker by remember { mutableStateOf(false) }
    var dexQuery by remember { mutableStateOf("") }
    var dexLoading by remember { mutableStateOf(false) }
    var dexMethods by remember { mutableStateOf<List<PvmFridaManager.DexMethodItem>>(emptyList()) }

    var showDataViewer by remember { mutableStateOf(false) }
    var dataFiles by remember { mutableStateOf<List<PvmFridaManager.DataFileEntry>>(emptyList()) }
    var dataPreviewTitle by remember { mutableStateOf<String?>(null) }
    var dataPreviewBody by remember { mutableStateOf("") }

    val gadgetPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            FortifyExecutors.IO.execute {
                try {
                    PvmFridaManager.importGadgetFromUri(ctx, uri)
                    main.post {
                        gadgetLabel = PvmFridaManager.getGadgetStatusLabel(ctx)
                        hasCustomGadget = PvmFridaManager.hasCustomGadget(ctx)
                        banner = "Imported custom libfrida-gadget.so" to FortifyBannerTone.SUCCESS
                    }
                } catch (t: Throwable) {
                    main.post {
                        banner = "Import failed: ${t.message}" to FortifyBannerTone.ERROR
                    }
                }
            }
        }
    }

    val scriptImporter = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null && activePkg != null) {
            FortifyExecutors.IO.execute {
                try {
                    val content = PvmFridaManager.importScriptFromUri(ctx, uri)
                    main.post {
                        scriptText = content
                        PvmFridaManager.saveNamedScript(ctx, activePkg, activeScriptName, content)
                        banner = "Imported into $activeScriptName" to FortifyBannerTone.SUCCESS
                    }
                } catch (t: Throwable) {
                    main.post {
                        banner = "Script import failed: ${t.message}" to FortifyBannerTone.ERROR
                    }
                }
            }
        }
    }

    val scriptExporter = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/javascript")
    ) { uri ->
        if (uri != null) {
            FortifyExecutors.IO.execute {
                try {
                    PvmFridaManager.exportScriptToUri(ctx, uri, scriptText)
                    main.post {
                        banner = "Exported $activeScriptName" to FortifyBannerTone.SUCCESS
                    }
                } catch (t: Throwable) {
                    main.post {
                        banner = "Export failed: ${t.message}" to FortifyBannerTone.ERROR
                    }
                }
            }
        }
    }

    fun openInSoraEditor() {
        val pkg = activePkg ?: return
        val targetScript = activeScriptName
        val targetFilePath = PvmFridaManager.getNamedScriptFile(ctx, pkg, targetScript).absolutePath
        SoraEditorActivity.launch(
            ctx = ctx,
            title = targetScript,
            subtitle = pkg,
            content = scriptText,
            mode = "js",
            saveFilePath = targetFilePath,
            onSave = { updated ->
                PvmFridaManager.saveNamedScript(ctx, pkg, targetScript, updated)
                PvmFridaManager.setActiveScriptName(ctx, pkg, targetScript)
                main.post {
                    if (activeScriptName == targetScript) {
                        scriptText = updated
                    }
                    savedScripts = PvmFridaManager.listSavedScripts(ctx, pkg)
                    banner = "Saved $targetScript" to FortifyBannerTone.SUCCESS
                }
                null
            }
        )
    }

    fun refreshDexMethods(q: String) {
        val pkg = activePkg ?: return
        dexLoading = true
        FortifyExecutors.IO.execute {
            val res = PvmFridaManager.searchApkMethods(pkg, q, 80)
            main.post {
                dexMethods = res
                dexLoading = false
            }
        }
    }

    fun refreshDataFiles() {
        val pkg = activePkg ?: return
        FortifyExecutors.IO.execute {
            val list = PvmFridaManager.listAppDataFiles(ctx, pkg)
            main.post {
                dataFiles = list
            }
        }
    }

    fun runCurrentScriptNow() {
        val pkg = activePkg ?: return
        if (PvmFridaManager.resolveGadgetSource(ctx) == null) {
            banner = "Import libfrida-gadget.so first (tap Import Gadget above)" to FortifyBannerTone.ERROR
            return
        }
        PvmFridaManager.saveNamedScript(ctx, pkg, activeScriptName, scriptText)
        PvmFridaManager.setActiveScriptName(ctx, pkg, activeScriptName)
        if (!enabled) {
            enabled = true
            PvmFridaManager.setEnabled(ctx, pkg, true)
        } else {
            PvmFridaManager.syncConfigMirrorForUi(ctx, pkg)
        }
        val curSess = PvmFridaManager.readSessionStatus(ctx, pkg)
        if (curSess.isConnected()) {
            FortifyExecutors.IO.execute {
                try {
                    PvmFridaManager.triggerRunAndResume(ctx, pkg, scriptText)
                    main.post {
                        session = PvmFridaManager.readSessionStatus(ctx, pkg)
                        banner = if (curSess.isWaiting()) {
                            "Sent $activeScriptName to Frida (PID ${curSess.pid}) — resuming app..."
                        } else {
                            "Sent $activeScriptName to live Frida (PID ${curSess.pid})"
                        } to FortifyBannerTone.SUCCESS
                    }
                } catch (t: Throwable) {
                    main.post {
                        banner = "Run failed: ${t.message}" to FortifyBannerTone.ERROR
                    }
                }
            }
        } else if (selectedApp?.entry?.running == true) {
            banner = "Frida not attached to running process — cold-relaunching with Frida..." to FortifyBannerTone.INFO
            PvmFridaManager.appendFridaLog(ctx, pkg, "INFO", "Relaunching " + pkg + " with Frida (script=" + activeScriptName + ")...")
            FortifyExecutors.IO.execute {
                PvmEngine.forceStop(ctx, pkg)
                try { Thread.sleep(450L) } catch (_: Throwable) {}
                val ok = try {
                    PvmEngine.launchCold(ctx, pkg)
                } catch (t: Throwable) {
                    PvmFridaManager.appendFridaLog(ctx, pkg, "ERR", "Cold launch threw: " + (t.message ?: t.javaClass.simpleName))
                    false
                }
                if (!ok) {
                    PvmFridaManager.appendFridaLog(ctx, pkg, "ERR", "Cold launch returned false for " + pkg)
                    main.post { banner = "Unable to relaunch $pkg" to FortifyBannerTone.ERROR }
                }
            }
        } else {
            banner = "Launching ${selectedApp?.entry?.label ?: pkg} with Frida..." to FortifyBannerTone.INFO
            PvmFridaManager.appendFridaLog(ctx, pkg, "INFO", "Launching " + pkg + " with Frida (script=" + activeScriptName + ")...")
            FortifyExecutors.IO.execute {
                val ok = try {
                    PvmEngine.launchCold(ctx, pkg)
                } catch (t: Throwable) {
                    PvmFridaManager.appendFridaLog(ctx, pkg, "ERR", "Launch threw: " + (t.message ?: t.javaClass.simpleName))
                    false
                }
                if (!ok) {
                    PvmFridaManager.appendFridaLog(ctx, pkg, "ERR", "Launch returned false for " + pkg)
                    main.post { banner = "Unable to launch $pkg" to FortifyBannerTone.ERROR }
                }
            }
        }
    }

    LaunchedEffect(activePkg) {
        while (true) {
            if (activePkg != null) {
                logLines = PvmFridaManager.readFridaLogLines(ctx, activePkg)
                session = PvmFridaManager.readSessionStatus(ctx, activePkg)
            } else {
                logLines = emptyList()
                session = PvmFridaManager.SessionStatus(PvmFridaManager.STATE_IDLE, 0, 0L)
            }
            delay(700L)
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = FortifyUi.padH),
        contentPadding = PaddingValues(top = 10.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        val activeBanner = banner
        if (activeBanner != null) {
            item {
                FortifyStatusBanner(
                    text = activeBanner.first,
                    tone = activeBanner.second
                )
            }
        }

        if (apps.isEmpty()) {
            item {
                FortifyEmptyState(
                    title = "No Apps Installed in PVM",
                    description = "Install or clone an app in PVM HOME first, then configure Frida here.",
                    icon = Icons.Filled.Code
                )
            }
        } else {
            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(apps, key = { it.entry.packageName }) { item ->
                        val isSel = item.entry.packageName == activePkg
                        val isArmed = if (isSel) enabled else PvmFridaManager.isEnabled(ctx, item.entry.packageName)
                        Surface(
                            shape = RoundedCornerShape(FortifyUi.rPill),
                            color = if (isSel) FortifyUi.cAccentContainer else FortifyUi.cSurfaceAlt,
                            border = BorderStroke(1.dp, if (isSel) FortifyUi.cAccent else FortifyUi.cBorder),
                            modifier = Modifier.clickable { onSelectPkg(item.entry.packageName) }
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp)
                            ) {
                                Box(
                                    Modifier
                                        .size(8.dp)
                                        .clip(CircleShape)
                                        .background(if (isArmed) FortifyUi.cGreen else FortifyUi.cTextDim)
                                )
                                Text(
                                    text = item.entry.label,
                                    color = if (isSel) FortifyUi.cOnAccentContainer else FortifyUi.cTextMuted,
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }

            if (activePkg != null && selectedApp != null && session.isWaiting()) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(FortifyUi.rMd),
                        color = FortifyUi.cGreenContainer,
                        border = BorderStroke(1.dp, FortifyUi.cGreen)
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                text = "Frida Ready · App Waiting on White Screen",
                                color = FortifyUi.cOnGreenContainer,
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = "${selectedApp.entry.label} (PID ${session.pid} · Java=${if (session.javaReady) "OK" else "NO"})",
                                color = FortifyUi.cOnGreenContainer.copy(alpha = 0.85f),
                                style = MaterialTheme.typography.bodySmall
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FortifyPrimaryBtn(
                                    label = "Inject & Resume",
                                    icon = Icons.Filled.PlayArrow,
                                    height = 40.dp,
                                    modifier = Modifier.weight(1f),
                                    onClick = { runCurrentScriptNow() }
                                )
                                FridaOutlineBtn(
                                    label = "Resume Only",
                                    color = FortifyUi.cOnGreenContainer,
                                    modifier = Modifier.weight(0.75f),
                                    onClick = {
                                        FortifyExecutors.IO.execute {
                                            PvmFridaManager.resumeWithoutScript(ctx, activePkg)
                                            main.post {
                                                session = PvmFridaManager.readSessionStatus(ctx, activePkg)
                                                banner = "Resumed app without injecting script" to FortifyBannerTone.INFO
                                            }
                                        }
                                    }
                                )
                            }
                        }
                    }
                }
            }

            if (selectedApp != null && activePkg != null) {
                item {
                    val statusTag = when {
                        session.isWaiting() -> "WAITING · PID ${session.pid}"
                        session.isConnected() -> "LIVE · PID ${session.pid}${if (session.javaReady) " · JAVA" else ""}"
                        enabled -> "ARMED"
                        else -> "OFF"
                    }
                    FortifySectionPanel(
                        title = selectedApp.entry.label,
                        tag = statusTag
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    text = "Enable Frida Gadget",
                                    color = FortifyUi.cBone,
                                    style = MaterialTheme.typography.titleSmall
                                )
                                Text(
                                    text = "Attach Frida 17 + Java bridge inside PVM",
                                    color = FortifyUi.cTextDim,
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                            Switch(
                                checked = enabled,
                                onCheckedChange = {
                                    enabled = it
                                    PvmFridaManager.setEnabled(ctx, activePkg, it)
                                }
                            )
                        }

                        Spacer(Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            val isScript = mode == PvmFridaManager.MODE_SCRIPT
                            FridaSegmentBtn(
                                label = "Script Mode",
                                selected = isScript,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    mode = PvmFridaManager.MODE_SCRIPT
                                    PvmFridaManager.setMode(ctx, activePkg, mode)
                                }
                            )
                            FridaSegmentBtn(
                                label = "Listen (TCP)",
                                selected = !isScript,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    mode = PvmFridaManager.MODE_LISTEN
                                    PvmFridaManager.setMode(ctx, activePkg, mode)
                                }
                            )
                        }

                        if (mode == PvmFridaManager.MODE_SCRIPT) {
                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FridaSegmentBtn(
                                    label = "Before App Starts",
                                    selected = !waitOnStart,
                                    modifier = Modifier.weight(1f),
                                    onClick = {
                                        waitOnStart = false
                                        PvmFridaManager.setWaitOnStart(ctx, activePkg, false)
                                    }
                                )
                                FridaSegmentBtn(
                                    label = "White Screen Wait",
                                    selected = waitOnStart,
                                    modifier = Modifier.weight(1f),
                                    onClick = {
                                        waitOnStart = true
                                        PvmFridaManager.setWaitOnStart(ctx, activePkg, true)
                                    }
                                )
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = if (!waitOnStart) "Runs active script in beforeCreateApplication() before app initializes."
                                else "Opens white screen with Frida attached until you tap Inject & Resume.",
                                color = FortifyUi.cTextDim,
                                style = MaterialTheme.typography.bodySmall
                            )
                        } else {
                            Spacer(Modifier.height(10.dp))
                            OutlinedTextField(
                                value = listenPort,
                                onValueChange = { raw ->
                                    val digits = raw.filter { it.isDigit() }.take(5)
                                    listenPort = digits
                                    digits.toIntOrNull()?.let { p ->
                                        if (p in 1024..65535) PvmFridaManager.setListenPort(ctx, activePkg, p)
                                    }
                                },
                                label = { Text("Listen Port (127.0.0.1)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Spacer(Modifier.height(6.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "Pause launch until CLI connects",
                                    color = FortifyUi.cTextMuted,
                                    style = MaterialTheme.typography.bodySmall
                                )
                                Switch(
                                    checked = listenWait,
                                    onCheckedChange = {
                                        listenWait = it
                                        PvmFridaManager.setListenWait(ctx, activePkg, it)
                                    }
                                )
                            }
                            val cmd = "frida -H 127.0.0.1:${listenPort.ifBlank { "27042" }} -n Gadget"
                            Spacer(Modifier.height(6.dp))
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(FortifyUi.rSm))
                                    .background(FortifyUi.cConsoleBg)
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = cmd,
                                    color = FortifyUi.cGreen,
                                    fontFamily = FortifyMonoFont,
                                    fontSize = 11.sp,
                                    modifier = Modifier.weight(1f)
                                )
                                FridaOutlineBtn(
                                    label = "Copy",
                                    color = FortifyUi.cAccent,
                                    onClick = {
                                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                        cm?.setPrimaryClip(ClipData.newPlainText("frida_cmd", cmd))
                                        Toast.makeText(ctx, "Command copied", Toast.LENGTH_SHORT).show()
                                    }
                                )
                            }
                        }

                        Spacer(Modifier.height(12.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FortifyPrimaryBtn(
                                label = if (selectedApp.entry.running) "Relaunch" else "Launch App",
                                icon = Icons.Filled.PlayArrow,
                                height = 40.dp,
                                modifier = Modifier.weight(1f),
                                onClick = {
                                    if (enabled && PvmFridaManager.resolveGadgetSource(ctx) == null) {
                                        banner = "Import ${PvmFridaManager.getExpectedProcessAbi()} libfrida-gadget.so first" to FortifyBannerTone.ERROR
                                        return@FortifyPrimaryBtn
                                    }
                                    if (mode == PvmFridaManager.MODE_SCRIPT) {
                                        PvmFridaManager.saveNamedScript(ctx, activePkg, activeScriptName, scriptText)
                                    }
                                    PvmFridaManager.syncConfigMirrorForUi(ctx, activePkg)
                                    if (!enabled) {
                                        banner = "Frida switch is OFF — launching without Frida" to FortifyBannerTone.WARNING
                                    }
                                    val fridaStateTag = if (enabled) ("Frida=ON, mode=" + mode + ", script=" + activeScriptName) else "Frida=OFF"
                                    FortifyExecutors.IO.execute {
                                        if (selectedApp.entry.running) {
                                            PvmFridaManager.appendFridaLog(ctx, activePkg, "INFO", "Cold-relaunching " + activePkg + " (" + fridaStateTag + ")...")
                                            PvmEngine.forceStop(ctx, activePkg)
                                            try { Thread.sleep(450L) } catch (_: Throwable) {}
                                        } else {
                                            PvmFridaManager.appendFridaLog(ctx, activePkg, "INFO", "Cold-launching " + activePkg + " (" + fridaStateTag + ")...")
                                        }
                                        val ok = try {
                                            PvmEngine.launchCold(ctx, activePkg)
                                        } catch (t: Throwable) {
                                            PvmFridaManager.appendFridaLog(ctx, activePkg, "ERR", "Launch threw: " + (t.message ?: t.javaClass.simpleName))
                                            false
                                        }
                                        if (!ok) {
                                            PvmFridaManager.appendFridaLog(ctx, activePkg, "ERR", "Launch returned false for " + activePkg)
                                            main.post { banner = "Unable to launch $activePkg" to FortifyBannerTone.ERROR }
                                        }
                                    }
                                }
                            )
                            FridaOutlineBtn(
                                label = "Prefs & DB",
                                color = FortifyUi.cAccent,
                                modifier = Modifier.weight(0.75f),
                                onClick = {
                                    dataPreviewTitle = null
                                    showDataViewer = true
                                    refreshDataFiles()
                                }
                            )
                            if (selectedApp.entry.running) {
                                FridaOutlineBtn(
                                    label = "Stop",
                                    color = FortifyUi.cDanger,
                                    modifier = Modifier.weight(0.55f),
                                    onClick = {
                                        PvmFridaManager.clearSessionStatus(ctx, activePkg)
                                        onStopPkg(activePkg)
                                    }
                                )
                            }
                        }
                    }
                }

                if (mode == PvmFridaManager.MODE_SCRIPT) {
                    item {
                        val lineCount = remember(scriptText) {
                            if (scriptText.isEmpty()) 0 else scriptText.count { it == '\n' } + 1
                        }
                        val previewText = remember(scriptText) {
                            val lines = scriptText.lines()
                            if (lines.size <= 10) scriptText
                            else lines.take(10).joinToString("\n") + "\n... (+${lines.size - 10} more lines — tap to edit in Sora)"
                        }
                        FortifySectionPanel(
                            title = "Script Manager",
                            tag = "$activeScriptName · $lineCount L"
                        ) {
                            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                items(savedScripts, key = { it }) { sName ->
                                    val isAct = sName == activeScriptName
                                    Surface(
                                        shape = RoundedCornerShape(FortifyUi.rPill),
                                        color = if (isAct) FortifyUi.cAccentContainer else FortifyUi.cSurfaceAlt,
                                        border = BorderStroke(1.dp, if (isAct) FortifyUi.cAccent else FortifyUi.cBorder),
                                        modifier = Modifier.clickable {
                                            if (sName == activeScriptName) return@clickable
                                            PvmFridaManager.saveNamedScript(ctx, activePkg, activeScriptName, scriptText)
                                            PvmFridaManager.setActiveScriptName(ctx, activePkg, sName)
                                            activeScriptName = sName
                                            scriptText = PvmFridaManager.loadNamedScript(ctx, activePkg, sName)
                                        }
                                    ) {
                                        Text(
                                            text = sName,
                                            color = if (isAct) FortifyUi.cOnAccentContainer else FortifyUi.cTextMuted,
                                            style = MaterialTheme.typography.labelMedium,
                                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                                        )
                                    }
                                }
                                item {
                                    Surface(
                                        shape = RoundedCornerShape(FortifyUi.rPill),
                                        color = FortifyUi.cSurfaceAlt,
                                        border = BorderStroke(1.dp, FortifyUi.cGreen),
                                        modifier = Modifier.clickable {
                                            newScriptNameInput = ""
                                            showNewScriptDialog = true
                                        }
                                    ) {
                                        Text(
                                            text = "+ New",
                                            color = FortifyUi.cGreen,
                                            style = MaterialTheme.typography.labelMedium,
                                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                                        )
                                    }
                                }
                                if (activeScriptName != "main.js") {
                                    item {
                                        Surface(
                                            shape = RoundedCornerShape(FortifyUi.rPill),
                                            color = FortifyUi.cSurfaceAlt,
                                            border = BorderStroke(1.dp, FortifyUi.cDanger),
                                            modifier = Modifier.clickable {
                                                PvmFridaManager.deleteNamedScript(ctx, activePkg, activeScriptName)
                                                savedScripts = PvmFridaManager.listSavedScripts(ctx, activePkg)
                                                activeScriptName = "main.js"
                                                scriptText = PvmFridaManager.loadNamedScript(ctx, activePkg, "main.js")
                                            }
                                        ) {
                                            Text(
                                                text = "Delete",
                                                color = FortifyUi.cDanger,
                                                style = MaterialTheme.typography.labelMedium,
                                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                                            )
                                        }
                                    }
                                }
                            }

                            Spacer(Modifier.height(10.dp))
                            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                items(presets.entries.toList(), key = { it.key }) { (name, code) ->
                                    Surface(
                                        shape = RoundedCornerShape(FortifyUi.rPill),
                                        color = FortifyUi.cSurfaceAlt,
                                        border = BorderStroke(1.dp, FortifyUi.cBorder),
                                        modifier = Modifier.clickable {
                                            pendingTemplate = name to code
                                        }
                                    ) {
                                        Text(
                                            text = name,
                                            color = FortifyUi.cAccent,
                                            style = MaterialTheme.typography.labelSmall,
                                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp)
                                        )
                                    }
                                }
                            }

                            Spacer(Modifier.height(10.dp))
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { openInSoraEditor() },
                                shape = RoundedCornerShape(FortifyUi.rSm),
                                color = FortifyUi.cConsoleBg,
                                border = BorderStroke(1.dp, FortifyUi.cBorder)
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(
                                            text = activeScriptName,
                                            color = FortifyUi.cAccent,
                                            fontFamily = FortifyMonoFont,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                        Text(
                                            text = "Tap to open Sora Editor",
                                            color = FortifyUi.cTextDim,
                                            style = MaterialTheme.typography.labelSmall
                                        )
                                    }
                                    Text(
                                        text = previewText.ifBlank { "// Empty script — tap to edit in Sora Editor" },
                                        color = FortifyUi.cBone,
                                        fontFamily = FortifyMonoFont,
                                        fontSize = 11.5.sp,
                                        lineHeight = 17.sp,
                                        maxLines = 11,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }

                            Spacer(Modifier.height(10.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                val runBtnLabel = when {
                                    session.isWaiting() -> "Inject & Resume"
                                    session.isConnected() -> "Run Script"
                                    selectedApp.entry.running -> "Relaunch Frida"
                                    else -> "Save & Launch"
                                }
                                FortifyPrimaryBtn(
                                    label = runBtnLabel,
                                    icon = Icons.Filled.PlayArrow,
                                    height = 40.dp,
                                    modifier = Modifier.weight(1f),
                                    onClick = { runCurrentScriptNow() }
                                )
                                FortifyPrimaryBtn(
                                    label = "Edit in Sora",
                                    icon = Icons.Filled.Edit,
                                    height = 40.dp,
                                    modifier = Modifier.weight(1f),
                                    onClick = { openInSoraEditor() }
                                )
                            }

                            Spacer(Modifier.height(8.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                FridaOutlineBtn(
                                    label = "Pick Method",
                                    color = FortifyUi.cAccent,
                                    modifier = Modifier.weight(1f),
                                    onClick = {
                                        showDexPicker = true
                                        refreshDexMethods(dexQuery)
                                    }
                                )
                                FridaOutlineBtn(
                                    label = "Import",
                                    color = FortifyUi.cTextMuted,
                                    modifier = Modifier.weight(0.8f),
                                    onClick = { scriptImporter.launch(arrayOf("*/*")) }
                                )
                                FridaOutlineBtn(
                                    label = "Export",
                                    color = FortifyUi.cTextMuted,
                                    modifier = Modifier.weight(0.8f),
                                    onClick = { scriptExporter.launch(activeScriptName) }
                                )
                            }
                        }
                    }

                    item {
                        FortifySectionPanel(
                            title = "Live JS REPL",
                            tag = if (session.isConnected()) "LIVE" else "OFFLINE"
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                OutlinedTextField(
                                    value = replInput,
                                    onValueChange = { replInput = it },
                                    placeholder = { Text("Java.perform(() => console.log(Java.androidVersion))") },
                                    textStyle = LocalTextStyle.current.copy(
                                        fontFamily = FortifyMonoFont,
                                        fontSize = 12.sp
                                    ),
                                    singleLine = true,
                                    modifier = Modifier.weight(1f)
                                )
                                FortifyPrimaryBtn(
                                    label = "Eval",
                                    icon = Icons.Filled.PlayArrow,
                                    height = 44.dp,
                                    onClick = {
                                        val code = replInput.trim()
                                        if (code.isNotEmpty()) {
                                            if (!session.isConnected()) {
                                                banner = "Frida is not attached yet. Launch/Relaunch app with Frida enabled first." to FortifyBannerTone.ERROR
                                            } else {
                                                FortifyExecutors.IO.execute {
                                                    try {
                                                        PvmFridaManager.sendReplEval(ctx, activePkg, code)
                                                        main.post { replInput = "" }
                                                    } catch (t: Throwable) {
                                                        main.post { banner = "REPL error: ${t.message}" to FortifyBannerTone.ERROR }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                )
                            }
                        }
                    }
                }

                item {
                    Box(modifier = Modifier.height(300.dp)) {
                        FortifyConsoleView(
                            busy = session.isConnected(),
                            lines = logLines,
                            emptyTitle = "No Frida Output Yet",
                            emptyHint = if (enabled) "Launch app with Frida enabled to see real [FRIDA] Attached & console.log() output here."
                            else "Enable Frida Gadget above and launch the app.",
                            onCopy = {
                                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                cm?.setPrimaryClip(ClipData.newPlainText("frida_logs", logLines.joinToString("\n")))
                                Toast.makeText(ctx, "Logs copied", Toast.LENGTH_SHORT).show()
                            },
                            onClear = {
                                PvmFridaManager.clearFridaLog(ctx, activePkg)
                                logLines = emptyList()
                            }
                        )
                    }
                }
            }
        }

        item {
            val rtTag = session.fridaVersion.ifBlank {
                if (hasCustomGadget) PvmFridaManager.getExpectedProcessAbi() else "NOT SET"
            }
            FortifySectionPanel(title = "Frida Gadget Runtime", tag = rtTag) {
                FortifyKeyValueRow("Binary", gadgetLabel)
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FridaOutlineBtn(
                        label = "Import Gadget .so",
                        color = FortifyUi.cAccent,
                        modifier = Modifier.weight(1f),
                        onClick = { gadgetPicker.launch(arrayOf("*/*")) }
                    )
                    if (hasCustomGadget) {
                        FridaOutlineBtn(
                            label = "Remove .so",
                            color = FortifyUi.cDanger,
                            modifier = Modifier.weight(0.75f),
                            onClick = {
                                PvmFridaManager.clearCustomGadget(ctx)
                                gadgetLabel = PvmFridaManager.getGadgetStatusLabel(ctx)
                                hasCustomGadget = PvmFridaManager.hasCustomGadget(ctx)
                                banner = "Removed imported libfrida-gadget.so" to FortifyBannerTone.INFO
                            }
                        )
                    }
                }
            }
        }
    }

    val tplChoice = pendingTemplate
    if (tplChoice != null && activePkg != null) {
        val (tplName, tplCode) = tplChoice
        FortifyDialogFrame(
            title = "Load Template",
            tag = "TEMPLATE",
            subtitle = "Use '$tplName' without losing your current $activeScriptName",
            onDismiss = { pendingTemplate = null },
            actions = {
                FortifyGhostBtn(label = "Cancel", onClick = { pendingTemplate = null })
                FortifyGhostBtn(
                    label = "Replace $activeScriptName",
                    onClick = {
                        scriptText = tplCode
                        PvmFridaManager.saveNamedScript(ctx, activePkg, activeScriptName, tplCode)
                        banner = "Replaced $activeScriptName with '$tplName'" to FortifyBannerTone.INFO
                        pendingTemplate = null
                    }
                )
                FortifyPrimaryBtn(
                    label = "New Script",
                    icon = Icons.Filled.Add,
                    height = 38.dp,
                    onClick = {
                        val slug = tplName.lowercase(Locale.US).replace(Regex("[^a-z0-9]+"), "_").trim('_') + ".js"
                        PvmFridaManager.saveNamedScript(ctx, activePkg, activeScriptName, scriptText)
                        PvmFridaManager.saveNamedScript(ctx, activePkg, slug, tplCode)
                        PvmFridaManager.setActiveScriptName(ctx, activePkg, slug)
                        savedScripts = PvmFridaManager.listSavedScripts(ctx, activePkg)
                        activeScriptName = slug
                        scriptText = tplCode
                        banner = "Created $slug from '$tplName'" to FortifyBannerTone.SUCCESS
                        pendingTemplate = null
                    }
                )
            }
        ) {
            Text(
                text = "Create a new .js file from this template, or overwrite $activeScriptName.",
                color = FortifyUi.cTextMuted,
                style = MaterialTheme.typography.bodySmall
            )
        }
    }

    if (showNewScriptDialog && activePkg != null) {
        FortifyDialogFrame(
            title = "New Hook Script",
            tag = "JS",
            subtitle = activePkg,
            onDismiss = { showNewScriptDialog = false },
            actions = {
                FortifyGhostBtn(label = "Cancel", onClick = { showNewScriptDialog = false })
                FortifyPrimaryBtn(
                    label = "Create",
                    icon = Icons.Filled.Add,
                    height = 38.dp,
                    onClick = {
                        val raw = newScriptNameInput.trim()
                        if (raw.isNotEmpty()) {
                            PvmFridaManager.saveNamedScript(ctx, activePkg, activeScriptName, scriptText)
                            PvmFridaManager.saveNamedScript(ctx, activePkg, raw, PvmFridaManager.DEFAULT_SCRIPT)
                            PvmFridaManager.setActiveScriptName(ctx, activePkg, raw)
                            savedScripts = PvmFridaManager.listSavedScripts(ctx, activePkg)
                            val createdName = PvmFridaManager.getActiveScriptName(ctx, activePkg)
                            activeScriptName = createdName
                            scriptText = PvmFridaManager.loadNamedScript(ctx, activePkg, createdName)
                            showNewScriptDialog = false
                        }
                    }
                )
            }
        ) {
            OutlinedTextField(
                value = newScriptNameInput,
                onValueChange = { newScriptNameInput = it },
                label = { Text("Script filename (e.g. okhttp_trace.js)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }
    }

    if (showDexPicker && activePkg != null) {
        FortifyDialogFrame(
            title = "Class & Method Picker",
            tag = "DEX",
            subtitle = "Tap any method to insert hook snippet",
            scrollable = false,
            onDismiss = { showDexPicker = false },
            actions = {
                FortifyGhostBtn(label = "Close", onClick = { showDexPicker = false })
            }
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = dexQuery,
                    onValueChange = { dexQuery = it },
                    label = { Text("Search class or method") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                FortifyPrimaryBtn(
                    label = "Find",
                    icon = Icons.Filled.Refresh,
                    height = 40.dp,
                    onClick = { refreshDexMethods(dexQuery) }
                )
            }
            Spacer(Modifier.height(8.dp))
            if (dexLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            } else {
                LazyColumn(modifier = Modifier.heightIn(max = 320.dp)) {
                    items(dexMethods) { item ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    val snippet = PvmFridaManager.buildAutoHookSnippet(item)
                                    scriptText = if (scriptText.isBlank()) snippet else (scriptText.trimEnd() + "\n\n" + snippet)
                                    PvmFridaManager.saveNamedScript(ctx, activePkg, activeScriptName, scriptText)
                                    showDexPicker = false
                                    banner = "Inserted hook for ${item.methodName}()" to FortifyBannerTone.SUCCESS
                                }
                                .padding(vertical = 8.dp, horizontal = 4.dp)
                        ) {
                            Text(
                                text = item.className,
                                color = FortifyUi.cTextDim,
                                fontFamily = FortifyMonoFont,
                                fontSize = 10.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = item.signatureLabel(),
                                color = FortifyUi.cBone,
                                fontFamily = FortifyMonoFont,
                                fontSize = 11.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        HorizontalDivider(color = FortifyUi.cBorder)
                    }
                }
            }
        }
    }

    if (showDataViewer && activePkg != null) {
        FortifyDialogFrame(
            title = dataPreviewTitle ?: "SharedPrefs & SQLite",
            tag = if (dataPreviewTitle != null) "PREVIEW" else "DATA",
            subtitle = activePkg,
            scrollable = false,
            onDismiss = { showDataViewer = false },
            actions = {
                if (dataPreviewTitle != null) {
                    FortifyGhostBtn(label = "Back", onClick = { dataPreviewTitle = null })
                }
                FortifyGhostBtn(label = "Refresh", onClick = { refreshDataFiles() })
                FortifyGhostBtn(label = "Close", onClick = { showDataViewer = false })
            }
        ) {
            if (dataPreviewTitle != null) {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp)
                        .clip(RoundedCornerShape(FortifyUi.rSm))
                        .background(FortifyUi.cConsoleBg)
                        .padding(10.dp)
                ) {
                    item {
                        Text(
                            text = dataPreviewBody,
                            color = FortifyUi.cBone,
                            fontFamily = FortifyMonoFont,
                            fontSize = 11.sp,
                            lineHeight = 16.sp
                        )
                    }
                }
            } else if (dataFiles.isEmpty()) {
                Text(
                    text = "No shared_prefs or SQLite databases found yet. Launch the app first.",
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.bodySmall
                )
            } else {
                LazyColumn(modifier = Modifier.heightIn(max = 340.dp)) {
                    items(dataFiles, key = { it.file.absolutePath }) { df ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    FortifyExecutors.IO.execute {
                                        val content = PvmFridaManager.previewAppDataFile(df.file)
                                        main.post {
                                            dataPreviewTitle = df.file.name
                                            dataPreviewBody = content
                                        }
                                    }
                                }
                                .padding(vertical = 8.dp, horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(
                                    text = df.file.name,
                                    color = FortifyUi.cBone,
                                    style = MaterialTheme.typography.bodyMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${df.category} · ${formatPvmSize(df.file.length())}",
                                    color = FortifyUi.cTextDim,
                                    fontFamily = FortifyMonoFont,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        HorizontalDivider(color = FortifyUi.cBorder)
                    }
                }
            }
        }
    }
}

@Composable
private fun FridaSegmentBtn(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Surface(
        modifier = modifier
            .height(38.dp)
            .clickable { onClick() },
        shape = RoundedCornerShape(FortifyUi.rPill),
        color = if (selected) FortifyUi.cAccentContainer else FortifyUi.cSurfaceAlt,
        border = BorderStroke(1.dp, if (selected) FortifyUi.cAccent else FortifyUi.cBorder)
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 10.dp)) {
            Text(
                text = label,
                color = if (selected) FortifyUi.cOnAccentContainer else FortifyUi.cTextDim,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun FridaOutlineBtn(
    label: String,
    color: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Surface(
        modifier = modifier
            .height(40.dp)
            .clickable { onClick() },
        shape = RoundedCornerShape(FortifyUi.rPill),
        color = FortifyUi.cSurfaceAlt,
        border = BorderStroke(1.dp, FortifyUi.cBorder)
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 12.dp)) {
            Text(
                text = label,
                color = color,
                style = MaterialTheme.typography.labelMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}
