package unshield.suvo.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.app.Activity
import android.content.Context
import android.net.VpnService
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import unshield.suvo.app.mitm.MitmProxyEngine
import unshield.suvo.app.mitm.MitmVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class MitmFilter(val label: String) {
    ALL("ALL"),
    HELD("HELD"),
    HTTPS("HTTPS"),
    HTTP("HTTP"),
    JSON("JSON"),
    ERR("ERR")
}

@Composable
fun MitmWorkspaceScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val engine = remember(ctx) { MitmProxyEngine.getInstance(ctx) }

    var isRunning by remember { mutableStateOf(engine.isRunning()) }
    var vpnActive by remember { mutableStateOf(MitmVpnService.isVpnActive()) }
    var portText by remember { mutableStateOf(engine.port.toString()) }
    var decryptHttps by remember { mutableStateOf(engine.isDecryptHttps) }
    var autoBypass by remember { mutableStateOf(engine.isAutoBypassPinned) }
    var deepTunCapture by remember { mutableStateOf(engine.isDeepTunCapture) }
    var blockQuic by remember { mutableStateOf(engine.isBlockQuic) }
    var holdResponses by remember { mutableStateOf(engine.isHoldResponses) }
    var heldResponses by remember { mutableStateOf(engine.heldResponsesSnapshot) }
    var editingHeld by remember { mutableStateOf<MitmProxyEngine.HeldResponse?>(null) }
    var responseRules by remember { mutableStateOf(engine.responseRulesSnapshot) }
    var showRuleEditor by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<MitmProxyEngine.ResponseRule?>(null) }
    var draftRuleFromFlow by remember { mutableStateOf<MitmProxyEngine.HttpFlow?>(null) }
    var bypassedCount by remember { mutableIntStateOf(engine.bypassedHostCount) }

    val vpnPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            val portNum = portText.toIntOrNull()?.takeIf { it in 1024..65535 } ?: MitmProxyEngine.DEFAULT_PORT
            MitmVpnService.start(ctx, portNum)
            vpnActive = true
            isRunning = true
            Toast.makeText(ctx, "Local VPN Proxy connected (127.0.0.1:$portNum)", Toast.LENGTH_SHORT).show()
        } else {
            Toast.makeText(ctx, "VPN permission cancelled", Toast.LENGTH_SHORT).show()
        }
    }
    var activeConns by remember { mutableIntStateOf(engine.activeConnectionCount) }
    var totalCaptured by remember { mutableLongStateOf(engine.totalCapturedCount) }
    var lastError by remember { mutableStateOf(engine.lastError) }
    var flows by remember { mutableStateOf(engine.flowsSnapshot) }

    var searchQuery by remember { mutableStateOf("") }
    var activeFilter by remember { mutableStateOf(MitmFilter.ALL) }
    var selectedFlow by remember { mutableStateOf<MitmProxyEngine.HttpFlow?>(null) }
    var showCaDialog by remember { mutableStateOf(false) }
    var caFingerprint by remember { mutableStateOf("Loading...") }
    var busyCa by remember { mutableStateOf(false) }
    var busyToggle by remember { mutableStateOf(false) }

    // Poll proxy revision cleanly on background ticks
    LaunchedEffect(engine) {
        var lastRev = -1L
        while (true) {
            val rev = engine.revision
            val runningNow = engine.isRunning()
            val vpnNow = MitmVpnService.isVpnActive()
            val connsNow = engine.activeConnectionCount
            val heldCountNow = engine.heldResponseCount
            val holdModeNow = engine.isHoldResponses
            if (rev != lastRev || runningNow != isRunning || vpnNow != vpnActive || connsNow != activeConns || heldCountNow != heldResponses.size || holdModeNow != holdResponses) {
                lastRev = rev
                isRunning = runningNow
                vpnActive = vpnNow
                activeConns = connsNow
                totalCaptured = engine.totalCapturedCount
                lastError = engine.lastError
                decryptHttps = engine.isDecryptHttps
                autoBypass = engine.isAutoBypassPinned
                deepTunCapture = engine.isDeepTunCapture
                blockQuic = engine.isBlockQuic
                holdResponses = holdModeNow
                heldResponses = engine.heldResponsesSnapshot
                responseRules = engine.responseRulesSnapshot
                bypassedCount = engine.bypassedHostCount
                flows = engine.flowsSnapshot
            }
            delay(if (holdModeNow || heldCountNow > 0) 250 else 500)
        }
    }

    LaunchedEffect(showCaDialog) {
        if (showCaDialog) {
            caFingerprint = withContext(Dispatchers.IO) {
                engine.certAuthority.caSha256Fingerprint
            }
        }
    }

    val exportCaLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
    ) { uri ->
        if (uri != null) {
            scope.launch(Dispatchers.IO) {
                val err = try {
                    engine.certAuthority.exportCaCertToUri(ctx, uri)
                    null
                } catch (t: Throwable) {
                    t.message ?: "Export failed"
                }
                withContext(Dispatchers.Main) {
                    Toast.makeText(
                        ctx,
                        if (err == null) "Fortify Debug CA exported (.crt)" else "CA export error: $err",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }

    val filteredFlows = remember(flows, searchQuery, activeFilter) {
        val q = searchQuery.trim().lowercase(Locale.US)
        flows.filter { f ->
            val matchFilter = when (activeFilter) {
                MitmFilter.ALL -> true
                MitmFilter.HELD -> f.held
                MitmFilter.HTTPS -> f.scheme.equals("https", true) || f.scheme.equals("tunnel", true)
                MitmFilter.HTTP -> f.scheme.equals("http", true)
                MitmFilter.JSON -> f.contentType.lowercase(Locale.US).contains("json")
                MitmFilter.ERR -> f.error.isNotEmpty() || f.statusCode >= 400 || f.statusCode == 0
            }
            if (!matchFilter) return@filter false
            if (q.isEmpty()) return@filter true
            f.appName.lowercase(Locale.US).contains(q) ||
                f.appPackage.lowercase(Locale.US).contains(q) ||
                f.host.lowercase(Locale.US).contains(q) ||
                f.path.lowercase(Locale.US).contains(q) ||
                f.method.lowercase(Locale.US).contains(q) ||
                f.statusCode.toString().contains(q) ||
                f.contentType.lowercase(Locale.US).contains(q)
        }
    }

    var pendingExportFlows by remember { mutableStateOf<List<MitmProxyEngine.HttpFlow>>(emptyList()) }
    val latestFilteredFlows by rememberUpdatedState(filteredFlows)

    val exportJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            val snapshot = if (pendingExportFlows.isNotEmpty()) pendingExportFlows else latestFilteredFlows
            pendingExportFlows = emptyList()
            scope.launch(Dispatchers.IO) {
                val err = try {
                    val json = MitmProxyEngine.exportFlowsAsJson(snapshot)
                    ctx.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(json.toByteArray(StandardCharsets.UTF_8))
                        out.flush()
                    } ?: throw IllegalStateException("Cannot open output stream")
                    null
                } catch (t: Throwable) {
                    t.message ?: "Export failed"
                }
                withContext(Dispatchers.Main) {
                    Toast.makeText(
                        ctx,
                        if (err == null) "Exported ${snapshot.size} filtered flow(s) to JSON" else "Export error: $err",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        } else {
            pendingExportFlows = emptyList()
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(FortifyUi.cBg),
        contentPadding = PaddingValues(horizontal = FortifyUi.padH, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Proxy Control Panel
        item(key = "mitm_control") {
            FortifySectionPanel(
                title = "Local MITM Proxy",
                tag = if (isRunning) "127.0.0.1:${engine.port}" else "STOPPED"
            ) {
                // Status Row
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(if (isRunning) FortifyUi.cGreen else FortifyUi.cTextMuted)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (isRunning) "Listening on 127.0.0.1:${engine.port}" else "Loopback proxy idle",
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.titleSmall
                        )
                    }
                    Text(
                        text = "$totalCaptured req · $activeConns active",
                        color = FortifyUi.cTextDim,
                        fontSize = 11.sp,
                        fontFamily = FortifyMonoFont
                    )
                }

                Spacer(Modifier.height(12.dp))

                // Port + Start/Stop uniform row
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    FortifyTextField(
                        value = portText,
                        onValueChange = { input ->
                            val digits = input.filter { it.isDigit() }.take(5)
                            portText = digits
                        },
                        label = "Port",
                        placeholder = "8888",
                        enabled = !isRunning,
                        singleLine = true,
                        monospace = true,
                        modifier = Modifier.width(108.dp)
                    )

                    if (isRunning) {
                        FortifyDangerBtn(
                            label = "Stop Proxy",
                            icon = Icons.Filled.Stop,
                            height = 48.dp,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (MitmVpnService.isVpnActive()) MitmVpnService.stop(ctx)
                                engine.stop()
                                vpnActive = false
                                isRunning = false
                            }
                        )
                    } else {
                        FortifyPrimaryBtn(
                            label = if (busyToggle) "Starting..." else "Start Proxy",
                            icon = Icons.Filled.PlayArrow,
                            enabled = !busyToggle,
                            height = 48.dp,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (busyToggle) return@FortifyPrimaryBtn
                                val portNum = portText.toIntOrNull() ?: MitmProxyEngine.DEFAULT_PORT
                                if (portNum !in 1024..65535) {
                                    Toast.makeText(ctx, "Choose a port between 1024 and 65535", Toast.LENGTH_SHORT).show()
                                    return@FortifyPrimaryBtn
                                }
                                portText = portNum.toString()
                                busyToggle = true
                                scope.launch(Dispatchers.IO) {
                                    val err = engine.start(portNum, decryptHttps)
                                    withContext(Dispatchers.Main) {
                                        busyToggle = false
                                        if (err != null) {
                                            Toast.makeText(ctx, "Could not start proxy: $err", Toast.LENGTH_LONG).show()
                                        } else {
                                            isRunning = true
                                        }
                                    }
                                }
                            }
                        )
                    }
                }

                Spacer(Modifier.height(12.dp))

                // 1-Tap Local VPN Proxy Connect (Android 10+)
                if (vpnActive) {
                    FortifyDangerBtn(
                        label = "Disconnect Local VPN Proxy",
                        icon = Icons.Filled.VpnKeyOff,
                        height = 42.dp,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            MitmVpnService.stop(ctx)
                            vpnActive = false
                            Toast.makeText(ctx, "Local VPN Proxy disconnected", Toast.LENGTH_SHORT).show()
                        }
                    )
                } else {
                    FortifySecondaryBtn(
                        label = if (deepTunCapture) "Connect Device via Deep MITM VPN" else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) "Connect Device via Local VPN Proxy" else "Local VPN Proxy (Enable Deep TUN)",
                        icon = Icons.Filled.VpnLock,
                        height = 42.dp,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            if (!deepTunCapture && Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                                Toast.makeText(ctx, "Proxy-only VPN needs Android 10+. Enable Deep TUN Capture or set Wi-Fi Proxy 127.0.0.1:$portText.", Toast.LENGTH_LONG).show()
                                return@FortifySecondaryBtn
                            }
                            val portNum = portText.toIntOrNull()?.takeIf { it in 1024..65535 } ?: MitmProxyEngine.DEFAULT_PORT
                            portText = portNum.toString()
                            val prep = VpnService.prepare(ctx)
                            if (prep != null) {
                                vpnPermLauncher.launch(prep)
                            } else {
                                MitmVpnService.start(ctx, portNum)
                                vpnActive = true
                                isRunning = true
                                Toast.makeText(ctx, "Local VPN Proxy connected (127.0.0.1:$portNum)", Toast.LENGTH_SHORT).show()
                            }
                        }
                    )
                }

                Spacer(Modifier.height(10.dp))

                // Deep TUN Transparent Capture toggle (captures Flutter, Cronet, NO_PROXY & native apps)
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(FortifyUi.rMd),
                    color = FortifyUi.cSurfaceAlt
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val next = !deepTunCapture
                                deepTunCapture = next
                                engine.isDeepTunCapture = next
                                if (MitmVpnService.isVpnActive()) {
                                    val portNum = portText.toIntOrNull()?.takeIf { it in 1024..65535 } ?: MitmProxyEngine.DEFAULT_PORT
                                    MitmVpnService.start(ctx, portNum)
                                }
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Deep TUN Capture (All Apps)",
                                color = FortifyUi.cBone,
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = if (deepTunCapture)
                                    "Captures Flutter, native & NO_PROXY apps via transparent TUN + SNI"
                                else
                                    "Proxy-only mode — apps ignoring system proxy will bypass MITM",
                                color = FortifyUi.cTextMuted,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Switch(
                            checked = deepTunCapture,
                            onCheckedChange = { next ->
                                deepTunCapture = next
                                engine.isDeepTunCapture = next
                                if (MitmVpnService.isVpnActive()) {
                                    val portNum = portText.toIntOrNull()?.takeIf { it in 1024..65535 } ?: MitmProxyEngine.DEFAULT_PORT
                                    MitmVpnService.start(ctx, portNum)
                                }
                            }
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))

                // Block QUIC / HTTP3 (UDP 443) toggle
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(FortifyUi.rMd),
                    color = FortifyUi.cSurfaceAlt
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val next = !blockQuic
                                blockQuic = next
                                engine.isBlockQuic = next
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Block QUIC / HTTP3 (UDP 443)",
                                color = FortifyUi.cBone,
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = if (blockQuic)
                                    "Forces Cronet & HTTP/3 apps to fall back to inspectable TCP HTTPS"
                                else
                                    "Allows UDP 443 QUIC traffic to pass through uninspected",
                                color = FortifyUi.cTextMuted,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Switch(
                            checked = blockQuic,
                            onCheckedChange = { next ->
                                blockQuic = next
                                engine.isBlockQuic = next
                            }
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))

                // Smart Auto-Bypass Pinned / Non-TLS Hosts toggle
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(FortifyUi.rMd),
                    color = FortifyUi.cSurfaceAlt
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val next = !autoBypass
                                autoBypass = next
                                engine.isAutoBypassPinned = next
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Smart Auto-Bypass Pinned Hosts",
                                color = FortifyUi.cBone,
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = if (bypassedCount > 0) "$bypassedCount host(s) auto-tunnelled · tap Reset to retry MITM"
                                else "Auto-tunnels hosts that reject Debug CA or use non-TLS TCP",
                                color = FortifyUi.cTextMuted,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        if (bypassedCount > 0) {
                            TextButton(onClick = {
                                engine.clearBypassedHosts()
                                bypassedCount = 0
                                Toast.makeText(ctx, "Cleared bypassed hosts", Toast.LENGTH_SHORT).show()
                            }) {
                                Text("Reset", color = FortifyUi.cAccent, fontSize = 12.sp)
                            }
                        }
                        Switch(
                            checked = autoBypass,
                            onCheckedChange = { next ->
                                autoBypass = next
                                engine.isAutoBypassPinned = next
                            }
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))

                // HTTPS Decrypt toggle row
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(FortifyUi.rMd),
                    color = FortifyUi.cSurfaceAlt
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val next = !decryptHttps
                                decryptHttps = next
                                engine.isDecryptHttps = next
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = "Decrypt HTTPS (Local Debug CA)",
                                color = FortifyUi.cBone,
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(
                                text = if (decryptHttps)
                                    "MITM active — signs per-host TLS certs with Fortify CA"
                                else
                                    "Tunnel only — passes encrypted TLS through without decryption",
                                color = FortifyUi.cTextDim,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Switch(
                            checked = decryptHttps,
                            onCheckedChange = {
                                decryptHttps = it
                                engine.isDecryptHttps = it
                            },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = FortifyUi.cOnAccent,
                                checkedTrackColor = FortifyUi.cAccent,
                                checkedBorderColor = Color.Transparent,
                                uncheckedThumbColor = FortifyUi.cTextDim,
                                uncheckedTrackColor = FortifyUi.cSurface,
                                uncheckedBorderColor = FortifyUi.cBorderHi
                            )
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))

                // Hold Request (Intercept & Edit Response before sending back to client)
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(FortifyUi.rMd),
                    color = if (holdResponses) FortifyUi.cWarningContainer.copy(alpha = 0.35f) else FortifyUi.cSurfaceAlt,
                    border = if (holdResponses) BorderStroke(1.dp, FortifyUi.cWarning.copy(alpha = 0.55f)) else null
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                val next = !holdResponses
                                val hadHeld = heldResponses.isNotEmpty()
                                holdResponses = next
                                engine.isHoldResponses = next
                                if (!next) {
                                    heldResponses = emptyList()
                                    if (hadHeld) {
                                        Toast.makeText(ctx, "Hold OFF — released pending responses", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = "Hold Request",
                                    color = FortifyUi.cBone,
                                    style = MaterialTheme.typography.titleSmall
                                )
                                if (heldResponses.isNotEmpty()) {
                                    Spacer(Modifier.width(8.dp))
                                    FortifyBadge("${heldResponses.size} HELD", FortifyUi.cWarning)
                                }
                            }
                            Text(
                                text = if (holdResponses)
                                    "Request goes to server; response pauses here so you can edit & Send"
                                else
                                    "Responses return to client automatically without pausing",
                                color = FortifyUi.cTextDim,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Switch(
                            checked = holdResponses,
                            onCheckedChange = { next ->
                                val hadHeld = heldResponses.isNotEmpty()
                                holdResponses = next
                                engine.isHoldResponses = next
                                if (!next) {
                                    heldResponses = emptyList()
                                    if (hadHeld) {
                                        Toast.makeText(ctx, "Hold OFF — released pending responses", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = FortifyUi.cOnAccent,
                                checkedTrackColor = FortifyUi.cWarning,
                                checkedBorderColor = Color.Transparent,
                                uncheckedThumbColor = FortifyUi.cTextDim,
                                uncheckedTrackColor = FortifyUi.cSurface,
                                uncheckedBorderColor = FortifyUi.cBorderHi
                            )
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))

                // Uniform 2x2 action grid
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MitmActionBtn(
                        label = "Export CA (.crt)",
                        icon = Icons.Filled.Security,
                        modifier = Modifier.weight(1f),
                        onClick = { exportCaLauncher.launch("fortify_debug_ca.crt") }
                    )
                    MitmActionBtn(
                        label = "Copy Address",
                        icon = Icons.Filled.ContentCopy,
                        modifier = Modifier.weight(1f),
                        onClick = {
                            val addr = "127.0.0.1:${portText.toIntOrNull() ?: MitmProxyEngine.DEFAULT_PORT}"
                            copyToClipboard(ctx, "Fortify Proxy", addr)
                            Toast.makeText(ctx, "Copied $addr", Toast.LENGTH_SHORT).show()
                        }
                    )
                }

                Spacer(Modifier.height(8.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    MitmActionBtn(
                        label = "CA & Setup",
                        icon = Icons.Filled.Info,
                        modifier = Modifier.weight(1f),
                        onClick = { showCaDialog = true }
                    )
                    MitmActionBtn(
                        label = "Export JSON",
                        icon = Icons.Filled.Download,
                        enabled = filteredFlows.isNotEmpty(),
                        modifier = Modifier.weight(1f),
                        onClick = {
                            pendingExportFlows = filteredFlows
                            exportJsonLauncher.launch("fortify_mitm_flows_${System.currentTimeMillis()}.json")
                        }
                    )
                }

                if (lastError.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    FortifyStatusBanner(text = lastError, tone = FortifyBannerTone.ERROR)
                }
            }
        }

        // 1a. Pre-set Response Rules / Scripts (auto-rewrite or mock matching URLs)
        item(key = "mitm_response_rules") {
            val activeRuleCount = responseRules.count { it.enabled }
            FortifySectionPanel(
                title = "Response Rules (Scripts)",
                tag = if (responseRules.isEmpty()) "0 RULES" else "$activeRuleCount/${responseRules.size} ON"
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = if (responseRules.isEmpty())
                            "Pre-set status, headers & body for any URL"
                        else
                            "Matching URLs automatically get your pre-set response",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    FortifyPrimaryBtn(
                        label = "New",
                        icon = Icons.Filled.Add,
                        height = 34.dp,
                        onClick = {
                            editingRule = null
                            draftRuleFromFlow = null
                            showRuleEditor = true
                        }
                    )
                }

                if (responseRules.isNotEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        responseRules.forEach { rule ->
                            MitmResponseRuleCard(
                                rule = rule,
                                onToggle = { next ->
                                    engine.setResponseRuleEnabled(rule.id, next)
                                    responseRules = engine.responseRulesSnapshot
                                },
                                onEdit = {
                                    editingRule = rule
                                    draftRuleFromFlow = null
                                    showRuleEditor = true
                                },
                                onDelete = {
                                    engine.deleteResponseRule(rule.id)
                                    responseRules = engine.responseRulesSnapshot
                                    Toast.makeText(ctx, "Deleted rule", Toast.LENGTH_SHORT).show()
                                }
                            )
                        }
                    }
                }
            }
        }

        // 1b. Held Responses Queue (active paused responses awaiting edit & Send)
        if (heldResponses.isNotEmpty()) {
            item(key = "mitm_held_queue") {
                FortifySectionPanel(
                    title = "Held Responses",
                    tag = "${heldResponses.size} PAUSED"
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "Response paused before client delivery",
                            color = FortifyUi.cWarning,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                        FortifyGhostBtn(
                            label = "Release All",
                            color = FortifyUi.cWarning,
                            onClick = {
                                engine.releaseAllHeldResponses()
                                heldResponses = emptyList()
                                Toast.makeText(ctx, "Released all held responses", Toast.LENGTH_SHORT).show()
                            }
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        heldResponses.forEach { hr ->
                            MitmHeldResponseCard(
                                held = hr,
                                onEditAndSend = { editingHeld = hr },
                                onPassOriginal = {
                                    engine.releaseHeldResponseOriginal(hr.id)
                                    heldResponses = engine.heldResponsesSnapshot
                                    Toast.makeText(ctx, "Sent original response", Toast.LENGTH_SHORT).show()
                                }
                            )
                        }
                    }
                }
            }
        }

        // 2. Filter & Search Bar
        item(key = "mitm_filters") {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                FortifySearchField(
                    value = searchQuery,
                    placeholder = "Filter app, host, path, method, status...",
                    onValueChange = { searchQuery = it }
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        MitmFilter.entries.forEach { f ->
                            FortifySegmentChip(
                                label = f.label,
                                selected = activeFilter == f,
                                onClick = { activeFilter = f }
                            )
                        }
                    }

                    Spacer(Modifier.width(8.dp))

                    Surface(
                        onClick = {
                            engine.clearFlows()
                            flows = emptyList()
                        },
                        enabled = flows.isNotEmpty(),
                        shape = RoundedCornerShape(FortifyUi.rPill),
                        color = FortifyUi.cSurface,
                        border = BorderStroke(1.dp, FortifyUi.cBorder),
                        modifier = Modifier.height(FortifyUi.chipH)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                Icons.Filled.DeleteSweep,
                                contentDescription = "Clear",
                                tint = if (flows.isNotEmpty()) FortifyUi.cDanger else FortifyUi.cTextMuted,
                                modifier = Modifier.size(15.dp)
                            )
                            Spacer(Modifier.width(4.dp))
                            Text(
                                text = "Clear",
                                color = if (flows.isNotEmpty()) FortifyUi.cBone else FortifyUi.cTextMuted,
                                style = MaterialTheme.typography.labelSmall
                            )
                        }
                    }
                }
            }
        }

        // 3. Captured Traffic List
        if (filteredFlows.isEmpty()) {
            item(key = "mitm_empty") {
                FortifyEmptyState(
                    title = if (flows.isEmpty()) "No Captured Traffic" else "No Matching Flows",
                    description = if (flows.isEmpty())
                        "Start the loopback proxy and point your test app or device Wi-Fi proxy to 127.0.0.1:${portText.ifEmpty { "8888" }} to inspect HTTP/HTTPS requests."
                    else
                        "Try clearing your search query or switching the filter chip.",
                    icon = Icons.Filled.SwapVert
                )
            }
        } else {
            items(filteredFlows, key = { it.id }) { flow ->
                MitmFlowCard(
                    flow = flow,
                    onClick = {
                        val heldMatch = if (flow.held) engine.getHeldResponseById(flow.id) else null
                        if (heldMatch != null) {
                            editingHeld = heldMatch
                        } else {
                            selectedFlow = flow
                        }
                    }
                )
            }
        }

        item(key = "mitm_bottom_spacer") {
            Spacer(Modifier.height(24.dp))
        }
    }

    // Response Rule (Script) Create / Edit Dialog
    if (showRuleEditor) {
        MitmResponseRuleEditorDialog(
            existing = editingRule,
            seedFlow = draftRuleFromFlow,
            onDismiss = {
                showRuleEditor = false
                editingRule = null
                draftRuleFromFlow = null
            },
            onSave = { id, name, urlPattern, method, enabled, skipServer, statusCode, statusMsg, headersText, bodyText ->
                engine.upsertResponseRule(
                    id,
                    name,
                    urlPattern,
                    method,
                    enabled,
                    skipServer,
                    statusCode,
                    statusMsg,
                    headersText,
                    bodyText
                )
                responseRules = engine.responseRulesSnapshot
                showRuleEditor = false
                editingRule = null
                draftRuleFromFlow = null
                Toast.makeText(ctx, "Response rule saved", Toast.LENGTH_SHORT).show()
            }
        )
    }

    // Held Response Edit & Send Dialog
    editingHeld?.let { held ->
        MitmHeldResponseEditorDialog(
            held = held,
            onDismiss = { editingHeld = null },
            onPassOriginal = {
                engine.releaseHeldResponseOriginal(held.id)
                heldResponses = engine.heldResponsesSnapshot
                editingHeld = null
                Toast.makeText(ctx, "Original response sent to client", Toast.LENGTH_SHORT).show()
            },
            onSendEdited = { statusCode, statusMsg, headersText, bodyText, bodyEdited ->
                val ok = engine.sendHeldResponse(
                    held.id,
                    statusCode,
                    statusMsg,
                    headersText,
                    bodyText,
                    bodyEdited
                )
                heldResponses = engine.heldResponsesSnapshot
                editingHeld = null
                Toast.makeText(
                    ctx,
                    if (ok) "Response sent to client" else "Response was already released",
                    Toast.LENGTH_SHORT
                ).show()
            }
        )
    }

    // Flow Detail Inspector Dialog
    selectedFlow?.let { flow ->
        MitmFlowDetailDialog(
            flow = flow,
            onDismiss = { selectedFlow = null },
            onCopyCurl = {
                val curl = MitmProxyEngine.buildCurlCommand(flow)
                copyToClipboard(ctx, "cURL", curl)
                Toast.makeText(ctx, "Copied cURL command", Toast.LENGTH_SHORT).show()
            },
            onCreateRule = {
                editingRule = null
                draftRuleFromFlow = flow
                selectedFlow = null
                showRuleEditor = true
            },
            onOpenInSora = { title, body, mode ->
                SoraEditorActivity.launch(
                    ctx = ctx,
                    title = title,
                    subtitle = "${flow.method} ${flow.host}${flow.path}",
                    content = body,
                    mode = mode,
                    onSave = { "Read-only capture preview" }
                )
            }
        )
    }

    // CA Info & Setup Dialog
    if (showCaDialog) {
        FortifyDialogFrame(
            title = "Local Debug CA & Setup",
            tag = "127.0.0.1",
            subtitle = "Authorized local debugging & QA proxy",
            scrollable = true,
            onDismiss = { showCaDialog = false },
            actions = {
                FortifyGhostBtn(
                    label = if (busyCa) "Working..." else "Regenerate CA",
                    enabled = !busyCa,
                    onClick = {
                        busyCa = true
                        scope.launch(Dispatchers.IO) {
                            try {
                                engine.certAuthority.regenerateCa()
                                val fp = engine.certAuthority.caSha256Fingerprint
                                withContext(Dispatchers.Main) {
                                    caFingerprint = fp
                                    busyCa = false
                                    Toast.makeText(ctx, "New Debug CA generated — re-export .crt", Toast.LENGTH_SHORT).show()
                                }
                            } catch (t: Throwable) {
                                withContext(Dispatchers.Main) {
                                    busyCa = false
                                    Toast.makeText(ctx, "Regenerate error: ${t.message}", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    }
                )
                FortifyPrimaryBtn(
                    label = "Done",
                    height = 36.dp,
                    onClick = { showCaDialog = false }
                )
            }
        ) {
            Text(
                text = "CA SHA-256 FINGERPRINT",
                color = FortifyUi.cTextDim,
                fontSize = 10.sp,
                fontFamily = FortifyMonoFont,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(4.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(FortifyUi.rMd),
                color = FortifyUi.cConsoleBg
            ) {
                SelectionContainer {
                    Text(
                        text = caFingerprint,
                        color = FortifyUi.cBone,
                        fontSize = 11.sp,
                        fontFamily = FortifyMonoFont,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            Spacer(Modifier.height(14.dp))

            Text(
                text = "HOW TO CONNECT YOUR TEST APP",
                color = FortifyUi.cTextDim,
                fontSize = 10.sp,
                fontFamily = FortifyMonoFont,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "1. Tap Start Proxy in Fortify (listens strictly on 127.0.0.1:${portText.ifEmpty { "8888" }}).\n" +
                    "2. Open Android Settings → Wi-Fi → current network → Proxy → Manual, and set Hostname = 127.0.0.1, Port = ${portText.ifEmpty { "8888" }}.\n" +
                    "3. For HTTPS inspection on your own debug/QA builds: tap Export CA (.crt), install it under Settings → Security → Encryption & credentials → Install a certificate → CA certificate, and ensure your debug app's network_security_config trusts user CAs.",
                color = FortifyUi.cBone,
                style = MaterialTheme.typography.bodySmall,
                lineHeight = 19.sp
            )
        }
    }
}

@Composable
private fun MitmActionBtn(
    label: String,
    icon: ImageVector,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(38.dp),
        shape = RoundedCornerShape(FortifyUi.rPill),
        border = BorderStroke(1.dp, if (enabled) FortifyUi.cBorderHi else FortifyUi.cBorder),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = FortifyUi.cSurfaceAlt,
            contentColor = FortifyUi.cBone,
            disabledContainerColor = FortifyUi.cSurfaceAlt.copy(alpha = 0.5f),
            disabledContentColor = FortifyUi.cTextMuted
        )
    ) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(15.dp))
        Spacer(Modifier.width(6.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun MitmFlowCard(
    flow: MitmProxyEngine.HttpFlow,
    onClick: () -> Unit
) {
    val methodColor = when (flow.method) {
        "GET" -> FortifyUi.cBlue
        "POST" -> FortifyUi.cGreen
        "PUT", "PATCH" -> FortifyUi.cWarning
        "DELETE" -> FortifyUi.cDanger
        else -> FortifyUi.cPurple
    }
    val statusColor = when {
        flow.error.isNotEmpty() || flow.statusCode == 0 -> FortifyUi.cDanger
        flow.statusCode in 200..299 -> FortifyUi.cGreen
        flow.statusCode in 300..399 -> FortifyUi.cBlue
        flow.statusCode in 400..499 -> FortifyUi.cWarning
        else -> FortifyUi.cDanger
    }
    val timeText = remember(flow.timestampMs) {
        SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(flow.timestampMs))
    }

    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(FortifyUi.rLg),
        color = if (flow.held) FortifyUi.cWarningContainer.copy(alpha = 0.25f) else FortifyUi.cSurface,
        border = BorderStroke(
            1.dp,
            when {
                flow.held -> FortifyUi.cWarning.copy(alpha = 0.7f)
                flow.modified -> FortifyUi.cAccent.copy(alpha = 0.55f)
                else -> FortifyUi.cBorder
            }
        )
    ) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                FortifyBadge(flow.method, methodColor)
                Spacer(Modifier.width(6.dp))
                FortifyBadge(
                    if (flow.statusCode > 0) flow.statusCode.toString() else "ERR",
                    statusColor
                )
                if (flow.held) {
                    Spacer(Modifier.width(6.dp))
                    FortifyBadge("HELD", FortifyUi.cWarning)
                } else if (flow.modified) {
                    Spacer(Modifier.width(6.dp))
                    FortifyBadge("EDITED", FortifyUi.cAccent)
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = flow.host,
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = timeText,
                    color = FortifyUi.cTextMuted,
                    fontSize = 10.sp,
                    fontFamily = FortifyMonoFont
                )
            }

            if (flow.appName.isNotEmpty() || flow.appPackage.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                val appText = if (flow.appName.isNotEmpty() && flow.appPackage.isNotEmpty() && flow.appName != flow.appPackage) {
                    "${flow.appName} · ${flow.appPackage}"
                } else {
                    flow.appName.ifEmpty { flow.appPackage }
                }
                Text(
                    text = appText,
                    color = FortifyUi.cAccent,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Spacer(Modifier.height(4.dp))

            Text(
                text = flow.path,
                color = FortifyUi.cTextDim,
                fontSize = 12.sp,
                fontFamily = FortifyMonoFont,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )

            Spacer(Modifier.height(6.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = flow.scheme.uppercase(Locale.US),
                    color = if (flow.decrypted) FortifyUi.cTeal else FortifyUi.cWarning,
                    fontSize = 10.sp,
                    fontFamily = FortifyMonoFont,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "${flow.durationMs} ms",
                    color = FortifyUi.cTextDim,
                    fontSize = 10.5.sp,
                    fontFamily = FortifyMonoFont
                )
                Text(
                    text = MitmProxyEngine.formatBytes(flow.responseBytes),
                    color = FortifyUi.cTextDim,
                    fontSize = 10.5.sp,
                    fontFamily = FortifyMonoFont
                )
                if (flow.contentType.isNotEmpty()) {
                    Text(
                        text = flow.contentType.substringBefore(';'),
                        color = FortifyUi.cTextMuted,
                        fontSize = 10.5.sp,
                        fontFamily = FortifyMonoFont,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            if (flow.error.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                Text(
                    text = flow.error,
                    color = FortifyUi.cDanger,
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun MitmFlowDetailDialog(
    flow: MitmProxyEngine.HttpFlow,
    onDismiss: () -> Unit,
    onCopyCurl: () -> Unit,
    onCreateRule: () -> Unit,
    onOpenInSora: (title: String, body: String, mode: String) -> Unit
) {
    var tabIdx by remember { mutableIntStateOf(0) } // 0 = Request, 1 = Response

    val activeHeaders = if (tabIdx == 0) flow.requestHeaders else flow.responseHeaders
    val activeBody = if (tabIdx == 0) flow.requestBody else flow.responseBody
    val isJson = flow.contentType.lowercase(Locale.US).contains("json") ||
        activeBody.trimStart().startsWith("{") || activeBody.trimStart().startsWith("[")

    val dlgSubtitle = if (flow.appName.isNotEmpty() || flow.appPackage.isNotEmpty()) {
        val srcApp = if (flow.appName.isNotEmpty() && flow.appPackage.isNotEmpty() && flow.appName != flow.appPackage) {
            "${flow.appName} (${flow.appPackage})"
        } else {
            flow.appName.ifEmpty { flow.appPackage }
        }
        "$srcApp\n${flow.url}"
    } else {
        flow.url
    }

    FortifyDialogFrame(
        title = "${flow.method} ${flow.host}",
        tag = if (flow.statusCode > 0) "${flow.statusCode}" else "ERR",
        subtitle = dlgSubtitle,
        scrollable = true,
        maxContentHeight = 460.dp,
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "+ Rule", color = FortifyUi.cAccent, onClick = onCreateRule)
            FortifyGhostBtn(label = "cURL", onClick = onCopyCurl)
            FortifyGhostBtn(
                label = "Open in Sora",
                onClick = {
                    val fullText = buildString {
                        append(if (tabIdx == 0) "=== REQUEST ===\n" else "=== RESPONSE ===\n")
                        append("${flow.method} ${flow.url}\n")
                        if (flow.statusCode > 0) append("Status: ${flow.statusCode} ${flow.statusMessage}\n")
                        append("\n--- HEADERS ---\n")
                        activeHeaders.forEach { (k, v) -> append("$k: $v\n") }
                        append("\n--- BODY ---\n")
                        append(if (activeBody.isEmpty()) "(empty)" else activeBody)
                    }
                    onOpenInSora(
                        if (tabIdx == 0) "Request #${flow.id}" else "Response #${flow.id}",
                        fullText,
                        if (isJson) "js" else "text"
                    )
                }
            )
            FortifyPrimaryBtn(label = "Close", height = 36.dp, onClick = onDismiss)
        }
    ) {
        if (flow.error.isNotEmpty()) {
            FortifyStatusBanner(text = flow.error, tone = FortifyBannerTone.ERROR)
            Spacer(Modifier.height(10.dp))
        }

        FortifyTabBar(
            labels = listOf("REQUEST", "RESPONSE"),
            selectedIndex = tabIdx,
            onSelect = { tabIdx = it },
            scrollable = false
        )

        Spacer(Modifier.height(12.dp))

        Text(
            text = "HEADERS (${activeHeaders.size})",
            color = FortifyUi.cTextDim,
            fontSize = 10.sp,
            fontFamily = FortifyMonoFont,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(4.dp))
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(FortifyUi.rMd),
            color = FortifyUi.cConsoleBg
        ) {
            SelectionContainer {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    if (activeHeaders.isEmpty()) {
                        Text(
                            text = "(no headers)",
                            color = FortifyUi.cTextMuted,
                            fontSize = 11.sp,
                            fontFamily = FortifyMonoFont
                        )
                    } else {
                        activeHeaders.forEach { (k, v) ->
                            Text(
                                text = "$k: $v",
                                color = FortifyUi.cBone,
                                fontSize = 11.sp,
                                fontFamily = FortifyMonoFont
                            )
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))

        Text(
            text = "BODY (${if (tabIdx == 0) MitmProxyEngine.formatBytes(flow.requestBytes) else MitmProxyEngine.formatBytes(flow.responseBytes)})",
            color = FortifyUi.cTextDim,
            fontSize = 10.sp,
            fontFamily = FortifyMonoFont,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(4.dp))
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(FortifyUi.rMd),
            color = FortifyUi.cConsoleBg
        ) {
            SelectionContainer {
                Text(
                    text = if (activeBody.isEmpty()) "(empty body)" else activeBody.take(8000),
                    color = FortifyUi.cBone,
                    fontSize = 11.sp,
                    fontFamily = FortifyMonoFont,
                    modifier = Modifier.padding(10.dp)
                )
            }
        }
    }
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    cm?.setPrimaryClip(ClipData.newPlainText(label, text))
}

@Composable
private fun MitmHeldResponseCard(
    held: MitmProxyEngine.HeldResponse,
    onEditAndSend: () -> Unit,
    onPassOriginal: () -> Unit
) {
    Surface(
        onClick = onEditAndSend,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(FortifyUi.rMd),
        color = FortifyUi.cSurfaceAlt,
        border = BorderStroke(1.dp, FortifyUi.cWarning.copy(alpha = 0.55f))
    ) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                FortifyBadge("HELD", FortifyUi.cWarning)
                Spacer(Modifier.width(6.dp))
                FortifyBadge(held.method, FortifyUi.cBlue)
                Spacer(Modifier.width(6.dp))
                FortifyBadge(held.originalStatusCode.toString(), FortifyUi.cGreen)
                Spacer(Modifier.width(8.dp))
                Text(
                    text = held.host,
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
            }
            if (held.appName.isNotEmpty() || held.appPackage.isNotEmpty()) {
                Spacer(Modifier.height(3.dp))
                Text(
                    text = held.appName.ifEmpty { held.appPackage },
                    color = FortifyUi.cAccent,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Spacer(Modifier.height(3.dp))
            Text(
                text = held.path,
                color = FortifyUi.cTextDim,
                fontSize = 11.5.sp,
                fontFamily = FortifyMonoFont,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalAlignment = Alignment.CenterVertically
            ) {
                FortifyGhostBtn(
                    label = "Pass",
                    color = FortifyUi.cTextDim,
                    onClick = onPassOriginal
                )
                FortifyPrimaryBtn(
                    label = "Edit & Send",
                    icon = Icons.Filled.Edit,
                    height = 34.dp,
                    onClick = onEditAndSend
                )
            }
        }
    }
}

@Composable
private fun MitmHeldResponseEditorDialog(
    held: MitmProxyEngine.HeldResponse,
    onDismiss: () -> Unit,
    onPassOriginal: () -> Unit,
    onSendEdited: (
        statusCode: Int,
        statusMessage: String,
        headersText: String,
        bodyText: String,
        bodyEdited: Boolean
    ) -> Unit
) {
    var tabIdx by remember(held.id) { mutableIntStateOf(0) } // 0 = Edit Response, 1 = Request
    var statusCodeText by remember(held.id) { mutableStateOf(held.originalStatusCode.toString()) }
    var statusMsgText by remember(held.id) { mutableStateOf(held.originalStatusMessage) }
    val initialHeaders = remember(held.id) { MitmProxyEngine.formatHeadersText(held.originalResponseHeaders) }
    var headersText by remember(held.id) { mutableStateOf(initialHeaders) }
    var bodyText by remember(held.id) { mutableStateOf(held.editableResponseBody) }
    var bodyEdited by remember(held.id) { mutableStateOf(false) }

    val dlgSubtitle = if (held.appName.isNotEmpty() || held.appPackage.isNotEmpty()) {
        "${held.appName.ifEmpty { held.appPackage }}\n${held.method} ${held.url}"
    } else {
        "${held.method} ${held.url}"
    }

    FortifyDialogFrame(
        title = "Edit Held Response",
        tag = "#${held.id}",
        subtitle = dlgSubtitle,
        scrollable = true,
        maxContentHeight = 480.dp,
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "Pass Original", onClick = onPassOriginal)
            FortifyPrimaryBtn(
                label = "Send",
                icon = Icons.Filled.Send,
                height = 36.dp,
                onClick = {
                    val code = statusCodeText.trim().toIntOrNull()?.takeIf { it in 100..599 }
                        ?: held.originalStatusCode
                    onSendEdited(code, statusMsgText, headersText, bodyText, bodyEdited)
                }
            )
        }
    ) {
        FortifyTabBar(
            labels = listOf("EDIT RESPONSE", "REQUEST"),
            selectedIndex = tabIdx,
            onSelect = { tabIdx = it },
            scrollable = false
        )

        Spacer(Modifier.height(12.dp))

        if (tabIdx == 0) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FortifyTextField(
                    value = statusCodeText,
                    onValueChange = { input -> statusCodeText = input.filter { it.isDigit() }.take(3) },
                    label = "Status",
                    placeholder = "200",
                    singleLine = true,
                    monospace = true,
                    modifier = Modifier.width(96.dp)
                )
                FortifyTextField(
                    value = statusMsgText,
                    onValueChange = { statusMsgText = it },
                    label = "Reason",
                    placeholder = "OK",
                    singleLine = true,
                    monospace = true,
                    modifier = Modifier.weight(1f)
                )
            }

            Spacer(Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "RESPONSE HEADERS",
                    color = FortifyUi.cTextDim,
                    fontSize = 10.sp,
                    fontFamily = FortifyMonoFont,
                    fontWeight = FontWeight.Bold
                )
                TextButton(
                    onClick = {
                        statusCodeText = held.originalStatusCode.toString()
                        statusMsgText = held.originalStatusMessage
                        headersText = initialHeaders
                        bodyText = held.editableResponseBody
                        bodyEdited = false
                    },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                    modifier = Modifier.height(28.dp)
                ) {
                    Text("Reset", color = FortifyUi.cAccent, fontSize = 11.sp)
                }
            }

            OutlinedTextField(
                value = headersText,
                onValueChange = { headersText = it },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 84.dp, max = 140.dp),
                textStyle = MaterialTheme.typography.bodySmall.copy(
                    fontFamily = FortifyMonoFont,
                    fontSize = 11.sp
                ),
                shape = RoundedCornerShape(FortifyUi.rMd),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = FortifyUi.cAccent,
                    unfocusedBorderColor = FortifyUi.cBorder,
                    focusedContainerColor = FortifyUi.cConsoleBg,
                    unfocusedContainerColor = FortifyUi.cConsoleBg,
                    focusedTextColor = FortifyUi.cBone,
                    unfocusedTextColor = FortifyUi.cBone,
                    cursorColor = FortifyUi.cAccent
                )
            )

            Spacer(Modifier.height(10.dp))

            Text(
                text = "RESPONSE BODY (${MitmProxyEngine.formatBytes(held.originalResponseBytes)})",
                color = FortifyUi.cTextDim,
                fontSize = 10.sp,
                fontFamily = FortifyMonoFont,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(4.dp))

            if (held.binaryBody) {
                FortifyStatusBanner(
                    text = "Binary or compressed payload — body editing is disabled, but you can edit status/headers or tap Send / Pass Original.",
                    tone = FortifyBannerTone.WARNING
                )
            } else {
                OutlinedTextField(
                    value = bodyText,
                    onValueChange = {
                        bodyText = it
                        bodyEdited = true
                    },
                    placeholder = {
                        Text(
                            "(empty response body)",
                            color = FortifyUi.cTextMuted,
                            fontSize = 11.sp,
                            fontFamily = FortifyMonoFont
                        )
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 140.dp, max = 240.dp),
                    textStyle = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FortifyMonoFont,
                        fontSize = 11.sp
                    ),
                    shape = RoundedCornerShape(FortifyUi.rMd),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = FortifyUi.cAccent,
                        unfocusedBorderColor = FortifyUi.cBorder,
                        focusedContainerColor = FortifyUi.cConsoleBg,
                        unfocusedContainerColor = FortifyUi.cConsoleBg,
                        focusedTextColor = FortifyUi.cBone,
                        unfocusedTextColor = FortifyUi.cBone,
                        cursorColor = FortifyUi.cAccent
                    )
                )
            }
        } else {
            Text(
                text = "REQUEST HEADERS (${held.requestHeaders.size})",
                color = FortifyUi.cTextDim,
                fontSize = 10.sp,
                fontFamily = FortifyMonoFont,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(4.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(FortifyUi.rMd),
                color = FortifyUi.cConsoleBg
            ) {
                SelectionContainer {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        if (held.requestHeaders.isEmpty()) {
                            Text("(no headers)", color = FortifyUi.cTextMuted, fontSize = 11.sp, fontFamily = FortifyMonoFont)
                        } else {
                            held.requestHeaders.forEach { (k, v) ->
                                Text("$k: $v", color = FortifyUi.cBone, fontSize = 11.sp, fontFamily = FortifyMonoFont)
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                text = "REQUEST BODY",
                color = FortifyUi.cTextDim,
                fontSize = 10.sp,
                fontFamily = FortifyMonoFont,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(4.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(FortifyUi.rMd),
                color = FortifyUi.cConsoleBg
            ) {
                SelectionContainer {
                    Text(
                        text = if (held.requestBody.isEmpty()) "(empty body)" else held.requestBody.take(8000),
                        color = FortifyUi.cBone,
                        fontSize = 11.sp,
                        fontFamily = FortifyMonoFont,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun MitmResponseRuleCard(
    rule: MitmProxyEngine.ResponseRule,
    onToggle: (Boolean) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    Surface(
        onClick = onEdit,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(FortifyUi.rMd),
        color = if (rule.enabled) FortifyUi.cSurfaceAlt else FortifyUi.cSurface,
        border = BorderStroke(
            1.dp,
            if (rule.enabled) FortifyUi.cAccent.copy(alpha = 0.45f) else FortifyUi.cBorder
        )
    ) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                FortifyBadge(rule.method, FortifyUi.cBlue)
                Spacer(Modifier.width(6.dp))
                FortifyBadge(rule.statusCode.toString(), FortifyUi.cGreen)
                if (rule.skipServer) {
                    Spacer(Modifier.width(6.dp))
                    FortifyBadge("MOCK", FortifyUi.cPurple)
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = rule.name,
                    color = if (rule.enabled) FortifyUi.cBone else FortifyUi.cTextMuted,
                    style = MaterialTheme.typography.titleSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                IconButton(
                    onClick = onEdit,
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.Filled.Edit,
                        contentDescription = "Edit Rule",
                        tint = FortifyUi.cTextDim,
                        modifier = Modifier.size(16.dp)
                    )
                }
                IconButton(
                    onClick = onDelete,
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.Filled.Delete,
                        contentDescription = "Delete Rule",
                        tint = FortifyUi.cDanger,
                        modifier = Modifier.size(16.dp)
                    )
                }
                Switch(
                    checked = rule.enabled,
                    onCheckedChange = onToggle
                )
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = rule.urlPattern,
                color = FortifyUi.cTextDim,
                fontSize = 11.sp,
                fontFamily = FortifyMonoFont,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun MitmResponseRuleEditorDialog(
    existing: MitmProxyEngine.ResponseRule?,
    seedFlow: MitmProxyEngine.HttpFlow?,
    onDismiss: () -> Unit,
    onSave: (
        id: String?,
        name: String,
        urlPattern: String,
        method: String,
        enabled: Boolean,
        skipServer: Boolean,
        statusCode: Int,
        statusMessage: String,
        headersText: String,
        bodyText: String
    ) -> Unit
) {
    val key = existing?.id ?: seedFlow?.id?.toString() ?: "new"
    var nameText by remember(key) {
        mutableStateOf(existing?.name ?: seedFlow?.let { "${it.host}${it.path}" } ?: "")
    }
    var urlText by remember(key) {
        mutableStateOf(existing?.urlPattern ?: seedFlow?.url ?: "")
    }
    var method by remember(key) {
        mutableStateOf(existing?.method ?: seedFlow?.method ?: "ANY")
    }
    var enabled by remember(key) { mutableStateOf(existing?.enabled ?: true) }
    var skipServer by remember(key) { mutableStateOf(existing?.skipServer ?: false) }
    var statusCodeText by remember(key) {
        mutableStateOf((existing?.statusCode ?: seedFlow?.statusCode?.takeIf { it in 100..599 } ?: 200).toString())
    }
    var statusMsgText by remember(key) {
        mutableStateOf(existing?.statusMessage ?: seedFlow?.statusMessage?.ifEmpty { "OK" } ?: "OK")
    }
    var headersText by remember(key) {
        mutableStateOf(
            existing?.responseHeaders
                ?: seedFlow?.let { MitmProxyEngine.formatHeadersText(it.responseHeaders) }
                ?: "Content-Type: application/json"
        )
    }
    var bodyText by remember(key) {
        mutableStateOf(
            existing?.responseBody
                ?: seedFlow?.responseBody?.takeIf { !it.startsWith("[Binary payload") }
                ?: "{\n  \"ok\": true\n}"
        )
    }
    var urlError by remember(key) { mutableStateOf<String?>(null) }

    val methods = listOf("ANY", "GET", "POST", "PUT", "PATCH", "DELETE")

    FortifyDialogFrame(
        title = if (existing != null) "Edit Response Rule" else "New Response Rule",
        tag = if (skipServer) "MOCK" else "REWRITE",
        subtitle = "Auto-apply pre-set status, headers & body when URL matches",
        scrollable = true,
        maxContentHeight = 490.dp,
        onDismiss = onDismiss,
        actions = {
            FortifyGhostBtn(label = "Cancel", onClick = onDismiss)
            FortifyPrimaryBtn(
                label = "Save Rule",
                icon = Icons.Filled.Check,
                height = 36.dp,
                onClick = {
                    val cleanUrl = urlText.trim()
                    if (cleanUrl.isEmpty()) {
                        urlError = "Enter a URL or pattern (e.g. https://t.my.domen/bcz)"
                        return@FortifyPrimaryBtn
                    }
                    val code = statusCodeText.trim().toIntOrNull()?.takeIf { it in 100..599 } ?: 200
                    onSave(
                        existing?.id,
                        nameText.trim().ifEmpty { cleanUrl },
                        cleanUrl,
                        method,
                        enabled,
                        skipServer,
                        code,
                        statusMsgText.trim().ifEmpty { "OK" },
                        headersText,
                        bodyText
                    )
                }
            )
        }
    ) {
        FortifyTextField(
            value = urlText,
            onValueChange = {
                urlText = it
                if (urlError != null) urlError = null
            },
            label = "URL / Pattern",
            placeholder = "https://t.my.domen/bcz",
            singleLine = true,
            monospace = true,
            isError = urlError != null
        )
        if (!urlError.isNullOrBlank()) {
            Spacer(Modifier.height(6.dp))
            FortifyStatusBanner(text = urlError!!, tone = FortifyBannerTone.ERROR)
        }

        Spacer(Modifier.height(10.dp))

        FortifyTextField(
            value = nameText,
            onValueChange = { nameText = it },
            label = "Rule Name (optional)",
            placeholder = "My API Override",
            singleLine = true,
            monospace = false
        )

        Spacer(Modifier.height(10.dp))

        Text(
            text = "METHOD",
            color = FortifyUi.cTextDim,
            fontSize = 10.sp,
            fontFamily = FortifyMonoFont,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(4.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            methods.forEach { m ->
                FortifySegmentChip(
                    label = m,
                    selected = method == m,
                    onClick = { method = m }
                )
            }
        }

        Spacer(Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FortifyTextField(
                value = statusCodeText,
                onValueChange = { input -> statusCodeText = input.filter { it.isDigit() }.take(3) },
                label = "Status Code",
                placeholder = "200",
                singleLine = true,
                monospace = true,
                modifier = Modifier.width(108.dp)
            )
            FortifyTextField(
                value = statusMsgText,
                onValueChange = { statusMsgText = it },
                label = "Status Message",
                placeholder = "OK",
                singleLine = true,
                monospace = true,
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(Modifier.height(10.dp))

        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(FortifyUi.rMd),
            color = FortifyUi.cSurfaceAlt
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { skipServer = !skipServer }
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "Instant Mock (Skip Server)",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.titleSmall
                    )
                    Text(
                        text = if (skipServer)
                            "Returns this response immediately without forwarding request"
                        else
                            "Forwards request to server, then replaces its response",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                Spacer(Modifier.width(8.dp))
                Switch(checked = skipServer, onCheckedChange = { skipServer = it })
            }
        }

        Spacer(Modifier.height(10.dp))

        Text(
            text = "RESPONSE HEADERS",
            color = FortifyUi.cTextDim,
            fontSize = 10.sp,
            fontFamily = FortifyMonoFont,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(4.dp))
        OutlinedTextField(
            value = headersText,
            onValueChange = { headersText = it },
            placeholder = {
                Text(
                    "Content-Type: application/json",
                    color = FortifyUi.cTextMuted,
                    fontSize = 11.sp,
                    fontFamily = FortifyMonoFont
                )
            },
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 76.dp, max = 130.dp),
            textStyle = MaterialTheme.typography.bodySmall.copy(
                fontFamily = FortifyMonoFont,
                fontSize = 11.sp
            ),
            shape = RoundedCornerShape(FortifyUi.rMd),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = FortifyUi.cAccent,
                unfocusedBorderColor = FortifyUi.cBorder,
                focusedContainerColor = FortifyUi.cConsoleBg,
                unfocusedContainerColor = FortifyUi.cConsoleBg,
                focusedTextColor = FortifyUi.cBone,
                unfocusedTextColor = FortifyUi.cBone,
                cursorColor = FortifyUi.cAccent
            )
        )

        Spacer(Modifier.height(10.dp))

        Text(
            text = "RESPONSE BODY",
            color = FortifyUi.cTextDim,
            fontSize = 10.sp,
            fontFamily = FortifyMonoFont,
            fontWeight = FontWeight.Bold
        )
        Spacer(Modifier.height(4.dp))
        OutlinedTextField(
            value = bodyText,
            onValueChange = { bodyText = it },
            placeholder = {
                Text(
                    "{\"ok\": true}",
                    color = FortifyUi.cTextMuted,
                    fontSize = 11.sp,
                    fontFamily = FortifyMonoFont
                )
            },
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 130.dp, max = 230.dp),
            textStyle = MaterialTheme.typography.bodySmall.copy(
                fontFamily = FortifyMonoFont,
                fontSize = 11.sp
            ),
            shape = RoundedCornerShape(FortifyUi.rMd),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = FortifyUi.cAccent,
                unfocusedBorderColor = FortifyUi.cBorder,
                focusedContainerColor = FortifyUi.cConsoleBg,
                unfocusedContainerColor = FortifyUi.cConsoleBg,
                focusedTextColor = FortifyUi.cBone,
                unfocusedTextColor = FortifyUi.cBone,
                cursorColor = FortifyUi.cAccent
            )
        )
    }
}
