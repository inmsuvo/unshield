package unshield.suvo.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import unshield.suvo.app.FortifyExecutors
import unshield.suvo.app.crypto.KeystoreGenerator
import unshield.suvo.app.crypto.SigningConfigStore
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

@Composable
fun KeystoreWorkspaceScreen() {
    val ctx = LocalContext.current
    val main = remember { Handler(Looper.getMainLooper()) }

    // --- Generator state ---
    var fileName by remember { mutableStateOf("my_release.jks") }
    var alias by remember { mutableStateOf("release_key") }
    var storePass by remember { mutableStateOf("") }
    var sameKeyPass by remember { mutableStateOf(true) }
    var keyPass by remember { mutableStateOf("") }
    var keyBits by remember { mutableStateOf(2048) }
    var validityYears by remember { mutableStateOf("25") }

    var cn by remember { mutableStateOf("") }
    var org by remember { mutableStateOf("") }
    var ou by remember { mutableStateOf("") }
    var locality by remember { mutableStateOf("") }
    var state by remember { mutableStateOf("") }
    var country by remember { mutableStateOf("IN") }

    var busy by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf("") }
    var generatedFile by remember { mutableStateOf<File?>(null) }
    var savedLabel by remember { mutableStateOf("") }
    var sha256 by remember { mutableStateOf("") }
    var sha1 by remember { mutableStateOf("") }

    // --- Global Active Signing & Zipalign state (shared across Pack, Repack, APKS, AAB) ---
    val initCfg = remember { SigningConfigStore.load(ctx) }
    var activeImportKs by remember { mutableStateOf(initCfg.importKeystore) }
    var activeKsLoaded by remember { mutableStateOf(SigningConfigStore.hasCustomKeystore(ctx)) }
    var activeKsName by remember { mutableStateOf(initCfg.customKsName) }
    var activeAlias by remember { mutableStateOf(initCfg.alias) }
    var activeStorePass by remember { mutableStateOf(initCfg.storePass) }
    var activeKeyPass by remember { mutableStateOf(initCfg.keyPass) }
    var activeSignV1 by remember { mutableStateOf(initCfg.signV1) }
    var activeSignV2 by remember { mutableStateOf(initCfg.signV2) }
    var activeSignV3 by remember { mutableStateOf(initCfg.signV3) }
    var activeZipAlign by remember { mutableStateOf(initCfg.zipAlignPage) }

    LaunchedEffect(
        activeImportKs, activeKsName, activeAlias, activeStorePass, activeKeyPass,
        activeSignV1, activeSignV2, activeSignV3, activeZipAlign
    ) {
        SigningConfigStore.save(
            ctx,
            SigningConfigStore.Config(
                activeImportKs, activeKsName, activeAlias, activeStorePass, activeKeyPass,
                activeSignV1, activeSignV2, activeSignV3, activeZipAlign
            )
        )
    }

    val pickActiveKs = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            val dispName = try {
                ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    if (c.moveToFirst()) c.getString(0) else null
                }
            } catch (_: Throwable) { null } ?: "custom.p12"
            FortifyExecutors.IO.execute {
                try {
                    SigningConfigStore.importCustomKeystore(ctx, uri, dispName)
                    main.post {
                        activeImportKs = true
                        activeKsLoaded = true
                        activeKsName = dispName
                        Toast.makeText(ctx, "Active keystore set: $dispName", Toast.LENGTH_SHORT).show()
                    }
                } catch (e: Throwable) {
                    main.post { Toast.makeText(ctx, "Import failed: ${e.message}", Toast.LENGTH_SHORT).show() }
                }
            }
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/x-pkcs12")
    ) { destUri ->
        val src = generatedFile
        if (destUri != null && src != null && src.exists()) {
            FortifyExecutors.IO.execute {
                try {
                    ctx.contentResolver.openOutputStream(destUri)?.use { os ->
                        FileInputStream(src).use { it.copyTo(os) }
                    }
                    main.post {
                        Toast.makeText(ctx, "KeyStore exported successfully", Toast.LENGTH_SHORT).show()
                    }
                } catch (e: Throwable) {
                    main.post {
                        Toast.makeText(ctx, "Export failed: ${e.message}", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalFadingEdge()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = FortifyUi.padH, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // =================================================================
        //  SECTION 1: KeyStore Generator
        // =================================================================
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(FortifyUi.rLg),
            color = FortifyUi.cSurface,
            border = BorderStroke(1.dp, FortifyUi.cBorder)
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.VpnKey, null, tint = FortifyUi.cAccent, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "KeyStore Generator",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Text(
                    text = "Generate a new PKCS12 (.jks) signing keystore offline with RSA 2048/4096.",
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.bodySmall
                )

                FortifyTextField(
                    value = fileName,
                    onValueChange = { fileName = it },
                    label = "File Name (.jks / .p12)",
                    placeholder = "my_release.jks",
                    singleLine = true
                )

                FortifyTextField(
                    value = alias,
                    onValueChange = { alias = it },
                    label = "Key Alias",
                    placeholder = "release_key",
                    singleLine = true
                )

                FortifyTextField(
                    value = storePass,
                    onValueChange = { storePass = it },
                    label = "Store Password (min 6 chars)",
                    placeholder = "Enter strong password",
                    singleLine = true,
                    isPassword = true
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Use same password for key",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.bodySmall
                    )
                    Switch(
                        checked = sameKeyPass,
                        onCheckedChange = { sameKeyPass = it },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = FortifyUi.cOnAccent,
                            checkedTrackColor = FortifyUi.cAccent
                        )
                    )
                }

                if (!sameKeyPass) {
                    FortifyTextField(
                        value = keyPass,
                        onValueChange = { keyPass = it },
                        label = "Key Password (min 6 chars)",
                        placeholder = "Enter key password",
                        singleLine = true,
                        isPassword = true
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = "Key Size",
                            color = FortifyUi.cTextDim,
                            style = MaterialTheme.typography.labelSmall
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FortifySegmentChip(
                                label = "2048-bit",
                                selected = keyBits == 2048,
                                modifier = Modifier.weight(1f),
                                onClick = { keyBits = 2048 }
                            )
                            FortifySegmentChip(
                                label = "4096-bit",
                                selected = keyBits == 4096,
                                modifier = Modifier.weight(1f),
                                onClick = { keyBits = 4096 }
                            )
                        }
                    }
                    Box(Modifier.width(104.dp)) {
                        FortifyTextField(
                            value = validityYears,
                            onValueChange = { v -> validityYears = v.filter { it.isDigit() }.take(3) },
                            label = "Years",
                            placeholder = "25",
                            singleLine = true
                        )
                    }
                }
            }
        }

        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(FortifyUi.rLg),
            color = FortifyUi.cSurface,
            border = BorderStroke(1.dp, FortifyUi.cBorder)
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Certificate Identity (X.509)",
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                FortifyTextField(value = cn, onValueChange = { cn = it }, label = "First & Last Name (CN)", placeholder = "Suvo", singleLine = true)
                FortifyTextField(value = org, onValueChange = { org = it }, label = "Organization (O)", placeholder = "Fortify Studio", singleLine = true)
                FortifyTextField(value = ou, onValueChange = { ou = it }, label = "Org Unit (OU)", placeholder = "Mobile", singleLine = true)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box(Modifier.weight(1f)) {
                        FortifyTextField(value = locality, onValueChange = { locality = it }, label = "City (L)", placeholder = "Kolkata", singleLine = true)
                    }
                    Box(Modifier.weight(1f)) {
                        FortifyTextField(value = state, onValueChange = { state = it }, label = "State (ST)", placeholder = "WB", singleLine = true)
                    }
                    Box(Modifier.width(76.dp)) {
                        FortifyTextField(
                            value = country,
                            onValueChange = { country = it.filter { c -> c.isLetter() }.take(2).uppercase() },
                            label = "Country",
                            placeholder = "IN",
                            singleLine = true
                        )
                    }
                }
            }
        }

        if (errorMsg.isNotEmpty()) {
            Text(
                text = errorMsg,
                color = FortifyUi.cDanger,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 4.dp)
            )
        }

        Button(
            onClick = {
                val effKeyPass = if (sameKeyPass) storePass else keyPass
                if (alias.trim().isEmpty()) {
                    errorMsg = "Key alias is required"
                    return@Button
                }
                if (storePass.length < 6 || effKeyPass.length < 6) {
                    errorMsg = "Password must be at least 6 characters"
                    return@Button
                }
                errorMsg = ""
                busy = true
                val safeName = fileName.trim().ifEmpty { "my_release.jks" }.let {
                    if (it.endsWith(".jks", true) || it.endsWith(".p12", true) || it.endsWith(".keystore", true)) it else "$it.jks"
                }
                val years = validityYears.toIntOrNull()?.coerceIn(1, 100) ?: 25
                FortifyExecutors.COMPUTE.execute {
                    try {
                        val outDir = File(ctx.getExternalFilesDir(null), "keystores").apply { mkdirs() }
                        val target = File(outDir, safeName)
                        val res = KeystoreGenerator.generate(
                            target,
                            KeystoreGenerator.Params(
                                alias.trim(), storePass, effKeyPass,
                                keyBits, years, cn, ou, org, locality, state, country
                            )
                        )
                        val pubName = publishKeystoreToDownloads(ctx, target, safeName)
                        main.post {
                            busy = false
                            generatedFile = res.file
                            savedLabel = pubName ?: target.absolutePath
                            sha256 = res.sha256
                            sha1 = res.sha1
                            Toast.makeText(ctx, "Keystore generated: $safeName", Toast.LENGTH_SHORT).show()
                        }
                    } catch (e: Throwable) {
                        main.post {
                            busy = false
                            errorMsg = e.message ?: "Failed to generate keystore"
                        }
                    }
                }
            },
            enabled = !busy,
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            shape = RoundedCornerShape(FortifyUi.rMd),
            colors = ButtonDefaults.buttonColors(
                containerColor = FortifyUi.cAccent,
                contentColor = FortifyUi.cOnAccent
            )
        ) {
            if (busy) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = FortifyUi.cOnAccent
                )
                Spacer(Modifier.width(10.dp))
                Text("Generating RSA $keyBits-bit KeyStore…", fontWeight = FontWeight.SemiBold)
            } else {
                Icon(Icons.Filled.Key, null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("GENERATE KEYSTORE", fontWeight = FontWeight.Bold)
            }
        }

        val readyFile = generatedFile
        if (readyFile != null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(FortifyUi.rLg),
                color = FortifyUi.cSurface,
                border = BorderStroke(1.dp, FortifyUi.cGreen)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.CheckCircle, null, tint = FortifyUi.cGreen, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "KeyStore Ready",
                            color = FortifyUi.cBone,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    Text(
                        text = "Saved: $savedLabel",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FortifyMonoFont
                    )
                    Text(
                        text = "SHA-256: $sha256",
                        color = FortifyUi.cBone,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FortifyMonoFont
                    )
                    Text(
                        text = "SHA-1: $sha1",
                        color = FortifyUi.cTextDim,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FortifyMonoFont
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                cm?.setPrimaryClip(ClipData.newPlainText("SHA-256", sha256))
                                Toast.makeText(ctx, "SHA-256 copied", Toast.LENGTH_SHORT).show()
                            },
                            modifier = Modifier.weight(1f).height(40.dp),
                            shape = RoundedCornerShape(FortifyUi.rSm),
                            border = BorderStroke(1.dp, FortifyUi.cBorderHi)
                        ) {
                            Icon(Icons.Filled.ContentCopy, null, modifier = Modifier.size(15.dp), tint = FortifyUi.cBone)
                            Spacer(Modifier.width(6.dp))
                            Text("Copy SHA-256", color = FortifyUi.cBone, style = MaterialTheme.typography.labelMedium)
                        }

                        Button(
                            onClick = { exportLauncher.launch(readyFile.name) },
                            modifier = Modifier.weight(1f).height(40.dp),
                            shape = RoundedCornerShape(FortifyUi.rSm),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = FortifyUi.cAccent,
                                contentColor = FortifyUi.cOnAccent
                            )
                        ) {
                            Icon(Icons.Filled.FileDownload, null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Export", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.labelMedium)
                        }
                    }
                }
            }
        }

        // =================================================================
        //  SECTION 2: Global Active Signing & Zipalign (used everywhere)
        // =================================================================
        Row(
            modifier = Modifier.fillMaxWidth().padding(top = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = "Signing & Zipalign",
                    color = FortifyUi.cBone,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Used automatically by Pack, Repack, APKS & AAB",
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.labelSmall
                )
            }
            FortifyBadge("KEY", FortifyUi.cTextDim)
        }

        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(FortifyUi.rLg),
            color = FortifyUi.cSurface,
            border = BorderStroke(1.dp, FortifyUi.cBorder)
        ) {
            Column(Modifier.padding(16.dp)) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                ) {
                    FortifySegmentChip(
                        label = "Built-in Key",
                        selected = !activeImportKs,
                        modifier = Modifier.weight(1f),
                        onClick = { activeImportKs = false }
                    )
                    FortifySegmentChip(
                        label = "Custom (.p12)",
                        selected = activeImportKs,
                        modifier = Modifier.weight(1f),
                        onClick = { activeImportKs = true }
                    )
                }

                AnimatedVisibility(
                    visible = activeImportKs,
                    enter = expandVertically() + fadeIn(),
                    exit = shrinkVertically() + fadeOut()
                ) {
                    Column(
                        modifier = Modifier.padding(top = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                    ) {
                        FortifySecondaryBtn(
                            label = if (!activeKsLoaded) "Import Keystore (.p12 / .jks)"
                            else "Loaded: ${activeKsName.ifEmpty { "custom.p12" }}",
                            icon = Icons.Filled.Key,
                            highlight = !activeKsLoaded
                        ) { pickActiveKs.launch(arrayOf("*/*")) }

                        FortifyTextField(
                            value = activeAlias,
                            onValueChange = { activeAlias = it },
                            label = "Key alias",
                            singleLine = true
                        )
                        FortifyTextField(
                            value = activeStorePass,
                            onValueChange = { activeStorePass = it },
                            label = "Keystore password",
                            singleLine = true,
                            isPassword = true
                        )
                        FortifyTextField(
                            value = activeKeyPass,
                            onValueChange = { activeKeyPass = it },
                            label = "Key password",
                            singleLine = true,
                            isPassword = true
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Filled.Warning,
                                null,
                                tint = FortifyUi.cWarning,
                                modifier = Modifier.size(FortifyUi.iconSizeSm)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "Use PKCS12 (.p12 / .jks) format.",
                                color = FortifyUi.cTextDim,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }

                Spacer(Modifier.height(14.dp))
                Text(
                    text = "Signature Schemes",
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.labelMedium
                )
                Spacer(Modifier.height(FortifyUi.itemGap))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                ) {
                    FortifyCheckToggle("V1 (JAR)", activeSignV1, Modifier.weight(1f)) { activeSignV1 = it }
                    FortifyCheckToggle("V2 (APK)", activeSignV2, Modifier.weight(1f)) { activeSignV2 = it }
                    FortifyCheckToggle("V3 (ROT)", activeSignV3, Modifier.weight(1f)) { activeSignV3 = it }
                }

                Spacer(Modifier.height(14.dp))
                Text(
                    text = "Zipalign Page Size",
                    color = FortifyUi.cTextDim,
                    style = MaterialTheme.typography.labelMedium
                )
                Spacer(Modifier.height(FortifyUi.itemGap))
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(FortifyUi.itemGap)
                ) {
                    FortifySegmentChip("Off", activeZipAlign == 0, Modifier.weight(1f)) { activeZipAlign = 0 }
                    FortifySegmentChip("4 KB", activeZipAlign == 4096, Modifier.weight(1f)) { activeZipAlign = 4096 }
                    FortifySegmentChip("16 KB", activeZipAlign == 16384, Modifier.weight(1f)) { activeZipAlign = 16384 }
                }
            }
        }

        Spacer(Modifier.height(16.dp))
    }
}

private fun publishKeystoreToDownloads(ctx: Context, src: File, displayName: String): String? {
    return try {
        if (Build.VERSION.SDK_INT >= 29) {
            val cv = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, displayName)
                put(MediaStore.Downloads.MIME_TYPE, "application/x-pkcs12")
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/Fortify")
            }
            val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv)
            if (uri != null) {
                ctx.contentResolver.openOutputStream(uri)?.use { os ->
                    FileInputStream(src).use { it.copyTo(os) }
                }
                return "Downloads/Fortify/$displayName"
            }
            null
        } else {
            @Suppress("DEPRECATION")
            val dl = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "Fortify")
            dl.mkdirs()
            val dst = File(dl, displayName)
            FileInputStream(src).use { ins -> FileOutputStream(dst).use { ins.copyTo(it) } }
            dst.absolutePath
        }
    } catch (_: Throwable) {
        null
    }
}
