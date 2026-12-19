# Unshield — On-Device APK Analysis, RePack, PVM & Local MITM Suite

App: **Unshield** · Package: `unshield.suvo.app`

An on-device Android engineering, dynamic QA, and inspection companion app built with Jetpack Compose + Material 3. Designed strictly for authorized local testing, debugging, and inspection of your own Android applications.

## Modules

1. **RePack (APK / DEX / Resource Editor)**
   - Inspect and edit APK structure, binary `AndroidManifest.xml`, `resources.arsc`, string pools, DEX/Smali (via Sora Editor), and ELF `.so` headers.
   - Built-in local MCP server (`127.0.0.1`) and automation kit support for structured APK workflows.
   - Re-signs rebuilt APKs using your configured keystore via `apksig`.

2. **PVM (Private Virtual Machine & Dynamic QA)**
   - Isolated virtual app container (`Bcore`) for local testing without modifying the host installation.
   - Live Inspector (memory, CPU, threads, `/proc` maps, jank/latency profiler, and Activity leak tracking), RootFS browser, and native Memory Scanner (`libfortifyscan.so`).
   - Opt-in Frida Gadget instrumentation (`frida_java_bridge.js` bundled; user imports their own `libfrida-gadget.so`).

3. **MITM (Local Debugging Proxy)**
   - On-device loopback (`127.0.0.1`) VPN/proxy HTTP & HTTPS traffic inspector with local Debug Root CA generation and export.
   - Per-host TLS inspection, request/response preview in Sora Editor, and cURL/JSON export.

4. **KeyStore Manager**
   - Generate PKCS12 keystores on-device or import your own signing key for RePack builds.

## Build (GitHub Actions)

Push to `main` or `master` (or trigger **Build Unshield app** manually):
1. Builds native `libfortifyscan.so` across all 4 ABIs (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`) via Android NDK.
2. Bundles `frida_java_bridge.js` into `app/src/main/assets/`.
3. Runs JVM unit tests (`:app:testDebugUnitTest`).
4. Builds 4 per-ABI Release APKs + 1 Universal Release APK (`assembleRelease`).

## Links

- Repository: https://github.com/inmsuvo/apk-unshield
- Website: https://inmsuvo.github.io/apk-unshield
- Docs: https://inmsuvo.github.io/apk-unshield/docs
- License Bot (Telegram): https://t.me/fortifylicensebot
# unshield
