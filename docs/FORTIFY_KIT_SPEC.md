# Fortify Kit Engine — Complete Reference (Human + LLM Spec)

> **Engine Version:** Fortify Kit Engine v3 (`FortifyKitEngine.java`)
> **Purpose:** Declarative YAML scripting and mini-APK merge format for patching Android APKs inside Fortify RePack.
> **Audience:** Designed to be both human-readable and directly pasteable into any LLM prompt so the LLM outputs 100% valid, error-free `fortify.yml` scripts.

---

## 1. Packaging & Import Formats

Fortify RePack (**+ → Import Kit**) accepts **two** formats:

1. **Standalone Script (`.yml` / `.yaml`)**
   - A single UTF-8 YAML file (no ZIP required).
   - Ideal for manifest edits, smali/method/string/ARSC patches, and text file operations.
2. **Kit Archive (`.zip`, optional password)**
   - Can contain any combination of:
     - `fortify.yml` or `fortify.yaml` (declarative script)
     - `classes.dex`, `classes2.dex`, … (auto-numbered into the next free `classesN.dex` slot)
     - `AndroidManifest.xml` (Plain XML or Binary AXML — merged into the target APK's manifest)
     - Regular files (`assets/...`, `res/...`, `lib/...`, or custom paths — copied into the APK)
   - A single top-level wrapper folder inside the ZIP (e.g., `my_kit/fortify.yml`, `my_kit/assets/...`) is automatically stripped.

---

## 2. Execution Pipeline Order

When a Kit is applied, Fortify executes these 6 steps in strict order:

1. **Files & Templates**: Merges regular ZIP files (running `${{VAR}}` substitution on `template` paths), then runs `files` operations (`delete`, `create`, `copy`, `rename`, `replace`, `regex_replace`).
2. **DEX Merge**: Adds any `classes*.dex` from the ZIP into the next free `classesN.dex` slots. (Kit-added DEXes are automatically excluded from target selectors so your patches never accidentally modify your own injected DEX.)
3. **Manifest Merge**: Merges kit `AndroidManifest.xml` (if present), then applies `manifest` rules (`remove_permissions`, `remove_components`, `manifest_attrs`, `application_attrs`, `permissions`, components, `xml_replace`).
4. **ARSC Patches**: Applies `arsc_patches` to `resources.arsc` global string pool.
5. **DEX Patching**: Opens target DEXes and runs in order: `hooks` → `method_patches` → `smali_patches` → `string_patches`, then rebuilds only modified `classesN.dex` files.
6. **Report**: Returns applied counts and any non-fatal `warnings` (such as zero-match patches or missing permissions/components).

---

## 3. Built-in & Custom Variables (`${{KEY}}`)

Variables use double curly braces: `${{VARIABLE_NAME}}`. They are expanded across `manifest`, `hooks`, `method_patches`, `smali_patches`, `string_patches`, `arsc_patches`, `files`, and `template` files.

### Built-in Variables (always available)
| Variable | Value |
|---|---|
| `${{PACKAGE_NAME}}` | Target APK's `<manifest package="...">` |
| `${{VERSION_NAME}}` | Target APK's `android:versionName` |
| `${{VERSION_CODE}}` | Target APK's `android:versionCode` |
| `${{APP_CLASS}}` | Resolved `<application android:name="...">` class (or empty) |
| `${{LAUNCHER_ACTIVITY}}` | Resolved `MAIN`/`LAUNCHER` activity class (or empty) |

### Custom User Inputs (`inputs`)
Prompts the user in the Kit Preview dialog before applying:
```yaml
inputs:
  - key: API_URL            # required (alias: id)
    label: Backend Base URL # optional (alias: title)
    default: https://api.example.com # optional (alias: value)
```

---

## 4. Top-Level Schema (Exact Allowed Keys)

> **Strict Validator Rule:** Any unknown top-level key throws a `KitSyntaxException` with its exact `Line N:`.

| Top-Level Key | Type | Description |
|---|---|---|
| `name` | string | Display name of the Kit |
| `version` | string | Semantic version (e.g. `1.0.0`) |
| `author` | string | Author name |
| `description` | string | Short summary shown in preview |
| `inputs` | list | Interactive user variables |
| `manifest` | map | `AndroidManifest.xml` modifications |
| `hooks` | list | Inject Smali calls/blocks into methods |
| `method_patches` | list | Replace an entire method body (`return_value` or `smali`) |
| `smali_patches` | list | Plain or regex find/replace on disassembled Smali |
| `string_patches` | list | Replace `const-string` literals in DEX bytecode |
| `arsc_patches` | list | Replace strings in `resources.arsc` |
| `files` | list | File operations inside the APK |

---

## 5. Target Selectors (`target` & `exclude`)

Used by `hooks`, `method_patches`, `smali_patches`, and `string_patches`:

| Selector | Resolves To |
|---|---|
| `*` / `all` / `all_classes` | Every class in the target APK (excluding kit-added DEXes) |
| `all_components` | All activities, services, receivers, and providers in Manifest |
| `all_activities` / `activities` | All `<activity>` classes in Manifest |
| `all_services` / `services` | All `<service>` classes in Manifest |
| `all_receivers` / `receivers` | All `<receiver>` classes in Manifest |
| `all_providers` / `providers` | All `<provider>` classes in Manifest |
| `launcher_activity` / `main_activity` / `launcher` | Launcher Activity from Manifest |
| `application` / `app` | Custom `Application` class (falls back to Launcher Activity) |
| `package:com.example.*` | All classes under package prefix `com.example.` |
| `extends:android.app.Activity` | All classes whose direct superclass matches |
| `implements:java.io.Serializable` | All classes directly implementing the interface |
| `contains:Billing` | Classes whose dotted name contains the substring (up to 500) |
| `method_contains:verify` | Classes defining a method whose name contains the substring (up to 500) |
| `com.foo.A, com.foo.B` | Explicit comma-separated class names (dotted or `L...;`) |

**`exclude`**: Comma-separated package/class prefixes to skip (e.g. `exclude: androidx.*, com.google.*`).

---

## 6. Section Specifications

### 6.1 `manifest`
Valid subsections inside `manifest:`:
- `permissions` — list of permission names to add (skips if already present)
- `remove_permissions` — list of permission names to remove (matches both `<uses-permission>` and `<uses-permission-sdk-23>`)
- `manifest_attrs` — key-value map patched onto `<manifest ...>` (e.g. `versionName`, `versionCode`, `compileSdkVersion`)
- `application_attrs` — key-value map patched onto `<application ...>` (auto-prefixes `android:` if no namespace colon)
- `activities`, `services`, `receivers`, `providers`, `meta_data` (or `meta-data`) — list of attribute maps to insert inside `<application>`
- `remove_components` — list of component `android:name` values (full or relative `.Name`) to remove across `activity`, `service`, `receiver`, `provider`, `meta-data`
- `xml_replace` — list of `{ find, replace, regex }` rules applied directly to `AndroidManifest.xml`

```yaml
manifest:
  permissions:
    - android.permission.POST_NOTIFICATIONS
  remove_permissions:
    - android.permission.INTERNET
  manifest_attrs:
    versionName: "2.1.0"
    versionCode: "21"
  application_attrs:
    debuggable: "false"
    usesCleartextTraffic: "true"
  activities:
    - name: com.example.OverlayActivity
      exported: "false"
  meta_data:
    - name: com.example.BUILD_ENV
      value: "${{ENV_NAME}}"
  remove_components:
    - com.example.UnusedReceiver
  xml_replace:
    - find: "android:allowBackup=\"true\""
      replace: "android:allowBackup=\"false\""
      regex: false
```

### 6.2 `hooks`
Injects a call or raw Smali block into an existing method without rewriting the whole class.

| Key | Required | Default | Valid Values / Notes |
|---|---|---|---|
| `target` (alias `class`) | no | `launcher_activity` | Any target selector |
| `exclude` | no | `""` | Comma-separated prefixes |
| `method` | no | `onCreate` | Method name (`onCreate`) or signature prefix (`onCreate(Landroid/os/Bundle;)`) |
| `position` (alias `at`) | no | `entry` | `entry`, `exit`, `before_call`, `after_call`, `replace_body` |
| `anchor` (alias `match`) | if `before_call`/`after_call` | `""` | Substring to match in method instructions |
| `call` (alias `invoke`) | `call` or `smali` | `""` | Shorthand call (`Lcom/kit/Init;->run(Landroid/content/Context;)V`) or full `invoke-*` line |
| `smali` | `call` or `smali` | `""` | Single-line or multi-line `|` raw Smali block (overrides `call`) |
| `pass_this` (alias `pass_context`) | no | auto | `true` / `false` (auto-passes `{p0}` unless `call` contains `()`) |
| `min_locals` | no | `0` | Integer; bumps `.locals N` if current count is smaller |

```yaml
hooks:
  - target: launcher_activity
    method: onCreate
    position: entry
    call: Lcom/mykit/Bootstrap;->init(Landroid/content/Context;)V
  - target: com.example.MainActivity
    method: onResume
    position: exit
    min_locals: 2
    smali: |
      const-string v0, "KIT"
      const-string v1, "Resumed"
      invoke-static {v0, v1}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
```

### 6.3 `method_patches`
Replaces a method's entire implementation cleanly. Automatically inspects the method's return descriptor and generates valid Dalvik bytecode (`.locals` + `const*` + `return*`).

| Key | Required | Default | Valid Values / Notes |
|---|---|---|---|
| `target` (alias `class`) | no | `launcher_activity` | Any target selector |
| `exclude` | no | `""` | Comma-separated prefixes |
| `method` | **yes** | — | Method name or signature prefix |
| `return_value` (alias `return`) | `return_value` or `smali` | — | `true`, `false`, `null`, `void`, integer (`0`, `42`, `-1`), long (when return type is `J`), or `"string literal"` |
| `smali` | `return_value` or `smali` | — | Custom multi-line `|` Smali body (overrides `return_value`) |
| `min_locals` | no | `0` | Minimum `.locals` count |

```yaml
method_patches:
  - target: com.example.FeatureFlags
    method: isBetaEnabled
    return_value: true
  - target: com.example.Config
    method: getEndpoint
    return_value: "https://staging.example.com"
  - target: com.example.Analytics
    method: trackEvent
    return_value: void
```

### 6.4 `smali_patches`
Finds and replaces text or regex inside disassembled Smali.
- **Fast DEX Pre-Filter**: When `regex: false` and `target` matches >60 classes (such as `target: "*"`), Fortify scans DEX bytecode tables in memory first for any `Lclass;->member`, quoted string literal, or class descriptor in `find`, and only disassembles matching classes.

| Key | Required | Default | Valid Values / Notes |
|---|---|---|---|
| `target` (alias `class`) | no | `*` | Any target selector |
| `exclude` | no | `""` | Comma-separated prefixes |
| `method` | no | `""` | Optional method name to restrict replacement to |
| `find` | **yes** | — | Single-line string or multi-line `|` block scalar |
| `replace` | no | `""` | Single-line string (`""` to delete) or multi-line `|` block scalar |
| `regex` | no | `false` | `true` / `false` (Java regex with `DOTALL`) |

```yaml
smali_patches:
  - target: "*"
    find: "invoke-static {p1}, Lcom/example/Logger;->show(Landroid/content/Context;)V"
    replace: ""
    regex: false
  - target: package:com.example.ui.*
    method: onCreate
    find: |
      const/4 v0, 0x0
      invoke-virtual {p0, v0}, Landroid/view/View;->setVisibility(I)V
    replace: |
      const/16 v0, 0x8
      invoke-virtual {p0, v0}, Landroid/view/View;->setVisibility(I)V
    regex: false
```

### 6.5 `string_patches`
Replaces `const-string` literals in DEX bytecode.

| Key | Required | Default | Valid Values / Notes |
|---|---|---|---|
| `target` (alias `class`) | no | `""` (all classes) | Empty or `*` searches all DEX strings fast; or any target selector |
| `exclude` | no | `""` | Comma-separated prefixes |
| `find` | **yes** | — | String to find |
| `replace` | no | `""` | Replacement string |
| `exact` | no | `false` | `true` matches whole `"..."` literal only; `false` allows substring replace |

```yaml
string_patches:
  - target: "*"
    find: "https://old.example.com"
    replace: "https://new.example.com"
    exact: false
```

### 6.6 `arsc_patches`
Replaces strings in `resources.arsc` (app name, labels, resource strings).

| Key | Required | Default | Valid Values / Notes |
|---|---|---|---|
| `find` | **yes** | — | String or regex pattern |
| `replace` | no | `""` | Replacement string |
| `exact` | no | `false` | `true` for exact full-string match |
| `regex` | no | `false` | `true` for Java regex (`DOTALL`) |

```yaml
arsc_patches:
  - find: "Old App Name"
    replace: "My Custom Build"
    exact: true
```

### 6.7 `files`
Performs file operations inside the APK workspace.

| Key | Required | Valid Values / Notes |
|---|---|---|
| `action` | **yes** | `delete`, `template`, `replace`, `regex_replace`, `create`, `copy`, `rename` |
| `path` (alias `from`) | **yes** | APK-relative path (no leading `/`, no `..`) |
| `to` (alias `dest`) | for `copy`, `rename` | Destination APK-relative path |
| `content` | for `create` | Inline text or multi-line `|` block scalar (supports `${{VAR}}`) |
| `find` | for `replace`, `regex_replace` | Text or regex pattern (supports `|`) |
| `replace` | for `replace`, `regex_replace` | Replacement text (supports `|`) |

```yaml
files:
  - action: delete
    path: assets/debug_banner.txt
  - action: create
    path: assets/kit_config.json
    content: |
      {
        "pkg": "${{PACKAGE_NAME}}",
        "version": "${{VERSION_NAME}}"
      }
  - action: replace
    path: assets/config.ini
    find: "mode=dev"
    replace: "mode=prod"
  - action: rename
    path: assets/old.json
    to: assets/new.json
```

---

## 7. Strict Syntax Rules & LLM Guardrails

Fortify validates every script during **Inspect** and **Apply**. Any violation opens the scrollable **Kit Syntax Error** dialog with exact `Line N:` numbers.

**Rules LLMs & Authors MUST Follow:**
1. **Only use documented keys.** Unknown top-level keys or unknown section keys are rejected immediately.
2. **Indentation:** Use spaces (2 spaces per level). Top-level keys must start at column 0 (`indent == 0`).
3. **List items:** Every item under `inputs`, `hooks`, `method_patches`, `smali_patches`, `string_patches`, `arsc_patches`, `files`, and `manifest` list subsections must start with `- `.
4. **Quoting:**
   - Always quote values containing `:`, `#`, `{`, `}`, `*`, or leading/trailing spaces (e.g. `target: "*"`, `find: "invoke-static {p1}, ..."`).
   - Never leave an unclosed `"` or `'` on a line.
   - Inside double quotes `"..."`, escape literal quotes as `\"` and backslashes as `\\`.
   - Use `replace: ""` when deleting matched text.
5. **Booleans & Integers:** `regex`, `exact`, `pass_this` must strictly be `true` or `false` (`1`/`0`/`yes`/`no` also accepted). `min_locals` must be an integer.
6. **Multi-line blocks:** Use `|` (or `|-`) on `smali`, `find`, `replace`, or `content`, with the block body indented deeper than the key line.
7. **Regex syntax:** When `regex: true` (or `action: regex_replace`), the pattern is compiled with Java `Pattern.compile(pattern, Pattern.DOTALL)` during inspection—invalid regex fails fast with its line number.
8. **No YAML anchors/aliases or flow maps:** Do not use `&anchor`, `*alias`, or inline JSON-style `{ key: val }` maps; write standard indented YAML mappings.

---

## 8. Complete Copy-Paste Example

```yaml
name: Build Config & Manifest Cleanup
version: 1.0.0
author: Suvo
description: Removes unused permissions, updates version metadata, overrides feature flags, and patches Smali.

inputs:
  - key: CUSTOM_TAG
    label: Build Tag
    default: release-custom

manifest:
  remove_permissions:
    - android.permission.INTERNET
  manifest_attrs:
    versionName: "${{VERSION_NAME}}-${{CUSTOM_TAG}}"
  application_attrs:
    allowBackup: "false"

method_patches:
  - target: com.example.BuildFlags
    method: isDebugBannerEnabled
    return_value: false

smali_patches:
  - target: "*"
    find: "invoke-static {p1}, Lcom/example/UiHelper;->showBanner(Landroid/content/Context;)V"
    replace: ""
    regex: false

files:
  - action: create
    path: assets/build_meta.txt
    content: |
      package=${{PACKAGE_NAME}}
      tag=${{CUSTOM_TAG}}
```
