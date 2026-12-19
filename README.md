# Zesty AES Decode — Android

**Package:** `com.zesty.aesdecode`  
**Type:** Native Android app (Kotlin · Material 3)  
**Core:** Full port of `d.py` / decode_body v2 (AES-CBC · inflate · schema-less protobuf)

Not a website. Not a Python shell. Real APK package.

---

## Features

- Paste **hex with or without spaces**
- **Base64** input
- Open files (text / binary)
- Default key/IV from original script (editable)
- Multi-frame 6-byte header support
- Pipeline: `aes-cbc/fixed-iv` · `aes-cbc/iv-prefix` · `none` · inflate
- Summary + full JSON
- Save `zesty*.json` via system picker
- Adaptive launcher icon + dark Material UI

---

## Build

### Android Studio
1. Open this folder as a project
2. Sync Gradle
3. Run on device/emulator (API 26+)

### CLI
```bash
# once: generate wrapper if missing
gradle wrapper --gradle-version 8.5

./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk

./gradlew assembleRelease
# APK: app/build/outputs/apk/release/
```

---

## GitHub Actions

| Workflow | Trigger | Action |
|----------|---------|--------|
| `ci.yml` | push/PR | assemble debug |
| `build-release.yml` | tag `v*` | release APK + GitHub Release |

```bash
git tag v1.0.0
git push origin v1.0.0
```

---

## Layout

```
zesty_aes_decode_android/
├── settings.gradle.kts
├── build.gradle.kts
├── app/
│   ├── build.gradle.kts          # applicationId = com.zesty.aesdecode
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── java/com/zesty/aesdecode/
│       │   ├── core/DecoderCore.kt
│       │   └── ui/MainActivity.kt
│       └── res/
│           ├── layout/activity_main.xml
│           ├── values/{colors,strings,themes}.xml
│           ├── drawable/logo.png
│           └── mipmap-*/ic_launcher*.png
└── .github/workflows/
```

---

## Defaults

| Item | Value |
|------|--------|
| applicationId | `com.zesty.aesdecode` |
| Key | `343e213f444d462a34552b3a54242e34` |
| IV | `747275312a654e217449432e627d6a7e` |
| minSdk | 26 |
| targetSdk | 34 |

---

Strike clean. Roost.
