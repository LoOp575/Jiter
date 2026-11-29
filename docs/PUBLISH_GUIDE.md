# JITER v1.0.0 — Public Release & Google Play Publish Guide

This guide covers publishing **JITER (`com.jiter.app`, v1.0.0)** to **both** GitHub Releases (direct public APK download) and **Google Play Store** (`.aab` Android App Bundle) using `.github/workflows/release.yml`.

---

## Step 1 — Generate Your Permanent Release Signing Keystore (One-Time Only)

> **CRITICAL:** Never commit `jiter-release.jks` to Git and **always keep an offline backup** (e.g., password manager + encrypted drive). If you lose this keystore, Android and Google Play will never allow updates to `com.jiter.app`.

Run on your local computer or Linux terminal (requires Java `keytool`):

```bash
keytool -genkeypair -v \
  -keystore jiter-release.jks \
  -alias jiter-release \
  -keyalg RSA \
  -keysize 4096 \
  -validity 10000 \
  -dname "CN=JITER, OU=Mobile, O=JITER Network, L=Jakarta, ST=Jakarta, C=ID"
```

Encode the keystore to a single-line base64 string for GitHub Actions:

```bash
base64 -w 0 jiter-release.jks > jiter-release.jks.b64
# macOS alternative: base64 -i jiter-release.jks | tr -d '\n' > jiter-release.jks.b64
```

---

## Step 2 — Add the 5 GitHub Actions Repository Secrets

Open **GitHub → `LoOp575/Jiter` → Settings → Secrets and variables → Actions → New repository secret**, and add:

| Secret Name | Value |
|---|---|
| `JITER_KEYSTORE_BASE64` | Full contents of `jiter-release.jks.b64` (single line) |
| `JITER_KEYSTORE_PASSWORD` | Keystore password chosen in Step 1 |
| `JITER_KEY_ALIAS` | `jiter-release` |
| `JITER_KEY_PASSWORD` | Key password chosen in Step 1 |
| `JITER_CONTROL_PLANE_APP_KEY` | Value of `JITER_APP_KEY` set on Vercel `jiter-control-plane` |

*(Delete `jiter-release.jks.b64` from disk after pasting, while keeping your encrypted backup of `jiter-release.jks`.)*

---

## Step 3 — Publish Public Release `v1.0.0` (1 Click or 1 Tag)

Either push a version tag:

```bash
git checkout main && git pull origin main
git tag v1.0.0
git push origin v1.0.0
```

Or run manually from **GitHub → Actions → `JITER Public Release (Signed APK + Play Store AAB)` → Run workflow** (`release_tag = v1.0.0`).

Within ~3 minutes, GitHub Actions will automatically:
1. Run all Python, C/C++, Rust, Relay, Control Plane, and Kotlin tests.
2. Cross-compile `libjiter_math.a` (ARM64 + x86_64) and link `libjiter_native.so`.
3. Build, R8-minify, and sign both:
   - **`JITER-v1.0.0-arm64-x86_64.apk`** (Direct Android install, published immediately on **GitHub Releases**)
   - **`JITER-v1.0.0.aab`** (Google Play Store Android App Bundle)
   - **`SHA256SUMS.txt`**
4. Verify APK v1/v2/v3 signatures with `apksigner verify` and publish the public GitHub Release at `https://github.com/LoOp575/Jiter/releases/tag/v1.0.0`.

---

## Step 4 — Upload `JITER-v1.0.0.aab` to Google Play Console

### Required URLs & Store Metadata
- **Package Name:** `com.jiter.app`
- **Privacy Policy URL (live):** `https://jiter-control-plane-two.vercel.app/privacy`
- **Category:** Tools (or Communication / Utilities)
- **Target API:** Android 15 (API 35) · Minimum Android 10 (API 29) · 64-bit native (`arm64-v8a`, `x86_64`)

### Google Play App Content Declarations (Copy-Paste Ready)

1. **Data Safety Form:**
   - *Does your app collect or share any of the required user data types?* → **No**
   - *Are all user data encrypted in transit?* → **Yes** (HTTPS TLS 1.3 for bootstrap + ECDHE P-256 / ChaCha20-Poly1305 AEAD for relay tunnel)

2. **VPN Service Declaration (`BIND_VPN_SERVICE`):**
   > JITER is an adaptive network stabilizer whose core user-facing feature uses Android's `VpnService` to create a device-level TUN interface. In Local Traffic Shaper mode, it prioritizes interactive traffic (real-time games, DNS, voice) ahead of background bulk transfers directly on-device to prevent bufferbloat. When Smart Hybrid routing or the user selects Encrypted Relay mode, packets are encrypted end-to-end with ECDHE P-256 and ChaCha20-Poly1305 AEAD before leaving the device. No traffic logs, DNS queries, or user identities are stored.

3. **Foreground Service (`FOREGROUND_SERVICE_SPECIAL_USE` / `network_stability_vpn_tunnel`):**
   > Keeps the user-initiated VPN network stabilizer active while the user switches to games, browsers, or streaming apps, displaying a persistent status notification with a one-tap STOP control.

4. **Usage Access (`PACKAGE_USAGE_STATS` — Optional):**
   > Strictly optional and disabled by default. Only used locally on-device if the user opts in via Settings to match QoS profiles (Game, Streaming, Browser, Download) to the foreground app. Never transmitted off-device; JITER operates normally without this permission via packet-level classification.

5. **Play App Signing & Testing Track:**
   - Enable **Play App Signing** (recommended by Google Play; your `jiter-release.jks` acts as the upload key).
   - For personal Google Play accounts created after Nov 2023, publish first to **Closed Testing** (12 testers opted-in for 14 days), then promote the exact same verified `JITER-v1.0.0.aab` to **Production**.
