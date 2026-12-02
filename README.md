# Home Access Point — ESP32 / ESP32-S3 Smart Hub

![Platform](https://img.shields.io/badge/Platform-ESP32%20%7C%20ESP32--S3-00979D?style=flat-square)
![Framework](https://img.shields.io/badge/Framework-Arduino%20ESP32-blue?style=flat-square)
![JSON](https://img.shields.io/badge/ArduinoJson-v7-orange?style=flat-square)
![Storage](https://img.shields.io/badge/Storage-FFat%20%7C%20SPIFFS-brightgreen?style=flat-square)
![Display](https://img.shields.io/badge/OLED-SSD1306%20128x64%20I2C-informational?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

A self-hosted, non-blocking IoT hub and local access portal built for **ESP32-S3 (N16R8)** and **Classic ESP32** microcontrollers. It serves a 4-page gzipped web dashboard, tracks LAN devices in real time via a dedicated FreeRTOS background task, drives a live 128×64 I2C OLED status screen, and features an embedded, password-protected flash file manager (`/upload`) with physical `BOOT` button recovery.

---

## Table of Contents

- [Project Structure](#project-structure)
- [Hardware Support & Pinout](#hardware-support--pinout)
- [Features](#features)
- [Upload Process](#upload-process)
- [Setup Process](#setup-process)
- [Backup & Restore Process](#backup--restore-process)
- [Hardware Recovery & Reset Modes](#hardware-recovery--reset-modes)
- [Hardware Indicator Reference](#hardware-indicator-reference)
- [REST API Reference](#rest-api-reference)
- [Important Notes & Troubleshooting](#important-notes--troubleshooting)

---

## Project Structure

```text
HomeAccessPoint/
├── HomeAccessPoint.ino      # Main ESP32 / ESP32-S3 firmware
├── README.md                # Project documentation
└── data/                    # Web UI files uploaded to flash via /upload
    ├── index.html.gz        # Main Smart Hub dashboard
    ├── config.html.gz       # Device, Network, Time, User & System config
    ├── layout.html.gz       # Dashboard layout editor
    ├── design.html.gz       # 2D floorplan / visual designer
    ├── index.svg.gz         # Dashboard favicon
    ├── config.svg.gz        # Config favicon
    ├── layout.svg.gz        # Layout favicon
    └── design.svg.gz        # Designer favicon
```

---

## Hardware Support & Pinout

The firmware auto-detects the target architecture at compile time (`CONFIG_IDF_TARGET_ESP32S3`) and automatically configures memory limits, PSRAM allocation, and GPIO mappings.

### Board Capabilities Comparison

| Specification                | ESP32-S3 (N16R8 Recommended)            | Classic ESP32 Dev Module       |
| :--------------------------- | :-------------------------------------- | :----------------------------- |
| **Board Identifier**         | `ESP32-S3`                              | `ESP32-Dev`                    |
| **CPU Frequency**            | 240 MHz                                 | 240 MHz                        |
| **Filesystem (Auto-Detect)** | **FFat** (16 MB Flash) / SPIFFS         | **SPIFFS** (4 MB Flash) / FFat |
| **PSRAM Support**            | **8 MB OPI PSRAM** (JSON + Asset Cache) | Not required / Off             |
| **Max `/config.json` Size**  | 512 KB                                  | 20 KB                          |
| **Max `/design.json` Size**  | 2 MB                                    | 68 KB                          |
| **Max Small JSON POST**      | 4 KB                                    | 1 KB                           |
| **Max Tracked Devices**      | 128 devices                             | 32 devices                     |
| **Max mDNS Scan Results**    | 64 nodes                                | 24 nodes                       |
| **Max Open FS Files**        | 16                                      | 10                             |

### GPIO Pinout Mapping

| Peripheral              | ESP32-S3 N16R8            | Classic ESP32     | Details                                                         |
| :---------------------- | :------------------------ | :---------------- | :-------------------------------------------------------------- |
| **External Status LED** | `GPIO 16`                 | `GPIO 16`         | Pulses on flash writes; blinks in AP mode                       |
| **Active Buzzer**       | `GPIO 17`                 | `GPIO 17`         | Boot chirp, AP recovery beeps, save confirmation                |
| **BOOT Button**         | `GPIO 0`                  | `GPIO 0`          | Active LOW (`INPUT_PULLUP`) for recovery & auth reset           |
| **Onboard LED**         | `GPIO 48` (WS2812B RGB)\* | `GPIO 2` (LED)    | \*Change `S3_RGB_LED_PIN` to `38` if your S3 board uses GPIO 38 |
| **OLED I2C SDA**        | `GPIO 8` (`SDA`)          | `GPIO 21` (`SDA`) | 400 kHz I2C bus                                                 |
| **OLED I2C SCL**        | `GPIO 9` (`SCL`)          | `GPIO 22` (`SCL`) | Auto-detects SSD1306 at `0x3C` or `0x3D`                        |

---

## Features

### 1. Unified Flash Storage & OPI PSRAM Acceleration

- **Auto-Detected Filesystem:** Scans the ESP partition table on startup. Automatically mounts **FFat** when a FAT partition is present (recommended for 16 MB ESP32-S3 boards) or falls back to **SPIFFS**.
- **Zero-RAM-Buffer Atomic Saves:** Large JSON payloads sent to `/api/config` and `/api/design` stream directly to `/config.tmp` and `/design.tmp`, validate JSON framing and runtime fields, and atomically rename into place. Any incomplete `.tmp` files left by sudden power loss are cleaned on boot.
- **8 MB OPI PSRAM Engine (ESP32-S3):**
  - Custom `PsramAllocator` directs all `ArduinoJson v7` allocations to PSRAM.
  - Built-in PSRAM static asset cache holds up to **12 web files** (up to 512 KB per file), serving HTML/SVG assets directly from RAM without repeated flash I/O. Cache invalidates automatically on file upload or deletion.

### 2. Built-In Protected Flash Uploader (`/upload`)

- **Zero Plugin Required:** Embedded directly in `PROGMEM`—upload or update your entire web interface right from a browser.
- **Smart First-Boot Redirect:** Navigating to `/` automatically redirects to `/upload` if `/index.html` is not yet present in flash.
- **Multi-File Queue & File Manager:** Drag-and-drop batch uploads (`.gz`, `.html`, `.svg`, `.json`), live board/FS/PSRAM usage meters, per-file deletion, and authenticated remote reboot.
- **Hardened Security:**
  - Constant-time credential verification (`secureEquals`) against Admin accounts in `/config.json` using the shared salted hash (`esp32_nvs_hub_v1_secret`) or SHA-256 hex hashes.
  - Default first-boot Admin (`esp` / `456456`) is active only when no Admin accounts exist in `/config.json`.
  - Generates an IP-bound 256-bit random session token (`X-Upload-Token`) with a 15-minute inactivity timeout.
  - **3-Attempt Hardware Lockout:** After 3 failed logins, `/upload`, `/api/reboot`, and `/api/reset` lock with HTTP `423` until a fresh physical restart or physical `BOOT` button Forget reset.

### 3. Real-Time Background Device Health Monitor

- Dedicated FreeRTOS task (`deviceHealthTask`, 6 KB stack) monitors all configured devices from `/config.json` without blocking HTTP traffic.
- Uses fast LAN TCP probes (`700 ms` timeout) and mDNS queries (`500 ms` timeout) with IP caching, 1-retry confirmation to prevent false offline flickers, `.local` fallback probing, duplicate `host:port` deduplication, and millisecond latency tracking.
- Automatically pauses sweeps during file uploads, WiFi disconnects, AP portal mode, reboots, or `BOOT` verification.
- Streams real-time status to the frontend via `GET /api/devices/status` (pass `?force=1` to wake the task immediately).

### 4. 128×64 I2C OLED Display Manager

- **Boot Console:** Displays a rolling 3-line setup log with a 0–100% progress bar during initialization.
- **4-Tier Priority Screen Engine:**
  1. **Timed / Emergency Alerts:** WiFi connected, network changes, reset notifications, low-heap restart, factory reset.
  2. **Hardware Verification Screen:** Live countdown and progress bar during the 5-second press window and 10-second `BOOT` button hold.
  3. **Persistent System Faults:** High-contrast alerts for `AUTH LOCKED`, `STORAGE ERROR`, `SERVER ERROR`, and `WIFI DISCONNECTED`.
  4. **Normal Live Dashboard:** Local clock & date (`HH:MM:SS` / `DD Mon`), 4-bar WiFi RSSI signal indicator, LAN IP address, mDNS hostname (`homeaccess.local`), and live device badges (`ON`, `OFF` blinking every 500 ms whenever ≥ 1 device is offline, and total count).
- **AP Setup Screen:** Displays setup SSID, password (or `(OPEN)`), portal IP (`192.168.4.1`), and timeout.

### 5. Networking, mDNS Scanner & Time Sync

- **WiFiManager Captive Portal:** Automatically opens `HOME ACCESS` AP on first boot or on demand via UI / physical `BOOT` button. Supports custom AP SSID, optional WPA2 password (8–63 chars), and timeout (`30–600s`).
- **DHCP & Static IP:** Saved in NVS (`hubnet`) for instant boot application; automatically falls back to DHCP if static IP fields are invalid.
- **Self-Healing Background WiFi:** Disables WiFi power sleep (`WiFi.setSleep(false)`) and silently reconnects every 15 seconds if the router drops or boots later.
- **mDNS & LAN Discovery:** Advertises `http://homeaccess.local` (customizable) and provides a non-blocking LAN scanner (`GET /api/scan`) for `_http._tcp` and optional `_mqtt._tcp` (port `1883`) devices.
- **NTP Time Sync:** Defaults to `pool.ntp.org` (with `time.nist.gov` fallback) and **UTC+5:30**. Retries every 60 seconds until synced, then refreshes hourly in the background.

### 6. Stability & Crash Protection

- **Thread-Safe Concurrency:** Protected by 4 FreeRTOS mutexes (`fsMutex`, `asyncReqMutex`, `deviceMutex`, `mdnsMutex`).
- **OOM & Low-Heap Self-Recovery:** Global `std::set_new_handler` restarts cleanly on allocation failure; sustained free internal heap below `8,000 B` for 5 seconds triggers an automatic clean reboot.

---

## Upload Process

You can flash the firmware using **Method 1 (Browser / Web-ESP Tool)** with a precompiled `.merged.bin` file, or **Method 2 (Arduino IDE)** if you want to compile from source. After flashing, upload the `data/` web files using the built-in `/upload` page.

### Method 1: Quick Flash via Web-ESP Tool (Recommended)

1. Open the official Espressif Web Flasher in Chrome or Edge:  
   **https://espressif.github.io/esptool-js/**
2. Connect your ESP32 / ESP32-S3 to your PC via USB and click **Connect**, then select your board's COM port.
3. _(Optional)_ Click **Erase Flash** (`Erase all`) if you want a completely clean first boot.
4. Configure the flash parameters:
   - **Flash Address:** `0x0`
   - **Firmware File:** Select `ESP_ACCESS_POINT.ino.merged.bin` _(or your board's `.merged.bin`)_ from the `build/` folder
   - **Flash Mode:** `qio`
   - **Flash Frequency:** `80m`
   - **Flash Size:** `4MB` _(Classic ESP32)_ or `16MB` _(ESP32-S3 N16R8)_
5. Click **Program** and wait until the upload reaches `100%`.
6. Once flashing completes, **disconnect the USB cable** and reconnect power to reboot the board cleanly.
   - _(ESP32-S3 note: After a fresh erase, wait ~15 seconds on first boot while FFat formats flash.)_
7. Confirm the **blue LED** (Classic ESP32) or **cyan-blue RGB LED** (ESP32-S3) is blinking — this confirms the hub is running and waiting for WiFi setup.
8. On your phone or laptop, scan WiFi networks and connect to **`HOME ACCESS`**.
9. Open a browser, go to **`http://192.168.4.1`**, choose your home WiFi router, enter its password, and save. The hub will reboot onto your network.
10. Open **`http://homeaccess.local/upload`** (or **`http://<ESP32_IP>/upload`**) in your browser.
11. Sign in to the built-in Flash Uploader with the default Admin credentials:
    - **Username:** `esp`
    - **Password:** `456456`
12. Drag and drop all `.gz` files from the `data/` folder into the dropzone and click **Upload**.
13. Click **Open Hub** (or **Reboot**) — your device is now ready to use.

---

### Method 2: Compile & Flash via Arduino IDE

#### 1. Install Board Core & Dependencies

Install **ESP32 by Espressif Systems** (v2.x or v3.x) in Arduino IDE, then install these libraries:

| Library                    | Notes                              |
| :------------------------- | :--------------------------------- |
| **ArduinoJson**            | **Version 7.x required**           |
| **ESPAsyncWebServer**      | Async HTTP server                  |
| **AsyncTCP**               | Dependency for `ESPAsyncWebServer` |
| **WiFiManager** (by tzapu) | Captive portal WiFi setup          |
| **Adafruit GFX Library**   | Graphics core for OLED             |
| **Adafruit SSD1306**       | 128×64 I2C OLED driver             |

#### 2. Configure Arduino IDE Board Settings

| Setting              | ESP32-S3 N16R8                      | Classic ESP32                      |
| :------------------- | :---------------------------------- | :--------------------------------- |
| **Board**            | `ESP32S3 Dev Module`                | `ESP32 Dev Module`                 |
| **CPU Frequency**    | `240MHz (WiFi)`                     | `240MHz (WiFi/BT)`                 |
| **Flash Size**       | `16MB (128Mb)`                      | `4MB (32Mb)`                       |
| **Partition Scheme** | `16M Flash (3MB APP/9.9MB FATFS)`   | `Huge APP (3MB No OTA/1MB SPIFFS)` |
| **PSRAM**            | `OPI PSRAM`                         | `Disabled`                         |
| **USB CDC On Boot**  | `Enabled` _(for USB-C serial logs)_ | N/A                                |
| **Upload Speed**     | `921600`                            | `921600`                           |

#### 3. Flash Firmware & Upload `data/` Files

1. Open the `.ino` sketch, select your COM port, and click **Upload** (or use **Sketch → Export Compiled Binary** to generate a new `.merged.bin` for the `build/` folder).
2. Compress your `data/` files to `.gz` if modified:
   ```bash
   gzip -k -f -9 data/*.html data/*.svg
   ```
3. Provision WiFi via **`HOME ACCESS`** (`http://192.168.4.1`), open **`http://homeaccess.local/upload`** (`esp` / `456456`), and upload all `.gz` files from `data/`.

---

## Setup Process

### Step 1: First-Boot WiFi Provisioning

1. Power on the hub. Because no WiFi credentials are saved yet, it automatically launches the AP configuration portal:
   - **SSID:** `HOME ACCESS` (Open by default)
   - **Portal URL:** `http://192.168.4.1`
   - **Indicators:** External LED blinks, S3 RGB blinks cyan-blue, OLED displays AP credentials and timeout.
2. Connect your phone or laptop to `HOME ACCESS` and open `http://192.168.4.1`.
3. Select **Configure WiFi**, choose your WiFi network, enter the password, and click **Save**.
4. The hub stores credentials in NVS (`wfcfg`), confirms with a beep, and restarts onto your LAN.

### Step 2: Open the Web Interfaces

Read the assigned IP address from the **OLED screen** or **Serial Monitor (`115200` baud)**, or browse via mDNS:

- **Dashboard:** `http://homeaccess.local/`
- **Configuration:** `http://homeaccess.local/config.html`
- **Layout Editor:** `http://homeaccess.local/layout.html`
- **2D Designer:** `http://homeaccess.local/design.html`
- **Flash Uploader:** `http://homeaccess.local/upload`

### Step 3: Post-Install Configuration

1. **Secure Admin Access:** Log in to `config.html` using `esp` / `456456` and create or update your Admin user. Once any Admin user is stored in `/config.json`, the default `esp` / `456456` login is automatically disabled.
2. **Network & AP Settings:** Optionally set a Static IP, customize your mDNS hostname (stored without `.local`), and configure a WPA2 password (8–63 characters) for future AP portal sessions.
3. **Time & Timezone:** Verify your NTP server (`pool.ntp.org`) and UTC offset (defaults to `UTC+5:30`) and sync time.
4. **Add & Monitor Devices:** Run the LAN mDNS scanner or add your IoT nodes manually in `config.html`. The background health monitor and OLED `ON`/`OFF` indicators will begin tracking them automatically.

---

## Backup & Restore Process

### Storage Architecture Overview

| Data Type                                                | Storage Location                    | Persisted in JSON Backup?                           |
| :------------------------------------------------------- | :---------------------------------- | :-------------------------------------------------- |
| Users, Devices, Groups, Favorites, Network & Time Config | Flash: `/config.json`               | Yes                                                 |
| 2D Floorplans & Visual Designs                           | Flash: `/design.json`               | Yes                                                 |
| Web UI Pages & Icons                                     | Flash: `/*.html.gz`, `/*.svg.gz`    | Keep versioned copy in `data/`                      |
| WiFi SSID & Password                                     | NVS Namespace: `wfcfg`              | No (re-enter via AP portal)                         |
| Fast-Boot Network & Time Cache                           | NVS Namespaces: `hubnet`, `hubtime` | Auto-synced when `/config.json` is restored via API |

### Creating a Backup

**Option 1 — Direct API Download (`curl` / PowerShell `curl.exe`):**

```bash
curl -o backup_config.json [http://homeaccess.local/api/config](http://homeaccess.local/api/config)
curl -o backup_design.json [http://homeaccess.local/api/design](http://homeaccess.local/api/design)
```

**Option 2 — UI Export:**
Export your configuration and designs from `config.html` / `design.html`, and keep your `data/` folder backed up alongside them.

### Restoring a Backup (or Migrating Boards)

1. Flash the firmware onto the target board, connect it to WiFi via the `HOME ACCESS` portal, and upload your `data/` web files via `/upload`.
2. **Restore via REST API (Recommended — validates JSON, updates NVS network/time settings, and reloads the device tracker):**
   ```bash
   curl -X POST -H "Content-Type: application/json" --data-binary @backup_config.json [http://homeaccess.local/api/config](http://homeaccess.local/api/config)
   curl -X POST -H "Content-Type: application/json" --data-binary @backup_design.json [http://homeaccess.local/api/design](http://homeaccess.local/api/design)
   ```
3. **Alternative — Restore via `/upload` UI:**
   Rename your backup files to exact filenames `config.json` and `design.json`, upload them via `/upload`, and click **Reboot**. _(Note: raw file uploads bypass the live NVS sync—open `config.html` and click Save once afterward if you use Static IP, custom mDNS, or custom NTP settings.)_

> [!WARNING]
> If migrating from an **ESP32-S3** to a **Classic ESP32**, verify that `config.json` is under **20 KB** and `design.json` is under **68 KB** before restoring, or the upload will return HTTP `413`.

---

## Hardware Recovery & Reset Modes

### 1. Recover WiFi / Reset Broken Static IP (Boot-Time Hold)

If you misconfigure a Static IP or change routers:

1. Press and hold the physical **BOOT (`GPIO 0`)** button while powering on or pressing **RST/EN**.
2. Release when you hear **2 short beeps** (OLED displays `BOOT Held -> AP`).
3. The firmware resets IP mode to **DHCP** and immediately opens the `HOME ACCESS` WiFi setup portal.

### 2. Forgot Admin Password / Clear 3-Attempt Lockout (5s + 10s BOOT Flow)

Works even when `/upload` is locked (`HTTP 423`):

1. Open `/upload` and click **Forget**.
2. Within **5 seconds**, press the physical **BOOT (`GPIO 0`)** button.
3. **Hold BOOT continuously for 10 seconds** (LED glows amber on S3; OLED displays a live hold bar).
4. Once complete, all saved users are erased while preserving your devices and network settings, lockout is cleared, and default Admin **`esp` / `456456`** is restored.

### 3. Software Reset Modes (`POST /api/reset?mode=...`)

| Mode            | Effect                                                                                                                                       |
| :-------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| `mode=data`     | Deletes `/design.json` (and `/design.tmp`) only. Keeps config, users, and WiFi.                                                              |
| `mode=settings` | Clears `hubnet` and `hubtime` NVS (resets IP to DHCP, mDNS to `homeaccess.local`, NTP to defaults). Keeps WiFi and designs.                  |
| `mode=factory`  | Deletes `/config.json`, `/design.json`, `hubnet`, `hubtime`, and WiFi credentials (`wfcfg` + ESP-IDF WiFi flash), then reboots into AP mode. |

---

## Hardware Indicator Reference

| System Event                   | External LED (`GPIO 16`) | S3 RGB LED (`GPIO 48`) | Buzzer (`GPIO 17`)        |
| :----------------------------- | :----------------------- | :--------------------- | :------------------------ |
| **Normal Power-On Boot**       | Off                      | Off                    | 1 short beep (80 ms)      |
| **Boot-Time AP Recovery**      | Off → Blinks             | Cyan-Blue blink        | 2 short beeps             |
| **AP Config Portal Active**    | Blinks (250 ms)          | Cyan-Blue blink        | Off                       |
| **Storage Write / Save OK**    | 90 ms pulse              | 90 ms Green pulse      | 90 ms chirp               |
| **Holding BOOT (Forget Flow)** | Solid ON                 | Solid Amber            | 90 ms chirp on completion |

---

## REST API Reference

### Core Hub & Telemetry

| Endpoint              | Method         | Auth              | Description                                                                              |
| :-------------------- | :------------- | :---------------- | :--------------------------------------------------------------------------------------- |
| `/ping`               | `GET`          | None              | Health check (returns `pong`)                                                            |
| `/api/status`         | `GET`          | None              | WiFi, IP, RSSI, heap, PSRAM, flash, CPU temp, uptime, I2C OLED address, and NTP status   |
| `/api/devices/status` | `GET`          | None              | Live online/offline status & ms latency per device (`?force=1` triggers immediate sweep) |
| `/api/config`         | `GET` / `POST` | None              | Stream read or zero-RAM atomic write of `/config.json`                                   |
| `/api/design`         | `GET` / `POST` | None              | Stream read or zero-RAM atomic write of `/design.json`                                   |
| `/api/scan`           | `GET`          | None              | Non-blocking mDNS scan (`iotOnly=1`, `ports=1883`, `gateway=...`, `tld=.local`)          |
| `/api/time/sync`      | `POST`         | None              | Update `ntpServer` / `tzOffset` and trigger NTP sync                                     |
| `/api/wifi/portal`    | `POST`         | None              | Launch WiFiManager AP (`forget`, `apName`, `apPass`, `apTimeout`)                        |
| `/api/reboot`         | `POST`         | Blocked if locked | Cleanly reboot the ESP32                                                                 |
| `/api/reset`          | `POST`         | Blocked if locked | Reset hub (`?mode=data`, `settings`, or `factory`)                                       |

### Protected Flash Uploader & Hardware Auth

| Endpoint                         | Method | Auth             | Description                                                                                          |
| :------------------------------- | :----- | :--------------- | :--------------------------------------------------------------------------------------------------- |
| `/upload`                        | `GET`  | Built-in UI      | Embedded PROGMEM Flash File Manager                                                                  |
| `/api/upload-auth/status`        | `GET`  | None             | Lockout status and remaining login attempts                                                          |
| `/api/upload-auth/login`         | `POST` | Admin JSON       | Validates Admin credentials; returns 64-char `X-Upload-Token`                                        |
| `/api/upload-auth/logout`        | `POST` | `X-Upload-Token` | Invalidates active uploader session token                                                            |
| `/api/upload-auth/forget/start`  | `POST` | None             | Arms 5s+10s BOOT flow (`?mode=confirm` verifies BOOT without erasing users)                          |
| `/api/upload-auth/forget/status` | `GET`  | None             | Polls live hardware button hold state (`wait_press`, `holding`, `done`, `timeout`, `released_early`) |
| `/api/fs/list`                   | `GET`  | `X-Upload-Token` | Returns board info, FS usage, PSRAM stats, and flash file list                                       |
| `/api/fs/upload`                 | `POST` | `X-Upload-Token` | Multipart streaming upload to flash (clears PSRAM asset cache)                                       |
| `/api/fs/delete?path=/...`       | `POST` | `X-Upload-Token` | Deletes a file from flash (clears PSRAM asset cache)                                                 |
| `/api/fs/reboot`                 | `POST` | `X-Upload-Token` | Authenticated hub reboot from `/upload`                                                              |

---

## Important Notes & Troubleshooting

- **Shared Auth Salt:** The firmware constant `HUB_AUTH_SALT` (`esp32_nvs_hub_v1_secret`) must match `KEY_SALT` inside `index.html`, `config.html`, `layout.html`, and `design.html`. If you change it, update both the firmware and all 4 HTML files together.
- **OLED Displays Nothing:** Verify I2C wiring (`GPIO 8/9` on ESP32-S3, `GPIO 21/22` on Classic ESP32) and check Serial Monitor for `[I2C] 128x64 OLED ACTIVE at 0x3C` (or `0x3D`).
- **PSRAM Shows `Off` on ESP32-S3 N16R8:** Make sure **Tools → PSRAM → OPI PSRAM** (not QSPI PSRAM) is selected in Arduino IDE before compiling and flashing.
- **Onboard RGB LED Not Working on ESP32-S3:** Some third-party S3 DevKit clones wire the WS2812B LED to `GPIO 38` instead of `GPIO 48`. Update `#define S3_RGB_LED_PIN 38` near the top of the `.ino` file if needed.
- **HTTP `413 Payload exceeds storage limit`:** Confirm you compiled with the correct target board (`ESP32S3 Dev Module` allows 512 KB config / 2 MB design; Classic ESP32 limits them to 20 KB / 68 KB).
- **Cannot Open `homeaccess.local`:** Some Android devices, VPNs, or isolated guest WiFi networks block mDNS broadcasts. Use the direct LAN IP address displayed on the OLED screen instead.
- **Device Counting Behavior:** By default (`#define OLED_ONLY_HOME_VISIBLE_DEVICES 0`), all enabled devices in `/config.json` are tracked. Set this flag to `1` in the `.ino` file if you want the OLED and tracker to monitor only devices assigned to non-hidden groups or favorites.

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
