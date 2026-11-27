# Farmalogia / GoldenForgeNetworks — ClickFix to C2

**TLP:WHITE · sanitized research release · 2026-11-26**  
**Author:** [Kagias](https://github.com/Kagias)

A technical analysis of a ClickFix-delivered Windows stealer: a PowerShell
downloader, a 17 MB Go loader hidden behind a firefly simulation, an in-memory
stage-3 stealer, a Telegram dead drop, a rotating Cloudflare gate, AES-256-GCM
logs, and a custom file-upload stream cipher.

> **Safety and sanitization.** This repository contains **no malware**, no
> victim data, and no operational keys. It publishes hashes, network
> indicators, behavior, and detection rules only. The AES log key, browser
> master keys, per-session tokens, exact campaign token, host identifiers, and
> decrypted victim files are intentionally omitted.
>
> This repository intentionally contains only the sanitized README, detection
> content, the execution-chain figure, and the public IOC table. Articles,
> PDFs, and generation scripts are kept outside the public repository.

---

## Chain at a glance

```mermaid
flowchart TD
    A[ClickFix prompt<br/>Win+R command] --> B[PowerShell downloader]
    B --> C{First bytes are PK?}
    C -->|Yes| D[tar -xf<br/>run first exe/cmd/bat]
    C -->|No| E[write .exe<br/>run hidden]
    D --> F[Stage 2: 17 MB Go loader<br/>firefly simulation decoy]
    E --> F
    F --> G[Map embedded stage 3<br/>0x141A50000]
    G --> H[Telegram dead drop<br/>mon0cot]
    H --> I[WinHTTP gate<br/>build_id / token / mode]
    I --> J[Tasking + anti-VM]
    J -->|BOCHS detected| K[C2 replies block]
    J -->|lab-only block -> ok| L[Exfil /et/gate]
    L --> M[AES-256-GCM logs<br/>Edge key theft]
    L --> N[file_data<br/>custom chained-XOR]
```

*Static version: [Figure 1 — Farmalogia execution chain](images/farmalogia-chain.png).*

The initial access is a classic **ClickFix** lure: the victim is told to open
the Run dialog (`Win+R`), paste a PowerShell one-liner, and press Enter. The
command downloads a payload from `farmalogia.net`, checks whether it is a ZIP
(`PK`), extracts it with `tar`, and starts the first executable/script. It also
sends a `launch_ok` telemetry request. The archive used in this analysis was
stored as `farmalogia.zip`; `infected` is the analyst-chosen password, not a
campaign secret.

---

## Key findings

- **ClickFix → PowerShell downloader.** The first stage is a short PowerShell
  command that downloads from `https://farmalogia.net/p?t=<campaign-token>`,
  optionally beacons to `/x/<token>`, and reports `launch_ok` to
  `/tdbgt5nwhl/api`. The exact campaign token is redacted.
- **Stage 2 is a loader, not the stealer.** The 17,109,936-byte Go 1.21.9
  binary (`GoldenForgeNetworks`) is surrounded by a large “firefly
  synchronization” simulation. It maps an embedded 974,848-byte x64 PE at
  `0x141A50000` and calls it via `syscall.SyscallN`. Its
  `archive/zip`/`encoding/hex` code is a decoy self-test, not the upload path.
- **Stage 3 has no import directory.** It resolves APIs manually and talks to a
  Telegram dead drop at `https://telegram.me/mon0cot`, which contains a rotating
  `g0k1 <hex>` selector.
- **The C2 is a WinHTTP gate.** Requests are `POST multipart/form-data` to
  `ha0.ayojp888.com/<label>/gate` with `build_id`, `hwid`, `token`, `mode`, and
  `data`. The C2 returns browser, plugin, grabber, and wallet-extension
  tasking.
- **Anti-VM policy is server-side.** The sample reports `BOCHS bios`, KVM, and
  Frida strings; the C2 returns `block`. A lab-only `block`→`ok` patch was used
  to observe the next stage.
- **Post-block exfiltration.** `zc.ayojp888.com/et/gate` received 51 requests:
  28 `mode=lg` chunks, 8 `file_data` blobs, and 68,502 decoded bytes.
- **Logs are AES-256-GCM.** The `l` field is length-prefixed records
  (`uint16_le len || 12-byte nonce || ciphertext || 16-byte tag`). A key was
  recovered from a live `BCryptGenerateSymmetricKey` hook; the key is not
  published. The logs expose Edge process discovery, browser-key theft, and the
  cleanup path.
- **`file_data` is custom chained-XOR, not AES.** The blob is
  `seed[16] || ciphertext`; the plaintext is
  `token\nbuild_id\nbase64(filename)\n<file>`. The KDF and stream constants are
  fixed; the seed is cleartext. **There is no campaign secret file key.**
  26/26 captured uploads decrypt (14 ZIP CRC OK, 3 JPEGs, 9 text/UTF-16).
- **Gate rotation.** The family uses `ayojp888.com`, `ayukjp88.org`, and
  historical `ayo887.net`, with two-to-three-character labels/paths (`/z1`,
  `/q47`, `/gcx`, `/et`, `/w2`, `/pw`, `/v8`, `/a9`, `/wz`, `/vs`).
- **Attribution is cautious.** The evidence supports a low-to-moderate
  Russian-speaking commodity cybercrime operation, Vidar-like but not a named
  actor or state-sponsored campaign.

---

## Repository contents

| Path | Description |
|---|---|
| `README.md` | This overview |
| `detections/farmalogia.yar` | YARA rules for loader, gate, dead drop, and config strings |
| `detections/sigma/` | Sigma rules for the gate and ClickFix downloader |
| `images/farmalogia-chain.png` | Figure 1, execution chain |
| `iocs/iocs.csv` | Public, sanitized IOC table |

The public IOC table intentionally **does not** include:

- the AES-256 log key,
- victim Edge v10/v20 master keys,
- per-session C2 tokens or the exact campaign token,
- HWID, machine ID, username, or computer name,
- victim databases, screenshots, decrypted payloads, or raw PCAP/Frida logs.

The file-cipher algorithm is included because it is obfuscation with a
cleartext seed and no secret key; it does not expose victim data.

---

## High-value IOCs

| Type | Value | Notes |
|---|---|---|
| Domain | `farmalogia.net` | ClickFix download and launch-telemetry host |
| URL pattern | `https://farmalogia.net/p?t=<redacted>` | Payload download; token redacted |
| URL pattern | `https://farmalogia.net/tdbgt5nwhl/api?event=launch_ok&t=<redacted>` | Launch telemetry |
| Domain | `ha0.ayojp888.com` | Live gate host |
| Domain | `zc.ayojp888.com` | Last-stage exfil host |
| Domain | `n4.ayukjp88.org` | Rotating gate host |
| Domain | `tao.ayukjp88.org`, `g4.ayukjp88.org`, `ex.ayukjp88.org` | Additional labels seen in passive URLscan |
| Domain | `y0.ayo887.net` | Historical gate |
| `build_id` | `781382a00d88071e88e186ca4c02ce39` | Stable for this build |
| Pattern | `g0k1 [0-9a-f]{32,40}` | Rotating dead-drop selector |
| SHA-256 | `4cb2632e3f5254510ac68a7340e37c6c6df52a226c5c3c029beed361050768e1` | `stage2_farmalogia.exe` |
| SHA-256 | `b9241cbd7ab9555a7d83016e4a39bb6c3574556314c4fe8b06d42c6f9285ec6f` | `stage2_farmalogia.zip` |
| SHA-256 | `514e504784a638637d49b4bc0b4a97110e5788c243874356c872377f34a245c9` | Stage-3 memory image |
| SHA-256 | `2f9c1917990d4d1c331919085b865643edf4dc984fb8c80c836024b045b09d6e` | Reconstructed stage-3 PE |

Full list: [`iocs/iocs.csv`](iocs/iocs.csv).

---

## Detection usage

```bash
# Sigma syntax check
sigma check detections/sigma

# YARA against a sample, memory dump, or capture text
yara -r detections/farmalogia.yar <file>
```

The Sigma set covers:

- `farmalogia.net` DNS and HTTP download/telemetry,
- PowerShell ClickFix download behavior,
- `ayojp888.com` / `ayukjp88.org` gate DNS and POST traffic.

The YARA set covers the Go loader, the live gate strings, the Telegram
dead-drop pattern, the `file_data`/upload fields, and anti-VM strings.

---

## Reproducibility and safety

- Analysis was performed in a disposable, isolated Windows 10 VM with no
  shared folders and no production credentials.
- No live C2 panel was browsed. The initial gate/tasking request was allowed in
  the sinkholed run; uploads were blocked at the WinHTTP layer, and the final
  run cut the VM link at the first `mode=701` request.
- The `block`→`ok` response change is a **laboratory intervention**, not normal
  C2 behavior. The C2's native decision was `block`.
- This repository is a sanitized research release. Do not use it to interact
  with the malware infrastructure.

---

## Disclaimer

The indicators are provided as-is for defensive research. Cloudflare edge IPs
are fronting infrastructure, not the origin. The author is not responsible for
misuse. Keep the analysis and any derived detections under the license you
choose for this repository.
