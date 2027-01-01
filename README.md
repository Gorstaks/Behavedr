# Behavedr

Behavedr watches activity on a device and scores behavior that might indicate an attack. Depending on your configuration, it can act on a detection. A false alarm can interrupt real work or disconnect a machine.

Start on a test device. Check which sensors actually collect events and what actions are enabled before deploying more widely. Operating system permissions, certificates and entitlements affect coverage. See [platform activation requirements](docs/EPICS_STATUS.md) and [release instructions](docs/RELEASE.md).

## Install

Download the latest version from [GitHub Releases](https://github.com/Gorstaks/Behavedr/releases/latest).

Choose one installation method in PowerShell. Add the Gorstaks bucket once per Windows account, then run the install command.

**WinGet**

```powershell
winget install --id Gorstaks.Behavedr --exact --source winget
```

**Scoop**

```powershell
scoop bucket add gorstaks https://github.com/Gorstaks/scoop-bucket
scoop install gorstaks/behavedr
```

Use the same manager for updates.

- `winget upgrade --id Gorstaks.Behavedr --exact --source winget`
- `scoop update gorstaks/behavedr`

The Scoop package is the portable build. It does not register the Behavedr service. Use the installer from GitHub Releases for the full setup.

## Platforms

| Platform | Status |
|----------|--------|
| Windows (x64) | ETW detection, BYOVD, WFP isolation (+ advfirewall fallback) |
| Linux (x64) | cn_proc, fanotify, **eBPF suite** (exec/file/net depth), nftables, hardened systemd |
| macOS (ARM64) | kqueue + **EndpointSecurity** (NOTIFY; optional AUTH), VNODE, codesign, pf/route |
| Android | detect/respond, VPN isolate, Play Integrity fail-closed option, Device Owner |
| iOS | **Not a SKU** - Apple sandbox cannot host device EDR; use MDM for phones. See [docs/IOS.md](docs/IOS.md). |

These features depend on OS permissions, configuration and available platform services. Test each response on your target system.

Default response mode is **AlertOnly**. Enable Active response only after understanding process kill, quarantine, and isolation side effects.

## Quick Start

**Windows (installer):**
```
Behavedr-Setup-<version>-win-x64.exe
```

**Windows (portable):**
```
Behavedr.exe
```

**Linux:**
```
chmod +x Behavedr
sudo ./Behavedr
```

Before production install, verify `SHA256SUMS` and RSA-PSS `.sig` files for the asset (see [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md) 7).

## Building from Source

Requires .NET 10 SDK.

```powershell
# Windows - full installer build
.\installer\build.ps1

# Any platform - portable binary only
dotnet publish src/Behavedr.Agent/Behavedr.Agent.csproj -c Release -r win-x64 --self-contained
```

## Documentation

| Document | Contents |
|----------|----------|
| [SECURITY.md](SECURITY.md) | Vulnerability reporting, security design, known limitations |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threat model, attack surface, trust boundaries |
| [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md) | Build integrity, signing, secrets, operator verification |
| [docs/RELEASE.md](docs/RELEASE.md) | Release runbook |
| [docs/MITRE_COVERAGE.md](docs/MITRE_COVERAGE.md) | ATT&CK technique map (userland) |
| [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) | AlertOnly vs Active, platform activation |
| [docs/EPICS_STATUS.md](docs/EPICS_STATUS.md) | Honest field-readiness of platform epics |
| [docs/IOS.md](docs/IOS.md) | Why iOS is not a SKU |
| [CHANGELOG.md](CHANGELOG.md) | Release history |
| [docs/](docs/) | Architecture decisions, audit reports |

## License

This software is provided under the terms specified in the repository license file. If no license file is present, all rights are reserved by Gorstaks.

## Legal

THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS, COPYRIGHT HOLDERS, OR CONTRIBUTORS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT, OR OTHERWISE, ARISING FROM, OUT OF, OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

**Behavedr is endpoint security software that monitors system activity and may terminate processes or quarantine files based on behavioral analysis.** Deployment and operation of this software is the sole responsibility of the operator. The operator must ensure compliance with all applicable laws, regulations, and organizational policies governing endpoint monitoring, data collection, and automated response actions in their jurisdiction.

Gorstaks is not responsible for:
- Data loss resulting from automated response actions (process termination, file quarantine)
- System instability caused by interaction with other security software
- False positive detections leading to disruption of legitimate processes
- Regulatory non-compliance arising from deployment without appropriate authorization

By installing or running this software, the operator acknowledges these terms and accepts full responsibility for its configuration and operation.

---

Copyright (c) 2026 Gorstaks. All rights reserved.

## Release and build dependencies

- **Dependencies:** .NET SDK 10.0 and the locked NuGet dependencies (`packages.lock.json`). Desktop release targets are Windows x64, Linux x64 and macOS ARM64; Android AAB packaging additionally needs an Android SDK and JDK. Run the test project before publishing. Signing credentials are optional for unsigned artifacts.
- **Version:** set the release version in `Directory.Build.props` and use a matching `v<MAJOR.MINOR.PATCH>` tag.
- **Build:** run `installer/build.ps1` from PowerShell on Windows for desktop packaging; use the platform's .NET SDK and packaging tools for Linux/macOS artifacts. Restore must use locked mode.
- **Publish manually:** build each target platform, then authenticate `gh` with `gh auth login` and create the release with `gh release create v<VERSION> <artifact paths...> --title "Behavedr <VERSION>" --generate-notes`. You can also create the matching tag/release in GitHub and upload the artifacts there. The GitHub Actions workflows were removed; tagging or pushing code will not build artifacts automatically.

Project owner: Gorstaks · https://gorstak.eu · znastidobrostoje@gmail.com
