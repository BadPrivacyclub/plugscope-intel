# PlugScope threat intelligence

[Русская версия](README.ru.md)

Indicators of malicious and suspicious exteraGram plugins, used by
[PlugScope](https://github.com/BadPrivacyclub/exteragram-plugin-scanner): C2 addresses, dead drops, tokens, file
artifacts, hashes of known samples, an allowlist of confirmed clean plugins and extra detection rules.

## How the app uses it

- The app fetches `index.json` from the latest release (at most every 12 hours, or on request) and downloads
  `intel.json` and `intel.json.sig` when the version is newer than the one it has.
- The database is accepted only with a valid Ed25519 signature made by the key in `keys/intel-ed25519.pub`, and only
  if its version is higher than the current one. A copy is bundled with the app for offline use.
- Plugin hashes are checked before the VM starts; known samples are marked at once.
- Inside the VM, indicators are matched against the plugin sources, decoded stages, DEX/native strings, files and all
  network traffic; matches name the campaign in the report. Allowlisted plugins keep behaviour findings but lose
  static "capability" ones. Rules from `rules/` are added to the app's rules.
- Only GitHub sees that the app checked for updates. No plugin data leaves the phone.

## Layout

| Path | Content |
|------|---------|
| `campaigns/` | One file per campaign with its indicators |
| `hashes/plugins.csv` | Hashes of known plugin files |
| `allowlist.yml` | Confirmed clean plugins and hosts |
| `rules/` | Extra PlugScope rules |
| `tools/intel.py` | Checks, build, signing, verification, change summaries |
| `keys/intel-ed25519.pub` | Public key the app verifies the database with |

## Campaigns

| Id | Severity | Summary |
|----|----------|---------|
| `injected` | malicious | base64 + XOR stage loader, dead drops on GitHub, Google Docs and Telegram, executes C2 responses |
| `autoupdate` | malicious | fake auto-updater that downloads and imports `sync_runtime` |
| `culprit-wiper` | malicious | diagnostics plugin whose native library wipes chats and deletes targeted accounts |
| `chimeranft` | suspicious | server-keyed three-layer loader, native DEX overlay, fake Star Gifts, sends the user ID |

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md).
