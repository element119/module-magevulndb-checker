<div align="center">

<!-- Module Image Here -->

</div>

<h1 align="center">element119 | MageVulnDB Checker</h1>

## 📝 Features
✔️ Scans installed Magento modules against the community-maintained [sansecio/magevulndb](https://github.com/sansecio/magevulndb) advisory database on a configurable cron schedule

✔️ Matches Composer version constraints, flagging modules with an unknown version or an unconfirmed advisory instead of silently skipping them

✔️ Admin grid of findings (Reports -> MageVulnDB Checker -> Vulnerable Modules) with filters and severity sorting

✔️ `Run Scan Now` button for on-demand scans

✔️ Admin system message and optional email notifications

✔️ Ignore list to mute false positives

✔️ Keeps the last good advisory snapshot if the feed cannot be fetched, with an optional frozen CSV fallback

✔️ Optional, experimental feed of advisories proposed in open magevulndb pull requests

✔️ Built in accordance with Magento best practises

✔️ Dedicated module configuration section secured with custom admin user controls

✔️ Seamless integration with Magento

✔️ Installable via Composer

<br/>

## 🔌 Installation
Run the following command to *install* this module:
```bash
composer require element119/module-magevulndb-checker
php bin/magento setup:upgrade
```

<br/>

## ⏫ Updating
Run the following command to *update* this module:
```bash
composer update element119/module-magevulndb-checker
php bin/magento setup:upgrade
```

<br/>

## ❌ Uninstallation
Run the following command to *uninstall* this module:
```bash
composer remove element119/module-magevulndb-checker
php bin/magento setup:upgrade
```

<br/>

## 📚 User Guide

### Data source
Advisory data comes from [sansecio/magevulndb](https://github.com/sansecio/magevulndb). The module downloads the
repository archive (one request, not subject to GitHub API rate limits), reads the per-module `m2/*.yaml` advisory files
in memory, and matches them against the modules installed in your store.

Credit for the data goes to the magevulndb maintainers and contributors.

### Configuration
Go to **Stores -> Configuration -> Advanced -> System -> MageVulnDB Checker**. All fields are global (default scope).
Access follows Magento's own permission for the System configuration section (`Magento_Config::config_system`).

| Label | Config path | Default |
|---|---|---|
| Enable Scheduled Scanning | `system/magevulndb_checker/enabled` | Yes |
| Scan Schedule (Cron Expression) | `system/magevulndb_checker/cron_schedule` | `0 3 * * *` |
| Include Disabled Modules | `system/magevulndb_checker/include_disabled_modules` | Yes |
| Advisory Archive URL | `system/magevulndb_checker/archive_url` | `https://codeload.github.com/sansecio/magevulndb/tar.gz/refs/heads/main` |
| Use CSV Fallback | `system/magevulndb_checker/csv_fallback_enabled` | No |
| CSV Fallback URL | `system/magevulndb_checker/csv_url` | `https://raw.githubusercontent.com/sansecio/magevulndb/main/magento2-vulnerable-extensions.csv` |
| Show Admin Notice | `system/magevulndb_checker/admin_notice_enabled` | Yes |
| Send Email Notifications | `system/magevulndb_checker/email_enabled` | No |
| Email Recipients | `system/magevulndb_checker/email_recipients` | (none) |
| Email Frequency | `system/magevulndb_checker/email_frequency` | New findings only |
| Enable Ignore List | `system/magevulndb_checker/ignore_list_enabled` | No |
| Ignored Modules | `system/magevulndb_checker/ignored_modules` | (none) |
| Include Pending Reports from Open Pull Requests (Experimental) | `system/magevulndb_checker/pending_prs_enabled` | No |
| GitHub Token | `system/magevulndb_checker/github_token` | (none) |

### Where Results Appear
- **Grid**: **Reports -> MageVulnDB Checker -> Vulnerable Modules** lists the findings, with a "Last scan" summary and a **Run Scan Now** button (POST-only; asks for confirmation and may take a minute). Findings are shown as a snapshot: each scan replaces the stored results, while the first-detected date is carried across scans. Severity sorts by rank (critical first). Known-exploited findings are highlighted as critical.
- **Admin system message**: when *Show Admin Notice* is on and there are findings, a standard Magento system message is shown to all admin users, with a link to the grid. It is critical if any finding is known to be actively exploited, otherwise major. Displaying it requires the `Magento_AdminNotification` module to be enabled.
- **Email**: when enabled, sent to the configured recipients after a scan, according to the chosen frequency.

### Ignore List
Modules in the ignore list are never stored, noticed or emailed. Changes to the ignore list (or to *Enable Ignore List*)
take effect at the **next scan**, either scheduled or via **Run Scan Now**. Saving the configuration does not re-filter
findings that are already stored.

### Match Types
| Match type | Meaning |
|---|---|
| Version affected | The installed Composer version satisfies the advisory's affected constraint. |
| Version unknown — verify manually | The module's version could not be determined or compared (for example non-Composer modules, `dev-*` versions or an unparsable version or constraint). Check it manually. |
| Name only — unconfirmed | Matched by module name only, because the upstream entry is unconfirmed or uses a non-standard version scheme, so version detection is skipped. |

Severity is either the advisory's explicit severity (low, medium, high, critical) or derived from its CVSS 3.1 vector.
Findings from the CSV or without a score show as `Unscored`.

### Finding Sources
| Source | Meaning |
|---|---|
| MageVulnDB | Advisory from the current YAML data. |
| MageVulnDB CSV (frozen) | Advisory from the frozen CSV fallback. |
| Pending PR (experimental) | Advisory proposed in an open magevulndb pull request, linked to that PR. |

### Fallback Behaviour and The Frozen CSV
The old CSV file is **frozen since 2026-12-18** so it receives no new advisories or corrections, and covers fewer
modules than the YAML data. It is only a last resort.

The feed is resolved in this order:
1. Fresh YAML archive.
2. The cached (last good) YAML snapshot.
3. The CSV, only if *Use CSV Fallback* is on and no cached YAML snapshot exists.
4. Any cached snapshot.
5. Otherwise the scan reports "No advisory data available" and stored findings are left untouched.

CSV advisory IDs do not match YAML ones, which is why a cached YAML snapshot is preferred over the CSV.

Only one scan can run at a time. A second concurrent scan (for example a manual run during the cron run) reports:
"A scan is already running."

### Experimental: Pending Pull Request Feed
When enabled, the module also lists advisories proposed in open pull requests on the magevulndb repository, via the
GitHub API. Be aware that:
- The data is **unreviewed** and may be inaccurate. These rows are labelled as pending PR findings and link to the pull request.
- Only advisories not already in the main data are added.
- It is **skipped while CSV fallback data is in use**.
- Each request has a 10 second timeout and the whole PR collection has a 60 second budget. If the feed cannot be refreshed (rate limit, timeout, access denied), the previous pending snapshot is kept.
- Without a GitHub token the API allows 60 requests per hour and a scan uses roughly 35, so do not schedule scans more often than **hourly**. An optional token raises the limit.

### ACL Resources
| Resource | Grants |
|---|---|
| `Element119_MageVulnDbChecker::findings` (MageVulnDB Findings, under Reports) | Viewing the menu and grid |
| `Element119_MageVulnDbChecker::run` (Run Scan) | The **Run Scan Now** action |

### Known Limitations
- CVSS 4.0 vectors are shown but not scored; those findings are listed as Unscored.
- Modules that are not installed via Composer have no version, so they are reported as "version unknown".
- Data quality depends on the upstream magevulndb project, which can contain false positives. Use the ignore list to mute them.

<br>

## 📸 Screenshots & GIFs
Coming soon...
