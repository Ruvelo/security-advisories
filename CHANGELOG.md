# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.3.0] - 2026-12-24

### Fixed

- **An alert could be resolved because its package couldn't be checked.** When a package moved to a branch or a git install (now in `unchecked`), or an advisory for it could only be noted ("check by hand"), the Reconciler counted its old findings as gone. A package the report couldn't vouch for no longer resolves anything.
- **Advisories without affected versions were dropped without a word.** A Packagist advisory with no `affectedVersions`, or a Valtry one with an empty `affected`, now becomes a note ("lists no affected versions, check by hand") for each installed package it names.
- **The same CVE-less vulnerability from two sources was two findings.** Packagist's GitHub ids (`remoteId`, `sources[].remoteId`), Valtry's `aliases` and OSV's `aliases` now reach `Advisory::$aliases`, so an advisory known only by its GHSA id is recognised across sources and merged.
- **Projects on Yarn, pnpm or Bun looked checked.** With a `yarn.lock`, `pnpm-lock.yaml` or `bun.lockb` and no `package-lock.json`, the report said nothing about npm. It now has a note saying npm packages weren't checked, and how to check them. A note, not a problem: a check that passed still passes.
- **Git, GitHub, file and link installs in lockfile v2 and v3 were matched as registry releases.** 1.2.0 said they were listed as unchecked, but only lockfile v1 did that: a `git+ssh://` fork whose package.json says `4.17.15` was matched as lodash 4.17.15, and `link: true` entries were dropped. Any entry whose `resolved` isn't an http(s) tarball, and every link, is now in `Report::$unchecked` with where it comes from (credentials in a URL are left out).
- **Pre-releases of a fixed Composer release were "not affected".** Composer reads a bare `<1.2.3` as "below 1.2.3's dev releases", so `1.2.3-beta1` against `<1.2.3`, or `2.0.0-RC1` against `>=2.0.0-beta1,<2.0.0`, didn't match. A bare upper bound now covers the fix's pre-releases (`<1.2.3-stable`); bounds that name a stability or a patch (`<1.2.3-dev`, `<1.2.3-beta1`, `<2.4.4-p9`) are read as written. This is stricter than `composer audit`.
- **npm ranges with partial versions were read as full ones.** `<=1.2` stopped at 1.2.0 and `>1` started after 1.0.0. They are now read as node-semver reads them (`<=1.2` is every 1.2.x, `>1` starts at 2.0.0, `1.0 - 1.6` ends after 1.6.x, `1.x` and `*` too), and the fix is worked out from them (`1.3.0` for `<=1.2`).
- **No fix for npm pre-releases on the public path.** OSV's ranges were compared with Composer's parser, which can't read `15.0.0-canary.5`; they are now compared in SemVer order (`Versions::fixedInOsv()` takes an `Ecosystem`, npm by default). A range that only names its `last_affected` release now gives `>X`, as on Composer.

### Added

- **A command line for any PHP project:** `vendor/bin/security-advisories [path]`, with `--format=table|json|sarif|github`, `--fail-on`, `--no-dev`, `--source=public|valtry` and `--no-ignore`. SARIF is a minimal valid 2.1.0 document (one rule per advisory, results located at the lockfile line); `github` prints workflow-command annotations and appends a Markdown summary to `$GITHUB_STEP_SUMMARY`. Exit codes: 0 nothing found, 1 vulnerable, 2 incomplete, 3 a usage or internal error. Malicious packages say "Malicious package: remove it", and KEV findings past CISA's due date say "overdue since".
- **What actually runs.** `Scanner::forProject()` reads `vendor/composer/installed.json` when there is one (Composer 2 and Composer 1 formats, `config.vendor-dir` honoured). A package whose installed version differs from `composer.lock` is checked at the installed version, with a note about the drift; a locked package missing from `vendor/` is checked at its locked version, with a note. `ComposerLockReader` takes the path to `installed.json` as a third argument.
- `includeDev: null` (on `Scanner::forProject()` and `ComposerLockReader`): dev packages only when they are installed, for servers that run `composer install` without `--no-dev`. With no `installed.json` to tell, every dev package is checked. `true` (the default) and `false` mean what they did.
- **Ignoring an advisory, with a reason and a date.** `IgnoreList::fromComposerJson()` reads `config.audit.ignore` as `composer audit` does (a list of ids, a map of id => reason, or Composer 2.9's objects); `IgnoreList::fromArray()` takes an adapter's own list with `until` dates. `$report->ignoring($list)` moves the findings an ignore covers (by advisory id, CVE or alias) to `Report::$ignored` (`IgnoredFinding`: the finding and its `Ignore`), so they are listed, not hidden. Once an ignore's date has passed, the finding is reported again with a note. The Reconciler neither reports nor resolves an ignored finding, and forgets it, so it is news again when the ignore ends. Nothing is ignored unless an adapter asks.
- **Malicious packages.** `Finding::isMalicious()` (an OSV `MAL-` record, by id or alias), `Report::malicious()`, `malicious` in `Finding::toArray()` and a `malicious` count in `Report::counts()`. They rank with exploited findings, and every `Threshold`, `exploited` included, counts them: the fix is to remove the package.
- `npm-shrinkwrap.json`, read over `package-lock.json` when both exist, as npm does.
- Bun's text lockfile, `bun.lock` (`Packages\BunLockReader`), when there is no npm lockfile. It doesn't mark dev dependencies, so every package counts as a production one; a `bun.lock` that can't be read is a note.
- `KevEntry::isOverdue()`: CISA's due date for patching has passed.
- `Note::noRange()`, `PackagistAdvisorySource::aliases()` and `Scanner::vendorDir()`.
- `Packages\NpmLockfiles::in($dir)`, the choice `Scanner::forProject()` makes, for adapters that build their own Scanner. A `PackageSource` can implement `Sources\EmitsNotes` too.

### Changed

- The README no longer says the Valtry and public paths always give the same findings: they read the same data and normally agree, but can differ for a while after an advisory changes, and in how an npm fix is worked out.

## [1.2.0] - 2026-12-23

A hardening release: no advisory silently missed, and nothing from a feed, a redirect or a shared directory trusted further than it should be. Backwards compatible: adapters keep working unchanged, and new arguments are optional.

Checked on 35 Composer and 6 npm lockfiles, on both the Valtry and the public path: the same 5,197 findings before and after (and the same as `composer audit` and `npm audit`); the only change there is two `dev-main` packages now listed as unchecked.

### Fixed

- **npm pre-releases were never matched on the Valtry path.** `next@15.0.0-canary.5` against `<15.0.1` was "not affected", because composer/semver can't read npm's free-form pre-releases. npm versions are now compared in SemVer order (`Versions::check()`, `affects()` and `fixedIn()` take an `Ecosystem`); Composer versions keep Composer's semantics, as `composer audit` does.
- **A dev copy could hide a production one.** With `foo@1.0.0` as a dev dependency and `foo@2.0.0` in production, both affected, the single finding could be the dev copy's, so leaving dev dependencies out dropped it. Matches are now merged per installed version, and the finding is the production copy's.
- **Branches and git installs disappeared.** A `dev-main` Composer package, or a git or `file:` npm install, was neither checked nor mentioned. They are now listed in `Report::$unchecked` with the reason (and not sent to any source).
- **npm lockfile v1 aliases were dropped.** `"lodash-old": "npm:lodash@4.17.15"` is now read as `lodash@4.17.15`.
- **OSV's paged answers.** A batch result with `next_page_token` is now followed, and an answer without exactly one result per package asked about is refused instead of being matched up by position.
- **`fixedIn()` after a "<=" range.** With `<=1.2.3|>=1.2.4,<1.3.0` the fix is `1.3.0`, not `>1.2.3` (which is still affected).
- **Unrated OSV advisories.** Without a database severity, the CVSS 3 vector decides (`Severity::fromCvss()`); malicious-package records (`MAL-`) are Critical.
- **Unreadable ranges said nothing.** Packagist and Valtry now emit a `Note` ("check by hand") when an advisory names an installed package but its affected versions can't be compared, instead of treating it as not affected.

### Security

- Advisory and finding titles lose control characters (terminal escape sequences, line breaks, bidirectional overrides) and are capped at 500 characters; links that aren't http(s) (`javascript:`, `data:`) are dropped. Titles are still text from a feed: escape them for HTML.
- `Cache\FileCache`, on POSIX systems, refuses a world-writable directory and ignores entries written by another user, so nobody else on the machine can plant an answer in a shared directory.
- `Http\CurlClient` follows redirects itself and checks each one: never from https to http or to another scheme, a POST only to the same host (a 303 continues as a GET without the body), and Authorization and Cookie headers are dropped when the host changes. It no longer pins the Host header across redirects, and stops reading past `maxBytes` (new, default 32 MB), counted after decompression.
- `JsonClient` refuses answers over `JsonClient::MAX_BODY` (32 MB) whatever the client.

### Added

- `JsonClient` without a client of your own: one with a 30-second timeout (`JsonClient::DEFAULT_TIMEOUT`) from Symfony HttpClient or Guzzle, else discovery, else `Http\CurlClient` when ext-curl is loaded. Before, a platform with no PSR-18 client got "No PSR-18 client found" even with curl available.
- `Versions::check()` (true, false or null when it can't be told), and an optional `Ecosystem` on `affects()`, `fixedIn()` and `comparable()`.
- `Severity::fromCvss()`, `Note::unreadableRange()`. `PackagistAdvisorySource` and `ValtryAdvisorySource` implement `Sources\EmitsNotes`.
- CI runs on PHP 8.5, and every week.

## [1.1.0] - 2026-10-13

Planned as 1.1.0. Backwards compatible: 1.0 adapters keep working unchanged.

### Added

- `Valtry\ValtryAdvisorySource`: Composer and npm advisories, with their CISA KEV verdict, from Valtry's Advisory API in one request per ecosystem. Sends package names only (never versions) and a random nonce; verifies every answer's Ed25519 signature against keys pinned in `Valtry\Keys`, the echoed nonce and that every name is covered. Times out after 5 seconds and leaves Valtry alone for five minutes after a failure.
- `Sources\FallbackAdvisorySource`: a primary source with fallbacks, per ecosystem. `Scanner::forProject()` now uses Valtry first and Packagist, OSV and CISA KEV directly when Valtry is unreachable, slow, answers with an error or a bad signature, or reports its data for that ecosystem as stale.
- Opting out: `Scanner::forProject(source: 'public')` or `RUVELO_ADVISORIES_SOURCE=public` (which wins) keeps every request off Valtry. `Scanner::source()` says which path applies.
- `Report::$source` (`valtry`, `public` or `mixed`) and `Report::$sources` per ecosystem, also in `toArray()`.
- `Reconciler::next()` takes keys to leave unacknowledged, so an alert that couldn't be delivered is news again on the next check.
- `Changes::$resolvedFindings` and `Changes::resolvedFinding()`: what a resolved finding was when last seen, from the new `Reconciler::lastSeen()` data passed to `reconcile()`. `Changes::$resolved` is unchanged.
- `Finding::fromArray()`, the reverse of `toArray()`.
- `Advisory::$kev` and `Advisory::$kevKnown`, for sources that know the KEV verdict themselves; the catalogue is then only downloaded for the rest.
- `JsonClient::postJsonRaw()` and `JsonClient::withDeadline()`, `ResponseCache::put()`.

- `Report::$unchecked` (`UncheckedPackage`: the `InstalledPackage` and a reason): packages no advisory source covers (zip-installed plugins, say). They are an inventory, not a problem, so they no longer make `isComplete()` false. This replaces the "No advisory source covers ..." problem 1.0 added for them.
- `Report::$notes` (`Note`: message, package, ecosystem, link) and `Report::hasNotes()`: non-fatal remarks such as "advisory found but affected versions unreadable, check by hand". Notes never block resolving. A source emits them by also implementing the optional `Sources\EmitsNotes`; sources that don't need no change. `FallbackAdvisorySource` passes the notes of whoever answered through.
- `Scanner::forProject()` options: `ecosystems: [Ecosystem::Composer]` to read and ask about only some of Composer and npm, `extraSources` and `extraPackageSources` to add an adapter's own feeds and inventories, and `exploits` for another exploited-vulnerability catalogue.
- Stored form: `Finding::toArray()` carries a shape version (`v`, `Finding::SHAPE`), `aliases`, `links` and `meta`; `Report::fromArray()` rebuilds a report (findings, unchecked packages, notes). Both read what 1.0 stored. `Report::toArray()` gains `unchecked`, `notes` and `v`.
- Cross-source dedupe in the Scanner: the same vulnerability from two sources (same id, same CVE, or overlapping aliases, on the same package) is one finding. The match with exact ranges wins, then the one that names a fix; aliases and links are merged, and an exploited verdict from either is kept. `Sources\MatchMerger` is the implementation. `Advisory` gains `$aliases`, `$links` and `hasExactRanges()`; the catalogue is also asked about CVEs that only appear as aliases.
- `JsonClient::getText()` for feeds that aren't JSON (markdown advisories), and `ResponseCache::rememberText()`, `getText()` and `putText()` so they can be cached (kept apart from the array entries).
- `Http\CurlClient`: a small PSR-18 client on ext-curl, for platforms where discovery finds no client or a conflicting one. Verifies TLS, follows a few http(s) redirects, applies timeouts, throws `Http\CurlException` (a PSR-18 `NetworkExceptionInterface`) and takes an injectable transport.
- `Cache\FileCache`: a PSR-16 cache in a directory for platforms without one. Hashed file names, atomic writes (temporary file, then rename), TTLs, an owner-only directory, and values read back without instantiating classes.
- `InstalledPackage::$metadata` (`array<string, scalar>`, e.g. `active: false`, `source: 'zip'`), also accepted as `metadata` by `ExtensionList`, and passed through to `Finding::$metadata`.
- `Finding::$aliases`, `$links` and `$metadata` (constructor arguments added at the end).

- Stable finding identity: `Finding::altKeys()` (`ecosystem:package:<x>` for the id, CVE and every alias). The Reconciler counts a finding as known when its `key()` or any alt key is in the known set, carries the exploited state over the same way, and resolves only entries no current finding matches. `next()` keeps the key a finding was first stored under, so a different winning source or dedupe result is neither new nor resolved and no alert is re-sent. `key()` and 1.0 stored keys are unchanged. Pass `lastSeen()` data (new optional argument of `next()`, as `reconcile()` already took) so a stored entry is also recognised by the CVE and aliases it had.

### Security

- Fail-closed: while `Valtry\Keys` holds a placeholder, nothing is sent to Valtry, and CI refuses to build a release tag.

## [1.0.0] - 2026-10-12

First release: the logic of [Laravel Security Alerts](https://github.com/Ruvelo/laravel-security-alerts) and [Magento 2 Security Alerts](https://github.com/Ruvelo/magento2-security-alerts), without the framework.

### Added

- `Scanner`: reads package lists, asks the advisory sources about the installed versions, marks what CISA lists as exploited and returns a `Report`. Missing files and unreachable feeds become `Report::$problems` instead of exceptions. `Scanner::forProject()` wires up the usual setup for a project directory.
- Package sources behind `PackageSource`: `ComposerLockReader` (dev packages included and flagged), `NpmLockReader` (lockfile versions 1 to 3) and `ExtensionList` for inventories an adapter supplies (Joomla extensions, PrestaShop modules, Shopware plugins), with `Ecosystem::Extension`.
- Advisory sources behind `AdvisorySource`: `PackagistAdvisorySource` (package names only, batched) and `OsvSource` (npm, batch query plus advisory details). `KevCatalogue`, behind `ExploitCatalogue`, for CISA's Known Exploited Vulnerabilities.
- All HTTP through PSR-18 and PSR-17, found with `php-http/discovery` or passed in through `JsonClient`. An optional PSR-16 cache with `Ttls` defaulting to the Laravel package's lifetimes (advisories one hour, KEV six hours, OSV details one week).
- `Versions`: affected-version matching and fixed-in versions with `composer/semver`, following patch lines (`<2.4.4|>=2.4.4,<2.4.4-p9`) and ranges split by minor version, and falling back to `>X` when an advisory only names the last affected release.
- Immutable `Finding` with severity (including `Severity::NotRated`), fixed-in version, and the KEV entry (dates added and due, ransomware use) when exploited.
- `Report`: findings sorted exploited first, then by severity; `counts()`, `worst()`, `failing()`, `failsOn(Threshold)`, `isClean()`, `isComplete()` and `toArray()` / JSON.
- `Reconciler`: given the finding keys an adapter already knows, returns what is new, what became exploited and what is resolved, storing nothing. An incomplete report never resolves anything, and exploited never goes back to not exploited.
- Exceptions extending `SecurityAdvisoriesException`: `SourceUnavailable`, `PackagesUnreadable`, `InvalidThreshold`.

[Unreleased]: https://github.com/Ruvelo/security-advisories/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/Ruvelo/security-advisories/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Ruvelo/security-advisories/releases/tag/v1.2.0
[1.1.0]: https://github.com/Ruvelo/security-advisories/releases/tag/v1.1.0
[1.0.0]: https://github.com/Ruvelo/security-advisories/releases/tag/v1.0.0
