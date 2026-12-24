<p align="center">
  <a href="https://github.com/Ruvelo/security-advisories/actions/workflows/tests.yml"><img src="https://github.com/Ruvelo/security-advisories/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <img src="https://img.shields.io/badge/PHP-8.2%2B-3d4eff" alt="PHP 8.2+">
  <img src="https://img.shields.io/badge/PHPStan-level%208-3d4eff" alt="PHPStan level 8">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3d4eff" alt="MIT license"></a>
</p>

# Security Advisories

**The core behind Ruvelo's security alerts for Laravel, Symfony, Shopware, PrestaShop, Joomla and more.** It reads a project's lockfiles, asks Packagist and OSV which installed versions are vulnerable, marks what CISA says attackers are exploiting, and works out what changed since last time. No framework, no storage, no notifications: those belong to the platform modules built on it, so a fix here reaches all of them.

```
composer require ruvelo/security-advisories
```

You also need an HTTP client and PSR-17 factories. If your app has Symfony HttpClient or Guzzle, that is used; any other PSR-18 client is found by discovery; and with none at all, the built-in `Http\CurlClient` steps in when ext-curl is loaded. For the factories, `composer require nyholm/psr7` if your app has none.

## Usage

```php
use Ruvelo\SecurityAdvisories\{Reconciler, Scanner, Threshold};

$scanner = Scanner::forProject('/srv/app', cache: $psr16Cache);   // composer.lock, package-lock.json (or bun.lock), CISA KEV
$report  = $scanner->scan();

foreach ($report->findings as $finding) {                         // exploited and malicious first, then by severity
    echo "{$finding->package} {$finding->installed}: {$finding->title}"
        .($finding->isExploited() ? ' (EXPLOITED)' : '')
        .($finding->fixedIn ? " -> {$finding->fixedIn}" : '')."\n";
}

if (! $report->isComplete()) {
    print_r($report->problems);                                   // "no findings" is not "clean" when this isn't empty
}

$reconciler = new Reconciler();
$changes = $reconciler->reconcile($known, $report, $lastSeen);   // $known: key => was exploited; $lastSeen: optional, see below
$changes->new;               // list<Finding>
$changes->exploited;         // list<Finding> that just became exploited
$changes->resolved;          // list<string> keys that are gone
$changes->resolvedFindings;  // key => Finding as last seen, for the keys you kept data for

$failed = [/* keys whose alert couldn't be delivered */];
$known    = $reconciler->next($known, $report, $failed);         // store this for next time; $failed stay news
$lastSeen = $reconciler->lastSeen($lastSeen, $report, $known);   // and this, to say more than a key when one resolves
exit($report->failsOn(Threshold::High) ? 1 : 0);
```

`Scanner::forProject()` takes a `JsonClient` if you want to pass your own PSR-18 client and factories (`new JsonClient($client, $requestFactory, $streamFactory)`); without one, `php-http/discovery` finds them.

## From the command line

Any PHP project, any framework or none:

```
vendor/bin/security-advisories                    # the current directory, as a table
vendor/bin/security-advisories /srv/app --format=json
```

| Option | |
|---|---|
| `--format=table` | `table` (the default), `json` (the report's `toArray()`), `sarif` (SARIF 2.1.0, for code scanning) or `github` (GitHub Actions annotations on the lockfile, and a Markdown summary appended to `$GITHUB_STEP_SUMMARY`) |
| `--fail-on=any` | Exit with 1 from this level: `exploited`, `critical`, `high`, `medium` or `any` (the default). Exploited findings and malicious packages count at every level |
| `--no-dev` | Leave dev packages out. By default Composer's are checked when they are installed (`vendor/composer/installed.json`), and all of them when there is no `vendor/` |
| `--source=public` | Never contact Valtry (see [Data sources](#data-sources)) |
| `--no-ignore` | Also report what `composer.json`'s `config.audit.ignore` lists (by default those are listed as ignored, with the reason) |

Exit codes: `0` nothing found, `1` vulnerable, `2` the check was incomplete (a lockfile or a feed couldn't be read), `3` a usage or internal error.

In GitHub Actions, after `composer install`:

```yaml
- run: vendor/bin/security-advisories --format=github --fail-on=high
```

or, for the Security tab, `--format=sarif > advisories.sarif` and `github/codeql-action/upload-sarif`.

## What it gives you

| Class | What it is |
|---|---|
| `Scanner` | `scan(bool $fresh = false): Report`. Never throws for a missing file or a failing feed. |
| `Report` | Immutable. `findings` (worst first), `counts()`, `worst()`, `exploited()`, `failing($t)`, `failsOn($t)`, `malicious()`, `isClean()`, `isComplete()`, `problems`, `unchecked` (packages no source covers: an inventory, not a problem), `notes` (non-fatal remarks), `ignoring($list)` and `ignored`, `toArray()` / `Report::fromArray()`, `source` (`valtry`, `public` or `mixed`) and `sources` per ecosystem, `toArray()` / JSON. |
| `Finding` | Immutable. Package, installed version, advisory id, title, link, CVE, `Severity` (including `NotRated`), `fixedIn`, `exploited` (a `KevEntry` with dates added and due, and ransomware use), `isMalicious()` (an OSV `MAL-` record: remove the package), `isDev`, and a stable `key()`, `aliases`, `links`, the installed package's `metadata`, and `toArray()` / `Finding::fromArray()` in a versioned shape (`v`). |
| `Reconciler` | `reconcile($known, $report, $lastSeen = []): Changes`, `next($known, $report, $unacknowledged = [])` and `lastSeen()`. Stores nothing. An incomplete report never resolves anything, nor does a package listed as unchecked or named in a note; unacknowledged keys stay news until delivered. |
| `Versions` | `affects()` and `fixedIn()` on `composer/semver`. Follows patch lines and minor-split ranges; says `>2.10.1` when an advisory only names the last affected release. |

## Data sources

By default a scan asks **Valtry first** and the **public feeds** whenever Valtry can't answer. Valtry serves the same Packagist, OSV and CISA KEV data, normalised, from one request per ecosystem, so the two paths normally agree. They can differ for a while when an advisory is new or has just changed (each side caches and syncs on its own schedule), and in small ways: on the Valtry path an npm fix is worked out from the affected ranges, on the public path it is read from OSV's own events.

| Path | Used for | What leaves your server |
|---|---|---|
| [Valtry Advisory API](https://valtry.co.uk/docs/api/advisories) (default) | Composer and npm packages, and whether each advisory is exploited (CISA KEV) | **Package names only**, and a random nonce. Never versions: they are matched locally (Composer versions with `composer/semver`, npm versions in SemVer order). |
| [Packagist](https://packagist.org/apidoc#list-security-advisories) (fallback, or opted out) | Composer packages | **Package names only.** Versions are matched locally. |
| [OSV.dev](https://osv.dev) (fallback, or opted out) | npm packages | **Names and exact versions** of npm packages, then advisory ids. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (fallback, or opted out) | Exploited in the wild | Nothing: the whole catalogue is downloaded. |

Valtry doesn't log or store the names it is sent, or pair them with your address. Its privacy terms are on [the API page](https://valtry.co.uk/docs/api/advisories).

**Signed answers.** Every Valtry answer carries an Ed25519 signature (`X-Valtry-Signature: ed25519=…; kid=…`) over its exact body. The library verifies it against public keys pinned in `src/Valtry/Keys.php`, never against a key it downloads, and checks that the answer echoes the request's nonce and covers every name asked about. A hijacked DNS record, a TLS-intercepting proxy or a replayed old answer fails those checks. Verification needs `ext-sodium`, which PHP bundles.

**Fallback.** For each ecosystem, the public feeds answer instead when Valtry:

- can't be reached, or takes longer than 5 seconds;
- answers with an error (any status but 200, including 429 and 5xx);
- sends an answer that doesn't verify: a bad or missing signature, an unknown key, another request's nonce, or missing packages;
- says its own data for that ecosystem is stale (a feed behind it missed its sync window).

After a network failure, an error or a bad signature, Valtry is left alone for five minutes (in your PSR-16 cache, if you pass one). `$report->source` says which path answered (`valtry`, `public`, or `mixed` when they differed), and `$report->sources` has it per ecosystem. An ecosystem never gets half an answer from each.

The 5 seconds are enforced by the HTTP client: without a client of your own, the library builds one with that timeout from Symfony HttpClient or Guzzle when either is installed; a Symfony `Psr18Client` you pass gets a copy with the timeout. With another client, give it a short timeout yourself: an answer that arrives late is still discarded, but only after it arrives.

**Fail-closed until a key is pinned.** While `Keys::PINNED` holds a placeholder, the Valtry path sends nothing and every scan uses the public feeds. CI refuses to build a tag with a placeholder left. To pin the key, run `php artisan advisories:keygen` on Valtry, paste the printed `'kid' => 'base64',` line into `Keys::PINNED`, release, and only then switch Valtry to the new key. To rotate keys, add the new kid beside the old one, release, switch Valtry, and drop the old kid a release later.

**Opting out.** To never contact Valtry, pass `source: 'public'`:

```php
$scanner = Scanner::forProject('/srv/app', cache: $psr16Cache, source: 'public');
```

or set `RUVELO_ADVISORIES_SOURCE=public` in the environment. The environment variable wins over code, so a server's owner can opt out without touching an adapter's configuration.

Everything goes through the PSR-18 client you give it, and is cached with PSR-16 if you pass a cache (advisories one hour, KEV six hours, OSV details one week; change them with `Ttls`). No keys, no accounts, no other requests.

### What is trusted, and how far

- **Answers are bounded.** Anything over `JsonClient::MAX_BODY` (32 MB) is refused, whatever the client. Without a client of your own, requests give up after `JsonClient::DEFAULT_TIMEOUT` (30 seconds).
- **`CurlClient` checks every redirect.** Never from https to http, never to another scheme, a POST only to the same host, and Authorization and Cookie headers are dropped when the host changes. It stops reading past its `maxBytes`, counted after decompression.
- **Feed text is cleaned, not escaped.** Titles lose control characters (terminal escapes, line breaks, bidirectional overrides) and are capped at 500 characters; links that aren't http(s) are dropped. A title is still text from a feed: escape it for HTML as you would any input.
- **`FileCache` only trusts its own files.** On POSIX systems it won't use a world-writable directory at all, and ignores files another user wrote, so nobody else on the machine can plant an answer. Either way it just misses. With your own PSR-16 cache, whoever can write to it can change what a scan sees: keep it private to the app.
- **Nothing is silently skipped.** A version that can't be compared (a `dev-main` branch, a git or file install) is listed in `$report->unchecked`; an advisory whose affected versions are missing or can't be read becomes a `Note`. Neither is ever counted as "not affected".

## Extension points

- **Another HTTP client:** any PSR-18 client with PSR-17 factories, through `JsonClient` (`Http\CurlClient` if the platform has none). With your own client, timeouts and redirects are its settings (see the 5 seconds above for Valtry).
- **Another primary source:** `FallbackAdvisorySource` takes any `AdvisorySource` first and a list of fallbacks, and reports which answered through `ReportsOrigin`.
- **Another cache:** any PSR-16 cache, through `Scanner::forProject(cache: ...)` or `ResponseCache` for the individual sources.
- **Extension inventories:** implement `PackageSource`, or pass a list to `ExtensionList` (Joomla extensions, PrestaShop modules, Shopware plugins). Packages that are also Composer packages use `Ecosystem::Composer` and Packagist covers them.
- **Another advisory feed:** implement `AdvisorySource` (`supports()` and `find()`) and give it to `new Scanner($packageSources, $advisorySources, $exploits)`. Throw `SourceUnavailable` when the feed can't be read in full, and the report says so instead of looking clean.
- **Another exploited list:** implement `ExploitCatalogue`.

```php
$scanner = new Scanner(
    [new ComposerLockReader($dir.'/composer.lock', includeDev: false), new ExtensionList($joomlaExtensions)],
    [new PackagistAdvisorySource(), new YourJoomlaAdvisories()],
    new KevCatalogue(),
);
```

## Options for adapters

```php
$scanner = Scanner::forProject(
    '/srv/shop',
    cache: $cache,
    ecosystems: [Ecosystem::Composer],                    // default: Composer and npm
    extraSources: [new FriendsOfPrestaSource(/* ... */)], // asked besides the built-in ones
    extraPackageSources: [new ExtensionList($modules)],   // read besides the lockfiles
);
```

- **JavaScript lockfiles.** `npm-shrinkwrap.json` is read over `package-lock.json`, as npm does, then Bun's text `bun.lock`. A `yarn.lock`, `pnpm-lock.yaml` or binary `bun.lockb` on its own isn't read: the report says so in a note ("npm packages weren't checked"), so it never looks as if they were. `Packages\NpmLockfiles::in($dir)` makes the same choice for an adapter of its own.
- **What runs.** With a `vendor/composer/installed.json`, Composer packages are checked at the version installed, and a difference from `composer.lock` is a note. `includeDev: null` checks dev packages only when they are installed (a server that ran `composer install` without `--no-dev` runs them); `true` (the default) checks them all, `false` none.
- **Unchecked packages.** An inventory entry whose ecosystem no source covers, and a Composer or npm package without a release version (`dev-main`, `2.x-dev`, a git or `file:` install), is listed in `$report->unchecked` with the reason, and doesn't affect `isComplete()`. Only a source that fails does that.
- **Notes.** A source that also implements `Sources\EmitsNotes` returns `Note`s after each `find()` (`new Note('Affected versions unreadable, check by hand.', Ecosystem::Extension, 'acme/plugin', $url)`); they land in `$report->notes` and never block resolving.
- **Same vulnerability, two sources.** The Scanner keeps one finding per package and vulnerability (same id, CVE or an overlapping alias): the source with exact ranges wins, aliases and links are merged and "exploited" is kept if either has it. Give `Advisory` its `aliases` so overlaps are found. When two installed copies of an npm package are affected, the finding is the production copy's, so leaving dev dependencies out never hides it.
- **Versions.** `Versions::check($version, $constraint, $ecosystem)` says `true`, `false` or `null` (can't be told); `affects()` and `fixedIn()` take the ecosystem too. Composer keeps Composer's semantics, as `composer audit` does, except that a bare `<1.2.3` also covers 1.2.3's pre-releases (`1.2.3-RC1` isn't fixed by a fix released in 1.2.3); npm uses SemVer order, so `<15.0.1` covers `15.0.0-canary.5`, and reads partial versions as node-semver does (`<=1.2` is every 1.2.x).
- **Ignoring.** `$report->ignoring(IgnoreList::fromComposerJson($dir.'/composer.json')->merge(IgnoreList::fromArray([['id' => 'CVE-2026-1234', 'reason' => 'Admin only', 'until' => '2027-01-31']])))` moves what an ignore covers to `$report->ignored`, with the reason; an ignore past its date doesn't apply, and a note says so. The Reconciler treats an ignored finding as neither new nor resolved, so it is news again when the ignore ends.
- **Persisting.** `$finding->toArray()` / `Finding::fromArray()` and `$report->toArray()` / `Report::fromArray()` are versioned (`v`) and read what 1.0 stored. Together with the Reconciler's `next()` and `lastSeen()` that is all an adapter needs to store.
- **Package metadata.** `new InstalledPackage($ecosystem, $name, $version, metadata: ['active' => false, 'source' => 'zip'])` (or a `metadata` key in an `ExtensionList` array) arrives unchanged in `$finding->metadata`.
- **Text feeds.** `$json->getText('Friends of Presta', $url)` returns the body as a string; `ResponseCache::rememberText()` caches it.
- **No HTTP client, no cache?** `new JsonClient(new Http\CurlClient())` needs only ext-curl (and PSR-17 factories), and `new Cache\FileCache($dir)` is a PSR-16 cache in a directory.

## Writing an adapter

An adapter is a platform's glue: it knows what is installed, where to store results and how to tell people. The core does the rest.

1. **Inventory.** Turn the platform's extension list into `InstalledPackage`s (an `ExtensionList`). Use `Ecosystem::Composer` or `Ecosystem::Npm` for what Packagist or OSV cover, `Ecosystem::Extension` for the rest, and `metadata` for what you want to show later.
2. **Advisories.** For a platform feed, implement `AdvisorySource` (`supports()`, `find()`): return `AdvisoryMatch`es for the exact versions, fill `affectedVersions` when you can read the ranges, and throw `SourceUnavailable` if the feed can't be read in full. Implement `EmitsNotes` to flag what you couldn't judge.
3. **Scan.** `Scanner::forProject($root, ecosystems: [...], extraSources: [...], extraPackageSources: [...])`, or `new Scanner(...)` when there is no lockfile. Pass your platform's PSR-18 client and PSR-16 cache through `JsonClient` and `cache:`, or the built-in `CurlClient` and `FileCache`.
4. **Decide.** Show `$report->findings`; tell people when `! $report->isComplete()` (`problems`), and list `unchecked` and `notes` apart from findings.
5. **Remember.** Store `$reconciler->next(...)`, `lastSeen(...)` and the report's `toArray()`, reconcile on the next run, and notify on `Changes::$new` and `Changes::$exploited`.

## Development

`composer check` runs code style (Pint, PSR-12), static analysis (PHPStan level 8) and the tests, exactly as CI does. The tests never touch the network: a mock PSR-18 client serves real recorded responses from `tests/fixtures`. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [changelog](CHANGELOG.md).

## Credits

Built by [François Bultez](https://github.com/francoisbultez) at [Valtry](https://valtry.co.uk/?utm_source=ruvelo&utm_medium=github&utm_campaign=security-advisories), the website security scanner, and everyone who [contributes](https://github.com/Ruvelo/security-advisories/graphs/contributors).

Advisories come from [Valtry](https://valtry.co.uk/docs/api/advisories), [Packagist](https://packagist.org) (and through it the [GitHub Advisory Database](https://github.com/advisories) and [FriendsOfPHP/security-advisories](https://github.com/FriendsOfPHP/security-advisories)), [OSV.dev](https://osv.dev) and [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). Thanks to everyone who maintains them.

## License

MIT. See [LICENSE](LICENSE).
