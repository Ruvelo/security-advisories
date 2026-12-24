<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

use DateTimeImmutable;
use Psr\SimpleCache\CacheInterface;
use Ruvelo\SecurityAdvisories\Cache\ResponseCache;
use Ruvelo\SecurityAdvisories\Cache\Ttls;
use Ruvelo\SecurityAdvisories\Exceptions\PackagesUnreadable;
use Ruvelo\SecurityAdvisories\Exceptions\SourceUnavailable;
use Ruvelo\SecurityAdvisories\Http\JsonClient;
use Ruvelo\SecurityAdvisories\Packages\ComposerLockReader;
use Ruvelo\SecurityAdvisories\Packages\NpmLockfiles;
use Ruvelo\SecurityAdvisories\Packages\PackageSource;
use Ruvelo\SecurityAdvisories\Sources\AdvisorySource;
use Ruvelo\SecurityAdvisories\Sources\EmitsNotes;
use Ruvelo\SecurityAdvisories\Sources\ExploitCatalogue;
use Ruvelo\SecurityAdvisories\Sources\FallbackAdvisorySource;
use Ruvelo\SecurityAdvisories\Sources\KevCatalogue;
use Ruvelo\SecurityAdvisories\Sources\MatchMerger;
use Ruvelo\SecurityAdvisories\Sources\OsvSource;
use Ruvelo\SecurityAdvisories\Sources\PackagistAdvisorySource;
use Ruvelo\SecurityAdvisories\Sources\ReportsOrigin;
use Ruvelo\SecurityAdvisories\Valtry\ValtryAdvisorySource;

/**
 * Reads the package lists, asks the advisory sources about the installed
 * versions and marks what's exploited in the wild. It changes nothing and
 * never throws for a feed or a file: what couldn't be checked ends up in
 * Report::$problems.
 */
final class Scanner
{
    /** Valtry first, the public feeds when it can't answer. */
    public const SOURCE_VALTRY = 'valtry';

    /** Packagist, OSV and CISA KEV directly: nothing is sent to Valtry. */
    public const SOURCE_PUBLIC = 'public';

    /** Set to "public" to keep every scan off Valtry, whatever the code passes. */
    public const ENV = 'RUVELO_ADVISORIES_SOURCE';

    /**
     * @param list<PackageSource> $packageSources
     * @param list<AdvisorySource> $advisorySources
     */
    public function __construct(
        private readonly array $packageSources,
        private readonly array $advisorySources,
        private readonly ?ExploitCatalogue $exploits = null,
    ) {
    }

    /**
     * The usual setup for a project directory: composer.lock (and what
     * vendor/composer/installed.json says is installed) and the
     * JavaScript lockfile, if there is one (npm-shrinkwrap.json,
     * package-lock.json or bun.lock; see NpmLockfiles), checked through Valtry's signed
     * Advisory API (names only), with Packagist, OSV and CISA KEV directly
     * whenever Valtry can't answer. Pass a client and a cache to use the
     * platform's own.
     *
     * @param bool|null $includeDev Dev packages: true for all (the default), false for none, null for the Composer ones actually installed (vendor/composer/installed.json) and every npm one
     * @param string|null $source "valtry" (the default) or "public" to never contact Valtry; the RUVELO_ADVISORIES_SOURCE environment variable set to "public" wins over both
     * @param string $valtryUrl Where Valtry's Advisory API lives
     * @param list<Ecosystem>|null $ecosystems Which of Composer and npm to read and check; null (the default) means both. Ecosystem::Extension has nothing built in: supply it through the two lists below
     * @param list<AdvisorySource> $extraSources Further advisory sources, asked besides the built-in ones (an adapter's own feed)
     * @param list<PackageSource> $extraPackageSources Further package lists, read besides the built-in lockfiles (an ExtensionList)
     */
    public static function forProject(
        string $directory,
        ?JsonClient $http = null,
        ?CacheInterface $cache = null,
        ?bool $includeDev = true,
        Ttls $ttls = new Ttls(),
        ?string $source = null,
        string $valtryUrl = ValtryAdvisorySource::URL,
        ?array $ecosystems = null,
        array $extraSources = [],
        array $extraPackageSources = [],
        ?ExploitCatalogue $exploits = null,
    ): self {
        $http ??= new JsonClient();
        $responses = new ResponseCache($cache, $ttls);
        $directory = rtrim($directory, '/\\');
        $wanted = fn (Ecosystem $ecosystem): bool => $ecosystems === null || in_array($ecosystem, $ecosystems, true);

        $public = [];
        $readers = [];
        if ($wanted(Ecosystem::Composer)) {
            $public[] = new PackagistAdvisorySource($http, $responses);
            $readers[] = new ComposerLockReader($directory.'/composer.lock', $includeDev, self::vendorDir($directory).'/composer/installed.json');
        }
        if ($wanted(Ecosystem::Npm)) {
            $public[] = new OsvSource($http, $responses);
            $readers[] = NpmLockfiles::in($directory, $includeDev ?? true);
        }

        $built = match (true) {
            $public === [] => [],
            self::source($source) === self::SOURCE_PUBLIC => $public,
            default => [new FallbackAdvisorySource(new ValtryAdvisorySource($http, $responses, $valtryUrl), $public)],
        };

        return new self(
            [...$readers, ...$extraPackageSources],
            [...$built, ...$extraSources],
            $exploits ?? new KevCatalogue($http, $responses),
        );
    }

    /**
     * Where Composer installs a project's packages: vendor/, or the
     * composer.json's "config.vendor-dir".
     */
    public static function vendorDir(string $directory): string
    {
        $directory = rtrim($directory, '/\\');
        $composer = is_file($directory.'/composer.json') ? json_decode((string) @file_get_contents($directory.'/composer.json'), true) : null;
        $vendor = is_array($composer) && is_array($composer['config'] ?? null) ? ($composer['config']['vendor-dir'] ?? null) : null;

        if (! is_string($vendor) || trim($vendor) === '') {
            return $directory.'/vendor';
        }

        $vendor = rtrim(trim($vendor), '/\\');

        return preg_match('#^(/|[A-Za-z]:[/\\\\])#', $vendor) === 1 ? $vendor : $directory.'/'.$vendor;
    }

    /**
     * The path to use: "public" when the environment or the caller says so, else "valtry".
     */
    public static function source(?string $requested = null): string
    {
        $env = getenv(self::ENV);
        $env = is_string($env) && $env !== '' ? $env : ($_SERVER[self::ENV] ?? $_ENV[self::ENV] ?? null);

        if (is_string($env) && strtolower(trim($env)) === self::SOURCE_PUBLIC) {
            return self::SOURCE_PUBLIC;
        }

        return $requested !== null && strtolower(trim($requested)) === self::SOURCE_PUBLIC ? self::SOURCE_PUBLIC : self::SOURCE_VALTRY;
    }

    /**
     * @param bool $fresh Skip any cache
     */
    public function scan(bool $fresh = false): Report
    {
        $problems = [];
        $notes = [];
        $lists = $this->read($problems, $notes);

        $counts = [];
        $checked = [];
        $matches = [];
        $origins = [];
        $unchecked = [];

        foreach ($lists as $ecosystem => $packages) {
            $ecosystem = Ecosystem::from($ecosystem);
            $counts[$ecosystem->value] = count($packages);
            $sources = array_values(array_filter($this->advisorySources, fn (AdvisorySource $source): bool => $source->supports($ecosystem)));

            if ($sources === []) {
                foreach ($packages as $package) {
                    $unchecked[] = new UncheckedPackage($package, "No advisory source covers {$ecosystem->label()} packages.");
                }

                continue;
            }

            // A branch or a git checkout has no release number to compare
            // with advisories: say so rather than report it as clean.
            $packages = array_values(array_filter($packages, function (InstalledPackage $package) use ($ecosystem, &$unchecked): bool {
                if ($ecosystem === Ecosystem::Extension || Versions::comparable($package->version, $ecosystem)) {
                    return true;
                }

                $unchecked[] = new UncheckedPackage($package, self::uncomparable($package));

                return false;
            }));
            $complete = true;
            foreach ($sources as $source) {
                try {
                    array_push($matches, ...$source->find($packages, $fresh));

                    if ($source instanceof EmitsNotes) {
                        array_push($notes, ...$source->notes());
                    }

                    if ($source instanceof ReportsOrigin && ($origin = $source->origin($ecosystem)) !== null) {
                        $origins[$ecosystem->value] = $origin;
                    }
                } catch (SourceUnavailable $e) {
                    $problems[] = $e->getMessage()." {$this->capitalised($ecosystem)} packages weren't checked.";
                    $complete = false;
                }
            }

            if ($complete) {
                $checked[] = $ecosystem;
            }
        }

        // The same vulnerability from two sources is one finding.
        $matches = MatchMerger::merge($matches);

        $exploited = [];
        $kevChecked = false;

        // Advisories from Valtry already carry their KEV verdict: the
        // catalogue is only downloaded for the rest.
        $unknown = array_values(array_filter($matches, fn (AdvisoryMatch $m): bool => ! $m->advisory->kevKnown));

        if ($this->exploits !== null) {
            try {
                $cves = array_values(array_unique(array_merge([], ...array_map(fn (AdvisoryMatch $m): array => MatchMerger::cves($m->advisory), $unknown))));
                $exploited = $this->exploits->lookup($cves, $fresh);
                $kevChecked = true;
            } catch (SourceUnavailable $e) {
                $problems[] = $e->getMessage()." Findings aren't marked as exploited this time.";
            }
        }

        $findings = [];
        foreach ($matches as $match) {
            $kev = $match->advisory->kev;

            if (! $match->advisory->kevKnown) {
                foreach (MatchMerger::cves($match->advisory) as $cve) {
                    $kev ??= $exploited[$cve] ?? null;
                }
            }

            $finding = Finding::from($match, $kev);

            // The same advisory can match two installed copies (npm): report it
            // once, as the production copy if there is one, so filtering out dev
            // dependencies never hides it.
            $known = $findings[$finding->key()] ?? null;
            if ($known === null || ($known->isDev && ! $finding->isDev)) {
                $findings[$finding->key()] = $finding;
            }
        }

        return new Report(array_values($findings), $counts, $checked, $problems, $kevChecked, new DateTimeImmutable(), $origins, $unchecked, self::distinct($notes));
    }

    /**
     * @param list<string> $problems
     * @param list<Note> $notes
     * @return array<string, list<InstalledPackage>> Package lists by ecosystem value; ecosystems that couldn't be read are left out
     */
    private function read(array &$problems, array &$notes): array
    {
        $lists = [];

        foreach ($this->packageSources as $source) {
            try {
                $packages = $source->packages();
            } catch (PackagesUnreadable $e) {
                $problems[] = $e->getMessage()." {$this->capitalised($source->ecosystem())} packages weren't checked.";

                continue;
            } finally {
                // A package list can say more too: a lockfile it found but doesn't read, a drift.
                if ($source instanceof EmitsNotes) {
                    array_push($notes, ...$source->notes());
                }
            }

            if ($packages === null) {
                if ($source->isRequired()) {
                    $problems[] = "Couldn't find {$source->describe()}, so {$source->ecosystem()->label()} packages weren't checked.";
                }

                continue;
            }

            $lists[$source->ecosystem()->value] = [...($lists[$source->ecosystem()->value] ?? []), ...$packages];
        }

        return $lists;
    }

    /**
     * @param list<Note> $notes
     * @return list<Note>
     */
    private static function distinct(array $notes): array
    {
        $seen = [];
        foreach ($notes as $note) {
            $seen[json_encode($note->toArray())] ??= $note;
        }

        return array_values($seen);
    }

    private static function uncomparable(InstalledPackage $package): string
    {
        if ($package->ecosystem === Ecosystem::Composer) {
            return "Installed from a branch ({$package->version}), not a release: advisories name releases, so it wasn't checked. Check its commits for security fixes by hand.";
        }

        if (preg_match('/^(?:link|workspace):(.*)$/', $package->version, $local) === 1) {
            return 'A link to '.$local[1].' (a workspace or a local folder), not a registry release, so it wasn\'t checked. Check its own dependencies by hand.';
        }

        return "Installed from {$package->version}, not a registry release, so its version couldn't be compared with advisories. Check it by hand.";
    }

    private function capitalised(Ecosystem $ecosystem): string
    {
        return ucfirst($ecosystem->label());
    }
}
