<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Packages;

use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Exceptions\PackagesUnreadable;
use Ruvelo\SecurityAdvisories\InstalledPackage;
use Ruvelo\SecurityAdvisories\Note;
use Ruvelo\SecurityAdvisories\Sources\EmitsNotes;

/**
 * Reads the exact versions Composer installed from composer.lock. Packages
 * from "packages-dev" are flagged isDev.
 *
 * Given the path to vendor/composer/installed.json, it also reads what is
 * actually installed: a package whose installed version differs from the
 * lockfile's is checked at the installed version, with a note about the
 * drift, and $includeDev null keeps dev packages only when they are
 * installed (no `composer install --no-dev`).
 */
final class ComposerLockReader implements PackageSource, EmitsNotes
{
    /** Drifted packages named one by one; past this, one note for all. */
    private const DRIFT_NOTES = 5;

    /** @var list<Note> */
    private array $notes = [];

    /**
     * @param bool|null $includeDev True for every dev package, false for none, null for those installed (all of them when there is no installed.json to tell)
     * @param string|null $installed Path to vendor/composer/installed.json; null to read the lockfile alone
     */
    public function __construct(
        private readonly string $path,
        private readonly ?bool $includeDev = true,
        private readonly ?string $installed = null,
    ) {
    }

    public function ecosystem(): Ecosystem
    {
        return Ecosystem::Composer;
    }

    public function describe(): string
    {
        return 'composer.lock at '.$this->path;
    }

    public function isRequired(): bool
    {
        return true;
    }

    public function notes(): array
    {
        return $this->notes;
    }

    public function packages(): ?array
    {
        $this->notes = [];
        $data = JsonFile::read($this->path);

        if ($data === null) {
            return null;
        }

        if (! is_array($data['packages'] ?? null)) {
            throw PackagesUnreadable::at($this->path, 'it has no "packages" list');
        }

        $installed = $this->installed();
        $packages = $this->entries($data['packages'], false);
        $dev = is_array($data['packages-dev'] ?? null) ? $this->entries($data['packages-dev'], true) : [];

        $dev = match (true) {
            $this->includeDev === true => $dev,
            $this->includeDev === false => [],
            // Only what is installed, when installed.json can tell.
            $installed === null => $dev,
            default => array_values(array_filter($dev, fn (InstalledPackage $p): bool => isset($installed[$p->name]))),
        };

        $drift = [];
        $out = [];
        foreach ([...$packages, ...$dev] as $package) {
            $actual = $installed[$package->name] ?? null;

            if ($installed !== null && $actual !== $package->version && ($actual !== null || ! $package->isDev)) {
                $drift[] = [$package, $actual];
            }

            // What runs is what is installed: check that version.
            $out[] = $actual !== null && $actual !== $package->version
                ? new InstalledPackage(Ecosystem::Composer, $package->name, $actual, $package->isDev, $package->metadata)
                : $package;
        }

        $this->drift($drift);

        return $out;
    }

    /**
     * @param array<mixed> $entries
     * @return list<InstalledPackage>
     */
    private function entries(array $entries, bool $dev): array
    {
        $packages = [];

        foreach ($entries as $entry) {
            if (! is_array($entry) || ! is_string($entry['name'] ?? null) || ! is_string($entry['version'] ?? null)) {
                continue;
            }

            $packages[] = new InstalledPackage(Ecosystem::Composer, strtolower($entry['name']), self::version($entry['version']), $dev);
        }

        return $packages;
    }

    /**
     * "v3.6.2" and "3.6.2" are the same release; show it the way advisories do.
     */
    private static function version(string $version): string
    {
        return (string) preg_replace('/^v(?=\d)/i', '', $version);
    }

    /**
     * What vendor/ holds, from installed.json: Composer 2's {"packages": [...]}
     * or Composer 1's plain list.
     *
     * @return array<string, string>|null Name => version; null when there is no installed.json to read
     */
    private function installed(): ?array
    {
        if ($this->installed === null || ! is_file($this->installed)) {
            return null;
        }

        try {
            $data = JsonFile::read($this->installed);
        } catch (PackagesUnreadable $e) {
            $this->notes[] = new Note($e->getMessage().' Versions were read from composer.lock alone.', Ecosystem::Composer);

            return null;
        }

        $list = is_array($data['packages'] ?? null) ? $data['packages'] : (is_array($data) && array_is_list($data) ? $data : null);

        if ($list === null) {
            $this->notes[] = new Note("Couldn't read {$this->installed}: it has no package list. Versions were read from composer.lock alone.", Ecosystem::Composer);

            return null;
        }

        $versions = [];
        foreach ($list as $entry) {
            if (is_array($entry) && is_string($entry['name'] ?? null) && is_string($entry['version'] ?? null)) {
                $versions[strtolower($entry['name'])] = self::version($entry['version']);
            }
        }

        return $versions;
    }

    /**
     * @param list<array{0: InstalledPackage, 1: string|null}> $drift Lockfile entry, installed version (null: not installed)
     */
    private function drift(array $drift): void
    {
        if ($drift === []) {
            return;
        }

        if (count($drift) > self::DRIFT_NOTES) {
            $names = array_map(fn (array $d): string => $d[0]->name, array_slice($drift, 0, 3));
            $this->notes[] = new Note(
                'vendor/ doesn\'t match composer.lock for '.count($drift).' packages ('.implode(', ', $names).' and '.(count($drift) - 3).' more): what is installed was checked. Run composer install.',
                Ecosystem::Composer,
            );

            return;
        }

        foreach ($drift as [$package, $actual]) {
            $this->notes[] = new Note(
                $actual === null
                    ? "composer.lock has {$package->name} {$package->version}, but it isn't installed in vendor/. Its locked version was checked. Run composer install."
                    : "composer.lock has {$package->name} {$package->version}, but vendor/ has {$actual}: {$actual} was checked. Run composer install to match the lockfile.",
                Ecosystem::Composer,
                $package->name,
            );
        }
    }
}
