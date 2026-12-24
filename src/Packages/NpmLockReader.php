<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Packages;

use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Exceptions\PackagesUnreadable;
use Ruvelo\SecurityAdvisories\InstalledPackage;

/**
 * Reads the exact versions npm installed from package-lock.json (or
 * npm-shrinkwrap.json, the same format), lockfile versions 1 to 3, including packages nested under other packages. A missing
 * file is normal: not every project has one.
 *
 * Git, GitHub, file and link installs have no registry release to compare
 * with advisories: they are kept with where they come from as the version
 * ("git+ssh://github.com/acme/lib.git#1a2b3c", "link:packages/ui"), so the
 * Scanner lists them as unchecked.
 */
final class NpmLockReader implements PackageSource
{
    public function __construct(private readonly string $path, private readonly bool $includeDev = true)
    {
    }

    public function ecosystem(): Ecosystem
    {
        return Ecosystem::Npm;
    }

    public function describe(): string
    {
        return (basename($this->path) === 'npm-shrinkwrap.json' ? 'npm-shrinkwrap.json' : 'package-lock.json').' at '.$this->path;
    }

    public function isRequired(): bool
    {
        return false;
    }

    public function packages(): ?array
    {
        $data = JsonFile::read($this->path);

        if ($data === null) {
            return null;
        }

        if (is_array($data['packages'] ?? null)) {
            $found = $this->fromPackages($data['packages']);
        } elseif (is_array($data['dependencies'] ?? null)) {
            $found = $this->fromDependencies($data['dependencies']);
        } else {
            throw PackagesUnreadable::at($this->path, 'it has neither "packages" nor "dependencies"');
        }

        // The same version can sit in several places in node_modules: check it once,
        // and count it as a production dependency if any copy is one.
        $unique = [];
        foreach ($found as $package) {
            $key = $package->name.'@'.$package->version;
            if (! isset($unique[$key]) || ! $package->isDev) {
                $unique[$key] = $package;
            }
        }

        return array_values(array_filter($unique, fn (InstalledPackage $package): bool => $this->includeDev || ! $package->isDev));
    }

    /**
     * Lockfile v2 and v3: a flat map of install paths.
     *
     * @param array<mixed> $entries
     * @return list<InstalledPackage>
     */
    private function fromPackages(array $entries): array
    {
        $packages = [];

        foreach ($entries as $path => $entry) {
            if (! is_string($path) || $path === '' || ! is_array($entry)) {
                continue;
            }

            // Only what's under node_modules: other paths are the project's own workspaces.
            $fromPath = $this->nameFromPath($path);
            $name = is_string($entry['name'] ?? null) ? $entry['name'] : $fromPath;
            $version = $entry['version'] ?? null;
            $resolved = is_string($entry['resolved'] ?? null) ? trim($entry['resolved']) : '';

            // A link to a workspace or a folder: kept, so the Scanner lists it as unchecked.
            if (($entry['link'] ?? false) === true) {
                $name = $fromPath;
                $version = 'link:'.($resolved !== '' ? self::origin($resolved) : $path);
            } elseif ($resolved !== '' && preg_match('#^https?://#i', $resolved) !== 1) {
                // A git, GitHub or file install: its "version" is whatever its package.json
                // says, not a registry release, so it must not be matched as one.
                $version = self::origin($resolved);
            }

            if ($fromPath === null || $name === null || ! is_string($version) || $version === '') {
                continue;
            }

            $packages[] = new InstalledPackage(Ecosystem::Npm, $name, $version, ($entry['dev'] ?? false) === true);
        }

        return $packages;
    }

    /**
     * Lockfile v1: dependencies nested in dependencies.
     *
     * @param array<mixed> $entries
     * @return list<InstalledPackage>
     */
    private function fromDependencies(array $entries): array
    {
        $packages = [];

        foreach ($entries as $name => $entry) {
            if (! is_string($name) || ! is_array($entry)) {
                continue;
            }

            if (is_string($entry['version'] ?? null) && $entry['version'] !== '') {
                $version = $entry['version'];

                // An alias ("lodash-old": "npm:lodash@4.17.15") is that package at that version.
                if (preg_match('/^npm:((?:@[^\/@\s]+\/)?[^\/@\s]+)@(\S+)$/', $version, $alias) === 1) {
                    [, $name, $version] = $alias;
                }

                if (str_contains($version, ':')) {
                    $version = self::origin($version);
                }

                // Anything else with a colon is a git, file or URL install: kept, so the
                // Scanner lists it as unchecked instead of it disappearing.
                $packages[] = new InstalledPackage(Ecosystem::Npm, $name, $version, ($entry['dev'] ?? false) === true);
            }

            if (is_array($entry['dependencies'] ?? null)) {
                $packages = [...$packages, ...$this->fromDependencies($entry['dependencies'])];
            }
        }

        return $packages;
    }

    /**
     * Where a git, file or link install comes from, as shown in the report:
     * credentials in a URL ("git+https://user:token@host/...") are left out.
     *
     * @internal
     */
    public static function origin(string $resolved): string
    {
        return (string) preg_replace('#^([a-z][a-z0-9+.-]*://)[^/@\s]*@#i', '$1', $resolved);
    }

    /**
     * "node_modules/a/node_modules/@scope/b" is "@scope/b".
     */
    private function nameFromPath(string $path): ?string
    {
        $at = strrpos($path, 'node_modules/');

        return $at === false ? null : substr($path, $at + strlen('node_modules/'));
    }
}
