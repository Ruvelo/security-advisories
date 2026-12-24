<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Packages;

/**
 * Picks the JavaScript lockfile of a project directory, as npm would:
 * npm-shrinkwrap.json over package-lock.json, then Bun's bun.lock. A yarn,
 * pnpm or binary Bun lockfile on its own is reported in a note rather than
 * left unmentioned; no lockfile at all is normal and says nothing.
 */
final class NpmLockfiles
{
    /** Read, in this order. */
    public const READ = ['npm-shrinkwrap.json', 'package-lock.json', 'bun.lock'];

    /** Found, but not read: each becomes a note. */
    public const NOT_READ = ['yarn.lock', 'pnpm-lock.yaml', 'bun.lockb'];

    public static function in(string $directory, bool $includeDev = true): PackageSource
    {
        $directory = rtrim($directory, '/\\');

        foreach (self::READ as $file) {
            if (is_file($directory.'/'.$file)) {
                return $file === 'bun.lock' ? new BunLockReader($directory.'/'.$file) : new NpmLockReader($directory.'/'.$file, $includeDev);
            }
        }

        foreach (self::NOT_READ as $file) {
            if (is_file($directory.'/'.$file)) {
                return new UnreadLockfile($directory.'/'.$file);
            }
        }

        return new NpmLockReader($directory.'/package-lock.json', $includeDev);
    }
}
