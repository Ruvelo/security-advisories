<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Packages;

use JsonException;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\InstalledPackage;
use Ruvelo\SecurityAdvisories\Note;
use Ruvelo\SecurityAdvisories\Sources\EmitsNotes;

/**
 * Reads the exact versions Bun installed from its text lockfile, bun.lock
 * (Bun 1.2 and later): JSON with trailing commas, where each entry of
 * "packages" starts with "name@version".
 *
 * bun.lock doesn't say which packages are dev dependencies, so every package
 * counts as a production one. A file that can't be read becomes a note, not a
 * problem: before this reader, Bun projects weren't checked at all.
 */
final class BunLockReader implements PackageSource, EmitsNotes
{
    /** @var list<Note> */
    private array $notes = [];

    public function __construct(private readonly string $path)
    {
    }

    public function ecosystem(): Ecosystem
    {
        return Ecosystem::Npm;
    }

    public function describe(): string
    {
        return 'bun.lock at '.$this->path;
    }

    public function isRequired(): bool
    {
        return false;
    }

    public function notes(): array
    {
        return $this->notes;
    }

    public function packages(): ?array
    {
        $this->notes = [];

        if (! is_file($this->path)) {
            return null;
        }

        $contents = @file_get_contents($this->path);
        $data = null;

        try {
            $data = is_string($contents) ? json_decode(self::withoutTrailingCommas($contents), true, 512, JSON_THROW_ON_ERROR) : null;
        } catch (JsonException) {
            $data = null;
        }

        if (! is_array($data) || ! is_array($data['packages'] ?? null)) {
            $this->notes[] = new Note("Couldn't read {$this->path}, so npm packages weren't checked. Check them with bun audit.", Ecosystem::Npm);

            return null;
        }

        $packages = [];
        foreach ($data['packages'] as $entry) {
            $spec = is_array($entry) ? ($entry[0] ?? null) : null;

            // "@scope/name@1.2.3": the name's own @ comes first, if it is scoped.
            $at = is_string($spec) ? strpos($spec, '@', 1) : false;

            if (! is_string($spec) || $at === false || $at === strlen($spec) - 1) {
                continue;
            }

            // Git, GitHub, file, link and workspace entries keep where they come from as the
            // version ("github:acme/lib#1a2b3c"), so the Scanner lists them as unchecked.
            $packages[] = new InstalledPackage(Ecosystem::Npm, substr($spec, 0, $at), NpmLockReader::origin(substr($spec, $at + 1)));
        }

        $unique = [];
        foreach ($packages as $package) {
            $unique[$package->name.'@'.$package->version] ??= $package;
        }

        return array_values($unique);
    }

    /**
     * JSON without the commas before a closing } or ], which bun.lock writes
     * and JSON doesn't allow. Commas inside strings are left alone.
     */
    public static function withoutTrailingCommas(string $text): string
    {
        $out = '';
        $length = strlen($text);
        $inString = false;

        for ($i = 0; $i < $length; $i++) {
            $char = $text[$i];

            if ($inString) {
                $out .= $char;

                if ($char === '\\' && $i + 1 < $length) {
                    $out .= $text[++$i];
                } elseif ($char === '"') {
                    $inString = false;
                }

                continue;
            }

            if ($char === '"') {
                $inString = true;
            } elseif ($char === ',') {
                $next = $i + 1;
                while ($next < $length && str_contains(" \t\r\n", $text[$next])) {
                    $next++;
                }

                if ($next < $length && ($text[$next] === '}' || $text[$next] === ']')) {
                    continue;
                }
            }

            $out .= $char;
        }

        return $out;
    }
}
