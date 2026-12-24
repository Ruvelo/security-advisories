<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Packages;

use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Note;
use Ruvelo\SecurityAdvisories\Sources\EmitsNotes;

/**
 * A JavaScript lockfile this library doesn't read (yarn.lock,
 * pnpm-lock.yaml, the binary bun.lockb), found where package-lock.json
 * would be. It lists no packages and says so in a note, so a report never
 * looks as if the project's npm packages were checked when they weren't.
 */
final class UnreadLockfile implements PackageSource, EmitsNotes
{
    private const ADVICE = [
        'yarn.lock' => 'Check them with yarn audit (Yarn 1) or yarn npm audit.',
        'pnpm-lock.yaml' => 'Check them with pnpm audit.',
        'bun.lockb' => 'Bun 1.2 and later write a text bun.lock (bun install --save-text-lockfile), which is read.',
    ];

    public function __construct(private readonly string $path)
    {
    }

    public function ecosystem(): Ecosystem
    {
        return Ecosystem::Npm;
    }

    public function describe(): string
    {
        return basename($this->path).' at '.$this->path;
    }

    public function isRequired(): bool
    {
        return false;
    }

    public function packages(): ?array
    {
        return null;
    }

    public function notes(): array
    {
        $file = basename($this->path);

        return [new Note(
            "{$file} isn't read and there is no package-lock.json, so npm packages weren't checked. ".(self::ADVICE[$file] ?? ''),
            Ecosystem::Npm,
        )];
    }
}
