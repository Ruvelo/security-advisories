<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

use DateTimeImmutable;

/**
 * The advisories to leave out of a report's findings. Ignored findings are
 * not hidden: they are listed in Report::$ignored with the reason, and once
 * an ignore's date has passed the finding is reported again, with a note.
 *
 *     $report = $scanner->scan()->ignoring(IgnoreList::fromComposerJson('/srv/app/composer.json'));
 */
final readonly class IgnoreList
{
    /** @var list<Ignore> */
    public array $ignores;

    /**
     * @param iterable<Ignore> $ignores
     */
    public function __construct(iterable $ignores = [])
    {
        $list = [];
        foreach ($ignores as $ignore) {
            $list[] = $ignore;
        }

        $this->ignores = $list;
    }

    /**
     * composer.json's "config.audit.ignore", as `composer audit` reads it:
     * a list of ids, a map of id => reason, or a map of id => {"apply",
     * "reason"} (an entry that only applies to "block" is left out). A
     * missing or unreadable file is an empty list.
     */
    public static function fromComposerJson(string $path): self
    {
        $data = is_file($path) ? json_decode((string) @file_get_contents($path), true) : null;
        $ignore = is_array($data) && is_array($data['config'] ?? null) && is_array($data['config']['audit'] ?? null)
            ? ($data['config']['audit']['ignore'] ?? null)
            : null;

        if (! is_array($ignore)) {
            return new self();
        }

        $ignores = [];
        foreach ($ignore as $key => $value) {
            if (is_int($key)) {
                $id = $value;
                $reason = null;
            } else {
                $id = $key;
                $reason = is_string($value) ? $value : (is_array($value) && is_string($value['reason'] ?? null) ? $value['reason'] : null);

                if (is_array($value) && ($value['apply'] ?? null) === 'block') {
                    continue;
                }
            }

            if (is_string($id) && trim($id) !== '') {
                $ignores[] = new Ignore(trim($id), self::reason($reason));
            }
        }

        return new self($ignores);
    }

    /**
     * An adapter's list: [['id' => 'CVE-2026-1234', 'reason' => '...', 'until' => '2027-01-31'], ...]
     * or plain ids. Entries without an id are left out.
     *
     * @param iterable<mixed> $entries
     */
    public static function fromArray(iterable $entries): self
    {
        $ignores = [];
        foreach ($entries as $entry) {
            if (is_string($entry) && trim($entry) !== '') {
                $ignores[] = new Ignore(trim($entry));
            } elseif (is_array($entry) && is_string($entry['id'] ?? null) && trim($entry['id']) !== '') {
                $ignores[] = new Ignore(trim($entry['id']), self::reason($entry['reason'] ?? null), Ignore::date($entry['until'] ?? null));
            }
        }

        return new self($ignores);
    }

    public function merge(self $other): self
    {
        return new self([...$this->ignores, ...$other->ignores]);
    }

    public function isEmpty(): bool
    {
        return $this->ignores === [];
    }

    /**
     * The ignore that applies to this finding: an active one first, else an
     * expired one (so the report can say it expired), else null.
     */
    public function for(Finding $finding, DateTimeImmutable $today): ?Ignore
    {
        $expired = null;

        foreach ($this->ignores as $ignore) {
            if (! $ignore->matches($finding)) {
                continue;
            }

            if ($ignore->isActive($today)) {
                return $ignore;
            }

            $expired ??= $ignore;
        }

        return $expired;
    }

    private static function reason(mixed $reason): ?string
    {
        return is_string($reason) && trim($reason) !== '' ? Text::line($reason, 300) : null;
    }
}
