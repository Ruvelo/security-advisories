<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

use DateTimeImmutable;
use DateTimeInterface;
use Exception;
use JsonSerializable;

/**
 * The result of a scan: every finding, worst first, and what was checked.
 *
 * A report with no findings is only "clean" if it is also complete: look at
 * isComplete() / problems before telling anyone all is well.
 */
final readonly class Report implements JsonSerializable
{
    /** The version of the shape toArray() gives and fromArray() reads. */
    public const SHAPE = 1;

    /** @var list<Finding> */
    public array $findings;

    /**
     * Where the advisories came from: "valtry" (Valtry's signed Advisory API),
     * "public" (Packagist, OSV and CISA KEV directly) or "mixed" when
     * ecosystems differed. See $sources for each ecosystem.
     */
    public string $source;

    /**
     * @param list<Finding> $findings
     * @param array<string, int> $packages Packages checked, by ecosystem value
     * @param list<Ecosystem> $checked Ecosystems whose advisories were fetched in full; only these can mark findings as fixed
     * @param list<string> $problems What couldn't be checked, in plain words
     * @param bool $kevChecked Whether the exploited-in-the-wild catalogue was read
     * @param array<string, string> $sources Which path answered each ecosystem (value => "valtry" or "public"), when the advisory source says
     * @param list<UncheckedPackage> $unchecked Packages no advisory source covers: an inventory, not a problem, so they don't affect isComplete()
     * @param list<Note> $notes Non-fatal remarks from the sources; they never block anything
     * @param list<IgnoredFinding> $ignored Findings an ignore covers (see ignoring()): left out of $findings, but listed
     */
    public function __construct(
        array $findings,
        public array $packages = [],
        public array $checked = [],
        public array $problems = [],
        public bool $kevChecked = true,
        public ?DateTimeImmutable $checkedAt = null,
        public array $sources = [],
        public array $unchecked = [],
        public array $notes = [],
        public array $ignored = [],
    ) {
        usort($findings, Finding::compare(...));
        $this->findings = $findings;

        $paths = array_values(array_unique($sources));
        $this->source = match (true) {
            $paths === [] => 'public',
            count($paths) === 1 => $paths[0],
            default => 'mixed',
        };
    }

    /**
     * The same report with the findings an ignore covers moved to $ignored.
     * An ignore whose date has passed doesn't apply: the finding stays, and
     * a note says the ignore expired.
     *
     * @param DateTimeImmutable|null $today When to judge expiry; the check's own date by default
     */
    public function ignoring(IgnoreList $ignores, ?DateTimeImmutable $today = null): self
    {
        if ($ignores->isEmpty()) {
            return $this;
        }

        $today ??= $this->checkedAt ?? new DateTimeImmutable();
        $findings = [];
        $ignored = $this->ignored;
        $notes = $this->notes;

        foreach ($this->findings as $finding) {
            $ignore = $ignores->for($finding, $today);

            if ($ignore !== null && $ignore->isActive($today)) {
                $ignored[] = new IgnoredFinding($finding, $ignore);

                continue;
            }

            if ($ignore !== null) {
                $notes[] = new Note(
                    Text::line("{$finding->advisoryId} on {$finding->package} was ignored until {$ignore->until?->format('Y-m-d')}".($ignore->reason !== null ? " ({$ignore->reason})" : '').': it is reported again.'),
                    $finding->ecosystem,
                    null, // named in the message only: a note naming a package holds back resolving its alerts
                    $finding->link,
                );
            }

            $findings[] = $finding;
        }

        return new self($findings, $this->packages, $this->checked, $this->problems, $this->kevChecked, $this->checkedAt, $this->sources, $this->unchecked, $notes, $ignored);
    }

    public function isClean(): bool
    {
        return $this->findings === [];
    }

    /**
     * False when a lockfile, a feed or the exploited catalogue couldn't be read.
     */
    public function isComplete(): bool
    {
        return $this->problems === [];
    }

    public function hasNotes(): bool
    {
        return $this->notes !== [];
    }

    public function isCheckedFor(Ecosystem $ecosystem): bool
    {
        return in_array($ecosystem, $this->checked, true);
    }

    /**
     * The worst finding: exploited or malicious first, then the highest severity.
     */
    public function worst(): ?Finding
    {
        return $this->findings[0] ?? null;
    }

    /**
     * @return list<Finding>
     */
    public function exploited(): array
    {
        return array_values(array_filter($this->findings, fn (Finding $finding): bool => $finding->isExploited()));
    }

    /**
     * @return list<Finding> Malicious packages (see Finding::isMalicious())
     */
    public function malicious(): array
    {
        return array_values(array_filter($this->findings, fn (Finding $finding): bool => $finding->isMalicious()));
    }

    /**
     * @return list<Finding> Findings that meet the threshold
     */
    public function failing(Threshold $threshold): array
    {
        return array_values(array_filter($this->findings, fn (Finding $finding): bool => $threshold->isMetBy($finding)));
    }

    /**
     * Whether a CI step or health check should fail. Based on findings only:
     * pair it with isComplete() to treat an incomplete check as a failure too.
     */
    public function failsOn(Threshold $threshold): bool
    {
        return $this->failing($threshold) !== [];
    }

    public function packageCount(?Ecosystem $ecosystem = null): int
    {
        return $ecosystem === null ? array_sum($this->packages) : ($this->packages[$ecosystem->value] ?? 0);
    }

    /**
     * Counts for a one-line summary: malicious packages and exploited
     * findings first, then each severity among the rest. Zero counts are
     * left out.
     *
     * @return array<string, int>
     */
    public function counts(): array
    {
        $counts = ['malicious' => 0, 'exploited' => 0];
        foreach (Severity::cases() as $severity) {
            $counts[$severity->value] = 0;
        }

        foreach ($this->findings as $finding) {
            $counts[match (true) {
                $finding->isMalicious() => 'malicious',
                $finding->isExploited() => 'exploited',
                default => $finding->severity->value,
            }]++;
        }

        return array_filter($counts);
    }

    /**
     * @return list<string> Affected package names, worst first, each once
     */
    public function affectedPackages(): array
    {
        return array_values(array_unique(array_map(fn (Finding $finding): string => $finding->package, $this->findings)));
    }

    /**
     * @return array{checked_at: string|null, clean: bool, complete: bool, kev_checked: bool, source: string, sources: array<string, string>, packages: array<string, int>, checked: list<string>, counts: array<string, int>, problems: list<string>, unchecked: list<array<string, mixed>>, notes: list<array<string, mixed>>, findings: list<array<string, mixed>>, ignored: list<array<string, mixed>>, v: int}
     */
    public function toArray(): array
    {
        return [
            'checked_at' => $this->checkedAt?->format(DateTimeInterface::ATOM),
            'clean' => $this->isClean(),
            'complete' => $this->isComplete(),
            'kev_checked' => $this->kevChecked,
            'source' => $this->source,
            'sources' => $this->sources,
            'packages' => $this->packages,
            'checked' => array_map(fn (Ecosystem $ecosystem): string => $ecosystem->value, $this->checked),
            'counts' => $this->counts(),
            'problems' => $this->problems,
            'unchecked' => array_map(fn (UncheckedPackage $item): array => $item->toArray(), $this->unchecked),
            'notes' => array_map(fn (Note $note): array => $note->toArray(), $this->notes),
            'findings' => array_map(fn (Finding $finding): array => $finding->toArray(), $this->findings),
            'ignored' => array_map(fn (IgnoredFinding $item): array => $item->toArray(), $this->ignored),
            'v' => self::SHAPE,
        ];
    }

    /**
     * A report back from what toArray() gave (as an adapter stored it).
     * Findings, unchecked packages and notes too incomplete to read are
     * skipped; derived values (clean, counts, source) are recomputed.
     *
     * @param array<mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $list = fn (string $key): array => is_array($data[$key] ?? null) ? array_values(array_filter($data[$key], 'is_array')) : [];
        $strings = fn (string $key): array => is_array($data[$key] ?? null) ? array_values(array_filter($data[$key], 'is_string')) : [];

        $packages = [];
        foreach (is_array($data['packages'] ?? null) ? $data['packages'] : [] as $ecosystem => $count) {
            if (is_string($ecosystem) && is_int($count)) {
                $packages[$ecosystem] = $count;
            }
        }

        $sources = [];
        foreach (is_array($data['sources'] ?? null) ? $data['sources'] : [] as $ecosystem => $origin) {
            if (is_string($ecosystem) && is_string($origin)) {
                $sources[$ecosystem] = $origin;
            }
        }

        $checkedAt = null;
        if (is_string($data['checked_at'] ?? null)) {
            try {
                $checkedAt = new DateTimeImmutable($data['checked_at']);
            } catch (Exception) {
                $checkedAt = null;
            }
        }

        return new self(
            array_values(array_filter(array_map(Finding::fromArray(...), $list('findings')))),
            $packages,
            array_values(array_filter(array_map(fn (string $value): ?Ecosystem => Ecosystem::tryFrom($value), $strings('checked')))),
            $strings('problems'),
            ($data['kev_checked'] ?? true) !== false,
            $checkedAt,
            $sources,
            array_values(array_filter(array_map(UncheckedPackage::fromArray(...), $list('unchecked')))),
            array_values(array_filter(array_map(Note::fromArray(...), $list('notes')))),
            array_values(array_filter(array_map(IgnoredFinding::fromArray(...), $list('ignored')))),
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
