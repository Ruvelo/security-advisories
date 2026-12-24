<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

use DateTimeImmutable;
use DateTimeZone;

/**
 * An advisory someone decided to live with, for a reason and maybe until a
 * date: from composer.json's "config.audit.ignore", or an adapter's own
 * list. Its id is an advisory id, a CVE or an alias (a GHSA id).
 */
final readonly class Ignore
{
    public function __construct(
        public string $id,
        public ?string $reason = null,
        public ?DateTimeImmutable $until = null,
    ) {
    }

    /**
     * Whether it is still in force on $today: until a date means up to the
     * end of that day.
     */
    public function isActive(DateTimeImmutable $today): bool
    {
        return $this->until === null || $today->format('Y-m-d') <= $this->until->format('Y-m-d');
    }

    public function matches(Finding $finding): bool
    {
        $id = strtoupper(trim($this->id));

        foreach ([$finding->advisoryId, $finding->cve, ...$finding->aliases] as $name) {
            if ($name !== null && strtoupper($name) === $id) {
                return true;
            }
        }

        return false;
    }

    /**
     * A "YYYY-MM-DD" date, or null.
     */
    public static function date(mixed $value): ?DateTimeImmutable
    {
        if (! is_string($value) || preg_match('/^\d{4}-\d{2}-\d{2}$/', trim($value)) !== 1) {
            return null;
        }

        $date = DateTimeImmutable::createFromFormat('!Y-m-d', trim($value), new DateTimeZone('UTC'));

        return $date === false ? null : $date;
    }

    /**
     * @return array{id: string, reason: string|null, until: string|null}
     */
    public function toArray(): array
    {
        return ['id' => $this->id, 'reason' => $this->reason, 'until' => $this->until?->format('Y-m-d')];
    }
}
