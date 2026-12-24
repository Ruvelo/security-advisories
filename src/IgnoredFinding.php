<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

/**
 * A finding left out of Report::$findings because an ignore covers it,
 * kept so it can still be listed ("ignored: reason, until").
 */
final readonly class IgnoredFinding
{
    public function __construct(
        public Finding $finding,
        public Ignore $ignore,
    ) {
    }

    /**
     * @return array<string, mixed> The finding's toArray(), with "ignore"
     */
    public function toArray(): array
    {
        return $this->finding->toArray() + ['ignore' => $this->ignore->toArray()];
    }

    /**
     * @param array<mixed> $data What toArray() gave
     */
    public static function fromArray(array $data): ?self
    {
        $finding = Finding::fromArray($data);
        $ignore = is_array($data['ignore'] ?? null) ? $data['ignore'] : [];

        if ($finding === null) {
            return null;
        }

        return new self($finding, new Ignore(
            is_string($ignore['id'] ?? null) ? $ignore['id'] : $finding->advisoryId,
            is_string($ignore['reason'] ?? null) ? $ignore['reason'] : null,
            Ignore::date($ignore['until'] ?? null),
        ));
    }
}
