<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

/**
 * A published security advisory for one package, from Packagist, OSV or
 * Valtry, in the same shape whichever source it came from.
 */
final readonly class Advisory
{
    /** One line, without control characters (see Text::line()); still escape it for HTML. */
    public string $title;

    /** An http(s) link, or null when the source gave none or something else ("javascript:") */
    public ?string $link;

    /** @var list<string> Further http(s) references, besides $link */
    public array $links;

    /**
     * @param string|null $affectedVersions A Composer constraint when the source gives one
     * @param string|null $fixedIn The version that fixes it, when the source says so directly
     * @param KevEntry|null $kev The CISA KEV entry, when the source already says (see $kevKnown)
     * @param list<string> $aliases Other ids for the same vulnerability (CVE, GHSA, vendor ids); used to recognise it when two sources report it
     * @param list<string> $links Further references, besides $link
     * @param bool $kevKnown True when the source checked KEV itself (Valtry): $kev is then the answer, and no catalogue lookup is needed
     */
    public function __construct(
        public string $id,
        public Ecosystem $ecosystem,
        public string $package,
        string $title,
        ?string $link = null,
        public ?string $cve = null,
        public Severity $severity = Severity::NotRated,
        public ?string $affectedVersions = null,
        public ?string $fixedIn = null,
        public ?string $reportedAt = null,
        public ?KevEntry $kev = null,
        public bool $kevKnown = false,
        public array $aliases = [],
        array $links = [],
    ) {
        $this->title = Text::line($title);
        $this->link = Text::url($link);
        $this->links = Text::urls($links);
    }

    /**
     * Whether the source gave a version constraint, so that matching is exact
     * rather than a guess from a fixed-in version.
     */
    public function hasExactRanges(): bool
    {
        return $this->affectedVersions !== null && $this->affectedVersions !== '';
    }
}
