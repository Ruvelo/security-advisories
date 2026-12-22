<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

/**
 * How bad an advisory says it is. NotRated is common for older advisories,
 * which were published before severities were recorded.
 */
enum Severity: string
{
    case Critical = 'critical';
    case High = 'high';
    case Medium = 'medium';
    case Low = 'low';
    case NotRated = 'not_rated';

    /**
     * Reads the spellings the sources use: Packagist's "critical", "high",
     * "medium", "low" and GitHub's "MODERATE" (through OSV). Anything else is
     * NotRated rather than a guess.
     */
    public static function parse(?string $value): self
    {
        return match (strtolower(trim((string) $value))) {
            'critical' => self::Critical,
            'high' => self::High,
            'medium', 'moderate' => self::Medium,
            'low' => self::Low,
            default => self::NotRated,
        };
    }

    /**
     * Higher is worse. NotRated sits between medium and low: an advisory
     * without a score is not evidence that it is harmless.
     */
    public function rank(): int
    {
        return match ($this) {
            self::Critical => 4,
            self::High => 3,
            self::Medium => 2,
            self::NotRated => 1,
            self::Low => 0,
        };
    }

    public function atLeast(self $other): bool
    {
        return $this->rank() >= $other->rank();
    }

    public function label(): string
    {
        return match ($this) {
            self::NotRated => 'Not rated',
            default => ucfirst($this->value),
        };
    }

    /**
     * The rating of a CVSS 3.0 or 3.1 base vector
     * ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" is Critical). Null for
     * anything else, CVSS 4 included, rather than a guess.
     */
    public static function fromCvss(string $vector): ?self
    {
        if (preg_match('#^CVSS:3\.[01]/(.+)$#', trim($vector), $m) !== 1) {
            return null;
        }

        $metrics = [];
        foreach (explode('/', $m[1]) as $part) {
            [$key, $value] = array_pad(explode(':', $part, 2), 2, '');
            $metrics[$key] = $value;
        }

        $changed = ($metrics['S'] ?? null) === 'C';
        $weights = [
            'AV' => ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.2],
            'AC' => ['L' => 0.77, 'H' => 0.44],
            'PR' => ['N' => 0.85, 'L' => $changed ? 0.68 : 0.62, 'H' => $changed ? 0.5 : 0.27],
            'UI' => ['N' => 0.85, 'R' => 0.62],
            'C' => ['H' => 0.56, 'L' => 0.22, 'N' => 0.0],
            'I' => ['H' => 0.56, 'L' => 0.22, 'N' => 0.0],
            'A' => ['H' => 0.56, 'L' => 0.22, 'N' => 0.0],
        ];

        $w = [];
        foreach ($weights as $key => $values) {
            $weight = $values[$metrics[$key] ?? ''] ?? null;
            if ($weight === null) {
                return null;
            }
            $w[$key] = $weight;
        }

        if (! in_array($metrics['S'] ?? null, ['U', 'C'], true)) {
            return null;
        }

        $iss = 1 - (1 - $w['C']) * (1 - $w['I']) * (1 - $w['A']);
        $impact = $changed ? 7.52 * ($iss - 0.029) - 3.25 * (($iss - 0.02) ** 15) : 6.42 * $iss;
        $exploitability = 8.22 * $w['AV'] * $w['AC'] * $w['PR'] * $w['UI'];

        if ($impact <= 0) {
            return self::Low;
        }

        $score = min(($changed ? 1.08 : 1) * ($impact + $exploitability), 10);
        // CVSS 3.1 "round up" to one decimal, done on integers to dodge float noise.
        $int = (int) round($score * 100000);
        $score = $int % 10000 === 0 ? $int / 100000 : (floor($int / 10000) + 1) / 10;

        return match (true) {
            $score >= 9.0 => self::Critical,
            $score >= 7.0 => self::High,
            $score >= 4.0 => self::Medium,
            default => self::Low,
        };
    }
}
