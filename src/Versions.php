<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

use Composer\Semver\Comparator;
use Composer\Semver\Semver;
use Composer\Semver\VersionParser;
use Throwable;

/**
 * Version arithmetic for advisories: whether an installed version is
 * affected, and which release fixes it.
 *
 * Composer versions go through composer/semver, as `composer audit` does.
 * npm versions follow SemVer 2.0 ordering instead, because Composer can't
 * read npm's free-form pre-releases ("15.0.0-canary.5"): pass
 * Ecosystem::Npm; partial npm versions ("<=1.2", "1.x") are read as
 * node-semver reads them. A constraint is ranges joined by "|" or "||", each
 * a list of comparisons joined by "," or spaces (">=1.0.0,<1.2.3|>=2.0.0,<2.0.4").
 */
final class Versions
{
    /** Hops along a chain of patch lines or minor ranges before giving up. */
    private const MAX_HOPS = 50;

    /**
     * Whether a constraint like ">=3.0.0,<3.6.4|<2.5.8" covers the version.
     * False when it can't be told (a "dev-main" branch, an unreadable
     * constraint): use check() to tell that apart from "not affected".
     */
    public static function affects(string $version, string $constraint, Ecosystem $ecosystem = Ecosystem::Composer): bool
    {
        return self::check($version, $constraint, $ecosystem) === true;
    }

    /**
     * Whether the constraint covers the version: true, false, or null when
     * the version or the constraint can't be compared, so that a source can
     * say "check by hand" instead of staying silent.
     */
    public static function check(string $version, string $constraint, Ecosystem $ecosystem = Ecosystem::Composer): ?bool
    {
        if ($ecosystem === Ecosystem::Npm) {
            return self::npmSatisfies($version, $constraint);
        }

        if (! self::comparable($version)) {
            return null;
        }

        try {
            return Semver::satisfies($version, self::composerUpperBounds($constraint));
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * A bare upper bound ("<1.2.3") is read by Composer as "below 1.2.3's
     * dev releases", which leaves 1.2.3-beta1 and 1.2.3-RC1 out. But an
     * advisory fixed in 1.2.3 is in its pre-releases too, so the bound
     * becomes "<1.2.3-stable". A bound that names a stability or a patch
     * ("<1.2.3-dev", "<1.2.3-beta1", "<2.4.4-p9") is left as it is.
     */
    private static function composerUpperBounds(string $constraint): string
    {
        return (string) preg_replace('/(?<![<>=!~^])<(?!=)(\s*)(v?\d+(?:\.\d+){0,3})(?![\w.+@*-])/i', '<$1$2-stable', $constraint);
    }

    /**
     * The release that fixes the installed version, read from the constraint.
     *
     * Advisories list affected ranges, sometimes one per patch line
     * ("<2.4.4|>=2.4.4,<2.4.4-p9|>=2.4.5,<2.4.5-p8"), so a bound isn't a fix
     * if another range still covers it: this follows the upper bounds up the
     * chain until it lands on a release nothing covers. Of several ranges that
     * cover the version, the lowest bound wins.
     *
     * When the advisory only names the last affected release ("<=2.10.1"),
     * the answer is ">2.10.1". Null when it can't be told (">=1.0", "=2.4.9").
     */
    public static function fixedIn(string $version, string $constraint, Ecosystem $ecosystem = Ecosystem::Composer): ?string
    {
        if (! self::affects($version, $constraint, $ecosystem)) {
            return null;
        }

        if ($ecosystem === Ecosystem::Npm) {
            $fix = self::fixedInRange($version, self::npmCanonical($constraint), $ecosystem);

            // "<1.3.0-0" (from "<=1.2") is fixed by 1.3.0.
            return $fix === null ? null : (string) preg_replace('/-0$/', '', $fix);
        }

        return self::fixedInRange($version, $constraint, $ecosystem);
    }

    private static function fixedInRange(string $version, string $constraint, Ecosystem $ecosystem): ?string
    {
        $groups = array_values(array_filter(
            array_map('trim', preg_split('/\s*\|\|?\s*/', $constraint) ?: []),
            fn (string $group): bool => $group !== '',
        ));
        $candidate = $version;

        for ($hop = 0; $hop < self::MAX_HOPS; $hop++) {
            $bound = null;
            $lastAffected = null;

            foreach ($groups as $group) {
                if (! self::affects($candidate, $group, $ecosystem)) {
                    continue;
                }

                if (preg_match('/(?:^|[\s,])<(?!=)\s*v?(\d[^\s,|<>=]*)/', $group, $m) === 1 && self::comparable($m[1], $ecosystem)) {
                    if ($bound === null || self::lessThan($m[1], $bound, $ecosystem)) {
                        $bound = $m[1];
                    }
                } elseif (preg_match('/(?:^|[\s,])<=\s*v?(\d[^\s,|<>=]*)/', $group, $m) === 1 && self::comparable($m[1], $ecosystem)) {
                    if ($lastAffected === null || self::lessThan($m[1], $lastAffected, $ecosystem)) {
                        $lastAffected = $m[1];
                    }
                }
            }

            // Only the last affected release of a range is known ("<=2.10.1").
            // When another range picks up right after it, follow that one.
            while ($bound === null && $lastAffected !== null) {
                if (++$hop >= self::MAX_HOPS) {
                    return null;
                }

                $next = self::continuation($lastAffected, $groups, $ecosystem);

                if ($next === null) {
                    return '>'.$lastAffected;
                }

                if ($next === []) {
                    return null;
                }

                [$inclusive, $upper] = $next;
                $lastAffected = $inclusive ? $upper : null;
                $bound = $inclusive ? null : $upper;
            }

            if ($bound === null) {
                return null;
            }

            if (! self::affects($bound, $constraint, $ecosystem)) {
                return $bound;
            }

            $candidate = $bound;
        }

        return null;
    }

    /**
     * The fixing version from OSV's "affected" list: the "fixed" event of
     * the range that contains the installed version, or ">X" when the range
     * only names its last affected release X ("last_affected"). Versions are
     * compared in SemVer order (npm, OSV's SEMVER ranges); pass
     * Ecosystem::Composer for Composer's.
     *
     * @param array<mixed> $affected
     */
    public static function fixedInOsv(array $affected, string $package, string $version, Ecosystem $ecosystem = Ecosystem::Npm): ?string
    {
        if (! self::comparable($version, $ecosystem)) {
            return null;
        }

        foreach ($affected as $entry) {
            if (! is_array($entry) || ! is_array($entry['package'] ?? null) || ($entry['package']['name'] ?? null) !== $package || ! is_array($entry['ranges'] ?? null)) {
                continue;
            }

            foreach ($entry['ranges'] as $range) {
                if (! is_array($range) || ! in_array($range['type'] ?? null, ['SEMVER', 'ECOSYSTEM'], true) || ! is_array($range['events'] ?? null)) {
                    continue;
                }

                $introduced = null;

                foreach ($range['events'] as $event) {
                    if (! is_array($event)) {
                        continue;
                    }

                    if (is_string($event['introduced'] ?? null)) {
                        $introduced = $event['introduced'];
                    } elseif (is_string($event['fixed'] ?? null) && $introduced !== null) {
                        if (self::between($version, $introduced, $event['fixed'], false, $ecosystem)) {
                            return $event['fixed'];
                        }
                        $introduced = null;
                    } elseif (is_string($event['last_affected'] ?? null) && $introduced !== null) {
                        if (self::between($version, $introduced, $event['last_affected'], true, $ecosystem)) {
                            return '>'.$event['last_affected'];
                        }
                        $introduced = null;
                    }
                }
            }
        }

        return null;
    }

    public static function comparable(string $version, Ecosystem $ecosystem = Ecosystem::Composer): bool
    {
        if ($ecosystem === Ecosystem::Npm) {
            return self::npmParse($version) !== null;
        }

        try {
            (new VersionParser())->normalize($version);
        } catch (Throwable) {
            return false;
        }

        return ! str_starts_with(strtolower($version), 'dev-') && ! str_ends_with(strtolower($version), '-dev');
    }

    private static function between(string $version, string $introduced, string $end, bool $inclusive, Ecosystem $ecosystem): bool
    {
        if (! self::comparable($end, $ecosystem) || ($introduced !== '0' && ! self::comparable($introduced, $ecosystem))) {
            return false;
        }

        return ($introduced === '0' || ! self::lessThan($version, $introduced, $ecosystem))
            && ($inclusive ? ! self::lessThan($end, $version, $ecosystem) : self::lessThan($version, $end, $ecosystem));
    }

    /**
     * The upper bound of a range that starts right after the last affected
     * release X: ">X" or ">=" the next patch release. Null when none does;
     * an empty list when that range has no upper bound.
     *
     * @param list<string> $groups
     * @return array{0: bool, 1: string}|array{}|null Whether the bound is inclusive ("<="), and the bound
     */
    private static function continuation(string $last, array $groups, Ecosystem $ecosystem): ?array
    {
        foreach ($groups as $group) {
            if (preg_match('/(?:^|[\s,])>(=?)\s*v?(\d[^\s,|<>=]*)/', $group, $lower) !== 1 || ! self::comparable($lower[2], $ecosystem)) {
                continue;
            }

            $touches = $lower[1] === ''
                ? ! self::lessThan($lower[2], $last, $ecosystem) && ! self::lessThan($last, $lower[2], $ecosystem)
                : self::nextPatch($last, $lower[2]);

            if (! $touches) {
                continue;
            }

            if (preg_match('/(?:^|[\s,])<(=?)\s*v?(\d[^\s,|<>=]*)/', $group, $upper) !== 1 || ! self::comparable($upper[2], $ecosystem)) {
                return [];
            }

            return [$upper[1] === '=', $upper[2]];
        }

        return null;
    }

    /**
     * Whether $to is the patch release right after $from ("1.2.3", "1.2.4").
     */
    private static function nextPatch(string $from, string $to): bool
    {
        $a = self::npmParse($from);
        $b = self::npmParse($to);

        return $a !== null && $b !== null && $a[3] === [] && $b[3] === []
            && $a[0] === $b[0] && $a[1] === $b[1] && $b[2] === $a[2] + 1;
    }

    private static function lessThan(string $a, string $b, Ecosystem $ecosystem): bool
    {
        if ($ecosystem === Ecosystem::Npm) {
            $x = self::npmParse($a);
            $y = self::npmParse($b);

            return $x !== null && $y !== null && self::npmCompare($x, $y) < 0;
        }

        return Comparator::lessThan($a, $b);
    }

    /**
     * SemVer 2.0: "1.2.3", "v1.2.3", "1.2.3-canary.5", "1.2.3+build". In
     * constraints "1" and "1.2" are read as "1.0.0" and "1.2.0".
     *
     * @return array{0: int, 1: int, 2: int, 3: list<int|string>}|null
     */
    private static function npmParse(string $version, bool $partial = false): ?array
    {
        $pattern = $partial
            ? '/^v?(\d{1,15})(?:\.(\d{1,15})(?:\.(\d{1,15})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?)?)?(?:\+[0-9A-Za-z.-]+)?$/'
            : '/^v?(\d{1,15})\.(\d{1,15})\.(\d{1,15})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/';

        if (preg_match($pattern, trim($version), $m) !== 1) {
            return null;
        }

        $pre = [];
        foreach (($m[4] ?? '') !== '' ? explode('.', $m[4]) : [] as $part) {
            $pre[] = ctype_digit($part) && strlen($part) <= 15 ? (int) $part : $part;
        }

        return [(int) $m[1], (int) ($m[2] ?? 0), (int) ($m[3] ?? 0), $pre];
    }

    /**
     * @param array{0: int, 1: int, 2: int, 3: list<int|string>} $a
     * @param array{0: int, 1: int, 2: int, 3: list<int|string>} $b
     */
    private static function npmCompare(array $a, array $b): int
    {
        $core = [$a[0], $a[1], $a[2]] <=> [$b[0], $b[1], $b[2]];

        if ($core !== 0) {
            return $core;
        }

        // A pre-release comes before its release.
        if ($a[3] === [] || $b[3] === []) {
            return ($a[3] === [] ? 1 : 0) - ($b[3] === [] ? 1 : 0);
        }

        foreach ($a[3] as $i => $x) {
            if (! array_key_exists($i, $b[3])) {
                return 1;
            }

            $y = $b[3][$i];

            if (is_int($x) && is_int($y)) {
                $order = $x <=> $y;
            } elseif (is_int($x)) {
                $order = -1;
            } elseif (is_int($y)) {
                $order = 1;
            } else {
                $order = strcmp($x, $y) <=> 0;
            }

            if ($order !== 0) {
                return $order;
            }
        }

        return count($a[3]) < count($b[3]) ? -1 : 0;
    }

    /**
     * Ranges are compared in plain SemVer order, as GitHub's advisory
     * database and OSV do: "<15.0.1" covers "15.0.0-canary.5". Null when the
     * version or any comparison in a range that could decide it is unreadable.
     */
    private static function npmSatisfies(string $version, string $constraint): ?bool
    {
        $installed = self::npmParse($version);

        if ($installed === null) {
            return null;
        }

        $unknown = false;

        foreach (self::npmRange($constraint) as $group) {
            $result = true;

            foreach ($group as $comparison) {
                if (! is_array($comparison)) {
                    $result = null;
                    continue;
                }

                [$operator, $bound] = $comparison;
                $order = self::npmCompare($installed, $bound);
                $holds = match ($operator) {
                    '<' => $order < 0,
                    '<=' => $order <= 0,
                    '>' => $order > 0,
                    '>=' => $order >= 0,
                    '!=' => $order !== 0,
                    default => $order === 0,
                };

                if (! $holds) {
                    $result = false;
                    break;
                }
            }

            if ($result === true) {
                return true;
            }

            $unknown = $unknown || $result === null;
        }

        return $unknown ? null : false;
    }

    /**
     * An npm range as plain comparisons on full versions, the way
     * node-semver reads it with pre-releases included: a partial version
     * stands for every release it names, so "<=1.2" is "<1.3.0-0", ">1" is
     * ">=2.0.0-0", "1.2" is ">=1.2.0-0 <1.3.0-0" and "1.0 - 1.6" is
     * ">=1.0.0 <1.7.0-0". ("-0" is the lowest pre-release: "<1.3.0-0" stops
     * before 1.3.0's pre-releases.)
     *
     * @return list<list<array{0: string, 1: array{0: int, 1: int, 2: int, 3: list<int|string>}}|string>> Ranges (any of them), each a list of comparisons (all of them); a comparison that can't be read is kept as its text
     */
    private static function npmRange(string $constraint): array
    {
        $ranges = [];

        foreach (preg_split('/\s*\|\|?\s*/', trim($constraint)) ?: [] as $group) {
            $group = trim($group);

            if ($group === '') {
                continue;
            }

            $comparisons = [];

            if (preg_match('/^(\S+)\s+-\s+(\S+)$/', $group, $hyphen) === 1) {
                array_push($comparisons, ...self::npmComparison('>=', $hyphen[1]), ...self::npmComparison('<=', $hyphen[2]));
            } else {
                $group = (string) preg_replace('/(<=|>=|!=|==|<|>|=)\s+/', '$1', $group);

                foreach (preg_split('/[\s,]+/', $group) ?: [] as $text) {
                    if ($text === '') {
                        continue;
                    }

                    preg_match('/^(<=|>=|!=|==|<|>|=)?(.*)$/s', $text, $m);
                    array_push($comparisons, ...self::npmComparison($m[1] ?? '', $m[2] ?? '', $text));
                }
            }

            $ranges[] = $comparisons;
        }

        return $ranges;
    }

    /**
     * One comparison, partial versions expanded: none for "*", one or two
     * otherwise, or the text when it can't be read.
     *
     * @return list<array{0: string, 1: array{0: int, 1: int, 2: int, 3: list<int|string>}}|string>
     */
    private static function npmComparison(string $operator, string $version, ?string $text = null): array
    {
        $text ??= $operator.$version;
        $operator = $operator === '==' ? '=' : $operator;

        if (preg_match('/^v?(?:(\d{1,15})|[xX*])(?:\.(?:(\d{1,15})|[xX*])(?:\.(?:(\d{1,15})|[xX*]))?)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/', trim($version), $m) !== 1) {
            return trim($version) === '' && $operator === '' ? [] : [$text];
        }

        // How many leading parts are numbers: "1.2.x" names two.
        $given = 0;
        foreach ([1, 2, 3] as $i) {
            if (($m[$i] ?? '') === '') {
                break;
            }
            $given++;
        }

        if ($given === 3) {
            $full = self::npmParse($version);

            // A pre-release on a partial version ("1.2-beta") isn't SemVer.
            return $full === null ? [$text] : [[$operator === '' ? '=' : $operator, $full]];
        }

        if (preg_match('/[-+]/', $version) === 1) {
            return [$text];
        }

        $parts = [(int) ($m[1] ?? 0), (int) ($m[2] ?? 0), 0];
        $floor = [$given > 0 ? $parts[0] : 0, $given > 1 ? $parts[1] : 0, 0, [0]];
        $next = match ($given) {
            0 => null,
            1 => [$parts[0] + 1, 0, 0, [0]],
            default => [$parts[0], $parts[1] + 1, 0, [0]],
        };

        // "*" (or "x"): anything; and nothing is below or above everything.
        if ($next === null) {
            return match ($operator) {
                '', '=', '>=', '<=' => [],
                '!=' => [$text],
                default => [['<', [0, 0, 0, [0]]]],
            };
        }

        return match ($operator) {
            '', '=' => [['>=', $floor], ['<', $next]],
            '<' => [['<', $floor]],
            '<=' => [['<', $next]],
            '>' => [['>=', $next]],
            '>=' => [['>=', $floor]],
            default => [$text],
        };
    }

    /**
     * The same range written as plain comparisons on full versions, so the
     * bounds fixedIn() reads are releases ("<=1.2" becomes "<1.3.0-0").
     */
    private static function npmCanonical(string $constraint): string
    {
        $ranges = [];

        foreach (self::npmRange($constraint) as $group) {
            $ranges[] = $group === [] ? '>=0.0.0-0' : implode(' ', array_map(
                fn (array|string $comparison): string => is_string($comparison) ? $comparison : $comparison[0].self::npmFormat($comparison[1]),
                $group,
            ));
        }

        return implode(' || ', $ranges);
    }

    /**
     * @param array{0: int, 1: int, 2: int, 3: list<int|string>} $version
     */
    private static function npmFormat(array $version): string
    {
        return $version[0].'.'.$version[1].'.'.$version[2].($version[3] !== [] ? '-'.implode('.', $version[3]) : '');
    }
}
