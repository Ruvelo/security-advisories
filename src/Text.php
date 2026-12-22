<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories;

/**
 * Cleans what advisory feeds say before it reaches a terminal, an e-mail or
 * a dashboard. Titles and ids are still untrusted text: escape them for HTML
 * as usual. Internal.
 *
 * @internal
 */
final class Text
{
    /** Longer titles are cut: nothing legitimate needs more. */
    public const MAX_LENGTH = 500;

    /**
     * One line of plain text: control characters (terminal escapes, line
     * breaks) and bidirectional overrides become spaces, runs of space
     * collapse, invalid UTF-8 is replaced and the length is capped.
     */
    public static function line(string $text, int $max = self::MAX_LENGTH): string
    {
        if (preg_match('//u', $text) !== 1) {
            $text = function_exists('mb_scrub') ? mb_scrub($text, 'UTF-8') : (string) preg_replace('/[\x80-\xFF]/', '?', $text);
        }

        $text = (string) preg_replace('/[\x00-\x1F\x7F\x{80}-\x{9F}\x{200E}\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]+/u', ' ', $text);
        $text = trim((string) preg_replace('/\s{2,}/u', ' ', $text));

        if (preg_match_all('/./us', $text) > $max) {
            preg_match('/^.{'.($max - 1).'}/us', $text, $cut);
            $text = rtrim($cut[0] ?? '').'…';
        }

        return $text;
    }

    /**
     * An http(s) link with a host, or null: "javascript:", "data:" and
     * anything with spaces or control characters are dropped.
     */
    public static function url(?string $url): ?string
    {
        if ($url === null) {
            return null;
        }

        $url = trim($url);

        if (strlen($url) > 2048 || preg_match('#^https?://[^\s\x00-\x1F\x7F<>"\'`\\\\]+$#i', $url) !== 1) {
            return null;
        }

        $host = parse_url($url, PHP_URL_HOST);

        return is_string($host) && $host !== '' ? $url : null;
    }

    /**
     * @param list<string> $urls
     * @return list<string>
     */
    public static function urls(array $urls): array
    {
        return array_values(array_filter(array_map(self::url(...), $urls), fn (?string $url): bool => $url !== null));
    }
}
