<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Cli;

use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAdvisories\Packages\NpmLockfiles;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAdvisories\Severity;
use Ruvelo\SecurityAdvisories\Text;

/**
 * A report as the command line prints it: a table, JSON, SARIF 2.1.0 for
 * code scanning, or GitHub Actions annotations with a Markdown summary.
 *
 * @internal
 */
final class Output
{
    public const HOMEPAGE = 'https://github.com/Ruvelo/security-advisories';

    /** @var array<string, string> Ecosystem value => lockfile path */
    private array $lockfiles = [];

    /** @var array<string, string|false> Lockfile path => contents */
    private array $contents = [];

    public function __construct(
        private readonly Report $report,
        private readonly string $directory,
        private readonly string $cwd,
        private readonly string $version = 'dev',
    ) {
        $this->lockfiles[Ecosystem::Composer->value] = $directory.'/composer.lock';
        $this->lockfiles[Ecosystem::Npm->value] = $directory.'/package-lock.json';

        foreach (NpmLockfiles::READ as $file) {
            if (is_file($directory.'/'.$file)) {
                $this->lockfiles[Ecosystem::Npm->value] = $directory.'/'.$file;
                break;
            }
        }
    }

    public function json(): string
    {
        return json_encode($this->report->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)."\n";
    }

    public function table(): string
    {
        $report = $this->report;
        $out = '';

        if ($report->isClean()) {
            if ($report->packageCount() > 0) {
                $out .= 'No known vulnerabilities in '.$this->scope().', checked '.$this->source().".\n";
            } elseif ($report->isComplete()) {
                $out .= "No packages found to check.\n";
            }
        } else {
            $rows = [['', 'Package', 'Installed', 'Fixed in', 'Advisory']];
            $extra = [];
            foreach ($report->findings as $i => $finding) {
                $rows[] = [
                    $this->label($finding),
                    self::clean($finding->package).($finding->ecosystem === Ecosystem::Npm ? ' (npm)' : '').($finding->isDev ? ' (dev)' : ''),
                    self::clean($finding->installed),
                    $finding->isMalicious() ? 'remove it' : self::clean($finding->fixedIn ?? '-'),
                    self::clean($finding->advisoryId).' '.self::cut($finding->title, 70),
                ];
                $extra[$i + 1] = $this->details($finding);
            }

            $widths = [];
            foreach ($rows as $row) {
                foreach ($row as $c => $cell) {
                    $widths[$c] = max($widths[$c] ?? 0, self::width($cell));
                }
            }

            foreach ($rows as $r => $row) {
                $line = '';
                foreach ($row as $c => $cell) {
                    $line .= $c === 4 ? $cell : $cell.str_repeat(' ', $widths[$c] - self::width($cell) + 2);
                }
                $out .= rtrim($line)."\n";

                foreach ($extra[$r] ?? [] as $detail) {
                    $out .= str_repeat(' ', array_sum(array_slice($widths, 0, 4)) + 8).$detail."\n";
                }
            }

            $out .= "\n".$this->summary()."\n";
            if (($malicious = $report->malicious()[0] ?? null) !== null) {
                $out .= 'Malicious package: remove '.self::clean($malicious->package)." today.\n";
            }
            if (($exploited = array_values(array_filter($report->exploited(), fn (Finding $f): bool => ! $f->isMalicious()))[0] ?? null) !== null) {
                $out .= 'Update '.self::clean($exploited->package).($exploited->fixedIn !== null && ! str_starts_with($exploited->fixedIn, '>') ? ' to '.self::clean($exploited->fixedIn).' or later' : '')." today.\n";
            }
            $out .= 'Checked '.$this->scope().' '.$this->source().".\n";
        }

        if ($report->ignored !== []) {
            $out .= "\nIgnored (".count($report->ignored)."):\n";
            foreach ($report->ignored as $item) {
                $out .= '  '.self::clean($item->finding->package.' '.$item->finding->installed.' '.$item->finding->advisoryId)
                    .($item->ignore->reason !== null ? ': '.self::clean($item->ignore->reason) : '')
                    .($item->ignore->until !== null ? ' (until '.$item->ignore->until->format('Y-m-d').')' : '')."\n";
            }
        }

        if ($report->unchecked !== []) {
            $out .= "\nNot checked (".count($report->unchecked)."):\n";
            foreach ($report->unchecked as $item) {
                $out .= '  '.self::clean($item->package->name.' '.$item->package->version).': '.self::clean($item->reason)."\n";
            }
        }

        if ($report->notes !== []) {
            $out .= "\nNotes:\n";
            foreach ($report->notes as $note) {
                $out .= '  - '.self::clean($note->message)."\n";
            }
        }

        if (! $report->isComplete()) {
            $out .= "\nThe check is incomplete:\n";
            foreach ($report->problems as $problem) {
                $out .= '  ! '.self::clean($problem)."\n";
            }
        }

        return $out;
    }

    /**
     * SARIF 2.1.0, as GitHub code scanning and other tools read it: one rule
     * per advisory, one result per finding, located at the lockfile.
     */
    public function sarif(): string
    {
        $rules = [];
        $results = [];

        foreach ($this->report->findings as $finding) {
            $rules[$finding->advisoryId] ??= array_filter([
                'id' => $finding->advisoryId,
                'shortDescription' => ['text' => $finding->title],
                'helpUri' => $finding->link,
                'help' => ['text' => $finding->title.($finding->link !== null ? "\n\n".$finding->link : '')],
                'properties' => [
                    'tags' => array_values(array_filter(['security', 'dependency', $finding->ecosystem->value, $finding->isMalicious() ? 'malicious' : null, $finding->isExploited() ? 'exploited' : null])),
                    'security-severity' => $this->securitySeverity($finding),
                ],
            ], fn (mixed $value): bool => $value !== null);

            $results[] = [
                'ruleId' => $finding->advisoryId,
                'level' => $this->level($finding),
                'message' => ['text' => $this->message($finding)],
                'locations' => [[
                    'physicalLocation' => [
                        'artifactLocation' => ['uri' => $this->uri($finding->ecosystem)],
                        'region' => ['startLine' => $this->line($finding)],
                    ],
                ]],
                'partialFingerprints' => ['packageAdvisory' => $finding->key()],
            ];
        }

        return json_encode([
            '$schema' => 'https://json.schemastore.org/sarif-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [[
                'tool' => ['driver' => [
                    'name' => 'security-advisories',
                    'version' => $this->version,
                    'informationUri' => self::HOMEPAGE,
                    'rules' => array_values($rules),
                ]],
                'results' => $results,
            ]],
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)."\n";
    }

    /**
     * GitHub Actions workflow commands: an annotation per finding on its
     * lockfile, then problems and notes, then the one-line summary.
     */
    public function github(): string
    {
        $out = '';

        foreach ($this->report->findings as $finding) {
            $level = match ($this->level($finding)) {
                'error' => 'error',
                'warning' => 'warning',
                default => 'notice',
            };
            $out .= '::'.$level.' file='.self::property($this->uri($finding->ecosystem)).',line='.$this->line($finding)
                .',title='.self::property($finding->package.': '.$finding->advisoryId).'::'.self::data($this->message($finding))."\n";
        }

        foreach ($this->report->problems as $problem) {
            $out .= '::warning title=Check incomplete::'.self::data($problem)."\n";
        }

        foreach ($this->report->notes as $note) {
            $out .= '::notice::'.self::data($note->message)."\n";
        }

        return $out.($this->report->isClean()
            ? 'No known vulnerabilities in '.$this->scope().', checked '.$this->source().".\n"
            : $this->summary().' Checked '.$this->scope().' '.$this->source().".\n");
    }

    /**
     * The Markdown summary for $GITHUB_STEP_SUMMARY.
     */
    public function markdown(): string
    {
        $report = $this->report;
        $md = "## Security advisories\n\n";

        if ($report->isClean()) {
            $md .= 'No known vulnerabilities in '.$this->scope().', checked '.$this->source().".\n";
        } else {
            $md .= '**'.self::md($this->summary())."**\n\n| | Package | Installed | Fixed in | Advisory |\n|---|---|---|---|---|\n";

            foreach ($report->findings as $finding) {
                $title = self::md(self::cut($finding->title, 100));
                $md .= '| '.self::md($this->label($finding)).' | '.self::md($finding->package).' | '.self::md($finding->installed)
                    .' | '.($finding->isMalicious() ? 'remove it' : self::md($finding->fixedIn ?? '–'))
                    .' | '.($finding->link !== null ? '['.$title.']('.self::url($finding->link).')' : $title)
                    .($finding->cve !== null ? ' · '.self::md($finding->cve) : '')
                    .(($details = $this->details($finding)) !== [] ? '<br>'.self::md(implode(' ', $details)) : '')." |\n";
            }

            $md .= "\nChecked ".$this->scope().' '.$this->source().".\n";
        }

        foreach (['Ignored' => array_map(fn ($item): string => $item->finding->package.' '.$item->finding->installed.' '.$item->finding->advisoryId.($item->ignore->reason !== null ? ': '.$item->ignore->reason : '').($item->ignore->until !== null ? ' (until '.$item->ignore->until->format('Y-m-d').')' : ''), $report->ignored),
            'Not checked' => array_map(fn ($item): string => $item->package->name.' '.$item->package->version.': '.$item->reason, $report->unchecked),
            'Notes' => array_map(fn ($note): string => $note->message, $report->notes),
            'The check is incomplete' => $report->problems] as $heading => $lines) {
            if ($lines !== []) {
                $md .= "\n**{$heading}**\n\n".implode('', array_map(fn (string $line): string => '- '.self::md($line)."\n", $lines));
            }
        }

        return $md."\n";
    }

    private function summary(): string
    {
        $parts = [];
        foreach ($this->report->counts() as $kind => $count) {
            $parts[] = $count.' '.match ($kind) {
                'malicious' => $count === 1 ? 'malicious package' : 'malicious packages',
                'exploited' => 'exploited in the wild',
                'not_rated' => 'unrated',
                default => $kind,
            };
        }

        $total = count($this->report->findings);
        $packages = count($this->report->affectedPackages());

        return $total.' '.($total === 1 ? 'vulnerability' : 'vulnerabilities').' in '.$packages.' '.($packages === 1 ? 'package' : 'packages').': '.implode(', ', $parts).'.';
    }

    /**
     * @return list<string>
     */
    private function details(Finding $finding): array
    {
        if ($finding->isMalicious()) {
            return ['Malicious package: remove it.'];
        }

        if ($finding->exploited === null) {
            return [];
        }

        $kev = $finding->exploited;
        $line = 'In CISA KEV since '.$kev->dateAdded->format('Y-m-d');

        if ($kev->dueDate !== null) {
            $line .= $kev->isOverdue($this->report->checkedAt) ? ', overdue since '.$kev->dueDate->format('Y-m-d') : ', patch by '.$kev->dueDate->format('Y-m-d');
        }

        return [$line.($kev->ransomware ? ', used by ransomware' : '').'.'];
    }

    private function label(Finding $finding): string
    {
        return match (true) {
            $finding->isMalicious() => 'MALICIOUS',
            $finding->isExploited() => 'EXPLOITED',
            default => $finding->severity->label(),
        };
    }

    private function level(Finding $finding): string
    {
        if ($finding->isExploited() || $finding->isMalicious()) {
            return 'error';
        }

        return match ($finding->severity) {
            Severity::Critical, Severity::High => 'error',
            Severity::Medium, Severity::NotRated => 'warning',
            Severity::Low => 'note',
        };
    }

    /**
     * GitHub's scale: 9.0 and up is critical, 7.0 high, 4.0 medium.
     */
    private function securitySeverity(Finding $finding): string
    {
        if ($finding->isExploited() || $finding->isMalicious()) {
            return '10.0';
        }

        return match ($finding->severity) {
            Severity::Critical => '9.5',
            Severity::High => '8.0',
            Severity::Medium => '5.5',
            Severity::NotRated => '5.0',
            Severity::Low => '2.0',
        };
    }

    private function message(Finding $finding): string
    {
        $text = $finding->package.' '.$finding->installed.': '.$finding->title.($finding->cve !== null ? ' ('.$finding->cve.')' : '').'.';

        if ($finding->isMalicious()) {
            return $text.' Malicious package: remove it.';
        }

        $text .= $finding->fixedIn !== null ? (str_starts_with($finding->fixedIn, '>') ? ' Fixed after '.substr($finding->fixedIn, 1).'.' : ' Fixed in '.$finding->fixedIn.'.') : ' No fixed version listed.';

        return $text.(($details = $this->details($finding)) !== [] ? ' '.implode(' ', $details) : '').($finding->link !== null ? ' '.$finding->link : '');
    }

    /**
     * The lockfile, relative to the working directory when it's inside it
     * (as code scanning expects: relative to the repository).
     */
    private function uri(Ecosystem $ecosystem): string
    {
        $path = $this->lockfiles[$ecosystem->value] ?? $this->directory.'/composer.lock';
        $base = rtrim((string) (realpath($this->cwd) ?: $this->cwd), '/').'/';
        $real = realpath($path) ?: $path;

        return str_starts_with($real, $base) ? substr($real, strlen($base)) : $real;
    }

    /**
     * Where the package sits in its lockfile; 1 when it can't be found.
     */
    private function line(Finding $finding): int
    {
        $path = $this->lockfiles[$finding->ecosystem->value] ?? null;

        if ($path === null) {
            return 1;
        }

        $this->contents[$path] ??= is_file($path) ? @file_get_contents($path) : false;
        $contents = $this->contents[$path];

        if (! is_string($contents)) {
            return 1;
        }

        $name = json_encode($finding->package, JSON_UNESCAPED_SLASHES) ?: '""';
        foreach (['"node_modules/'.substr($name, 1), '"name": '.$name, $name] as $needle) {
            if (($at = strpos($contents, $needle)) !== false) {
                return substr_count($contents, "\n", 0, $at) + 1;
            }
        }

        return 1;
    }

    private function scope(): string
    {
        $parts = [];
        foreach (Ecosystem::cases() as $ecosystem) {
            if (($count = $this->report->packageCount($ecosystem)) > 0) {
                $parts[] = $count.' '.$ecosystem->label();
            }
        }

        return ($parts === [] ? '0' : implode(' and ', $parts)).' '.($this->report->packageCount() === 1 ? 'package' : 'packages');
    }

    private function source(): string
    {
        return 'via '.match ($this->report->source) {
            'valtry' => 'Valtry, signed',
            'mixed' => 'Valtry, signed, and public feeds',
            default => 'public feeds',
        };
    }

    private static function width(string $text): int
    {
        return (int) preg_match_all('/./us', $text);
    }

    private static function clean(string $text): string
    {
        return Text::line($text);
    }

    private static function cut(string $text, int $max): string
    {
        return Text::line($text, $max);
    }

    /**
     * Workflow command data: %, CR and LF are escaped.
     */
    private static function data(string $text): string
    {
        return str_replace(['%', "\r", "\n"], ['%25', '%0D', '%0A'], Text::line($text, 2000));
    }

    /**
     * Workflow command property values: also : and ,.
     */
    private static function property(string $text): string
    {
        return str_replace([':', ','], ['%3A', '%2C'], self::data($text));
    }

    /**
     * Feed text in Markdown: nothing in it formats, links or breaks a table.
     */
    private static function md(string $text): string
    {
        return (string) preg_replace('/([\\\\`*_{}\[\]()#+!|~<>])/', '\\\\$1', Text::line($text));
    }

    private static function url(string $url): string
    {
        return str_replace([' ', '(', ')', '<', '>'], ['%20', '%28', '%29', '%3C', '%3E'], $url);
    }
}
