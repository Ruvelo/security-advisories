<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Cli;

use Composer\InstalledVersions;
use Ruvelo\SecurityAdvisories\Exceptions\InvalidThreshold;
use Ruvelo\SecurityAdvisories\Http\JsonClient;
use Ruvelo\SecurityAdvisories\IgnoreList;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAdvisories\Scanner;
use Ruvelo\SecurityAdvisories\Threshold;
use Throwable;

/**
 * vendor/bin/security-advisories: checks a PHP project's composer.lock and
 * JavaScript lockfile from the command line, for any framework or none.
 *
 * Exit codes: 0 nothing found, 1 a finding reached --fail-on (any, by
 * default), 2 the check was incomplete, 3 a usage or internal error.
 *
 * @internal The command line is the interface; this class may change.
 */
final class Command
{
    public const CLEAN = 0;
    public const VULNERABLE = 1;
    public const INCOMPLETE = 2;
    public const ERROR = 3;

    public const FORMATS = ['table', 'json', 'sarif', 'github'];

    private const USAGE = <<<'TEXT'
        Usage: security-advisories [path] [options]

        Checks the Composer and npm packages a project has installed against
        published security advisories, and marks the ones exploited in the wild.

        Arguments:
          path                   The project directory (default: the current one)

        Options:
          --format=FORMAT        table (default), json, sarif or github
          --fail-on=LEVEL        Exit with 1 from: exploited, critical, high, medium or any (default)
          --no-dev               Leave dev packages out (by default, Composer's are checked when installed)
          --source=SOURCE        valtry (default: Valtry's signed API, public feeds as fallback) or public
          --no-ignore            Report what composer.json's config.audit.ignore lists, too
          -h, --help             Show this help
          -V, --version          Show the version

        Exit codes: 0 nothing found, 1 vulnerable, 2 the check was incomplete,
        3 a usage or internal error.

        TEXT;

    /** @var resource */
    private $stdout;

    /** @var resource */
    private $stderr;

    /**
     * @param resource|null $stdout
     * @param resource|null $stderr
     * @param array<string, string> $env GITHUB_STEP_SUMMARY, for --format=github; the process's environment by default
     */
    public function __construct(
        private readonly ?JsonClient $http = null,
        $stdout = null,
        $stderr = null,
        private readonly ?array $env = null,
        private readonly ?string $cwd = null,
    ) {
        $this->stdout = $stdout ?? STDOUT;
        $this->stderr = $stderr ?? STDERR;
    }

    /**
     * @param list<string> $argv The arguments, without the script name
     */
    public function run(array $argv): int
    {
        try {
            $options = $this->options($argv);
        } catch (Usage $e) {
            fwrite($this->stderr, $e->getMessage()."\n\nRun security-advisories --help for the options.\n");

            return self::ERROR;
        }

        if ($options['help']) {
            fwrite($this->stdout, self::USAGE);

            return self::CLEAN;
        }

        if ($options['version']) {
            fwrite($this->stdout, 'security-advisories '.self::version()."\n");

            return self::CLEAN;
        }

        try {
            $report = Scanner::forProject(
                $options['path'],
                $this->http,
                includeDev: $options['dev'] ? null : false,
                source: $options['source'],
            )->scan();

            if ($options['ignore']) {
                $report = $report->ignoring(IgnoreList::fromComposerJson($options['path'].'/composer.json'));
            }

            $output = new Output($report, $options['path'], $this->cwd ?? (getcwd() ?: $options['path']), self::version());

            match ($options['format']) {
                'json' => fwrite($this->stdout, $output->json()),
                'sarif' => fwrite($this->stdout, $output->sarif()),
                'github' => $this->github($output),
                default => fwrite($this->stdout, $output->table()),
            };
        } catch (Throwable $e) {
            fwrite($this->stderr, 'security-advisories: '.$e->getMessage()."\n");

            return self::ERROR;
        }

        return self::code($report, $options['threshold']);
    }

    public static function code(Report $report, Threshold $threshold): int
    {
        if ($report->failsOn($threshold)) {
            return self::VULNERABLE;
        }

        return $report->isComplete() ? self::CLEAN : self::INCOMPLETE;
    }

    public static function version(): string
    {
        if (class_exists(InstalledVersions::class) && InstalledVersions::isInstalled('ruvelo/security-advisories')) {
            return InstalledVersions::getPrettyVersion('ruvelo/security-advisories') ?? 'dev';
        }

        return 'dev';
    }

    private function github(Output $output): void
    {
        fwrite($this->stdout, $output->github());

        $summary = ($this->env ?? getenv())['GITHUB_STEP_SUMMARY'] ?? null;

        if (is_string($summary) && $summary !== '') {
            file_put_contents($summary, $output->markdown(), FILE_APPEND);
        }
    }

    /**
     * @param list<string> $argv
     * @return array{path: string, format: string, threshold: Threshold, dev: bool, source: string|null, ignore: bool, help: bool, version: bool}
     *
     * @throws Usage
     */
    private function options(array $argv): array
    {
        $options = ['path' => null, 'format' => 'table', 'threshold' => Threshold::Any, 'dev' => true, 'source' => null, 'ignore' => true, 'help' => false, 'version' => false];

        for ($i = 0; $i < count($argv); $i++) {
            $arg = $argv[$i];

            if (preg_match('/^--(format|fail-on|source)(?:=(.*))?$/s', $arg, $m) === 1) {
                $value = $m[2] ?? $argv[++$i] ?? throw new Usage("--{$m[1]} needs a value.");

                match ($m[1]) {
                    'format' => $options['format'] = in_array($value, self::FORMATS, true) ? $value : throw new Usage("\"{$value}\" isn't a format. Use table, json, sarif or github."),
                    'fail-on' => $options['threshold'] = $this->threshold($value),
                    default => $options['source'] = in_array($value, [Scanner::SOURCE_VALTRY, Scanner::SOURCE_PUBLIC], true) ? $value : throw new Usage("\"{$value}\" isn't a source. Use valtry or public."),
                };
            } elseif ($arg === '--no-dev') {
                $options['dev'] = false;
            } elseif ($arg === '--no-ignore') {
                $options['ignore'] = false;
            } elseif ($arg === '-h' || $arg === '--help') {
                $options['help'] = true;
            } elseif ($arg === '-V' || $arg === '--version') {
                $options['version'] = true;
            } elseif (str_starts_with($arg, '-')) {
                throw new Usage("Unknown option {$arg}.");
            } elseif ($options['path'] !== null) {
                throw new Usage('Give one project directory at most.');
            } else {
                $options['path'] = $arg;
            }
        }

        $path = rtrim($options['path'] ?? ($this->cwd ?? (getcwd() ?: '.')), '/\\') ?: '/';

        if (! $options['help'] && ! $options['version'] && ! is_dir($path)) {
            throw new Usage("{$path} isn't a directory.");
        }

        $options['path'] = $path;

        return $options;
    }

    /**
     * @throws Usage
     */
    private function threshold(string $value): Threshold
    {
        try {
            return Threshold::parse($value);
        } catch (InvalidThreshold $e) {
            throw new Usage($e->getMessage());
        }
    }
}
