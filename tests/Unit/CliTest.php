<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Tests\Unit;

use DateTimeImmutable;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Ruvelo\SecurityAdvisories\Cli\Command;
use Ruvelo\SecurityAdvisories\Cli\Output;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAdvisories\Http\JsonClient;
use Ruvelo\SecurityAdvisories\KevEntry;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAdvisories\Severity;
use Ruvelo\SecurityAdvisories\Tests\Support\MockClient;

/**
 * vendor/bin/security-advisories, run on Halyard's lockfiles with the
 * recorded feeds.
 */
class CliTest extends TestCase
{
    private const FIXTURES = __DIR__.'/../fixtures';

    private string $dir;

    private MockClient $client;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/cli-'.bin2hex(random_bytes(6));
        mkdir($this->dir);
        copy(self::FIXTURES.'/composer.lock', $this->dir.'/composer.lock');
        copy(self::FIXTURES.'/package-lock.json', $this->dir.'/package-lock.json');
        $this->client = MockClient::feeds();

        // Installed with --no-dev: vendor/ has no Composer dev package.
        $lock = json_decode((string) file_get_contents(self::FIXTURES.'/composer.lock'), true);
        mkdir($this->dir.'/vendor/composer', 0o777, true);
        file_put_contents($this->dir.'/vendor/composer/installed.json', (string) json_encode(['packages' => $lock['packages'], 'dev' => false]));
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->dir));
    }

    /**
     * @param list<string> $args
     * @param array<string, string> $env
     * @return array{0: int, 1: string, 2: string}
     */
    private function cli(array $args, array $env = []): array
    {
        $out = fopen('php://memory', 'w+');
        $err = fopen('php://memory', 'w+');
        $this->assertIsResource($out);
        $this->assertIsResource($err);

        $code = (new Command(new JsonClient($this->client, new Psr17Factory(), new Psr17Factory()), $out, $err, $env, $this->dir))->run($args);

        rewind($out);
        rewind($err);

        return [$code, (string) stream_get_contents($out), (string) stream_get_contents($err)];
    }

    public function testATableExploitedFirst(): void
    {
        [$code, $out] = $this->cli(['--source=public']);

        $this->assertSame(Command::VULNERABLE, $code);
        $this->assertMatchesRegularExpression('/^EXPLOITED\s+livewire\/livewire\s+3\.6\.2\s+3\.6\.4\s+PKSA-/m', $out);
        $this->assertStringContainsString('In CISA KEV since 2026-03-20, overdue since 2026-04-03.', $out);
        $this->assertStringContainsString('13 vulnerabilities in 8 packages: 1 exploited in the wild, 2 critical, 4 high, 5 medium, 1 low.', $out);
        $this->assertStringContainsString('Update livewire/livewire to 3.6.4 or later today.', $out);
        $this->assertStringContainsString('Checked 67 Composer and 38 npm packages via public feeds.', $out);
        $this->assertLessThan(strpos($out, 'predis/predis'), strpos($out, 'livewire/livewire'));
        $this->assertSame([], $this->client->stray);
    }

    public function testDevPackagesAreCheckedWhenInstalledUnlessNoDev(): void
    {
        [, $installed] = $this->cli(['--source=public', '--format=json']);
        [, $noDev] = $this->cli(['--source=public', '--format=json', '--no-dev']);
        unlink($this->dir.'/vendor/composer/installed.json');
        [, $noVendor] = $this->cli(['--source=public', '--format=json']);

        $this->assertSame(['composer' => 67, 'npm' => 38], json_decode($installed, true)['packages'], 'Composer\'s dev packages aren\'t installed; npm\'s count');
        $this->assertSame(['composer' => 67, 'npm' => 3], json_decode($noDev, true)['packages']);
        $this->assertSame(['composer' => 73, 'npm' => 38], json_decode($noVendor, true)['packages'], 'without vendor/ to tell, every dev package counts');
    }

    public function testJson(): void
    {
        [$code, $out] = $this->cli([$this->dir, '--format', 'json', '--source=public']);
        $json = json_decode($out, true, 512, JSON_THROW_ON_ERROR);

        $this->assertSame(1, $code);
        $this->assertTrue($json['complete']);
        $this->assertCount(13, $json['findings']);
        $this->assertSame('livewire/livewire', $json['findings'][0]['package']);
        $this->assertSame([], $json['ignored']);
    }

    public function testSarif(): void
    {
        [$code, $out] = $this->cli(['--format=sarif', '--source=public']);
        $sarif = json_decode($out, true, 512, JSON_THROW_ON_ERROR);

        $this->assertSame(1, $code);
        $this->assertSame('2.1.0', $sarif['version']);
        $this->assertStringContainsString('sarif-2.1.0', $sarif['$schema']);
        $this->assertCount(1, $sarif['runs']);

        $driver = $sarif['runs'][0]['tool']['driver'];
        $this->assertSame('security-advisories', $driver['name']);
        $this->assertIsString($driver['version']);
        $ruleIds = array_column($driver['rules'], 'id');
        $this->assertSame(array_values(array_unique($ruleIds)), $ruleIds, 'one rule per advisory');

        $results = $sarif['runs'][0]['results'];
        $this->assertCount(13, $results);
        foreach ($results as $result) {
            $this->assertContains($result['ruleId'], $ruleIds);
            $this->assertContains($result['level'], ['error', 'warning', 'note']);
            $this->assertNotSame('', $result['message']['text']);
            $this->assertGreaterThanOrEqual(1, $result['locations'][0]['physicalLocation']['region']['startLine']);
        }

        $first = $results[0];
        $this->assertSame('error', $first['level']);
        $this->assertSame('composer.lock', $first['locations'][0]['physicalLocation']['artifactLocation']['uri']);
        $this->assertSame($this->lineOf('composer.lock', '"name": "livewire/livewire"'), $first['locations'][0]['physicalLocation']['region']['startLine']);
        $this->assertStringContainsString('livewire/livewire 3.6.2: ', $first['message']['text']);
        $this->assertStringContainsString('Fixed in 3.6.4.', $first['message']['text']);
        $rule = $driver['rules'][array_search($first['ruleId'], $ruleIds, true)];
        $this->assertSame('10.0', $rule['properties']['security-severity']);
        $this->assertContains('exploited', $rule['properties']['tags']);

        $npm = array_values(array_filter($results, fn (array $r): bool => $r['locations'][0]['physicalLocation']['artifactLocation']['uri'] === 'package-lock.json'));
        $this->assertNotSame([], $npm);
    }

    public function testGithubAnnotationsAndStepSummary(): void
    {
        $summary = $this->dir.'/summary.md';
        file_put_contents($summary, "Earlier step\n");

        [$code, $out] = $this->cli(['--format=github', '--source=public'], ['GITHUB_STEP_SUMMARY' => $summary]);

        $this->assertSame(1, $code);
        $lines = explode("\n", trim($out));
        $this->assertCount(14, $lines);
        $this->assertStringStartsWith('::error file=composer.lock,line='.$this->lineOf('composer.lock', '"name": "livewire/livewire"').',title=livewire/livewire%3A PKSA-', $lines[0]);
        $this->assertStringContainsString('::livewire/livewire 3.6.2: ', $lines[0]);
        $this->assertMatchesRegularExpression('/^::(error|warning|notice) file=package-lock\.json,line=\d+,/m', $out);
        $this->assertSame('13 vulnerabilities in 8 packages: 1 exploited in the wild, 2 critical, 4 high, 5 medium, 1 low. Checked 67 Composer and 38 npm packages via public feeds.', end($lines));

        $md = (string) file_get_contents($summary);
        $this->assertStringStartsWith("Earlier step\n## Security advisories\n", $md, 'appended, not replaced');
        $this->assertStringContainsString('| | Package | Installed | Fixed in | Advisory |', $md);
        $this->assertStringContainsString('| EXPLOITED | livewire/livewire | 3.6.2 | 3.6.4 | [Livewire is vulnerable', $md);
    }

    public function testGithubWithoutAStepSummaryStillAnnotates(): void
    {
        [$code, $out] = $this->cli(['--format=github', '--source=public'], []);

        $this->assertSame(1, $code);
        $this->assertStringStartsWith('::error ', $out);
    }

    public function testAllClearExitsWith0(): void
    {
        $this->lock(['packages' => [['name' => 'laravel/framework', 'version' => 'v13.35.0']]]);
        unlink($this->dir.'/package-lock.json');

        [$code, $out] = $this->cli(['--source=public']);

        $this->assertSame(Command::CLEAN, $code);
        $this->assertSame("No known vulnerabilities in 1 Composer package, checked via public feeds.\n", $out);
    }

    public function testAnIncompleteCheckExitsWith2(): void
    {
        $this->lock(['packages' => [['name' => 'laravel/framework', 'version' => 'v13.35.0']]]);
        $this->client = (new MockClient())->on('POST', 'api.osv.dev', (new MockClient())->json('', 503))->on('POST', 'packagist.org', (new MockClient())->json(['advisories' => []]));

        [$code, $out] = $this->cli(['--source=public']);

        $this->assertSame(Command::INCOMPLETE, $code);
        $this->assertStringContainsString("The check is incomplete:\n  ! OSV couldn't be reached", $out);
    }

    public function testFailOnIsAThreshold(): void
    {
        [$exploited] = $this->cli(['--source=public', '--fail-on=exploited']);
        $this->assertSame(1, $exploited);

        $this->lock(['packages' => [['name' => 'symfony/http-foundation', 'version' => 'v7.4.12']]]);
        unlink($this->dir.'/package-lock.json');

        [$high] = $this->cli(['--source=public', '--fail-on=high']);
        [$any] = $this->cli(['--source=public']);
        $this->assertSame(0, $high, 'a medium finding doesn\'t reach "high"');
        $this->assertSame(1, $any);
    }

    public function testUsageErrorsExitWith3(): void
    {
        foreach ([['--format=xml'], ['--fail-on=severe'], ['--source=elsewhere'], ['--colour'], [$this->dir.'/nowhere'], ['a', 'b'], ['--format']] as $args) {
            [$code, $out, $err] = $this->cli($args);

            $this->assertSame(Command::ERROR, $code, implode(' ', $args));
            $this->assertSame('', $out);
            $this->assertStringContainsString('--help', $err);
        }

        $this->assertSame([], $this->client->requests, 'nothing is asked when the command line is wrong');
    }

    public function testAnInternalErrorExitsWith3(): void
    {
        $closed = fopen('php://memory', 'w+');
        $err = fopen('php://memory', 'w+');
        $this->assertIsResource($closed);
        $this->assertIsResource($err);
        fclose($closed);

        $code = (new Command(new JsonClient($this->client, new Psr17Factory(), new Psr17Factory()), $closed, $err, [], $this->dir))->run(['--source=public']);

        rewind($err);
        $this->assertSame(Command::ERROR, $code);
        $this->assertStringStartsWith('security-advisories: ', (string) stream_get_contents($err));
    }

    public function testHelpAndVersion(): void
    {
        [$code, $out] = $this->cli(['--help']);
        $this->assertSame(0, $code);
        $this->assertStringContainsString('--format=FORMAT', $out);
        $this->assertStringContainsString('Exit codes: 0 nothing found, 1 vulnerable, 2 the check was incomplete,', $out);

        [$code, $out] = $this->cli(['-V']);
        $this->assertSame(0, $code);
        $this->assertStringStartsWith('security-advisories ', $out);
    }

    public function testComposerJsonIgnoresAreListed(): void
    {
        $livewire = json_decode($this->cli(['--source=public', '--format=json'])[1], true)['findings'][0];
        file_put_contents($this->dir.'/composer.json', (string) json_encode(['config' => ['audit' => ['ignore' => [$livewire['cve'] => 'Patched in our fork']]]]));

        [$code, $out] = $this->cli(['--source=public']);

        $this->assertSame(1, $code);
        $this->assertStringNotContainsString('EXPLOITED', $out);
        $this->assertStringContainsString("Ignored (1):\n  livewire/livewire 3.6.2 {$livewire['advisory_id']}: Patched in our fork", $out);

        [, $all] = $this->cli(['--source=public', '--no-dev', '--no-ignore']);
        $this->assertStringContainsString('EXPLOITED', $all);
    }

    public function testAMaliciousPackageSaysRemoveIt(): void
    {
        $this->lock(['packages' => []]);
        file_put_contents($this->dir.'/package-lock.json', (string) json_encode(['lockfileVersion' => 3, 'packages' => ['' => ['name' => 'app'], 'node_modules/colorz-ng' => ['version' => '1.0.4']]]));
        $client = new MockClient();
        $this->client = $client
            ->on('POST', 'packagist.org', $client->json(['advisories' => []]))
            ->on('POST', 'api.osv.dev/v1/querybatch', $client->json(['results' => [['vulns' => [['id' => 'MAL-2025-4242', 'modified' => '2025-09-09T00:00:00Z']]]]]))
            ->on('GET', 'api.osv.dev/v1/vulns/MAL-2025-4242', $client->json(['id' => 'MAL-2025-4242', 'summary' => 'Malicious code in colorz-ng (npm)', 'affected' => [['package' => ['name' => 'colorz-ng', 'ecosystem' => 'npm'], 'versions' => ['1.0.4']]]]));

        [$code, $out] = $this->cli(['--source=public']);

        $this->assertSame(1, $code);
        $this->assertMatchesRegularExpression('/^MALICIOUS\s+colorz-ng \(npm\)\s+1\.0\.4\s+remove it\s+MAL-2025-4242/m', $out);
        $this->assertStringContainsString('Malicious package: remove it.', $out);
        $this->assertStringContainsString('1 vulnerability in 1 package: 1 malicious package.', $out);
        $this->assertStringContainsString('Malicious package: remove colorz-ng today.', $out);
    }

    public function testAMaliciousPackageIsNamedNextToAnExploitedOne(): void
    {
        $exploited = new Finding(Ecosystem::Composer, 'livewire/livewire', '3.6.2', 'PKSA-1', 'RCE', Severity::Critical, fixedIn: '3.6.4', exploited: new KevEntry('CVE-2025-54068', 'Livewire RCE', new DateTimeImmutable('2026-03-20')), cve: 'CVE-2025-54068');
        $malicious = new Finding(Ecosystem::Npm, 'colorz-ng', '1.0.4', 'MAL-2025-4242', 'Malicious code', Severity::NotRated);
        $report = new Report([$exploited, $malicious], ['composer' => 1, 'npm' => 1], [Ecosystem::Composer, Ecosystem::Npm]);

        $out = (new Output($report, $this->dir, $this->dir))->table();

        $this->assertStringContainsString('Malicious package: remove colorz-ng today.', $out);
        $this->assertStringContainsString('Update livewire/livewire to 3.6.4 or later today.', $out);
    }

    public function testTheScriptRuns(): void
    {
        exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg(__DIR__.'/../../bin/security-advisories').' --version 2>&1', $output, $code);

        $this->assertSame(0, $code);
        $this->assertStringStartsWith('security-advisories ', $output[0] ?? '');

        exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg(__DIR__.'/../../bin/security-advisories').' --format=nope 2>&1', $output, $code);
        $this->assertSame(3, $code);
    }

    /**
     * A lockfile of its own, without the vendor/ that went with Halyard's.
     *
     * @param array<mixed> $data
     */
    private function lock(array $data): void
    {
        file_put_contents($this->dir.'/composer.lock', (string) json_encode($data));
        @unlink($this->dir.'/vendor/composer/installed.json');
    }

    private function lineOf(string $file, string $needle): int
    {
        $contents = (string) file_get_contents($this->dir.'/'.$file);

        return substr_count($contents, "\n", 0, (int) strpos($contents, $needle)) + 1;
    }
}
