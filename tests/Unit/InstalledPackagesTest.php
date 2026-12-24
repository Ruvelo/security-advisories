<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Tests\Unit;

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Http\JsonClient;
use Ruvelo\SecurityAdvisories\InstalledPackage;
use Ruvelo\SecurityAdvisories\Packages\ComposerLockReader;
use Ruvelo\SecurityAdvisories\Scanner;
use Ruvelo\SecurityAdvisories\Tests\Support\MockClient;

/**
 * What actually runs: vendor/composer/installed.json beside composer.lock.
 */
class InstalledPackagesTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/installed-'.bin2hex(random_bytes(6));
        mkdir($this->dir.'/vendor/composer', 0o777, true);
        $this->json('composer.lock', [
            'packages' => [['name' => 'laravel/framework', 'version' => 'v12.1.0'], ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.2']],
            'packages-dev' => [['name' => 'spatie/laravel-ignition', 'version' => '2.4.0'], ['name' => 'phpunit/phpunit', 'version' => '11.5.0']],
        ]);
    }

    protected function tearDown(): void
    {
        exec('rm -rf '.escapeshellarg($this->dir));
    }

    public function testDevPackagesOnlyWhenInstalledComposer2(): void
    {
        // composer install --no-dev: no dev package in vendor/.
        $this->installed(['packages' => [['name' => 'laravel/framework', 'version' => 'v12.1.0'], ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.2']], 'dev' => false, 'dev-package-names' => ['phpunit/phpunit', 'spatie/laravel-ignition']]);

        $this->assertSame(['laravel/framework@12.1.0', 'guzzlehttp/guzzle@7.9.2'], $this->read(null));

        // A plain composer install: Ignition is there, and checked.
        $this->installed(['packages' => [['name' => 'laravel/framework', 'version' => 'v12.1.0'], ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.2'], ['name' => 'spatie/laravel-ignition', 'version' => '2.4.0'], ['name' => 'phpunit/phpunit', 'version' => '11.5.0']], 'dev' => true, 'dev-package-names' => ['phpunit/phpunit', 'spatie/laravel-ignition']]);

        $this->assertSame(['laravel/framework@12.1.0', 'guzzlehttp/guzzle@7.9.2', 'spatie/laravel-ignition@2.4.0', 'phpunit/phpunit@11.5.0'], $this->read(null));
    }

    public function testComposer1InstalledJsonIsAPlainList(): void
    {
        $this->installed([['name' => 'laravel/framework', 'version' => 'v12.1.0'], ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.2'], ['name' => 'spatie/laravel-ignition', 'version' => '2.4.0']]);

        $this->assertSame(['laravel/framework@12.1.0', 'guzzlehttp/guzzle@7.9.2', 'spatie/laravel-ignition@2.4.0'], $this->read(null));
    }

    public function testExplicitIncludeDevStillWins(): void
    {
        $this->installed(['packages' => [['name' => 'laravel/framework', 'version' => 'v12.1.0'], ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.2']], 'dev' => false]);

        $this->assertCount(4, $this->read(true));
        $this->assertCount(2, $this->read(false));
    }

    public function testWithoutInstalledJsonNullMeansEveryDevPackage(): void
    {
        $this->assertCount(4, $this->read(null), 'can\'t tell what is installed: check them all');
        $this->assertCount(4, (new ComposerLockReader($this->dir.'/composer.lock', null))->packages() ?? []);
    }

    public function testDriftIsANoteAndTheInstalledVersionIsChecked(): void
    {
        $this->installed(['packages' => [['name' => 'laravel/framework', 'version' => 'v12.0.1'], ['name' => 'spatie/laravel-ignition', 'version' => '2.4.0']], 'dev' => true]);

        $reader = new ComposerLockReader($this->dir.'/composer.lock', null, $this->dir.'/vendor/composer/installed.json');
        $packages = $reader->packages() ?? [];

        $this->assertSame(['laravel/framework@12.0.1', 'guzzlehttp/guzzle@7.9.2', 'spatie/laravel-ignition@2.4.0'], $this->names($packages));
        $this->assertCount(2, $reader->notes());
        $this->assertSame('composer.lock has laravel/framework 12.1.0, but vendor/ has 12.0.1: 12.0.1 was checked. Run composer install to match the lockfile.', $reader->notes()[0]->message);
        $this->assertSame('laravel/framework', $reader->notes()[0]->package);
        $this->assertStringContainsString('guzzlehttp/guzzle 7.9.2, but it isn\'t installed in vendor/', $reader->notes()[1]->message);
    }

    public function testMuchDriftIsOneNote(): void
    {
        $lock = ['packages' => []];
        for ($i = 0; $i < 8; $i++) {
            $lock['packages'][] = ['name' => "acme/p{$i}", 'version' => '1.0.0'];
        }
        $this->json('composer.lock', $lock);
        $this->installed(['packages' => array_map(fn (array $p): array => ['version' => '1.0.1'] + $p, $lock['packages'])]);

        $reader = new ComposerLockReader($this->dir.'/composer.lock', true, $this->dir.'/vendor/composer/installed.json');
        $reader->packages();

        $this->assertCount(1, $reader->notes());
        $this->assertStringContainsString('for 8 packages (acme/p0, acme/p1, acme/p2 and 5 more)', $reader->notes()[0]->message);
    }

    public function testABrokenInstalledJsonFallsBackToTheLockfileWithANote(): void
    {
        file_put_contents($this->dir.'/vendor/composer/installed.json', '{"packages": [');

        $reader = new ComposerLockReader($this->dir.'/composer.lock', null, $this->dir.'/vendor/composer/installed.json');

        $this->assertCount(4, $reader->packages() ?? []);
        $this->assertCount(1, $reader->notes());
        $this->assertStringContainsString('Versions were read from composer.lock alone.', $reader->notes()[0]->message);
    }

    public function testForProjectReadsVendorAndACustomVendorDir(): void
    {
        $this->json('composer.json', ['config' => ['vendor-dir' => 'lib/vendor']]);
        mkdir($this->dir.'/lib/vendor/composer', 0o777, true);
        file_put_contents($this->dir.'/lib/vendor/composer/installed.json', (string) json_encode(['packages' => [['name' => 'laravel/framework', 'version' => 'v12.0.1'], ['name' => 'guzzlehttp/guzzle', 'version' => '7.9.2']], 'dev' => false]));
        $client = new MockClient();
        $client->on('POST', 'packagist.org', $client->json(['advisories' => []]));

        $report = Scanner::forProject($this->dir, new JsonClient($client, new Psr17Factory(), new Psr17Factory()), includeDev: null, source: 'public', ecosystems: [Ecosystem::Composer])->scan();

        $this->assertSame($this->dir.'/lib/vendor', Scanner::vendorDir($this->dir));
        $this->assertSame(['composer' => 2], $report->packages, 'installed with --no-dev: no dev package checked');
        $this->assertCount(1, $report->notes);
        $this->assertStringContainsString('vendor/ has 12.0.1', $report->notes[0]->message);
        $this->assertStringContainsString('packages[]=laravel%2Fframework', (string) $client->requests[0]->getBody());

        $this->json('composer.json', ['config' => ['vendor-dir' => '/opt/app/vendor/']]);
        $this->assertSame('/opt/app/vendor', Scanner::vendorDir($this->dir));
        $this->assertSame('/nowhere/vendor', Scanner::vendorDir('/nowhere/'));
    }

    /**
     * @return list<string>
     */
    private function read(?bool $includeDev): array
    {
        return $this->names((new ComposerLockReader($this->dir.'/composer.lock', $includeDev, $this->dir.'/vendor/composer/installed.json'))->packages() ?? []);
    }

    /**
     * @param list<InstalledPackage> $packages
     * @return list<string>
     */
    private function names(array $packages): array
    {
        return array_map(fn (InstalledPackage $p): string => $p->name.'@'.$p->version, $packages);
    }

    /**
     * @param array<mixed> $data
     */
    private function installed(array $data): void
    {
        $this->json('vendor/composer/installed.json', $data);
    }

    /**
     * @param array<mixed> $data
     */
    private function json(string $file, array $data): void
    {
        file_put_contents($this->dir.'/'.$file, (string) json_encode($data));
    }
}
