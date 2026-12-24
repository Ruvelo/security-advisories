<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Ruvelo\SecurityAdvisories\Advisory;
use Ruvelo\SecurityAdvisories\AdvisoryMatch;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Exceptions\PackagesUnreadable;
use Ruvelo\SecurityAdvisories\Exceptions\SecurityAdvisoriesException;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAdvisories\InstalledPackage;
use Ruvelo\SecurityAdvisories\Packages\ComposerLockReader;
use Ruvelo\SecurityAdvisories\Packages\ExtensionList;
use Ruvelo\SecurityAdvisories\Packages\NpmLockReader;
use Ruvelo\SecurityAdvisories\Scanner;
use Ruvelo\SecurityAdvisories\Tests\Support\StubSource;

class PackageSourcesTest extends TestCase
{
    private const FIXTURES = __DIR__.'/../fixtures';

    /**
     * @param list<InstalledPackage>|null $packages
     */
    private function find(?array $packages, string $name): ?InstalledPackage
    {
        foreach ($packages ?? [] as $package) {
            if ($package->name === $name) {
                return $package;
            }
        }

        return null;
    }

    public function testComposerLockWithDevPackagesFlagged(): void
    {
        $packages = (new ComposerLockReader(self::FIXTURES.'/composer.lock'))->packages();

        $this->assertCount(73, (array) $packages);
        $livewire = $this->find($packages, 'livewire/livewire');
        $this->assertSame('3.6.2', $livewire?->version, 'The v prefix is dropped');
        $this->assertSame(Ecosystem::Composer, $livewire->ecosystem);
        $this->assertFalse($livewire->isDev);
        $this->assertTrue($this->find($packages, 'phpunit/phpunit')?->isDev);
    }

    public function testComposerLockWithoutDevPackages(): void
    {
        $packages = (new ComposerLockReader(self::FIXTURES.'/composer.lock', includeDev: false))->packages();

        $this->assertCount(67, (array) $packages);
        $this->assertNull($this->find($packages, 'phpunit/phpunit'));
    }

    public function testNpmLockV3(): void
    {
        $packages = (new NpmLockReader(self::FIXTURES.'/package-lock.json'))->packages();

        $this->assertCount(38, (array) $packages);
        $this->assertSame(Ecosystem::Npm, ($packages[0] ?? null)?->ecosystem);
        $this->assertNotNull($this->find($packages, 'vite'));
    }

    public function testNpmLockV2KeepsScopedAndNestedNames(): void
    {
        $path = $this->write([
            'lockfileVersion' => 2,
            'packages' => [
                '' => ['name' => 'app', 'version' => '1.0.0'],
                'node_modules/@scope/pkg' => ['version' => '1.2.3'],
                'node_modules/a/node_modules/b' => ['version' => '2.0.0', 'dev' => true],
                'node_modules/b' => ['version' => '2.0.0'],
                'node_modules/linked' => ['link' => true, 'resolved' => 'packages/linked'],
                'packages/workspace' => ['version' => '0.0.1'],
            ],
        ]);

        $packages = (new NpmLockReader($path))->packages() ?? [];

        // The link is kept, for the Scanner to list as unchecked (see testNpmLockV3InstallsFromOutsideTheRegistry).
        $this->assertSame(['@scope/pkg@1.2.3', 'b@2.0.0', 'linked@link:packages/linked'], array_map(fn (InstalledPackage $p): string => $p->name.'@'.$p->version, $packages));
        $this->assertFalse($this->find($packages, 'b')?->isDev, 'A production copy wins over a dev copy');
        $this->assertCount(3, (new NpmLockReader($path, includeDev: false))->packages() ?? []);
    }

    public function testNpmLockV3InstallsFromOutsideTheRegistry(): void
    {
        $path = $this->write([
            'lockfileVersion' => 3,
            'packages' => [
                '' => ['name' => 'app', 'version' => '1.0.0'],
                'node_modules/registry' => ['version' => '1.0.0', 'resolved' => 'https://registry.npmjs.org/registry/-/registry-1.0.0.tgz'],
                'node_modules/private' => ['version' => '2.0.0', 'resolved' => 'https://npm.example.com/private/-/private-2.0.0.tgz'],
                'node_modules/bundled' => ['version' => '3.0.0', 'inBundle' => true],
                'node_modules/over-ssh' => ['version' => '4.17.15', 'resolved' => 'git+ssh://git@github.com/acme/over-ssh.git#1a2b3c4d'],
                'node_modules/over-https' => ['version' => '1.0.0', 'resolved' => 'git+https://deploy:s3cret@github.com/acme/over-https.git#5e6f7a8b', 'dev' => true],
                'node_modules/shorthand' => ['version' => '0.3.0', 'resolved' => 'github:acme/shorthand#9c0d1e2f'],
                'node_modules/tarball' => ['version' => '1.2.0', 'resolved' => 'file:vendor/tarball-1.2.0.tgz'],
                'node_modules/ui' => ['resolved' => 'packages/ui', 'link' => true],
                'packages/ui' => ['name' => 'ui', 'version' => '0.1.0'],
            ],
        ]);

        $packages = (new NpmLockReader($path))->packages() ?? [];

        $this->assertSame([
            'registry@1.0.0',
            'private@2.0.0',
            'bundled@3.0.0',
            'over-ssh@git+ssh://github.com/acme/over-ssh.git#1a2b3c4d',
            'over-https@git+https://github.com/acme/over-https.git#5e6f7a8b',
            'shorthand@github:acme/shorthand#9c0d1e2f',
            'tarball@file:vendor/tarball-1.2.0.tgz',
            'ui@link:packages/ui',
        ], array_map(fn (InstalledPackage $p): string => $p->name.'@'.$p->version, $packages), 'Credentials never reach the report');

        // Listed as unchecked, never matched as the registry release their package.json names.
        $scanner = new Scanner([new NpmLockReader($path)], [new StubSource([Ecosystem::Npm], fn (array $packages): array => array_map(
            fn (InstalledPackage $p): AdvisoryMatch => new AdvisoryMatch($p, new Advisory('GHSA-any', Ecosystem::Npm, $p->name, 'Anything')),
            $packages,
        ))]);
        $report = $scanner->scan();

        $this->assertSame(['bundled', 'private', 'registry'], $this->sortedNames($report->findings));
        $this->assertSame(['over-https', 'over-ssh', 'shorthand', 'tarball', 'ui'], $this->sortedNames(array_map(fn ($u) => $u->package, $report->unchecked)));
        $this->assertTrue($report->isComplete());
        $this->assertStringContainsString('not a registry release', $report->unchecked[0]->reason);

        $ui = array_values(array_filter($report->unchecked, fn ($u): bool => $u->package->name === 'ui'))[0];
        $this->assertStringContainsString('A link to packages/ui', $ui->reason);
    }

    /**
     * @param list<Finding|InstalledPackage> $items
     * @return list<string>
     */
    private function sortedNames(array $items): array
    {
        $names = array_map(fn (Finding|InstalledPackage $item): string => $item instanceof InstalledPackage ? $item->name : $item->package, $items);
        sort($names);

        return $names;
    }

    public function testNpmLockV1(): void
    {
        $path = $this->write(['lockfileVersion' => 1, 'dependencies' => [
            'a' => ['version' => '1.0.0', 'dependencies' => ['b' => ['version' => '2.0.0', 'dev' => true]]],
            'local' => ['version' => 'file:../local'],
            'lodash-old' => ['version' => 'npm:lodash@4.17.15'],
            'scoped-old' => ['version' => 'npm:@scope/pkg@1.0.0-beta.1', 'dev' => true],
        ]]);

        $packages = (new NpmLockReader($path))->packages() ?? [];

        // An alias is the real package; a file or git install is kept, for the Scanner to list as unchecked.
        $this->assertSame(['a@1.0.0', 'b@2.0.0', 'local@file:../local', 'lodash@4.17.15', '@scope/pkg@1.0.0-beta.1'], array_map(fn (InstalledPackage $p): string => $p->name.'@'.$p->version, $packages));
        $this->assertTrue($this->find($packages, 'b')?->isDev);
        $this->assertCount(3, (new NpmLockReader($path, includeDev: false))->packages() ?? []);
    }

    public function testAMissingLockfileIsNull(): void
    {
        $this->assertNull((new ComposerLockReader('/nowhere/composer.lock'))->packages());
        $this->assertNull((new NpmLockReader('/nowhere/package-lock.json'))->packages());
        $this->assertTrue((new ComposerLockReader('/x'))->isRequired());
        $this->assertFalse((new NpmLockReader('/x'))->isRequired());
    }

    public function testABrokenLockfileIsATypedException(): void
    {
        try {
            (new ComposerLockReader($this->raw('{"packages": [')))->packages();
            $this->fail('No exception');
        } catch (PackagesUnreadable $e) {
            $this->assertInstanceOf(SecurityAdvisoriesException::class, $e);
            $this->assertStringContainsString('isn\'t valid JSON', $e->getMessage());
        }

        $this->expectException(PackagesUnreadable::class);
        $this->expectExceptionMessage('no "packages" list');
        (new ComposerLockReader($this->raw('{"content-hash": "x"}')))->packages();
    }

    public function testANpmLockWithNothingInItIsUnreadable(): void
    {
        $this->expectException(PackagesUnreadable::class);
        (new NpmLockReader($this->raw('{"name": "x"}')))->packages();
    }

    public function testAnInventoryFromTheAdapter(): void
    {
        $list = new ExtensionList(
            [
                ['name' => 'com_akeeba', 'version' => '9.1.0'],
                new InstalledPackage(Ecosystem::Extension, 'plg_system_x', '1.0.0', true),
            ],
            label: 'the Joomla extension list',
        );

        $packages = $list->packages();

        $this->assertSame(Ecosystem::Extension, $list->ecosystem());
        $this->assertSame('the Joomla extension list', $list->describe());
        $this->assertCount(2, $packages);
        $this->assertSame(Ecosystem::Extension, $packages[0]->ecosystem);
        $this->assertTrue($packages[1]->isDev);
    }

    /**
     * @param array<mixed> $data
     */
    private function write(array $data): string
    {
        return $this->raw((string) json_encode($data));
    }

    private function raw(string $contents): string
    {
        $path = tempnam(sys_get_temp_dir(), 'lock');
        $this->assertIsString($path);
        file_put_contents($path, $contents);
        $this->addToAssertionCount(0);
        register_shutdown_function(fn (): bool => @unlink($path));

        return $path;
    }
}
