<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\InstalledPackage;
use Ruvelo\SecurityAdvisories\Packages\BunLockReader;
use Ruvelo\SecurityAdvisories\Packages\NpmLockfiles;
use Ruvelo\SecurityAdvisories\Packages\NpmLockReader;
use Ruvelo\SecurityAdvisories\Packages\UnreadLockfile;
use Ruvelo\SecurityAdvisories\Scanner;
use Ruvelo\SecurityAdvisories\Tests\Support\StubSource;

/**
 * Which JavaScript lockfile a project has, and saying so when it isn't read.
 */
class JsLockfilesTest extends TestCase
{
    /** A bun.lock as Bun 1.2 writes it: JSON with trailing commas. */
    private const BUN_LOCK = <<<'LOCK'
        {
          "lockfileVersion": 1,
          "workspaces": {
            "": {
              "name": "halyard",
              "dependencies": {
                "axios": "^1.7.0",
                "ui": "workspace:*",
              },
              "devDependencies": {
                "@vitejs/plugin-vue": "^5.0.0",
              },
            },
            "packages/ui": {
              "name": "ui",
            },
          },
          "packages": {
            "@vitejs/plugin-vue": ["@vitejs/plugin-vue@5.2.1", "", { "peerDependencies": { "vite": "^5.0.0 || ^6.0.0", "vue": "^3.2.25" } }, "sha512-cxh314tzaWwOLqVes2gnnCtvBDcM1UMdn+iFR+UjAn411dPT3tOmqrJjbMd7koZpMAmBM/GqeV4n9ge7JSiJJQ=="],

            "axios": ["axios@1.7.9", "", { "dependencies": { "follow-redirects": "^1.15.6", "form-data": "^4.0.0" } }, "sha512-LhLcE7Hbiryz8oMDdDptSrWowmB4Bl6RCt6sIJKpRB4XtVf0iEgewX3au/pJqm+Py1kCASkb/FFKjxQaLtxJvg=="],

            "form-data": ["form-data@4.0.0", "", { "dependencies": { "asynckit": "^0.4.0" } }, "sha512-ETEklSGi5t0QMZuiXoA/Q6vcnxcLQP5vdugSpuAyi6SVGi2clPPp+xgEhuMaHC+zGgn31Kd235W35f7Hykkaww=="],

            "axios/form-data": ["form-data@4.0.0", "", {}, "sha512-ETEklSGi5t0QMZuiXoA/Q6vcnxcLQP5vdugSpuAyi6SVGi2clPPp+xgEhuMaHC+zGgn31Kd235W35f7Hykkaww=="],

            "lib": ["lib@github:acme/lib#1a2b3c4", { "description": "Odd, isn't it: \"quoted\", ]" }, "acme-lib-1a2b3c4"],

            "ui": ["ui@workspace:packages/ui"],
          }
        }
        LOCK;

    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/js-lockfiles-'.bin2hex(random_bytes(6));
        mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir.'/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->dir);
    }

    public function testShrinkwrapIsPreferredOverPackageLockAsNpmDoes(): void
    {
        $this->put('package-lock.json', json_encode(['lockfileVersion' => 3, 'packages' => ['node_modules/a' => ['version' => '1.0.0']]]));
        $this->put('npm-shrinkwrap.json', json_encode(['lockfileVersion' => 3, 'packages' => ['node_modules/a' => ['version' => '2.0.0']]]));

        $source = NpmLockfiles::in($this->dir);

        $this->assertInstanceOf(NpmLockReader::class, $source);
        $this->assertStringStartsWith('npm-shrinkwrap.json at ', $source->describe());
        $this->assertSame(['a@2.0.0'], $this->names($source->packages()));
    }

    public function testBunLock(): void
    {
        $this->put('bun.lock', self::BUN_LOCK);

        $source = NpmLockfiles::in($this->dir);

        $this->assertInstanceOf(BunLockReader::class, $source);
        $this->assertSame(
            ['@vitejs/plugin-vue@5.2.1', 'axios@1.7.9', 'form-data@4.0.0', 'lib@github:acme/lib#1a2b3c4', 'ui@workspace:packages/ui'],
            $this->names($source->packages()),
        );

        $report = (new Scanner([$source], [new StubSource([Ecosystem::Npm], fn (): array => [])]))->scan();

        $this->assertSame(['npm' => 5], $report->packages);
        $this->assertSame(['lib', 'ui'], array_map(fn ($u): string => $u->package->name, $report->unchecked));
        $this->assertStringContainsString('A link to packages/ui', $report->unchecked[1]->reason);
        $this->assertTrue($report->isComplete());
        $this->assertSame([], $report->notes);
    }

    public function testTrailingCommasAreStrippedOutsideStringsOnly(): void
    {
        $this->assertSame('{"a": [1, 2], "b": ", ]", "c": "\", }"}', BunLockReader::withoutTrailingCommas('{"a": [1, 2,], "b": ", ]", "c": "\", }",}'));
        $this->assertSame("{\"a\": {\"b\": 1\n  }\n}", BunLockReader::withoutTrailingCommas("{\"a\": {\"b\": 1,\n  },\n}"));
    }

    public function testABrokenBunLockIsANoteNotAProblem(): void
    {
        $this->put('bun.lock', '{"lockfileVersion": 1, "packages": {');

        $report = (new Scanner([NpmLockfiles::in($this->dir)], [new StubSource([Ecosystem::Npm], fn (): array => [])]))->scan();

        $this->assertTrue($report->isComplete());
        $this->assertSame([], $report->packages);
        $this->assertCount(1, $report->notes);
        $this->assertStringContainsString("npm packages weren't checked", $report->notes[0]->message);
    }

    public function testYarnPnpmAndBinaryBunLockfilesAreNotedNotSilentlySkipped(): void
    {
        foreach (['yarn.lock' => 'yarn audit', 'pnpm-lock.yaml' => 'pnpm audit', 'bun.lockb' => 'bun.lock'] as $file => $advice) {
            $this->put($file, 'anything');

            $source = NpmLockfiles::in($this->dir);
            $report = (new Scanner([$source], [new StubSource([Ecosystem::Npm], fn (): array => [])]))->scan();

            $this->assertInstanceOf(UnreadLockfile::class, $source);
            $this->assertTrue($report->isComplete(), 'A note, not a problem: nothing that passed before fails now');
            $this->assertCount(1, $report->notes, $file);
            $this->assertSame(Ecosystem::Npm, $report->notes[0]->ecosystem);
            $this->assertStringContainsString("{$file} isn't read and there is no package-lock.json, so npm packages weren't checked.", $report->notes[0]->message);
            $this->assertStringContainsString($advice, $report->notes[0]->message);

            unlink($this->dir.'/'.$file);
        }
    }

    public function testAPackageLockBesideAYarnLockIsReadWithoutANote(): void
    {
        $this->put('yarn.lock', 'anything');
        $this->put('package-lock.json', json_encode(['lockfileVersion' => 3, 'packages' => ['node_modules/a' => ['version' => '1.0.0']]]));

        $report = (new Scanner([NpmLockfiles::in($this->dir)], [new StubSource([Ecosystem::Npm], fn (): array => [])]))->scan();

        $this->assertSame(['npm' => 1], $report->packages);
        $this->assertSame([], $report->notes);
    }

    public function testNoLockfileAtAllSaysNothing(): void
    {
        $report = (new Scanner([NpmLockfiles::in($this->dir)], [new StubSource([Ecosystem::Npm], fn (): array => [])]))->scan();

        $this->assertSame([], $report->notes);
        $this->assertSame([], $report->problems);
    }

    public function testForProjectUsesThem(): void
    {
        $this->put('composer.lock', json_encode(['packages' => []]));
        $this->put('pnpm-lock.yaml', 'lockfileVersion: 9.0');

        $report = Scanner::forProject($this->dir, source: 'public', ecosystems: [Ecosystem::Npm])->scan();

        $this->assertCount(1, $report->notes);
        $this->assertStringContainsString('pnpm-lock.yaml', $report->notes[0]->message);
    }

    /**
     * @param list<InstalledPackage>|null $packages
     * @return list<string>
     */
    private function names(?array $packages): array
    {
        $names = array_map(fn (InstalledPackage $p): string => $p->name.'@'.$p->version, $packages ?? []);
        sort($names);

        return $names;
    }

    private function put(string $file, string|false $contents): void
    {
        file_put_contents($this->dir.'/'.$file, (string) $contents);
    }
}
