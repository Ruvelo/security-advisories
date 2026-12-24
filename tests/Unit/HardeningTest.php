<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Tests\Unit;

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Ruvelo\SecurityAdvisories\Advisory;
use Ruvelo\SecurityAdvisories\AdvisoryMatch;
use Ruvelo\SecurityAdvisories\Cache\FileCache;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Exceptions\SourceUnavailable;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAdvisories\Http\CurlClient;
use Ruvelo\SecurityAdvisories\Http\CurlException;
use Ruvelo\SecurityAdvisories\Http\JsonClient;
use Ruvelo\SecurityAdvisories\InstalledPackage;
use Ruvelo\SecurityAdvisories\Packages\PackageSource;
use Ruvelo\SecurityAdvisories\Scanner;
use Ruvelo\SecurityAdvisories\Severity;
use Ruvelo\SecurityAdvisories\Sources\AdvisorySource;
use Ruvelo\SecurityAdvisories\Sources\OsvSource;
use Ruvelo\SecurityAdvisories\Sources\PackagistAdvisorySource;
use Ruvelo\SecurityAdvisories\Tests\Support\MockClient;
use Ruvelo\SecurityAdvisories\Valtry\ValtryAdvisorySource;
use Ruvelo\SecurityAdvisories\Versions;

/**
 * The 1.2 hardening: no advisory silently missed, nothing from a feed or a
 * shared directory trusted further than it should be.
 */
class HardeningTest extends TestCase
{
    /**
     * @return iterable<string, array{string, string, bool|null}>
     */
    public static function npmVersions(): iterable
    {
        yield 'canary before its release' => ['15.0.0-canary.5', '<15.0.1', true];
        yield 'next of an earlier line' => ['14.3.0-next.2', '<15.0.1', true];
        yield 'the fix itself' => ['15.0.1', '<15.0.1', false];
        yield 'release candidate before its release' => ['2.0.0-rc.1', '<2.0.0', true];
        yield 'release candidate is not the release' => ['2.0.0-rc.1', '>=2.0.0', false];
        yield 'numeric pre-release parts compare as numbers' => ['1.0.0-beta.11', '>1.0.0-beta.2', true];
        yield 'shorter pre-release first' => ['1.0.0-alpha', '<1.0.0-alpha.1', true];
        yield 'date snapshot' => ['0.0.0-20230101', '<1.0.0', true];
        yield 'build metadata ignored' => ['1.2.3+build.5', '<1.2.4', true];
        yield 'spaces as AND' => ['4.17.20', '>= 4.0.0 < 4.17.21', true];
        yield 'hyphen range' => ['1.5.0', '1.0.0 - 2.0.0', true];
        yield 'or' => ['3.1.0', '<2.0.0||>=3.0.0,<3.1.1', true];
        yield 'git install' => ['github:foo/bar#abc', '<1.0.0', null];
        yield 'unreadable range' => ['1.0.0', '<one', null];
        yield 'unreadable range, another decides' => ['1.0.0', '<one|<2.0.0', true];
    }

    #[DataProvider('npmVersions')]
    public function testNpmVersionsFollowSemver(string $version, string $constraint, ?bool $expected): void
    {
        $this->assertSame($expected, Versions::check($version, $constraint, Ecosystem::Npm));
        $this->assertSame($expected === true, Versions::affects($version, $constraint, Ecosystem::Npm));
    }

    public function testComposerKeepsComposerSemantics(): void
    {
        // Composer's order, except that "<2.0.0" also covers 2.0.0's pre-releases (see VersionsTest).
        $this->assertTrue(Versions::check('2.0.0-RC1', '<2.0.0'));
        $this->assertFalse(Versions::check('2.0.0-p1', '<2.0.0'));
        $this->assertNull(Versions::check('dev-main', '<2.0'));
        $this->assertNull(Versions::check('1.0.0', '<<<'));
    }

    public function testFixedInFollowsARangeThatPicksUpAfterTheLastAffectedRelease(): void
    {
        $this->assertSame('1.3.0', Versions::fixedIn('1.1.0', '>=1.0,<=1.2.3|>=1.2.4,<1.3.0'));
        $this->assertSame('>1.4.0', Versions::fixedIn('1.1.0', '<=1.2.3|>1.2.3,<=1.4.0'));
        $this->assertSame('>1.2.3', Versions::fixedIn('1.1.0', '<=1.2.3|>=1.5.0,<1.6.0'));
        $this->assertNull(Versions::fixedIn('1.1.0', '<=1.2.3|>=1.2.4'), 'every later release is affected');
        $this->assertSame('15.0.1', Versions::fixedIn('15.0.0-canary.5', '<14.2.10|>=15.0.0-canary.0,<15.0.1', Ecosystem::Npm));
    }

    public function testValtryMatchesNpmPreReleasesAndNotesWhatItCantRead(): void
    {
        $source = $this->valtry([
            'npm:next' => [['id' => 'GHSA-next', 'affected' => '>=15.0.0-canary.0,<15.0.1', 'severity' => 'critical']],
            'composer:acme/lib' => [['id' => 'PKSA-odd', 'affected' => '<one.two', 'severity' => 'high']],
        ]);

        $matches = $source->find([new InstalledPackage(Ecosystem::Npm, 'next', '15.0.0-canary.5')]);
        $this->assertCount(1, $matches);
        $this->assertSame('15.0.1', $matches[0]->fixedIn);
        $this->assertCount(0, $source->notes());

        $this->assertSame([], $source->find([new InstalledPackage(Ecosystem::Composer, 'acme/lib', '1.0.0')]));
        $this->assertCount(1, $source->notes());
        $this->assertStringContainsString('PKSA-odd', $source->notes()[0]->message);
        $this->assertSame('acme/lib', $source->notes()[0]->package);
    }

    public function testAPackagistAdvisoryWithoutAffectedVersionsIsANote(): void
    {
        $client = new MockClient();
        $client->on('POST', 'packagist.org', $client->json(['advisories' => ['acme/lib' => [
            ['advisoryId' => 'PKSA-norange', 'packageName' => 'acme/lib', 'title' => 'No range given', 'link' => 'https://example.com/a', 'affectedVersions' => ''],
            ['advisoryId' => 'PKSA-ranged', 'packageName' => 'acme/lib', 'title' => 'Ranged', 'affectedVersions' => '<2.0.0'],
        ]]]));
        $source = new PackagistAdvisorySource(new JsonClient($client, new Psr17Factory(), new Psr17Factory()));

        $matches = $source->find([new InstalledPackage(Ecosystem::Composer, 'acme/lib', '1.0.0')]);

        $this->assertSame(['PKSA-ranged'], array_map(fn (AdvisoryMatch $m): string => $m->advisory->id, $matches));
        $this->assertCount(1, $source->notes());
        $this->assertStringContainsString('PKSA-norange names acme/lib, but lists no affected versions', $source->notes()[0]->message);
        $this->assertSame('https://example.com/a', $source->notes()[0]->link);

        // Only for packages installed: another find() starts afresh.
        $source->find([new InstalledPackage(Ecosystem::Composer, 'acme/other', '1.0.0')]);
        $this->assertSame([], $source->notes());
    }

    public function testAValtryAdvisoryWithoutAffectedVersionsIsANote(): void
    {
        $source = $this->valtry([
            'composer:acme/lib' => [['id' => 'PKSA-norange', 'affected' => '', 'severity' => 'high']],
            'npm:left-pad' => [['id' => 'GHSA-norange', 'severity' => 'low']],
        ]);

        $this->assertSame([], $source->find([new InstalledPackage(Ecosystem::Composer, 'acme/lib', '1.0.0'), new InstalledPackage(Ecosystem::Npm, 'left-pad', '1.3.0')]));
        $this->assertSame(['acme/lib', 'left-pad'], array_map(fn ($note): ?string => $note->package, $source->notes()));
        $this->assertStringContainsString('GHSA-norange names left-pad, but lists no affected versions', $source->notes()[1]->message);
    }

    public function testTheSameAdvisoryKnownOnlyByItsGhsaIdIsOneFinding(): void
    {
        // No CVE anywhere: Packagist knows it as PKSA-... from GitHub's GHSA-..., another feed by the GHSA id.
        $client = new MockClient();
        $client->on('POST', 'packagist.org', $client->json(['advisories' => ['acme/lib' => [[
            'advisoryId' => 'PKSA-1111-2222-3333', 'packageName' => 'acme/lib', 'remoteId' => 'GHSA-abcd-efgh-ijkm', 'title' => 'Injection',
            'affectedVersions' => '<2.0.0', 'severity' => 'high', 'sources' => [['name' => 'GitHub', 'remoteId' => 'GHSA-abcd-efgh-ijkm']],
        ]]]]));
        $other = $this->advisories(fn (array $packages): array => [new AdvisoryMatch($packages[0], new Advisory('GHSA-abcd-efgh-ijkm', Ecosystem::Composer, 'acme/lib', 'Injection', severity: Severity::High))]);

        $report = (new Scanner(
            [$this->packages(Ecosystem::Composer, [new InstalledPackage(Ecosystem::Composer, 'acme/lib', '1.5.0')])],
            [new PackagistAdvisorySource(new JsonClient($client, new Psr17Factory(), new Psr17Factory())), $other],
        ))->scan();

        $this->assertCount(1, $report->findings);
        $this->assertSame('PKSA-1111-2222-3333', $report->findings[0]->advisoryId);
        $this->assertSame(['GHSA-abcd-efgh-ijkm'], $report->findings[0]->aliases);
        $this->assertSame('2.0.0', $report->findings[0]->fixedIn);
    }

    public function testValtryAliasesFindTheSameAdvisoryToo(): void
    {
        $valtry = $this->valtry(['npm:left-pad' => [['id' => 'GHSA-wxyz-wxyz-wxyz', 'affected' => '<1.4.0', 'aliases' => ['SNYK-JS-LEFTPAD-1']]]]);
        $other = $this->advisories(fn (array $packages): array => [new AdvisoryMatch($packages[0], new Advisory('SNYK-JS-LEFTPAD-1', Ecosystem::Npm, 'left-pad', 'Same flaw'))]);

        $report = (new Scanner([$this->packages(Ecosystem::Npm, [new InstalledPackage(Ecosystem::Npm, 'left-pad', '1.3.0')])], [$valtry, $other]))->scan();

        $this->assertCount(1, $report->findings);
        $this->assertSame(['SNYK-JS-LEFTPAD-1'], $report->findings[0]->aliases);
    }

    public function testBranchesAndGitInstallsAreListedAsUncheckedNotSentAnywhere(): void
    {
        $asked = [];
        $scanner = new Scanner(
            [$this->packages(Ecosystem::Composer, [new InstalledPackage(Ecosystem::Composer, 'acme/lib', 'dev-main'), new InstalledPackage(Ecosystem::Composer, 'acme/other', '1.0.0')]),
                $this->packages(Ecosystem::Npm, [new InstalledPackage(Ecosystem::Npm, 'local', 'file:../local')])],
            [$this->advisories(function (array $packages) use (&$asked): array {
                array_push($asked, ...array_map(fn (InstalledPackage $p): string => $p->name, $packages));

                return [];
            })],
        );

        $report = $scanner->scan();

        $this->assertSame(['acme/other'], $asked);
        $this->assertSame(['acme/lib', 'local'], array_map(fn ($u): string => $u->package->name, $report->unchecked));
        $this->assertStringContainsString('branch', $report->unchecked[0]->reason);
        $this->assertTrue($report->isComplete());
    }

    public function testAProductionCopyIsNeverHiddenByADevCopy(): void
    {
        $advisory = fn (string $package): Advisory => new Advisory('GHSA-x', Ecosystem::Npm, $package, 'Bad', severity: Severity::High);
        $scanner = new Scanner(
            [$this->packages(Ecosystem::Npm, [new InstalledPackage(Ecosystem::Npm, 'foo', '1.0.0', isDev: true), new InstalledPackage(Ecosystem::Npm, 'foo', '2.0.0')])],
            [$this->advisories(fn (array $packages): array => array_map(
                fn (InstalledPackage $p): AdvisoryMatch => new AdvisoryMatch($p, $advisory($p->name), $p->version === '1.0.0' ? '1.0.1' : '2.0.1'),
                $packages,
            ))],
        );

        $findings = $scanner->scan()->findings;

        $this->assertCount(1, $findings);
        $this->assertFalse($findings[0]->isDev);
        $this->assertSame('2.0.0', $findings[0]->installed);
        $this->assertSame('2.0.1', $findings[0]->fixedIn);
    }

    public function testOsvPagesAreFollowed(): void
    {
        $client = new MockClient();
        $client->on(
            'POST',
            'querybatch',
            $client->json(['results' => [['vulns' => [['id' => 'GHSA-1', 'modified' => 'a']], 'next_page_token' => 'p2'], []]]),
            $client->json(['results' => [['vulns' => [['id' => 'GHSA-2', 'modified' => 'b']]]]]),
        );
        $client->on('GET', '/vulns/', fn (RequestInterface $r): ResponseInterface => $client->json(['id' => basename($r->getUri()->getPath()), 'summary' => 'x']));

        $matches = (new OsvSource($this->http($client)))->find([new InstalledPackage(Ecosystem::Npm, 'a', '1.0.0'), new InstalledPackage(Ecosystem::Npm, 'b', '1.0.0')]);

        $this->assertSame(['GHSA-1', 'GHSA-2'], array_map(fn (AdvisoryMatch $m): string => $m->advisory->id, $matches));
        $second = json_decode((string) $client->sentTo('querybatch')[1]->getBody(), true);
        $this->assertSame([['package' => ['name' => 'a', 'ecosystem' => 'npm'], 'version' => '1.0.0', 'page_token' => 'p2']], $second['queries']);
    }

    public function testAnOsvAnswerWithTheWrongNumberOfResultsIsRefused(): void
    {
        $client = new MockClient();
        $client->on('POST', 'querybatch', $client->json(['results' => [['vulns' => [['id' => 'GHSA-1']]]]]));

        $this->expectException(SourceUnavailable::class);
        (new OsvSource($this->http($client)))->find([new InstalledPackage(Ecosystem::Npm, 'a', '1.0.0'), new InstalledPackage(Ecosystem::Npm, 'b', '1.0.0')]);
    }

    public function testOsvSeverityFallsBackToCvssAndMalwareIsCritical(): void
    {
        $package = new InstalledPackage(Ecosystem::Npm, 'a', '1.0.0');

        $this->assertSame(Severity::Critical, OsvSource::advisory(['id' => 'MAL-2026-1'], $package)->severity);
        $this->assertSame(Severity::High, OsvSource::advisory(['id' => 'GHSA-1', 'severity' => [['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H']]], $package)->severity);
        $this->assertSame(Severity::Medium, OsvSource::advisory(['id' => 'GHSA-1', 'database_specific' => ['severity' => 'MODERATE'], 'severity' => [['type' => 'CVSS_V3', 'score' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H']]], $package)->severity, 'the database label wins');
        $this->assertSame(Severity::NotRated, OsvSource::advisory(['id' => 'GHSA-1', 'severity' => [['type' => 'CVSS_V4', 'score' => 'CVSS:4.0/AV:N/AC:L']]], $package)->severity);
    }

    public function testCvssRatings(): void
    {
        $this->assertSame(Severity::Critical, Severity::fromCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'));
        $this->assertSame(Severity::Critical, Severity::fromCvss('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H'));
        $this->assertSame(Severity::Medium, Severity::fromCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'));
        $this->assertSame(Severity::Low, Severity::fromCvss('CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N'));
        $this->assertNull(Severity::fromCvss('CVSS:3.1/AV:N'));
        $this->assertNull(Severity::fromCvss('nonsense'));
    }

    public function testFeedTextIsCleanedBeforeItReachesAnyone(): void
    {
        $advisory = new Advisory(
            'GHSA-1',
            Ecosystem::Npm,
            'a',
            "Bad\e[2J\e]8;;https://evil\e\\click\e]8;;\e\\\u{202E}gnp.exe\nsecond line",
            link: 'javascript:alert(document.cookie)',
            links: ['https://ok.test/a', 'data:text/html,x', 'http://ok.test/b c'],
        );

        $this->assertStringNotContainsString("\e", $advisory->title);
        $this->assertStringNotContainsString("\n", $advisory->title);
        $this->assertStringNotContainsString("\u{202E}", $advisory->title);
        $this->assertNull($advisory->link);
        $this->assertSame(['https://ok.test/a'], $advisory->links);

        $stored = Finding::fromArray(['ecosystem' => 'npm', 'package' => 'a', 'advisory_id' => 'X', 'title' => str_repeat('a', 2000), 'link' => 'vbscript:x']);
        $this->assertNotNull($stored);
        $this->assertNull($stored->link);
        $this->assertSame(500, mb_strlen($stored->title));
    }

    public function testAFileCacheInAWorldWritableDirectoryIsNotTrusted(): void
    {
        $directory = sys_get_temp_dir().'/ruvelo-shared-'.bin2hex(random_bytes(4));
        mkdir($directory);
        chmod($directory, 0o777);

        try {
            $cache = new FileCache($directory);
            $this->assertFalse($cache->set('key', 'planted', 60));
            file_put_contents($directory.'/'.hash('sha256', 'key').'.cache', serialize([null, 'planted']));
            $this->assertSame('default', $cache->get('key', 'default'));

            chmod($directory, 0o700);
            $this->assertSame('planted', $cache->get('key', 'default'), 'the same entry is read from a private directory');
        } finally {
            array_map('unlink', glob($directory.'/*') ?: []);
            rmdir($directory);
        }
    }

    public function testJsonClientRefusesAnOversizedAnswer(): void
    {
        $client = new MockClient();
        $client->on('GET', 'big.test', $client->json('{}')->withHeader('Content-Length', (string) (JsonClient::MAX_BODY + 1)));

        $this->expectException(SourceUnavailable::class);
        $this->expectExceptionMessage('larger than');
        $this->http($client)->get('Big', 'https://big.test/');
    }

    public function testRedirectsAreChecked(): void
    {
        $factory = new Psr17Factory();
        $hops = [];
        /** @param list<array{status: int, headers: array<string, list<string>>, body: string}> $answers */
        $client = function (array $answers) use ($factory, &$hops): CurlClient {
            return new CurlClient($factory, $factory, transport: function (string $method, string $url, array $headers, string $body) use (&$hops, &$answers) {
                $hops[] = [$method, $url, $headers, $body];

                return array_shift($answers) ?? ['status' => 200, 'headers' => [], 'body' => 'done'];
            });
        };
        $redirect = fn (int $status, string $to): array => ['status' => $status, 'headers' => ['Location' => [$to]], 'body' => ''];
        $post = $factory->createRequest('POST', 'https://a.test/api/q')->withHeader('Authorization', 'Bearer t')->withBody($factory->createStream('{"names":[]}'));

        // Same host, relative: the POST goes on with its body; Host isn't pinned.
        $hops = [];
        $this->assertSame('done', (string) $client([$redirect(307, 'v2/q')])->sendRequest($post)->getBody());
        $this->assertSame(['POST', 'https://a.test/api/v2/q'], [$hops[1][0], $hops[1][1]]);
        $this->assertSame('{"names":[]}', $hops[1][3]);
        $this->assertArrayNotHasKey('Host', $hops[0][2]);

        // A 303 continues as a GET without the body; another host loses the credentials.
        $hops = [];
        $client([$redirect(303, 'https://b.test/result')])->sendRequest($post);
        $this->assertSame(['GET', 'https://b.test/result', ''], [$hops[1][0], $hops[1][1], $hops[1][3]]);
        $this->assertArrayNotHasKey('Authorization', $hops[1][2]);

        foreach ([
            'https to http' => [$redirect(302, 'http://a.test/'), $factory->createRequest('GET', 'https://a.test/')],
            'a POST to another host' => [$redirect(307, 'https://b.test/q'), $post],
            'another scheme' => [$redirect(302, 'file:///etc/passwd'), $factory->createRequest('GET', 'https://a.test/')],
        ] as $case => [$answer, $request]) {
            try {
                $client([$answer])->sendRequest($request);
                $this->fail('Followed '.$case);
            } catch (CurlException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    /**
     * @param array<string, list<array<string, mixed>>> $advisories "ecosystem:name" => what Valtry would send
     */
    private function valtry(array $advisories): ValtryAdvisorySource
    {
        if (! function_exists('sodium_crypto_sign_keypair')) {
            $this->markTestSkipped('Needs ext-sodium.');
        }

        $pair = sodium_crypto_sign_keypair();
        $secret = sodium_crypto_sign_secretkey($pair);
        $factory = new Psr17Factory();
        $client = new class ($secret, $advisories, $factory) implements ClientInterface {
            /**
             * @param non-empty-string $secret
             * @param array<string, list<array<string, mixed>>> $advisories
             */
            public function __construct(private string $secret, private array $advisories, private Psr17Factory $factory)
            {
            }

            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                /** @var array{nonce: string, packages: list<array{ecosystem: string, name: string}>} $asked */
                $asked = json_decode((string) $request->getBody(), true);
                $answer = [];
                foreach ($asked['packages'] as $package) {
                    $answer[$package['ecosystem'].':'.$package['name']] = $this->advisories[$package['ecosystem'].':'.$package['name']] ?? [];
                }
                $body = (string) json_encode(['v' => 1, 'nonce' => $asked['nonce'], 'advisories' => $answer]);

                return $this->factory->createResponse(200)
                    ->withHeader('X-Valtry-Signature', 'ed25519='.base64_encode(sodium_crypto_sign_detached($body, $this->secret)).'; kid=test')
                    ->withBody($this->factory->createStream($body));
            }
        };

        return new ValtryAdvisorySource(new JsonClient($client, $factory, $factory), null, 'https://valtry.test/q', ['test' => base64_encode(sodium_crypto_sign_publickey($pair))]);
    }

    private function http(MockClient $client): JsonClient
    {
        $factory = new Psr17Factory();

        return new JsonClient($client, $factory, $factory);
    }

    /**
     * @param list<InstalledPackage> $packages
     */
    private function packages(Ecosystem $ecosystem, array $packages): PackageSource
    {
        return new class ($ecosystem, $packages) implements PackageSource {
            /** @param list<InstalledPackage> $packages */
            public function __construct(private Ecosystem $ecosystem, private array $packages)
            {
            }

            public function ecosystem(): Ecosystem
            {
                return $this->ecosystem;
            }

            public function describe(): string
            {
                return 'a test list';
            }

            public function isRequired(): bool
            {
                return true;
            }

            public function packages(): array
            {
                return $this->packages;
            }
        };
    }

    /**
     * @param callable(list<InstalledPackage>): list<AdvisoryMatch> $find
     */
    private function advisories(callable $find): AdvisorySource
    {
        return new class ($find) implements AdvisorySource {
            /** @var \Closure(list<InstalledPackage>): list<AdvisoryMatch> */
            private \Closure $find;

            /** @param callable(list<InstalledPackage>): list<AdvisoryMatch> $find */
            public function __construct(callable $find)
            {
                $this->find = $find(...);
            }

            public function supports(Ecosystem $ecosystem): bool
            {
                return $ecosystem !== Ecosystem::Extension;
            }

            public function find(array $packages, bool $fresh = false): array
            {
                return ($this->find)($packages);
            }
        };
    }
}
