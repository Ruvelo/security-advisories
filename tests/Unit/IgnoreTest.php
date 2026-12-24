<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Tests\Unit;

use DateTimeImmutable;
use PHPUnit\Framework\TestCase;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Finding;
use Ruvelo\SecurityAdvisories\Ignore;
use Ruvelo\SecurityAdvisories\IgnoreList;
use Ruvelo\SecurityAdvisories\Reconciler;
use Ruvelo\SecurityAdvisories\Report;
use Ruvelo\SecurityAdvisories\Severity;

/**
 * Ignoring an advisory, with a reason and maybe until a date.
 */
class IgnoreTest extends TestCase
{
    /**
     * @param list<string> $aliases
     */
    private function finding(string $package = 'a/a', string $id = 'PKSA-1', ?string $cve = null, array $aliases = []): Finding
    {
        return new Finding(Ecosystem::Composer, $package, '1.0.0', $id, 'Title', Severity::High, cve: $cve, aliases: $aliases);
    }

    private function report(Finding ...$findings): Report
    {
        return new Report(array_values($findings), checked: [Ecosystem::Composer], checkedAt: new DateTimeImmutable('2026-12-24 07:00:00'));
    }

    public function testComposerJsonAuditIgnoreInEveryFormat(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'composer');
        $this->assertIsString($path);

        file_put_contents($path, (string) json_encode(['config' => ['audit' => ['ignore' => ['CVE-2026-0001', 'PKSA-2']]]]));
        $this->assertSame([['CVE-2026-0001', null], ['PKSA-2', null]], $this->ids(IgnoreList::fromComposerJson($path)));

        file_put_contents($path, (string) json_encode(['config' => ['audit' => ['ignore' => ['CVE-2026-0001' => 'Not reachable: we never parse user XML', 'GHSA-aaaa-bbbb-cccc' => '']]]]));
        $this->assertSame([['CVE-2026-0001', 'Not reachable: we never parse user XML'], ['GHSA-aaaa-bbbb-cccc', null]], $this->ids(IgnoreList::fromComposerJson($path)));

        // Composer 2.9's objects: one that only applies to blocking updates isn't an audit ignore.
        file_put_contents($path, (string) json_encode(['config' => ['audit' => ['ignore' => [
            'CVE-2026-0001' => ['apply' => 'audit', 'reason' => 'Patched by hand'],
            'CVE-2026-0002' => ['apply' => 'block'],
            'CVE-2026-0003' => ['apply' => 'all'],
        ]]]]));
        $this->assertSame([['CVE-2026-0001', 'Patched by hand'], ['CVE-2026-0003', null]], $this->ids(IgnoreList::fromComposerJson($path)));

        file_put_contents($path, '{not json');
        $this->assertTrue(IgnoreList::fromComposerJson($path)->isEmpty());
        $this->assertTrue(IgnoreList::fromComposerJson('/nowhere/composer.json')->isEmpty());
        unlink($path);
    }

    public function testIgnoredFindingsAreListedNotHidden(): void
    {
        $ignores = IgnoreList::fromArray([
            ['id' => 'CVE-2026-0001', 'reason' => 'Only in the admin, behind SSO', 'until' => '2027-01-31'],
            'GHSA-aaaa-bbbb-cccc',
        ]);

        $report = $this->report(
            $this->finding('a/a', 'PKSA-1', 'CVE-2026-0001'),
            $this->finding('b/b', 'PKSA-2', aliases: ['GHSA-aaaa-bbbb-cccc']),
            $this->finding('c/c', 'PKSA-3'),
        )->ignoring($ignores);

        $this->assertSame(['c/c'], array_map(fn (Finding $f): string => $f->package, $report->findings));
        $this->assertSame(['a/a', 'b/b'], array_map(fn ($i): string => $i->finding->package, $report->ignored));
        $this->assertSame('Only in the admin, behind SSO', $report->ignored[0]->ignore->reason);
        $this->assertSame(['high' => 1], $report->counts(), 'ignored findings are not counted');
        $this->assertSame([], $report->notes);

        $again = Report::fromArray($report->toArray());
        $this->assertCount(2, $again->ignored);
        $this->assertSame('2027-01-31', $again->ignored[0]->ignore->until?->format('Y-m-d'));
        $this->assertSame('CVE-2026-0001', $report->toArray()['ignored'][0]['ignore']['id']);
    }

    public function testAnExpiredIgnoreAlertsAgainWithANote(): void
    {
        $ignores = IgnoreList::fromArray([['id' => 'PKSA-1', 'reason' => 'Waiting for 2.0', 'until' => '2026-12-23']]);

        $report = $this->report($this->finding())->ignoring($ignores);

        $this->assertCount(1, $report->findings);
        $this->assertSame([], $report->ignored);
        $this->assertSame('PKSA-1 on a/a was ignored until 2026-12-23 (Waiting for 2.0): it is reported again.', $report->notes[0]->message);

        // The last day still counts.
        $this->assertCount(1, $this->report($this->finding())->ignoring($ignores, new DateTimeImmutable('2026-12-23 23:59'))->ignored);
        $this->assertTrue((new Ignore('X', until: Ignore::date('2026-12-23')))->isActive(new DateTimeImmutable('2026-12-23')));

        // The note is for a human: it doesn't hold back resolving the package's other alerts.
        $fixed = $this->finding(id: 'PKSA-2');
        $this->assertSame([$fixed->key()], (new Reconciler())->reconcile([$fixed->key() => false], $report)->resolved);
    }

    public function testAnIgnoredFindingIsNeitherNewNorResolvedAndIsNewsAgainWhenTheIgnoreEnds(): void
    {
        $reconciler = new Reconciler();
        $finding = $this->finding();
        $ignores = IgnoreList::fromArray([['id' => 'PKSA-1', 'until' => '2027-01-31']]);

        // Known and open, then ignored: not resolved (nothing was fixed), and forgotten.
        $known = [$finding->key() => false];
        $ignored = $this->report($finding)->ignoring($ignores);
        $this->assertSame([], $reconciler->reconcile($known, $ignored)->resolved);
        $this->assertSame([], $reconciler->reconcile($known, $ignored)->new);
        $this->assertSame([], $reconciler->next($known, $ignored));

        // Ignored from the start: not news either.
        $this->assertTrue($reconciler->reconcile([], $ignored)->isEmpty());

        // The ignore ended: it is news again.
        $after = $this->report($finding)->ignoring($ignores, new DateTimeImmutable('2027-02-01'));
        $this->assertCount(1, $reconciler->reconcile([], $after)->new);
    }

    /**
     * @return list<array{0: string, 1: string|null}>
     */
    private function ids(IgnoreList $list): array
    {
        return array_map(fn (Ignore $ignore): array => [$ignore->id, $ignore->reason], $list->ignores);
    }
}
