<?php

declare(strict_types=1);

namespace Ruvelo\SecurityAdvisories\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Ruvelo\SecurityAdvisories\Ecosystem;
use Ruvelo\SecurityAdvisories\Versions;

class VersionsTest extends TestCase
{
    /** Magento's CosmicSting: one range per patch line. */
    private const PATCH_LINES = '<2.4.4|>=2.4.4,<2.4.4-p9|>=2.4.5,<2.4.5-p8|>=2.4.6,<2.4.6-p6|>=2.4.7,<2.4.7-p1';

    /** Also lists bare releases with "=". */
    private const WITH_EXACT = '=2.4.6|=2.4.7|=2.4.8|<2.4.6-p13|>=2.4.7-beta1,<2.4.7-p8|>=2.4.8-beta1,<2.4.8-p3|>=2.4.9-alpha1,<2.4.9-alpha3';

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function constraints(): iterable
    {
        yield 'inside a range' => ['3.6.2', '>=3.0.0-beta.1,<3.6.4', true];
        yield 'the fixed release' => ['3.6.4', '>=3.0.0-beta.1,<3.6.4', false];
        yield 'with a v prefix' => ['v3.6.2', '>=3.0.0-beta.1,<3.6.4', true];
        yield 'second alternative' => ['7.15.1', '>=8.0.0,<8.0.1|<7.15.2', true];
        yield 'between alternatives' => ['7.16.0', '>=8.0.0,<8.0.1|<7.15.2', false];
        yield 'last affected, inclusive' => ['2.10.1', '>=2.0.0,<=2.10.1', true];
        yield 'an exact version' => ['2.4.9', '=2.4.9|<=2.4.5-p14', true];
        yield 'before the first patch line' => ['2.4.7', self::PATCH_LINES, true];
        yield 'patched on the line' => ['2.4.7-p1', self::PATCH_LINES, false];
        yield 'one patch short' => ['2.4.6-p5', self::PATCH_LINES, true];
        yield 'fixed on 2.4.6' => ['2.4.6-p6', self::PATCH_LINES, false];
        yield 'the next minor' => ['2.4.8', self::PATCH_LINES, false];
        yield 'exact release listed' => ['2.4.8', self::WITH_EXACT, true];
        yield 'patched past an exact release' => ['2.4.8-p3', self::WITH_EXACT, false];
        yield 'a dev branch is never matched' => ['dev-main', '<3.0', false];
        yield 'a dev alias is never matched' => ['1.0.x-dev', '<3.0', false];
        yield 'nonsense never matches' => ['not a version', '<3.0', false];
        yield 'a broken constraint never matches' => ['1.0.0', '<<>>', false];

        // A fix released as 1.2.3 isn't in 1.2.3's betas and release candidates.
        yield 'a beta of the fixed release' => ['1.2.3-beta1', '<1.2.3', true];
        yield 'a release candidate of the fixed release' => ['2.0.0-RC1', '>=2.0.0-beta1,<2.0.0', true];
        yield 'a release candidate, from GitHub\'s ranges' => ['5.0.0-RC2', '>=4.0.0,<4.4.1|>=5.0.0-BETA1,<5.0.0', true];
        yield 'with a space after the operator' => ['1.2.3-alpha2', '>= 1.0.0, < 1.2.3', true];
        yield 'a partial bound' => ['1.2.0-beta1', '>=1.0,<1.2', true];
        yield 'the fixed release itself' => ['1.2.3', '<1.2.3', false];
        yield 'a patch release of the fix' => ['1.2.3-p1', '<1.2.3', false];
        yield 'an explicit stability stays as written' => ['1.2.3-beta1', '<1.2.3-beta1', false];
        yield 'an earlier beta, explicit stability' => ['1.2.3-alpha1', '<1.2.3-beta1', true];
        yield 'an explicit dev bound stays as written' => ['1.2.3-beta1', '<1.2.3-dev', false];
        yield 'a patch-line bound stays as written' => ['2.4.4-p9', '>=2.4.4,<2.4.4-p9', false];
        yield 'last affected is unchanged' => ['1.2.4-beta1', '<=1.2.3', false];
    }

    #[DataProvider('constraints')]
    public function testAffects(string $version, string $constraint, bool $expected): void
    {
        $this->assertSame($expected, Versions::affects($version, $constraint));
    }

    /**
     * @return iterable<string, array{string, string, string|null}>
     */
    public static function fixes(): iterable
    {
        yield 'upper bound of the range' => ['3.6.2', '>=3.0.0-beta.1,<3.6.4', '3.6.4'];
        yield 'the range the version is in' => ['8.0.0', '>=8.0.0,<8.0.1|<7.15.2', '8.0.1'];
        yield 'the other range' => ['7.9.3', '>=8.0.0,<8.0.1|<7.15.2', '7.15.2'];
        yield 'ranges split by minor version' => ['8.0.5', '>=8.0.0,<8.1.0|>=8.1.0,<8.2.0|>=8.2.0,<8.3.0', '8.3.0'];
        yield 'only the last affected release' => ['2.7.0', '>=2.0.0,<=2.10.1', '>2.10.1'];
        yield 'a v prefix in the bound' => ['1.0.0', '<v1.2.0', '1.2.0'];
        yield 'no upper bound' => ['3.0.0', '>=1.0', null];
        yield 'an exact version' => ['2.4.9', '=2.4.9', null];
        yield 'not affected' => ['4.0.0', '<3.0', null];
        yield 'next patch on the same line' => ['2.4.7', self::PATCH_LINES, '2.4.7-p1'];
        yield 'follows the chain past a bare release' => ['2.4.3', self::PATCH_LINES, '2.4.4-p9'];
        yield 'a beta is fixed by the first patch' => ['2.4.7-beta1', self::WITH_EXACT, '2.4.7-p8'];
        yield 'an exact release lands on the next range' => ['2.4.7', self::WITH_EXACT, '2.4.7-p8'];
        yield 'overlapping ranges are followed to the end' => ['1.5.0', '>=1.0,<3.0|>=1.2,<2.0', '3.0'];
        yield 'a third-party range' => ['1.2.0', '>=1.0.0,<1.4.2', '1.4.2'];
        yield 'the last affected release of a bare bound' => ['1.2.0', '<=1.4.2', '>1.4.2'];
        yield 'a bound after hopping into a last-affected range' => ['1.0.0', '<1.5.0|>=1.5.0,<=1.9.0', '>1.9.0'];
        yield 'a release candidate of the fix' => ['2.0.0-RC1', '>=2.0.0-beta1,<2.0.0', '2.0.0'];
    }

    #[DataProvider('fixes')]
    public function testFixedIn(string $version, string $constraint, ?string $expected): void
    {
        $this->assertSame($expected, Versions::fixedIn($version, $constraint));
    }

    public function testFixedInFromOsvRanges(): void
    {
        $affected = [
            ['package' => ['name' => 'launch-editor', 'ecosystem' => 'npm'], 'ranges' => [['type' => 'SEMVER', 'events' => [['introduced' => '0'], ['fixed' => '2.14.1']]]]],
            ['package' => ['name' => 'vite', 'ecosystem' => 'npm'], 'ranges' => [['type' => 'SEMVER', 'events' => [['introduced' => '8.0.0'], ['fixed' => '8.0.16']]]]],
            ['package' => ['name' => 'vite', 'ecosystem' => 'npm'], 'ranges' => [['type' => 'SEMVER', 'events' => [['introduced' => '7.0.0'], ['fixed' => '7.3.5']]]]],
            ['package' => ['name' => 'vite', 'ecosystem' => 'npm'], 'ranges' => [['type' => 'SEMVER', 'events' => [['introduced' => '0'], ['fixed' => '6.4.3']]]]],
        ];

        $this->assertSame('7.3.5', Versions::fixedInOsv($affected, 'vite', '7.3.2'));
        $this->assertSame('8.0.16', Versions::fixedInOsv($affected, 'vite', '8.0.1'));
        $this->assertSame('6.4.3', Versions::fixedInOsv($affected, 'vite', '5.0.0'));
        $this->assertSame('2.14.1', Versions::fixedInOsv($affected, 'launch-editor', '2.0.0'));
        $this->assertNull(Versions::fixedInOsv($affected, 'vite', '7.3.5'));
        $this->assertNull(Versions::fixedInOsv($affected, 'other', '1.0.0'));
        $this->assertNull(Versions::fixedInOsv([['package' => ['name' => 'a'], 'ranges' => [['type' => 'GIT', 'events' => [['introduced' => '0'], ['fixed' => 'abc123']]]]]], 'a', '1.0.0'));
    }

    public function testSeveralRangesInOneListOfEvents(): void
    {
        $affected = [['package' => ['name' => 'form-data'], 'ranges' => [['type' => 'SEMVER', 'events' => [
            ['introduced' => '0'], ['fixed' => '2.5.4'], ['introduced' => '3.0.0'], ['fixed' => '3.0.4'], ['introduced' => '4.0.0'], ['fixed' => '4.0.4'],
        ]]]]];

        $this->assertSame('3.0.4', Versions::fixedInOsv($affected, 'form-data', '3.0.1'));
        $this->assertSame('4.0.4', Versions::fixedInOsv($affected, 'form-data', '4.0.1'));
        $this->assertNull(Versions::fixedInOsv($affected, 'form-data', '3.5.0-dev'));
    }

    /**
     * @return iterable<string, array{string, string, bool}>
     */
    public static function npmPartialRanges(): iterable
    {
        // As node-semver reads them: a partial version is every release it names.
        yield 'at most 1.2 covers 1.2.x' => ['1.2.9', '<=1.2', true];
        yield 'at most 1.2 stops before 1.3' => ['1.3.0', '<=1.2', false];
        yield 'at most 1.2 stops before 1.3\'s pre-releases' => ['1.3.0-beta.1', '<=1.2', false];
        yield 'above 1 starts at 2' => ['1.9.9', '>1', false];
        yield 'above 1 is 2.0.0' => ['2.0.0', '>1', true];
        yield 'above 1 is 2.0.0\'s pre-releases' => ['2.0.0-rc.1', '>1', true];
        yield 'below 1.2 is 1.1.x' => ['1.1.9', '<1.2', true];
        yield 'below 1.2 is not 1.2.0' => ['1.2.0', '<1.2', false];
        yield 'from 1.2' => ['1.2.0', '>=1.2', true];
        yield 'partial hyphen range, inside' => ['1.6.5', '1.0 - 1.6', true];
        yield 'partial hyphen range, at the start' => ['1.0.0', '1.0 - 1.6', true];
        yield 'partial hyphen range, after' => ['1.7.0', '1.0 - 1.6', false];
        yield 'partial hyphen range, before' => ['0.9.9', '1.0 - 1.6', false];
        yield 'an x-range' => ['1.2.5', '1.2.x', true];
        yield 'a major x-range' => ['2.0.0', '1.x', false];
        yield 'equals a partial' => ['1.2.7', '=1.2', true];
        yield 'anything' => ['3.0.0', '*', true];
        yield 'partial bounds in an AND' => ['1.3.4', '>=1.2 <1.4', true];
        yield 'partial bounds, or' => ['2.1.0', '<1 || >=2.1', true];
    }

    #[DataProvider('npmPartialRanges')]
    public function testNpmPartialVersionsInRanges(string $version, string $constraint, bool $expected): void
    {
        $this->assertSame($expected, Versions::check($version, $constraint, Ecosystem::Npm));
    }

    public function testNpmFixedInFromPartialBounds(): void
    {
        $this->assertSame('1.3.0', Versions::fixedIn('1.2.3', '<=1.2', Ecosystem::Npm));
        $this->assertSame('1.7.0', Versions::fixedIn('1.5.0', '1.0 - 1.6', Ecosystem::Npm));
        $this->assertSame('1.2.0', Versions::fixedIn('1.1.0', '<1.2', Ecosystem::Npm));
        $this->assertSame('2.0.0', Versions::fixedIn('1.4.0', '1.x', Ecosystem::Npm));
        $this->assertSame('>1.4.2', Versions::fixedIn('1.2.0', '>=1.0.0 <=1.4.2', Ecosystem::Npm));
        $this->assertSame('15.0.1', Versions::fixedIn('15.0.0-canary.5', '>=15.0.0-canary.0 <15.0.1', Ecosystem::Npm));
        $this->assertNull(Versions::fixedIn('3.0.0', '>=1', Ecosystem::Npm));
    }

    public function testOsvFixedInForNpmPreReleases(): void
    {
        $affected = [['package' => ['name' => 'next', 'ecosystem' => 'npm'], 'ranges' => [['type' => 'SEMVER', 'events' => [
            ['introduced' => '15.0.0-canary.0'], ['fixed' => '15.0.1'],
        ]]]]];

        $this->assertSame('15.0.1', Versions::fixedInOsv($affected, 'next', '15.0.0-canary.5'));
        $this->assertSame('15.0.1', Versions::fixedInOsv($affected, 'next', '15.0.0'));
        $this->assertNull(Versions::fixedInOsv($affected, 'next', '14.9.0'));
    }

    public function testOsvLastAffected(): void
    {
        $affected = [['package' => ['name' => 'tar'], 'ranges' => [['type' => 'ECOSYSTEM', 'events' => [
            ['introduced' => '0'], ['last_affected' => '2.3.4'], ['introduced' => '3.0.0'], ['fixed' => '3.1.0'],
        ]]]]];

        $this->assertSame('>2.3.4', Versions::fixedInOsv($affected, 'tar', '2.0.0'));
        $this->assertSame('>2.3.4', Versions::fixedInOsv($affected, 'tar', '2.3.4'));
        $this->assertNull(Versions::fixedInOsv($affected, 'tar', '2.3.5'));
        $this->assertSame('3.1.0', Versions::fixedInOsv($affected, 'tar', '3.0.1'));
    }
}
