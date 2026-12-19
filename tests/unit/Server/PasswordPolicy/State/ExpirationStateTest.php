<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\State;

use DateTimeImmutable;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ExpirationStateTest extends TestCase
{
    /**
     * @return iterable<string, array{?string, ?string, bool}>
     */
    public static function versionProvider(): iterable
    {
        yield 'the same instant' => [
            '20250105080000.250000Z',
            '20250105080000.250000Z',
            true,
        ];
        yield 'whole seconds against a zero fraction' => [
            '20250105080000Z',
            '20250105080000.000000Z',
            true,
        ];
        yield 'a microsecond apart' => [
            '20250105080000.250000Z',
            '20250105080000.250001Z',
            false,
        ];
        yield 'both absent' => [
            null,
            null,
            true,
        ];
        yield 'one absent' => [
            '20250105080000Z',
            null,
            false,
        ];
    }

    #[DataProvider('versionProvider')]
    public function test_two_password_versions_are_the_same_only_at_the_same_instant(
        ?string $version,
        ?string $other,
        bool $same,
    ): void {
        self::assertSame(
            $same,
            ExpirationState::isSameVersion(
                $version === null ? null : $this->at($version),
                $other === null ? null : $this->at($other),
            ),
        );
    }

    private function at(string $generalizedTime): DateTimeImmutable
    {
        return GeneralizedTime::parse($generalizedTime);
    }
}
