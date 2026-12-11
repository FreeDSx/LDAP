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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Bind;

use DateTimeImmutable;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\LastSuccessPrecision;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class LastSuccessPrecisionTest extends TestCase
{
    private const SUCCESS = '2026-05-20T12:00:00.500000Z';

    /**
     * @return array<string, array{int, ?string, ?int, bool}>
     */
    public static function coverageProvider(): array
    {
        return [
            'within the precision' => [
                60,
                '2026-05-20T11:59:01.000000Z',
                null,
                true,
            ],
            'as old as the precision' => [
                60,
                '2026-05-20T11:59:00.000000Z',
                null,
                false,
            ],
            'no stored success' => [
                60,
                null,
                null,
                false,
            ],
            'a stored success after this one' => [
                60,
                '2026-05-20T12:00:01.000000Z',
                null,
                false,
            ],
            'a precision of zero' => [
                0,
                '2026-05-20T12:00:00.000000Z',
                null,
                false,
            ],
            'capped at a tenth of pwdMaxIdle' => [
                60,
                '2026-05-20T11:59:49.000000Z',
                100,
                false,
            ],
            'within a tenth of pwdMaxIdle' => [
                60,
                '2026-05-20T11:59:51.000000Z',
                100,
                true,
            ],
            'a pwdMaxIdle under ten seconds' => [
                60,
                '2026-05-20T12:00:00.000000Z',
                9,
                false,
            ],
            'a pwdMaxIdle above ten times the precision' => [
                60,
                '2026-05-20T11:59:01.000000Z',
                86400,
                true,
            ],
        ];
    }

    #[DataProvider('coverageProvider')]
    public function test_a_stored_success_stands_for_a_new_one_only_while_recent(
        int $seconds,
        ?string $stored,
        ?int $maxIdle,
        bool $covers,
    ): void {
        self::assertSame(
            $covers,
            (new LastSuccessPrecision(max(
                0,
                $seconds,
            )))->covers(
                $stored === null
                    ? null
                    : new DateTimeImmutable($stored),
                new DateTimeImmutable(self::SUCCESS),
                new PasswordPolicy(expiration: new PasswordExpirationRules(maxIdle: $maxIdle === null
                    ? null
                    : max(
                        0,
                        $maxIdle,
                    ))),
            ),
        );
    }
}
