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

namespace Tests\Unit\FreeDSx\Ldap\Exception;

use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AccessDeniedExceptionTest extends TestCase
{
    #[DataProvider('refusalProvider')]
    public function test_it_names_the_rule_behind_a_refusal(
        OperationException $refusal,
        ?string $expected,
    ): void {
        self::assertSame(
            $expected,
            AccessDeniedException::ruleBehind($refusal),
        );
    }

    /**
     * @return iterable<string, array{OperationException, ?string}>
     */
    public static function refusalProvider(): iterable
    {
        yield 'a refusal by a rule' => [
            new AccessDeniedException('no titles'),
            'no titles',
        ];
        yield 'one rethrown with more to tell' => [
            new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                new AccessDeniedException('no titles'),
            ),
            'no titles',
        ];
        yield 'a refusal by no rule' => [
            new OperationException(
                'Access denied.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ),
            null,
        ];
    }
}
