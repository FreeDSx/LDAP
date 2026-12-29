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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored\Rule;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleIdentity;
use PHPUnit\Framework\TestCase;

final class RuleIdentityTest extends TestCase
{
    public function test_a_rule_without_a_name_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('must have a name');

        RuleIdentity::assertUsable(
            '',
            10,
        );
    }

    public function test_an_order_below_zero_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('zero or more');

        RuleIdentity::assertUsable(
            'a rule',
            -1,
        );
    }

    public function test_an_order_of_zero_is_accepted(): void
    {
        $this->expectNotToPerformAssertions();

        RuleIdentity::assertUsable(
            'a rule',
            0,
        );
    }
}
