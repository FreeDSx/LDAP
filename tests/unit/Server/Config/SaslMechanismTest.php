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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\TestCase;

use function array_column;
use function array_diff;

final class SaslMechanismTest extends TestCase
{
    public function test_every_mechanism_is_one_a_bind_can_be_made_with(): void
    {
        self::assertSame(
            [],
            array_diff(
                array_column(
                    SaslMechanism::cases(),
                    'value',
                ),
                array_column(
                    MechanismName::cases(),
                    'value',
                ),
            ),
        );
    }
}
