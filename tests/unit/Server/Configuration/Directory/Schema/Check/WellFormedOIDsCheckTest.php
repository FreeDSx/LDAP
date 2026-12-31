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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\WellFormedOIDsCheck;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class WellFormedOIDsCheckTest extends TestCase
{
    private WellFormedOIDsCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new WellFormedOIDsCheck();
    }

    public function test_an_oid_with_a_leading_zero_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OID "1.3.6.1.4.1.99999.20.03" is not a valid one.');

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [
                SchemaSetFixture::COLOR,
                "( 1.3.6.1.4.1.99999.20.03 NAME 'acmeSize' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            ],
        )));
    }
}
