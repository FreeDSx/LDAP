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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\NotShippedCheck;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class NotShippedCheckTest extends TestCase
{
    private NotShippedCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new NotShippedCheck();
    }

    public function test_every_shipped_name_and_oid_defined_again_is_reported(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('cannot be defined again: cn, 2.5.4.4.');

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [
                "( 1.3.6.1.4.1.99999.20.3 NAME 'CN' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                "( 2.5.4.4 NAME 'acmeName' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            ],
        )));
    }

    public function test_an_object_class_with_the_name_of_a_shipped_attribute_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('cannot be defined again: mail.');

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [],
            ["( 1.3.6.1.4.1.99999.20.3 NAME 'mail' SUP top STRUCTURAL )"],
        )));
    }
}
