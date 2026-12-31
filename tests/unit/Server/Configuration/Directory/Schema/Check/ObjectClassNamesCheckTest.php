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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ObjectClassNamesCheck;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class ObjectClassNamesCheckTest extends TestCase
{
    private ObjectClassNamesCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new ObjectClassNamesCheck();
    }

    public function test_a_name_with_a_space_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            'The object class "1.3.6.1.4.1.99999.20.3" has a name that is not a valid one.',
        );

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [],
            ["( 1.3.6.1.4.1.99999.20.3 NAME ( 'acmeWidget' 'acme widget' ) SUP top STRUCTURAL )"],
        )));
    }
}
