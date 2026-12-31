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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ReferencesCheck;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class ReferencesCheckTest extends TestCase
{
    private ReferencesCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new ReferencesCheck();
    }

    public function test_an_object_class_naming_an_unknown_attribute_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('acmeColor');

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [],
            ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeWidget' SUP top STRUCTURAL MUST cn MAY acmeColor )"],
        )));
    }
}
