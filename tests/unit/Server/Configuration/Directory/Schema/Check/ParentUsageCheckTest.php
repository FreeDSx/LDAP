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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ParentUsageCheck;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class ParentUsageCheckTest extends TestCase
{
    private ParentUsageCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new ParentUsageCheck();
    }

    public function test_a_subtype_with_another_usage_than_its_parent_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The attribute "acmeName" must have the same usage as "name", its parent.');

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [
                SchemaSetFixture::COLOR,
                "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeName' SUP name USAGE directoryOperation )",
            ],
        )));
    }
}
