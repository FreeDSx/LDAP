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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\UnrestrictedParentCheck;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class UnrestrictedParentCheckTest extends TestCase
{
    private UnrestrictedParentCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new UnrestrictedParentCheck();
    }

    /**
     * @param list<string> $attributeTypes
     */
    #[DataProvider('restrictedProvider')]
    public function test_it_refuses_a_subtype_of(
        array $attributeTypes,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            $attributeTypes,
        )));
    }

    /**
     * @return iterable<string, array{list<string>, string}>
     */
    public static function restrictedProvider(): iterable
    {
        yield 'a password several levels up' => [
            [
                "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeChild' SUP acmeSecret )",
                "( 1.3.6.1.4.1.99999.20.4 NAME 'acmeSecret' SUP userPassword )",
            ],
            'The attribute "acmeChild" cannot be a subtype of "userPassword"',
        ];
        yield 'a confidential attribute' => [
            [
                "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeSecret' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 X-CONFIDENTIAL 'TRUE' )",
                "( 1.3.6.1.4.1.99999.20.4 NAME 'acmeChild' SUP acmeSecret )",
            ],
            'The attribute "acmeChild" cannot be a subtype of "acmeSecret"',
        ];
        yield 'an attribute of the server' => [
            ["( 1.3.6.1.4.1.99999.20.3 NAME 'acmeRight' SUP freeDSxAccessRight )"],
            'The attribute "acmeRight" cannot be a subtype of "freeDSxAccessRight"',
        ];
        yield 'an attribute users may not modify' => [
            ["( 1.3.6.1.4.1.99999.20.3 NAME 'acmeGroups' SUP memberOf USAGE directoryOperation )"],
            'The attribute "acmeGroups" cannot be a subtype of "memberOf"',
        ];
    }

    public function test_a_subtype_of_an_ordinary_attribute_is_allowed(): void
    {
        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            ["( 1.3.6.1.4.1.99999.20.3 NAME 'acmeName' SUP name )"],
        )));

        $this->expectNotToPerformAssertions();
    }
}
