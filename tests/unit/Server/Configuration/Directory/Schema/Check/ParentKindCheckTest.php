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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\ParentKindCheck;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class ParentKindCheckTest extends TestCase
{
    private ParentKindCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new ParentKindCheck();
    }

    #[DataProvider('forbiddenProvider')]
    public function test_it_refuses(
        string $objectClass,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [],
            [$objectClass],
        )));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function forbiddenProvider(): iterable
    {
        yield 'an auxiliary class under a structural one' => [
            "( 1.3.6.1.4.1.99999.20.9 NAME 'acmeExtra' SUP person AUXILIARY )",
            '"acmeExtra" is AUXILIARY and cannot be a subclass of "person", which is STRUCTURAL.',
        ];
        yield 'a structural class under an auxiliary one' => [
            "( 1.3.6.1.4.1.99999.20.9 NAME 'acmeWidget' SUP extensibleObject STRUCTURAL )",
            '"acmeWidget" is STRUCTURAL and cannot be a subclass of "extensibleObject", which is AUXILIARY.',
        ];
        yield 'an abstract class under a structural one' => [
            "( 1.3.6.1.4.1.99999.20.9 NAME 'acmeBase' SUP person ABSTRACT )",
            '"acmeBase" is ABSTRACT and cannot be a subclass of "person", which is STRUCTURAL.',
        ];
    }

    public function test_it_names_the_class_whose_own_parent_is_wrong(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The object class "acmeBase" is AUXILIARY');

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [],
            [
                "( 1.3.6.1.4.1.99999.20.9 NAME 'acmeExtra' SUP acmeBase AUXILIARY )",
                "( 1.3.6.1.4.1.99999.20.10 NAME 'acmeBase' SUP person AUXILIARY )",
            ],
        )));
    }

    #[DataProvider('allowedProvider')]
    public function test_it_allows(string $objectClass): void
    {
        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [],
            [$objectClass],
        )));

        $this->expectNotToPerformAssertions();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function allowedProvider(): iterable
    {
        yield 'a structural class under another' => [
            "( 1.3.6.1.4.1.99999.20.9 NAME 'acmePerson' SUP inetOrgPerson STRUCTURAL )",
        ];
        yield 'an auxiliary class under an abstract one' => [
            "( 1.3.6.1.4.1.99999.20.9 NAME 'acmeExtra' SUP top AUXILIARY )",
        ];
    }
}
