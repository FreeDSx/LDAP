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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\NotReservedCheck;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class NotReservedCheckTest extends TestCase
{
    private NotReservedCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new NotReservedCheck();
    }

    #[DataProvider('reservedProvider')]
    public function test_it_refuses(
        string $attributeType,
        string $identifier,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage("The name or OID \"{$identifier}\" is reserved for the server.");

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [$attributeType],
        )));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function reservedProvider(): iterable
    {
        yield 'a name with the prefix of the server' => [
            "( 1.3.6.1.4.1.99999.20.3 NAME 'freeDSxColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            'freedsxcolor',
        ];
        yield 'an OID below the arc of the server' => [
            "( 1.3.6.1.4.1.66207.9.9 NAME 'acmeColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            '1.3.6.1.4.1.66207.9.9',
        ];
    }

    public function test_an_oid_that_only_starts_like_the_arc_of_the_server_is_allowed(): void
    {
        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            ["( 1.3.6.1.4.1.662070.1 NAME 'acmeColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"],
        )));

        $this->expectNotToPerformAssertions();
    }
}
