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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\AttributeTypesCheck;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class AttributeTypesCheckTest extends TestCase
{
    private AttributeTypesCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new AttributeTypesCheck();
    }

    #[DataProvider('unusableProvider')]
    public function test_it_refuses_an_attribute_with(
        string $attributeType,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [$attributeType],
        )));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function unusableProvider(): iterable
    {
        yield 'neither a parent nor a syntax' => [
            "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeColor' )",
            'The attribute "acmeColor" needs a SUP or a SYNTAX.',
        ];
        yield 'an unknown matching rule' => [
            "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeColor' ORDERING acmeMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            'The attribute "acmeColor" names the matching rule "acmeMatch"',
        ];
        yield 'zero as its matching rule' => [
            "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeColor' EQUALITY 0 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            'The attribute "acmeColor" names the matching rule "0"',
        ];
    }
}
