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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\UnrestrictedBackLinkCheck;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class UnrestrictedBackLinkCheckTest extends TestCase
{
    private UnrestrictedBackLinkCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new UnrestrictedBackLinkCheck();
    }

    #[DataProvider('restrictedProvider')]
    public function test_it_refuses_the_reverse_of_a_restricted_attribute(string $reversed): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(
            'The attribute "acmeHolders" cannot be the reverse of "freeDSxPasswordPolicy"',
        );

        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [self::reverseOf($reversed)],
        )));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function restrictedProvider(): iterable
    {
        yield 'by its name' => ['freeDSxPasswordPolicy'];
        yield 'by its name in another case' => ['FREEDSXPASSWORDPOLICY'];
        yield 'by its name with an option' => ['freeDSxPasswordPolicy;x'];
    }

    public function test_the_reverse_of_an_ordinary_attribute_is_allowed(): void
    {
        $this->subject->check(SchemaSetFixture::checked(SchemaSetFixture::set(
            'acme',
            [
                SchemaSetFixture::COLOR,
                self::reverseOf('member'),
            ],
        )));

        $this->expectNotToPerformAssertions();
    }

    private static function reverseOf(string $attribute): string
    {
        return "( 1.3.6.1.4.1.99999.20.3 NAME 'acmeHolders' SYNTAX 1.3.6.1.4.1.1466.115.121.1.12"
            . " NO-USER-MODIFICATION USAGE dSAOperation X-LINKED-BY '{$attribute}' )";
    }
}
