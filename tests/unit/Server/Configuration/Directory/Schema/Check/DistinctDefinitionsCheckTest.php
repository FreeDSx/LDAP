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
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\Check\DistinctDefinitionsCheck;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaSet;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class DistinctDefinitionsCheckTest extends TestCase
{
    private DistinctDefinitionsCheck $subject;

    protected function setUp(): void
    {
        $this->subject = new DistinctDefinitionsCheck();
    }

    #[DataProvider('differentProvider')]
    public function test_a_set_is_refused_when_an_earlier_one_differs_on(string $earlier): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('is used by two different definitions. The other one is in the schema "earlier".');

        $this->subject->check(SchemaSetFixture::checked(
            SchemaSetFixture::set('acme'),
            SchemaSetFixture::set(
                'earlier',
                [$earlier],
            ),
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function differentProvider(): iterable
    {
        yield 'the same name' => [
            "( 1.3.6.1.4.1.99999.20.3 NAME 'ACMEColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
        ];
        yield 'the same OID' => [
            "( 1.3.6.1.4.1.99999.20.1 NAME 'acmeShade' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
        ];
    }

    #[DataProvider('earlierProvider')]
    public function test_a_set_that_clashes_with_itself_is_refused_without_blaming(SchemaSet ...$earlier): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/is used by two different definitions\.$/');

        $this->subject->check(SchemaSetFixture::checked(
            SchemaSetFixture::set(
                'acme',
                objectClasses: ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeColor' AUXILIARY )"],
            ),
            ...$earlier,
        ));
    }

    /**
     * @return iterable<string, list<SchemaSet>>
     */
    public static function earlierProvider(): iterable
    {
        yield 'any when there is no other' => [];
        yield 'an earlier one' => [
            SchemaSetFixture::set(
                'earlier',
                [SchemaSetFixture::BADGE],
            ),
        ];
    }

    public function test_the_same_definition_may_be_in_two_sets(): void
    {
        $this->subject->check(SchemaSetFixture::checked(
            SchemaSetFixture::set('acme'),
            SchemaSetFixture::set('earlier'),
        ));

        $this->expectNotToPerformAssertions();
    }
}
