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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaEntry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

final class SchemaEntryTest extends TestCase
{
    public function test_a_set_reads_back_as_it_was_built(): void
    {
        $set = SchemaSetFixture::set(
            'acme, inc',
            [
                SchemaSetFixture::COLOR,
                SchemaSetFixture::BADGE,
            ],
            ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeWidget' SUP top STRUCTURAL MUST acmeColor )"],
        );

        self::assertEquals(
            $set,
            SchemaEntry::read(SchemaEntry::build($set)),
        );
    }

    public function test_a_definition_that_does_not_parse_is_named_by_its_place_and_never_repeated(): void
    {
        try {
            SchemaEntry::read(SchemaSetFixture::entry(
                'acme',
                [
                    SchemaSetFixture::COLOR,
                    '( secret',
                ],
            ));
            self::fail('Expected the definition to be refused.');
        } catch (InvalidArgumentException $e) {
            self::assertSame(
                [
                    'Value 2 of "attributeTypes" does not parse at offset 1: Expected a numeric OID.',
                    null,
                ],
                [
                    $e->getMessage(),
                    $e->getPrevious(),
                ],
            );
        }
    }

    #[DataProvider('unreadableProvider')]
    public function test_it_refuses(Entry $entry): void
    {
        $this->expectException(InvalidArgumentException::class);

        SchemaEntry::read($entry);
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function unreadableProvider(): iterable
    {
        yield 'an entry of another class' => [
            SchemaSetFixture::entry('acme')->set(
                'objectClass',
                'top',
            ),
        ];
        yield 'a definition that does not parse' => [
            SchemaSetFixture::entry(
                'acme',
                ['( broken'],
            ),
        ];
        yield 'a definition under an option' => [
            SchemaSetFixture::entry('acme')->set(
                'attributeTypes;x-later',
                SchemaSetFixture::BADGE,
            ),
        ];
    }
}
