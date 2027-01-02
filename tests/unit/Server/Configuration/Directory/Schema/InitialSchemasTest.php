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

use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\InitialSchemas;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

use function array_column;

final class InitialSchemasTest extends TestCase
{
    public function test_a_set_keeps_the_name_it_was_given_even_when_it_is_a_number(): void
    {
        $source = $this->createStub(SchemaSourceInterface::class);
        $source
            ->method('load')
            ->willReturn(SchemaSetFixture::set('any')->definitions);
        $settings = (new InitialSettings())
            ->removeSchema('nis')
            ->addSchema(
                '1',
                $source,
            );

        self::assertSame(
            ['1'],
            array_column(
                self::schemasFrom($settings->getSchemas())->sets(),
                'name',
            ),
        );
    }

    public function test_a_source_that_cannot_be_loaded_is_refused_by_the_dn_of_its_set(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage(SchemaSetFixture::dn('missing'));

        self::schemasFrom(['missing' => new LdifSchemaSource(__DIR__ . '/no-such-file.ldif')])->sets();
    }

    public function test_a_source_that_defines_nothing_is_refused(): void
    {
        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage('defines no attribute type, object class or syntax');

        self::schemasFrom(['empty' => FixedSchemaSource::withAttributeTypes()])->sets();
    }

    public function test_a_definition_is_refused_for_what_its_entry_would_read_back_as(): void
    {
        $source = FixedSchemaSource::withAttributeTypes(new AttributeType(
            ' 2.5.4.35',
            ['acmeSecret'],
            syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
        ));

        $this->expectException(UnreadableEntryException::class);
        $this->expectExceptionMessage('cannot be defined again: 2.5.4.35.');

        self::schemasFrom(['acme' => $source])->resolved();
    }

    /**
     * @param array<string, SchemaSourceInterface> $sources
     */
    private static function schemasFrom(array $sources): InitialSchemas
    {
        return new InitialSchemas(
            $sources,
            SchemaSetFixture::assembly(),
            FrozenClock::fromString('2026-10-12T10:00:00Z'),
        );
    }
}
