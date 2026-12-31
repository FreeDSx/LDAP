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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaAdoptionInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class MemorySchemaAdoptionTest extends TestCase
{
    private SchemaAdoptionInterface $subject;

    protected function setUp(): void
    {
        $options = TestServerOptions::defaults()->setIdentityResolver(new AttributeSearchBindNameResolver(
            '',
            'acmeBadge',
        ));
        $this->subject = Container::forServer($options)->get(SchemaAdoptionInterface::class);
    }

    public function test_a_schema_that_adds_an_attribute_no_index_is_keyed_by_is_adoptable(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertAdoptable(self::schemaWith(SchemaSetFixture::COLOR));
    }

    #[DataProvider('unadoptableProvider')]
    public function test_a_schema_that_changes_how_an_index_is_keyed_is_refused(string $attributeType): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->assertAdoptable(self::schemaWith($attributeType));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unadoptableProvider(): iterable
    {
        yield 'a linked attribute' => [SchemaSetFixture::LINKED];
        yield 'the attribute users bind by' => [SchemaSetFixture::BADGE];
    }

    private static function schemaWith(string $attributeType): Schema
    {
        return TestServerOptions::defaults()
            ->getSchema()
            ->merge(SchemaSetFixture::set(
                'acme',
                [$attributeType],
            )->definitions);
    }
}
