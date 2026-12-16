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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation\AttributeTargetResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContext;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use PHPUnit\Framework\TestCase;

final class AttributeTargetResolverTest extends TestCase
{
    private AttributeTargetResolver $subject;

    protected function setUp(): void
    {
        $schema = SchemaResource::Core->load();
        $this->subject = new AttributeTargetResolver(
            new AttributeContext(
                $schema,
                new AttributeSyntaxResolver($schema),
                new UndefinedAttributeTypes(
                    $schema,
                    SchemaValidationMode::Strict,
                ),
            ),
            new LinkedAttributes($schema),
        );
    }

    public function test_resolves_single_sidecar_attribute(): void
    {
        $targets = $this->subject->resolve('CN');

        self::assertTrue($targets->isSingle());
        self::assertTrue($targets->isSidecarOnly());
        self::assertSame(
            ['cn'],
            $targets->sidecar,
        );
        self::assertSame(
            [],
            $targets->forward,
        );
        self::assertSame(
            [],
            $targets->backward,
        );
    }

    public function test_resolves_single_linked_and_backlink_attributes_without_sidecar(): void
    {
        $forward = $this->subject->resolve('member');
        $backward = $this->subject->resolve('memberOf');

        self::assertFalse($forward->isSidecarOnly());
        self::assertSame(
            [],
            $forward->sidecar,
        );
        self::assertSame(
            ['member'],
            $forward->forward,
        );
        self::assertSame(
            [],
            $backward->sidecar,
        );
        self::assertSame(
            ['member'],
            $backward->backward,
        );
    }

    public function test_option_bearing_supertype_targets_its_linked_subtypes_as_links(): void
    {
        $targets = $this->subject->resolve('distinguishedName;lang-en');

        self::assertFalse($targets->isSingle());
        self::assertFalse($targets->isSidecarOnly());
        self::assertTrue($targets->attribute->hasOption);
        self::assertSame(
            ['distinguishedname'],
            $targets->sidecar,
        );
        self::assertSame(
            ['member', 'seealso', 'owner', 'roleoccupant'],
            $targets->forward,
        );
    }

    public function test_option_bearing_linked_attribute_targets_links_only(): void
    {
        $targets = $this->subject->resolve('member;lang-en');

        self::assertSame(
            [],
            $targets->sidecar,
        );
        self::assertSame(
            ['member'],
            $targets->forward,
        );
    }

    public function test_option_bearing_backlink_targets_no_links(): void
    {
        $targets = $this->subject->resolve('memberOf;lang-en');

        self::assertSame(
            ['memberof'],
            $targets->sidecar,
        );
        self::assertSame(
            [],
            $targets->backward,
        );
    }

    public function test_supertype_with_linked_subtypes_reads_those_subtypes_from_links_alone(): void
    {
        $targets = $this->subject->resolve('distinguishedName');

        self::assertFalse($targets->isSingle());
        self::assertFalse($targets->isSidecarOnly());
        self::assertSame(
            ['distinguishedname'],
            $targets->sidecar,
        );
        self::assertSame(
            ['member', 'seealso', 'owner', 'roleoccupant'],
            $targets->forward,
        );
    }
}
