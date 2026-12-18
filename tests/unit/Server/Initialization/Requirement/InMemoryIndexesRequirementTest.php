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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryIndexShape;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Initialization\Requirement\InMemoryIndexesRequirement;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class InMemoryIndexesRequirementTest extends TestCase
{
    public function test_a_configuration_keying_the_indexes_the_same_way_is_met(): void
    {
        $this->expectNotToPerformAssertions();

        (new InMemoryIndexesRequirement(
            self::shapeOf(TestServerOptions::defaults()),
            self::shapeOf(TestServerOptions::defaults()),
        ))->assertMet();
    }

    public function test_a_configuration_keying_the_indexes_another_way_is_refused(): void
    {
        $subject = new InMemoryIndexesRequirement(
            self::shapeOf(TestServerOptions::defaults()),
            self::shapeOf(TestServerOptions::defaults()->setIdentityResolver(new AttributeSearchBindNameResolver(
                '',
                'mail',
            ))),
        );

        $this->expectException(RuntimeException::class);

        $subject->assertMet();
    }

    private static function shapeOf(ServerOptions $options): MemoryIndexShape
    {
        $container = Container::forServer($options);

        return MemoryIndexShape::of(
            $container->get(LinkedAttributes::class),
            $container->get(MemoryEqualityKeys::class),
        );
    }
}
