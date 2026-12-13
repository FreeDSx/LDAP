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

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaSyncBaseRequirement;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ReplicaSyncBaseRequirementTest extends TestCase
{
    #[DataProvider('wholeBaseProvider')]
    public function test_a_replica_syncing_the_root_or_a_whole_declared_context_is_met(?string $base): void
    {
        $this->expectNotToPerformAssertions();

        $this->requirementFor($base)->assertMet();
    }

    /**
     * @return iterable<string, array{?string}>
     */
    public static function wholeBaseProvider(): iterable
    {
        yield 'no base' => [null];
        yield 'the root' => [''];
        yield 'a declared suffix' => ['dc=example,dc=com'];
        yield 'a declared suffix spelled another way' => ['DC=Example,DC=Com'];
        yield 'a declared suffix spelled with a type alias' => ['domainComponent=example,dc=com'];
    }

    #[DataProvider('partialBaseProvider')]
    public function test_a_replica_syncing_part_of_a_context_or_none_is_refused(string $base): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage("The replica syncs from \"$base\", which is not a declared naming context.");

        $this->requirementFor($base)->assertMet();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function partialBaseProvider(): iterable
    {
        yield 'beneath a declared suffix' => ['ou=people,dc=example,dc=com'];
        yield 'beneath a declared suffix spelled with a type alias' => ['ou=people,domainComponent=example,dc=com'];
        yield 'outside every context' => ['o=nowhere'];
        yield "the server's configuration tree" => [ConfigDn::Root->value];
    }

    private function requirementFor(?string $base): ReplicaSyncBaseRequirement
    {
        return new ReplicaSyncBaseRequirement(
            new ConsumerConfig((new ClientOptions())->setBaseDn($base)),
            NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
        );
    }
}
