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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\Requirement\NamingContextDeclarationRequirement;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class NamingContextDeclarationRequirementTest extends TestCase
{
    public function test_naming_contexts_apart_from_one_another_and_the_servers_own_names_are_met(): void
    {
        $this->expectNotToPerformAssertions();

        $this->requirementFor(
            'dc=example,dc=com',
            'o=acme',
            'cn=configuration',
        )->assertMet();
    }

    public function test_no_naming_context_is_met(): void
    {
        $this->expectNotToPerformAssertions();

        $this->requirementFor()->assertMet();
    }

    #[DataProvider('reservedNameProvider')]
    public function test_a_naming_context_overlapping_a_name_the_server_keeps_is_refused(
        string $suffix,
        string $reserved,
    ): void {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage("The naming context \"$suffix\" overlaps the server's own \"$reserved\".");

        $this->requirementFor($suffix)->assertMet();
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function reservedNameProvider(): iterable
    {
        yield 'the configuration tree' => [
            ConfigDn::Root->value,
            ConfigDn::Root->value,
        ];
        yield 'beneath the configuration tree' => [
            'ou=x,cn=config',
            ConfigDn::Root->value,
        ];
        yield 'the configuration tree spelled with a type alias' => [
            'commonName=config',
            ConfigDn::Root->value,
        ];
        yield 'the configuration tree spelled with an OID' => [
            '2.5.4.3=config',
            ConfigDn::Root->value,
        ];
        yield 'the shared configuration' => [
            ConfigDn::Shared->value,
            ConfigDn::Shared->value,
        ];
        yield 'beneath the shared configuration' => [
            'ou=x,cn=shared',
            ConfigDn::Shared->value,
        ];
        yield 'the subschema entry' => [
            'cn=Subschema',
            'cn=Subschema',
        ];
        yield 'beneath the subschema entry spelled with a type alias' => [
            'cn=x,commonName=Subschema',
            'cn=Subschema',
        ];
        yield 'the monitor entry' => [
            'cn=monitor',
            'cn=monitor',
        ];
    }

    #[DataProvider('overlappingSpellingProvider')]
    public function test_naming_contexts_overlapping_once_the_schema_spells_them_are_refused(
        string $first,
        string $second,
    ): void {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage("The naming context \"$second\" overlaps \"$first\".");

        $this->requirementFor(
            $first,
            $second,
        )->assertMet();
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function overlappingSpellingProvider(): iterable
    {
        yield 'the same suffix spelled with a type alias' => [
            'dc=example,dc=com',
            'domainComponent=example,dc=com',
        ];
        yield 'the same suffix first spelled with an OID' => [
            '0.9.2342.19200300.100.1.25=example,dc=com',
            'dc=example,dc=com',
        ];
        yield 'a suffix beneath another spelled with a type alias' => [
            'dc=example,dc=com',
            'ou=people,domainComponent=example,dc=com',
        ];
        yield 'a suffix holding another spelled with a type alias' => [
            'ou=people,dc=example,dc=com',
            'domainComponent=example,dc=com',
        ];
    }

    private function requirementFor(string ...$suffixes): NamingContextDeclarationRequirement
    {
        return new NamingContextDeclarationRequirement(
            array_values(array_map(
                static fn(string $suffix): Dn => new Dn($suffix),
                $suffixes,
            )),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            NamingContextRegistry::forServer(),
        );
    }
}
