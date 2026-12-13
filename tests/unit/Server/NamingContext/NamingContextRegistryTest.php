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

namespace Tests\Unit\FreeDSx\Ldap\Server\NamingContext;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContext;
use FreeDSx\Ldap\Server\NamingContext\NamingContextKind;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\TestCase;

final class NamingContextRegistryTest extends TestCase
{
    private NamingContextRegistry $subject;

    protected function setUp(): void
    {
        $this->subject = NamingContextRegistry::forServer([
            new Dn('dc=Example,dc=com'),
            new Dn('o=acme'),
        ]);
    }

    public function test_the_server_reserves_its_own_and_its_shared_configuration_beside_the_declared_ones(): void
    {
        self::assertSame(
            [
                [
                    ConfigDn::Root->value,
                    ConfigDn::Shared->value,
                ],
                [
                    NamingContextKind::ServerConfig,
                    NamingContextKind::ServerShared,
                ],
            ],
            [
                array_map(
                    static fn(Dn $dn): string => $dn->toString(),
                    $this->subject->serverInternalSuffixes(),
                ),
                array_map(
                    static fn(NamingContext $context): NamingContextKind => $context->kind(),
                    $this->subject->serverInternal(),
                ),
            ],
        );
    }

    public function test_the_user_suffixes_are_the_declared_ones_as_spelled(): void
    {
        self::assertSame(
            [
                'dc=Example,dc=com',
                'o=acme',
            ],
            array_map(
                static fn(Dn $dn): string => $dn->toString(),
                $this->subject->userSuffixes(),
            ),
        );
    }

    public function test_the_context_of_a_dn_is_the_one_holding_it_whatever_its_spelling(): void
    {
        self::assertSame(
            [
                'dc=Example,dc=com',
                NamingContextKind::ServerConfig,
                null,
                null,
            ],
            [
                $this->subject->contextOf(new Dn('cn=x,DC=example,DC=com'))?->suffix()->toString(),
                $this->subject->contextOf(new Dn('cn=server,cn=config'))?->kind(),
                $this->subject->contextOf(new Dn('dc=other')),
                $this->subject->contextOf(new Dn('dc=com')),
            ],
        );
    }

    public function test_a_context_root_is_only_the_suffix_itself(): void
    {
        self::assertSame(
            [
                true,
                true,
                false,
                false,
            ],
            [
                $this->subject->isRoot(new Dn('DC=example,dc=com')),
                $this->subject->isRoot(new Dn('CN=Config')),
                $this->subject->isRoot(new Dn('cn=x,dc=example,dc=com')),
                $this->subject->isRoot(new Dn('dc=com')),
            ],
        );
    }

    public function test_an_entry_within_a_reserved_context_is_detected(): void
    {
        self::assertSame(
            [
                true,
                true,
                false,
            ],
            [
                $this->subject->isWithinServerInternal(new Dn(ConfigDn::Root->value)),
                $this->subject->isWithinServerInternal(new Dn('cn=server,cn=config')),
                $this->subject->isWithinServerInternal(new Dn('dc=example,dc=com')),
            ],
        );
    }

    public function test_only_the_reserved_contexts_strictly_below_a_base_are_below_it(): void
    {
        self::assertSame(
            [
                [
                    ConfigDn::Root->value,
                    ConfigDn::Shared->value,
                ],
                [],
                [],
                [],
            ],
            array_map(
                fn(string $base): array => array_map(
                    static fn(Dn $dn): string => $dn->toString(),
                    $this->subject->serverInternalBelow(new Dn($base)),
                ),
                [
                    '',
                    ConfigDn::Root->value,
                    ConfigDn::Shared->value,
                    'dc=example,dc=com',
                ],
            ),
        );
    }

    public function test_an_empty_registry_holds_nothing(): void
    {
        $registry = new NamingContextRegistry([]);

        self::assertSame(
            [
                [],
                [],
                null,
                false,
            ],
            [
                $registry->serverInternalSuffixes(),
                $registry->userSuffixes(),
                $registry->contextOf(new Dn(ConfigDn::Root->value)),
                $registry->isWithinServerInternal(new Dn('cn=server,cn=config')),
            ],
        );
    }
}
