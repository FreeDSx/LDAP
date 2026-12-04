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
use FreeDSx\Ldap\Server\NamingContext\NamingContextKind;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use PHPUnit\Framework\TestCase;

final class NamingContextRegistryTest extends TestCase
{
    private NamingContextRegistry $subject;

    protected function setUp(): void
    {
        $this->subject = NamingContextRegistry::forServerDefaults();
    }

    public function test_the_defaults_reserve_the_configuration_context(): void
    {
        self::assertSame(
            [NamingContextRegistry::CONFIG_SUFFIX],
            array_map(
                static fn(Dn $dn): string => $dn->toString(),
                $this->subject->serverInternalSuffixes(),
            ),
        );
        self::assertSame(
            NamingContextKind::ServerConfig,
            $this->subject->serverInternal()[0]->kind(),
        );
    }

    public function test_the_configuration_root_is_recognised_regardless_of_spelling(): void
    {
        self::assertTrue($this->subject->isServerInternalRoot(new Dn('CN=Config')));
        self::assertFalse($this->subject->isServerInternalRoot(new Dn('cn=server,cn=config')));
        self::assertFalse($this->subject->isServerInternalRoot(new Dn('dc=foo,dc=bar')));
    }

    public function test_an_entry_within_a_reserved_context_is_detected(): void
    {
        self::assertTrue($this->subject->isWithinServerInternal(new Dn('cn=config')));
        self::assertTrue($this->subject->isWithinServerInternal(new Dn('cn=server,cn=config')));
        self::assertFalse($this->subject->isWithinServerInternal(new Dn('dc=foo,dc=bar')));
    }

    public function test_an_empty_registry_reserves_nothing(): void
    {
        $registry = new NamingContextRegistry([]);

        self::assertSame(
            [],
            $registry->serverInternalSuffixes(),
        );
        self::assertFalse($registry->isServerInternalRoot(new Dn('cn=config')));
        self::assertFalse($registry->isWithinServerInternal(new Dn('cn=server,cn=config')));
    }
}
