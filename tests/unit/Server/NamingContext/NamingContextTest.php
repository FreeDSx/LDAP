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
use PHPUnit\Framework\TestCase;

final class NamingContextTest extends TestCase
{
    private NamingContext $subject;

    protected function setUp(): void
    {
        $this->subject = new NamingContext(
            new Dn(ConfigDn::Root->value),
            NamingContextKind::ServerConfig,
        );
    }

    public function test_it_exposes_its_suffix_and_kind(): void
    {
        self::assertSame(
            ConfigDn::Root->value,
            $this->subject->suffix()->toString(),
        );
        self::assertSame(
            NamingContextKind::ServerConfig,
            $this->subject->kind(),
        );
    }

    public function test_the_root_is_matched_regardless_of_spelling(): void
    {
        self::assertTrue($this->subject->isRoot(new Dn('CN=Config')));
        self::assertFalse($this->subject->isRoot(new Dn('cn=server,cn=config')));
    }

    public function test_an_entry_within_the_context_is_contained(): void
    {
        self::assertTrue($this->subject->contains(new Dn(ConfigDn::Root->value)));
        self::assertTrue($this->subject->contains(new Dn('cn=server,cn=config')));
        self::assertFalse($this->subject->contains(new Dn('dc=foo,dc=bar')));
    }

    public function test_a_server_internal_kind_is_reserved(): void
    {
        self::assertTrue(NamingContextKind::ServerConfig->isServerInternal());
        self::assertFalse(NamingContextKind::UserData->isServerInternal());
    }
}
