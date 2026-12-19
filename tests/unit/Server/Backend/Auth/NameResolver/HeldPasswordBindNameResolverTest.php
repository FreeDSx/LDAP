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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\NameResolver;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AmbiguousBindNameException;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\HeldPasswordBindNameResolver;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use PHPUnit\Framework\TestCase;

final class HeldPasswordBindNameResolverTest extends TestCase
{
    public function test_an_entry_holding_a_password_is_resolved(): void
    {
        $entry = Entry::fromArray(
            'cn=alice,dc=foo,dc=bar',
            ['userPassword' => '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ='],
        );

        self::assertSame(
            $entry,
            $this->resolve($entry),
        );
    }

    public function test_an_entry_holding_no_password_resolves_to_nothing(): void
    {
        self::assertNull($this->resolve(Entry::fromArray(
            'cn=alice,dc=foo,dc=bar',
            ['cn' => 'alice'],
        )));
    }

    public function test_an_entry_holding_only_an_empty_password_resolves_to_nothing(): void
    {
        self::assertNull($this->resolve(Entry::fromArray(
            'cn=alice,dc=foo,dc=bar',
            ['userPassword' => ''],
        )));
    }

    public function test_an_entry_holding_a_password_only_under_an_option_resolves_to_nothing(): void
    {
        self::assertNull($this->resolve(Entry::fromArray(
            'cn=alice,dc=foo,dc=bar',
            ['userPassword;x-tag' => 'secret'],
        )));
    }

    public function test_a_name_resolving_to_nothing_resolves_to_nothing(): void
    {
        self::assertNull($this->resolve(null));
    }

    public function test_an_ambiguous_name_is_left_to_its_caller(): void
    {
        $resolver = $this->createStub(BindNameResolverInterface::class);
        $resolver
            ->method('resolve')
            ->willThrowException(new AmbiguousBindNameException('uid'));

        $this->expectException(AmbiguousBindNameException::class);

        (new HeldPasswordBindNameResolver($resolver))->resolve(
            'alice',
            $this->createStub(ReadBackendInterface::class),
        );
    }

    private function resolve(?Entry $entry): ?Entry
    {
        $resolver = $this->createStub(BindNameResolverInterface::class);
        $resolver
            ->method('resolve')
            ->willReturn($entry);

        return (new HeldPasswordBindNameResolver($resolver))->resolve(
            'alice',
            $this->createStub(ReadBackendInterface::class),
        );
    }
}
