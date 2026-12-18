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
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\CredentialGatedBindNameResolver;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use PHPUnit\Framework\TestCase;

final class CredentialGatedBindNameResolverTest extends TestCase
{
    public function test_an_entry_the_policy_allows_is_resolved(): void
    {
        $entry = new Entry('cn=alice,dc=foo,dc=bar');

        self::assertSame(
            $entry,
            $this->subject(
                $entry,
                false,
            )->resolve(
                'alice',
                $this->createStub(ReadBackendInterface::class),
            ),
        );
    }

    public function test_an_entry_the_policy_refuses_resolves_to_nothing(): void
    {
        self::assertNull($this->subject(
            new Entry('cn=alice,dc=foo,dc=bar'),
            true,
        )->resolve(
            'alice',
            $this->createStub(ReadBackendInterface::class),
        ));
    }

    public function test_a_name_resolving_to_nothing_is_not_decided(): void
    {
        $gate = $this->createMock(CredentialPolicyGateInterface::class);
        $gate
            ->expects(self::never())
            ->method('refuses');
        $resolver = $this->createStub(BindNameResolverInterface::class);
        $resolver
            ->method('resolve')
            ->willReturn(null);

        self::assertNull((new CredentialGatedBindNameResolver(
            $resolver,
            $gate,
        ))->resolve(
            'nobody',
            $this->createStub(ReadBackendInterface::class),
        ));
    }

    public function test_an_ambiguous_name_is_left_to_its_caller(): void
    {
        $resolver = $this->createStub(BindNameResolverInterface::class);
        $resolver
            ->method('resolve')
            ->willThrowException(new AmbiguousBindNameException('uid'));

        $this->expectException(AmbiguousBindNameException::class);

        (new CredentialGatedBindNameResolver(
            $resolver,
            $this->createStub(CredentialPolicyGateInterface::class),
        ))->resolve(
            'alice',
            $this->createStub(ReadBackendInterface::class),
        );
    }

    private function subject(
        Entry $entry,
        bool $refuses,
    ): CredentialGatedBindNameResolver {
        $resolver = $this->createStub(BindNameResolverInterface::class);
        $resolver
            ->method('resolve')
            ->willReturn($entry);
        $gate = $this->createStub(CredentialPolicyGateInterface::class);
        $gate
            ->method('refuses')
            ->willReturn($refuses);

        return new CredentialGatedBindNameResolver(
            $resolver,
            $gate,
        );
    }
}
