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

namespace Tests\Unit\FreeDSx\Ldap\Server\Token;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\EntryPin;
use PHPUnit\Framework\TestCase;

final class BindTokenTest extends TestCase
{
    private BindToken $subject;

    protected function setUp(): void
    {
        $this->subject = BindToken::fromDn(
            'foo',
        );
    }

    public function test_it_should_get_the_username(): void
    {
        self::assertSame(
            'foo',
            $this->subject->getUsername(),
        );
    }

    public function test_it_should_get_the_version(): void
    {
        self::assertSame(
            3,
            $this->subject->getVersion(),
        );
    }

    public function test_it_should_return_a_uuid_as_its_id(): void
    {
        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $this->subject->getId(),
        );
    }

    public function test_it_should_return_a_unique_id_per_instance(): void
    {
        $other = BindToken::fromDn(
            'foo',
        );

        self::assertNotSame(
            $this->subject->getId(),
            $other->getId(),
        );
    }

    public function test_it_should_return_the_resolved_dn(): void
    {
        $token = BindToken::fromDn(
            'cn=foo,dc=bar',
        );

        self::assertSame(
            'cn=foo,dc=bar',
            $token->getResolvedDn()->toString(),
        );
    }

    public function test_it_is_tied_to_no_entry_until_pinned(): void
    {
        self::assertNull($this->subject->getEntryPin());
        self::assertNull($this->subject->getAuthorizingEntryPin());

        $this->subject->pinToEntry(new EntryPin('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));
        $this->subject->pinAuthorizingEntry(new EntryPin(null));

        self::assertSame(
            ['aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', null],
            [$this->subject->getEntryPin()?->entryUuid, $this->subject->getAuthorizingEntryPin()?->entryUuid],
        );
    }

    public function test_a_moved_token_keeps_everything_but_its_dn(): void
    {
        $token = BindToken::fromSasl(
            'foo',
            new Dn('cn=foo,dc=bar'),
            2,
            new Dn('cn=authorizer,dc=bar'),
        );
        $token->pinToEntry(new EntryPin('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));
        $token->pinAuthorizingEntry(new EntryPin('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'));
        $token->markMustChangePassword();

        $moved = $token->movedTo(new Dn('cn=moved,dc=bar'));

        self::assertSame(
            [
                'cn=moved,dc=bar',
                'foo',
                2,
                'cn=authorizer,dc=bar',
                'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
                'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
                true,
                $token->getId(),
            ],
            [
                $moved->getResolvedDn()->toString(),
                $moved->getUsername(),
                $moved->getVersion(),
                $moved->getAuthorizingDn()?->toString(),
                $moved->getEntryPin()?->entryUuid,
                $moved->getAuthorizingEntryPin()?->entryUuid,
                $moved->mustChangePassword(),
                $moved->getId(),
            ],
        );
    }
}
