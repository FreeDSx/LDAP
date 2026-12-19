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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Cookie;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\JournalPosition;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Exception\MalformedSyncCookieException;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCookie;
use PHPUnit\Framework\TestCase;

final class SyncCookieTest extends TestCase
{
    public function test_encode_decode_preserves_the_origin_and_seq(): void
    {
        $decoded = SyncCookie::decode(
            (new SyncCookie(new ReplicaId('node-a'), 42))->encode(),
        );

        self::assertTrue($decoded->origin->equals(new ReplicaId('node-a')));
        self::assertSame(
            42,
            $decoded->seq,
        );
    }

    public function test_a_zero_seq_round_trips(): void
    {
        $decoded = SyncCookie::decode(
            (new SyncCookie(new ReplicaId('node-a'), 0))->encode(),
        );

        self::assertSame(
            0,
            $decoded->seq,
        );
    }

    public function test_it_rejects_a_negative_seq(): void
    {
        self::expectException(InvalidArgumentException::class);

        new SyncCookie(
            new ReplicaId('node-a'),
            -1,
        );
    }

    public function test_decode_rejects_invalid_base64(): void
    {
        self::expectException(MalformedSyncCookieException::class);

        SyncCookie::decode('@@not base64@@');
    }

    public function test_decode_rejects_an_unsupported_version(): void
    {
        $future = base64_encode((string) json_encode([
            'v' => 99,
            'origin' => 'node-a',
            'seq' => 1,
        ]));

        self::expectException(MalformedSyncCookieException::class);

        SyncCookie::decode($future);
    }

    public function test_encode_decode_preserves_the_content_key(): void
    {
        $decoded = SyncCookie::decode(
            (new SyncCookie(new ReplicaId('node-a'), 1, 'abc123'))->encode(),
        );

        self::assertSame(
            'abc123',
            $decoded->content,
        );
    }

    public function test_decode_rejects_a_cookie_without_a_content_key(): void
    {
        $legacy = base64_encode((string) json_encode([
            'v' => 2,
            'origin' => 'node-a',
            'seq' => 1,
        ]));

        self::expectException(MalformedSyncCookieException::class);

        SyncCookie::decode($legacy);
    }

    public function test_encode_decode_preserves_the_journal_position(): void
    {
        $decoded = SyncCookie::decode(
            (new SyncCookie(
                new ReplicaId('node-a'),
                7,
                'abc123',
                'a-generation',
                'a-token',
            ))->encode(),
        );

        self::assertEquals(
            new JournalPosition(
                7,
                'a-token',
            ),
            $decoded->position(),
        );
    }

    public function test_decode_rejects_a_cookie_without_a_token(): void
    {
        $tokenless = base64_encode((string) json_encode([
            'v' => 1,
            'origin' => 'node-a',
            'seq' => 1,
            'content' => 'abc123',
            'generation' => 'a-generation',
        ]));

        self::expectException(MalformedSyncCookieException::class);

        SyncCookie::decode($tokenless);
    }

    public function test_the_content_key_changes_with_each_content_controlling_parameter(): void
    {
        $base = $this->request();

        $keys = [
            $this->key($base),
            $this->key($this->request()->base('ou=other,dc=example,dc=com')),
            $this->key($this->request()->useSingleLevelScope()),
            $this->key($this->request()->select('cn')),
            $this->key($this->request()->setAttributesOnly(true)),
            $this->key($this->request()->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT)),
            $this->key(
                (new SearchRequest(Filters::equal('cn', 'a')))
                    ->base('dc=example,dc=com')
                    ->useSubtreeScope(),
            ),
            $this->key(
                $base,
                BindToken::fromDn('cn=other,dc=example,dc=com'),
            ),
            $this->key(
                $base,
                BindToken::fromUsername('user'),
            ),
            $this->key(
                $base,
                credentials: 'policy',
            ),
        ];

        self::assertSame(
            $keys,
            array_unique($keys),
        );
    }

    public function test_the_content_key_tells_a_filter_value_that_reads_as_an_escape_from_the_character_it_names(): void
    {
        self::assertNotSame(
            $this->key($this->request()->setFilter(Filters::equal(
                'cn',
                '*',
            ))),
            $this->key($this->request()->setFilter(Filters::equal(
                'cn',
                '\2a',
            ))),
        );
    }

    public function test_the_content_key_ignores_the_limits(): void
    {
        self::assertSame(
            $this->key($this->request()),
            $this->key(
                $this->request()
                    ->setSizeLimit(10)
                    ->setTimeLimit(20),
            ),
        );
    }

    public function test_the_content_key_ignores_the_order_and_case_of_the_selection(): void
    {
        self::assertSame(
            $this->key($this->request()->select(
                'cn',
                'SN',
            )),
            $this->key($this->request()->select(
                'sn',
                'CN',
            )),
        );
    }

    public function test_the_content_key_ignores_the_case_and_spacing_of_the_base_dn(): void
    {
        self::assertSame(
            $this->key($this->request()->base('dc=example,dc=com')),
            $this->key($this->request()->base('DC=example, DC=com')),
        );
    }

    public function test_the_content_key_ignores_the_case_and_spacing_of_the_identity_dn(): void
    {
        self::assertSame(
            $this->key(
                $this->request(),
                BindToken::fromDn('cn=user,dc=example,dc=com'),
            ),
            $this->key(
                $this->request(),
                BindToken::fromDn('CN=user, DC=example, DC=com'),
            ),
        );
    }

    private function key(
        SearchRequest $request,
        ?TokenInterface $token = null,
        string $credentials = '',
    ): string {
        return SyncCookie::contentKey(
            $request,
            $token ?? BindToken::fromDn('cn=user,dc=example,dc=com'),
            $credentials,
        );
    }

    private function request(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
    }
}
