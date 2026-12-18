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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudienceFactory;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SyncAudienceFactoryTest extends TestCase
{
    use ServerContainerTrait;

    private const PASSWORD = '{BCRYPT}$2y$10$abcdefghijklmnopqrstuv';

    private SyncAudienceFactory $subject;

    protected function setUp(): void
    {
        $this->subject = new SyncAudienceFactory(
            $this->fromContainer(SearchResultGateFactory::class),
            SchemaResource::Core->load(),
        );
    }

    public function test_a_node_is_sent_the_entry_whole(): void
    {
        self::assertSame(
            self::PASSWORD,
            $this->admittedFor(NodeFixture::token(NodeFixture::entry()))
                ?->get('userPassword')
                ?->firstValue(),
        );
    }

    public function test_an_identity_that_is_not_a_node_is_sent_what_its_search_returns(): void
    {
        $admitted = $this->admittedFor(BindToken::fromDn('cn=user,dc=example,dc=com'));

        self::assertNotNull($admitted);
        self::assertNull($admitted->get('userPassword'));
        self::assertNotNull($admitted->get('cn'));
    }

    public function test_the_audience_keeps_the_identity_it_was_built_for(): void
    {
        $token = BindToken::fromDn('cn=user,dc=example,dc=com');

        self::assertSame(
            $token,
            $this->subject->forRequest(
                $this->request(),
                $token,
            )->token,
        );
    }

    private function admittedFor(TokenInterface $token): ?Entry
    {
        return $this->subject->forRequest(
            $this->request(),
            $token,
        )->admit(Entry::create(
            'cn=a,dc=example,dc=com',
            [
                'cn' => 'a',
                'userPassword' => self::PASSWORD,
            ],
        ));
    }

    private function request(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useSubtreeScope();
    }
}
