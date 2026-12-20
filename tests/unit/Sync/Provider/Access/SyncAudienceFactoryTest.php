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
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupWatch;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudienceFactory;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SyncAudienceFactoryTest extends TestCase
{
    use ServerContainerTrait;

    private const PASSWORD = '{BCRYPT}$2y$10$abcdefghijklmnopqrstuv';

    private const BASE = 'dc=example,dc=com';

    private ?Entry $node = null;

    private SyncAudienceFactory $subject;

    protected function setUp(): void
    {
        $schema = SchemaResource::Core->load();
        $entries = $this->createStub(ReadEntryInterface::class);
        $entries
            ->method('find')
            ->willReturnCallback(fn(): ?Entry => $this->node);

        $this->subject = new SyncAudienceFactory(
            $this->fromContainer(SearchResultGateFactory::class),
            $schema,
            $this->fromContainer(CredentialPolicyEvaluator::class),
            new NodeCredentialPolicies(
                $entries,
                $schema,
                new AttributeTypeSpelling($schema),
            ),
            $this->fromContainer(NamingContextRegistry::class),
            $this->createStub(GroupWatch::class),
        );
    }

    public function test_a_read_write_node_is_sent_every_credential(): void
    {
        $this->node = NodeFixture::entry(role: NodeRole::ReadWrite);
        $this->node->set(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::BASE,
        );

        self::assertSame(
            self::PASSWORD,
            $this->admittedFor(NodeFixture::token($this->node))
                ?->get('userPassword')
                ?->firstValue(),
        );
    }

    public function test_a_read_only_node_is_sent_the_credentials_its_policy_admits(): void
    {
        $this->node = NodeFixture::entry();

        self::assertSame(
            self::PASSWORD,
            $this->admittedFor(NodeFixture::token($this->node))
                ?->get('userPassword')
                ?->firstValue(),
        );
    }

    public function test_a_read_only_node_is_not_sent_the_credentials_its_policy_refuses(): void
    {
        $this->node = NodeFixture::entry()->set(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::BASE,
        );

        $admitted = $this->admittedFor(NodeFixture::token($this->node));

        self::assertNotNull($admitted);
        self::assertNull($admitted->get('userPassword'));
        self::assertNotNull($admitted->get('cn'));
    }

    public function test_a_read_only_node_asking_for_types_only_is_not_sent_a_refused_accounts_credential_type(): void
    {
        $this->node = NodeFixture::entry()->set(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::BASE,
        );

        $admitted = $this->subject->forRequest(
            $this->request()->setAttributesOnly(true),
            NodeFixture::token($this->node),
            false,
        )->admit(Entry::create(
            'cn=a,dc=example,dc=com',
            [
                'cn' => 'a',
                'userPassword' => self::PASSWORD,
            ],
        ));

        self::assertNotNull($admitted);
        self::assertNull($admitted->get('userPassword'));
        self::assertNotNull($admitted->get('cn'));
    }

    public function test_a_read_only_node_whose_policy_cannot_be_read_is_not_served(): void
    {
        $token = NodeFixture::token(NodeFixture::entry());

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        $this->subject->forRequest(
            $this->request(),
            $token,
            false,
        );
    }

    public function test_a_policy_change_changes_what_a_data_tree_sync_is_keyed_by(): void
    {
        $this->node = NodeFixture::entry();
        $before = $this->markerFor(self::BASE);
        $this->node->set(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::BASE,
        );

        self::assertNotSame(
            $before,
            $this->markerFor(self::BASE),
        );
    }

    public function test_a_policy_change_leaves_what_a_shared_configuration_sync_is_keyed_by(): void
    {
        $this->node = NodeFixture::entry();
        $before = $this->markerFor(ConfigDn::Shared->value);
        $this->node->set(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::BASE,
        );

        self::assertSame(
            $before,
            $this->markerFor(ConfigDn::Shared->value),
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
                false,
            )->token,
        );
    }

    private function admittedFor(TokenInterface $token): ?Entry
    {
        return $this->subject->forRequest(
            $this->request(),
            $token,
            false,
        )->admit(Entry::create(
            'cn=a,dc=example,dc=com',
            [
                'cn' => 'a',
                'userPassword' => self::PASSWORD,
            ],
        ));
    }

    private function markerFor(string $base): string
    {
        $node = $this->node ?? NodeFixture::entry();

        return $this->subject->forRequest(
            $this->request()->base($base),
            NodeFixture::token($node),
            false,
        )->credentials->marker();
    }

    private function request(): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base(self::BASE)
            ->useSubtreeScope();
    }
}
