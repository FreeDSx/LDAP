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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\NodeWithholding;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAccessGuard;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class SyncAccessGuardTest extends TestCase
{
    private SyncAccessGuard $subject;

    protected function setUp(): void
    {
        $this->subject = new SyncAccessGuard(
            NamingContextRegistry::forServer(),
            new NodeWithholding(),
        );
    }

    #[DataProvider('serverConfigurationBases')]
    public function test_a_sync_of_the_server_configuration_is_refused(string $base): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        self::expectExceptionMessage('Content synchronization of the server configuration is not supported.');

        $this->assertServedTo(
            $base,
            $this->createStub(TokenInterface::class),
        );
    }

    #[DataProvider('nodeLocalBases')]
    public function test_a_node_cannot_sync_the_configuration_a_server_keeps_for_itself(string $base): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        self::expectExceptionMessage('Content synchronization of the server configuration is not supported.');

        $this->assertServedTo(
            $base,
            NodeFixture::token(NodeFixture::entry()),
        );
    }

    #[DataProvider('bindStateFilters')]
    public function test_a_node_cannot_filter_the_shared_configuration_on_bind_state(FilterInterface $filter): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        self::expectExceptionMessage(
            'The filter is not supported for content synchronization of the server configuration.',
        );

        $this->assertServedTo(
            ConfigDn::Shared->value,
            NodeFixture::token(NodeFixture::entry()),
            $filter,
        );
    }

    #[DataProvider('credentialFilters')]
    public function test_a_read_only_node_cannot_filter_the_shared_configuration_on_credentials(
        FilterInterface $filter,
    ): void {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        self::expectExceptionMessage(
            'The filter is not supported for content synchronization of the server configuration.',
        );

        $this->assertServedTo(
            ConfigDn::Shared->value,
            NodeFixture::token(NodeFixture::entry()),
            $filter,
        );
    }

    #[DataProvider('credentialFilters')]
    public function test_a_read_write_node_may_filter_the_shared_configuration_on_credentials(
        FilterInterface $filter,
    ): void {
        $this->expectNotToPerformAssertions();

        $this->assertServedTo(
            ConfigDn::Shared->value,
            NodeFixture::token(NodeFixture::entry(
                'edge1',
                NodeRole::ReadWrite,
            )),
            $filter,
        );
    }

    #[DataProvider('sharedBases')]
    public function test_a_node_may_sync_the_shared_configuration(string $base): void
    {
        $this->expectNotToPerformAssertions();

        $this->assertServedTo(
            $base,
            NodeFixture::token(NodeFixture::entry()),
        );
    }

    public function test_any_identity_may_sync_the_directory_on_its_bind_state(): void
    {
        $this->expectNotToPerformAssertions();

        $this->assertServedTo(
            'dc=example,dc=com',
            $this->createStub(TokenInterface::class),
            Filters::present('pwdFailureTime'),
        );
    }

    public function test_a_sync_from_the_root_spans_the_directory_but_not_the_server_configuration(): void
    {
        $scope = $this->subject->scopeFor((new SearchRequest(Filters::present('objectClass')))
            ->base('')
            ->useSubtreeScope());

        self::assertSame(
            [
                true,
                false,
                false,
            ],
            [
                $scope->contains(new Dn('cn=a,dc=example,dc=com')),
                $scope->contains(new Dn(ConfigDn::Root->value)),
                $scope->contains(new Dn(ConfigDn::Limits->value)),
            ],
        );
    }

    public function test_a_sync_of_the_shared_configuration_spans_it(): void
    {
        $scope = $this->subject->scopeFor((new SearchRequest(Filters::present('objectClass')))
            ->base(ConfigDn::Shared->value)
            ->useSubtreeScope());

        self::assertSame(
            [
                true,
                false,
            ],
            [
                $scope->contains(new Dn(ConfigDn::Limits->value)),
                $scope->contains(new Dn(ConfigDn::Manager->value)),
            ],
        );
    }

    public function test_a_sync_spans_only_the_scope_its_search_asks_for(): void
    {
        $oneLevel = $this->subject->scopeFor((new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useSingleLevelScope());
        $base = $this->subject->scopeFor((new SearchRequest(Filters::present('objectClass')))
            ->base('dc=example,dc=com')
            ->useBaseScope());

        self::assertSame(
            [
                true,
                false,
                true,
                false,
            ],
            [
                $oneLevel->contains(new Dn('cn=a,dc=example,dc=com')),
                $oneLevel->contains(new Dn('cn=b,cn=a,dc=example,dc=com')),
                $base->contains(new Dn('dc=example,dc=com')),
                $base->contains(new Dn('cn=a,dc=example,dc=com')),
            ],
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function serverConfigurationBases(): iterable
    {
        yield from self::nodeLocalBases();
        yield 'the shared subtree' => [ConfigDn::Shared->value];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nodeLocalBases(): iterable
    {
        yield 'the configuration root' => [ConfigDn::Root->value];
        yield 'an entry within it' => [ConfigDn::Manager->value];
        yield 'a differently cased root' => ['CN=Config'];
        yield 'an escaped root' => ['cn=conf\69g'];
        yield 'an entry with a multi-valued name' => ['cn=manager+cn=x,cn=config'];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function sharedBases(): iterable
    {
        yield 'the shared subtree' => [ConfigDn::Shared->value];
        yield 'a section within it' => [ConfigDn::Limits->value];
        yield 'a differently cased subtree' => ['CN=Shared'];
    }

    /**
     * @return iterable<string, array{FilterInterface}>
     */
    public static function bindStateFilters(): iterable
    {
        yield 'a lock' => [Filters::not(Filters::present('pwdAccountLockedTime'))];
        yield 'failures within a conjunction' => [Filters::and(
            Filters::present('objectClass'),
            Filters::present('PWDFAILURETIME'),
        )];
        yield 'an attribute with an option' => [Filters::present('pwdLastSuccess;x-a')];
    }

    /**
     * @return iterable<string, array{FilterInterface}>
     */
    public static function credentialFilters(): iterable
    {
        yield 'a password' => [Filters::equal(
            'userPassword',
            NodeFixture::PASSWORD_HASH,
        )];
        yield 'a password with an option' => [Filters::present('USERPASSWORD;x-a')];
        yield 'password history within a disjunction' => [Filters::or(
            Filters::present('objectClass'),
            Filters::present('pwdHistory'),
        )];
    }

    private function assertServedTo(
        string $base,
        TokenInterface $token,
        ?FilterInterface $filter = null,
    ): void {
        $this->subject->assertServedTo(
            (new SearchRequest($filter ?? Filters::present('objectClass')))->base($base),
            new Dn($base),
            $token,
        );
    }
}
