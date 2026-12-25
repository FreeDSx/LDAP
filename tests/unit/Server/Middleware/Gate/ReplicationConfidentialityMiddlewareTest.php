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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware\Gate;

use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\ConnectionControl;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeAdmission;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\ConnectionProtection;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Middleware\Gate\ReplicationConfidentialityMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Middleware\RecordingMiddlewareHandler;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class ReplicationConfidentialityMiddlewareTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private RecordingMiddlewareHandler $next;

    private ServerAuthorization $authorization;

    protected function setUp(): void
    {
        $this->next = new RecordingMiddlewareHandler(new CallLog());
        $this->authorization = new ServerAuthorization(new AuthSettings());
    }

    /**
     * @return array<string, array{LdapMessageRequest}>
     */
    public static function requestsNeedingConfidentiality(): array
    {
        return [
            'a sync' => [new LdapMessageRequest(
                1,
                (new SearchRequest(Filters::present('objectClass')))->base('dc=foo,dc=bar'),
                new SyncRequestControl(),
            )],
            'a password policy forward' => [new LdapMessageRequest(
                1,
                new ExtendedRequest(ExtendedRequest::OID_PPOLICY_STATE_FORWARD),
            )],
            'a node bind' => [new LdapMessageRequest(
                1,
                Operations::bind(
                    self::NODE_DN,
                    'a-node-secret',
                ),
            )],
            'a node bind spelled with another type name' => [new LdapMessageRequest(
                1,
                Operations::bind(
                    'commonName=edge1,commonName=nodes,cn=shared',
                    'a-node-secret',
                ),
            )],
            'a node added with a password' => [new LdapMessageRequest(
                1,
                Operations::add(Entry::fromArray(
                    self::NODE_DN,
                    [
                        'objectClass' => ['freeDSxNode'],
                        'userPassword' => ['a-node-secret'],
                    ],
                )),
            )],
            'a node password replaced' => [new LdapMessageRequest(
                1,
                Operations::modify(
                    self::NODE_DN,
                    Change::replace(
                        'userPassword',
                        'a-node-secret',
                    ),
                ),
            )],
            'a node password named with an option' => [new LdapMessageRequest(
                1,
                Operations::modify(
                    self::NODE_DN,
                    Change::add(
                        'userPassword;binary',
                        'a-node-secret',
                    ),
                ),
            )],
            'a node password deleted' => [new LdapMessageRequest(
                1,
                Operations::modify(
                    self::NODE_DN,
                    Change::reset('userPassword'),
                ),
            )],
        ];
    }

    #[DataProvider('requestsNeedingConfidentiality')]
    public function test_it_is_refused_over_an_unprotected_connection_when_the_provider_requires_confidentiality(
        LdapMessageRequest $message,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        $this->subject(
            isEncrypted: false,
            isUnixSocket: false,
            required: true,
        )->process(
            new ServerRequestContext($message),
            $this->next,
        );
    }

    public function test_a_refused_node_bind_leaves_the_session_anonymous(): void
    {
        $this->authorization->setToken(BindToken::fromDn(self::USER_DN));

        try {
            $this->subject(
                isEncrypted: false,
                isUnixSocket: false,
                required: true,
            )->process(
                new ServerRequestContext(new LdapMessageRequest(
                    1,
                    Operations::bind(
                        self::NODE_DN,
                        'a-node-secret',
                    ),
                )),
                $this->next,
            );
            self::fail('The node bind was not refused.');
        } catch (OperationException) {
            self::assertInstanceOf(
                AnonToken::class,
                $this->authorization->getToken(),
            );
        }
    }

    #[DataProvider('requestsNeedingConfidentiality')]
    public function test_it_is_allowed_once_encrypted(LdapMessageRequest $message): void
    {
        $this->subject(
            isEncrypted: true,
            isUnixSocket: false,
            required: true,
        )->process(
            new ServerRequestContext($message),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    #[DataProvider('requestsNeedingConfidentiality')]
    public function test_it_is_allowed_over_a_unix_socket(LdapMessageRequest $message): void
    {
        $this->subject(
            isEncrypted: false,
            isUnixSocket: true,
            required: true,
        )->process(
            new ServerRequestContext($message),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    #[DataProvider('requestsNeedingConfidentiality')]
    public function test_it_is_allowed_in_the_clear_when_the_provider_does_not_require_confidentiality(
        LdapMessageRequest $message,
    ): void {
        $this->subject(
            isEncrypted: false,
            isUnixSocket: false,
            required: false,
        )->process(
            new ServerRequestContext($message),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    /**
     * @return array<string, array{LdapMessageRequest}>
     */
    public static function requestsCarryingNoNodeSecret(): array
    {
        return [
            'a plain search' => [new LdapMessageRequest(
                1,
                (new SearchRequest(Filters::present('objectClass')))->base('dc=foo,dc=bar'),
            )],
            'a user bind' => [new LdapMessageRequest(
                1,
                Operations::bind(
                    self::USER_DN,
                    'secret',
                ),
            )],
            'a bind beneath a node' => [new LdapMessageRequest(
                1,
                Operations::bind(
                    'cn=x,' . self::NODE_DN,
                    'secret',
                ),
            )],
            'a node added without a password' => [new LdapMessageRequest(
                1,
                Operations::add(Entry::fromArray(
                    self::NODE_DN,
                    ['objectClass' => ['freeDSxNode']],
                )),
            )],
            'a node modify of another attribute' => [new LdapMessageRequest(
                1,
                Operations::modify(
                    self::NODE_DN,
                    Change::replace(
                        'description',
                        'edge',
                    ),
                ),
            )],
            'a user password replaced' => [new LdapMessageRequest(
                1,
                Operations::modify(
                    self::USER_DN,
                    Change::replace(
                        'userPassword',
                        'secret',
                    ),
                ),
            )],
        ];
    }

    #[DataProvider('requestsCarryingNoNodeSecret')]
    public function test_a_request_carrying_no_node_secret_is_allowed_in_the_clear(LdapMessageRequest $message): void
    {
        $this->subject(
            isEncrypted: false,
            isUnixSocket: false,
            required: true,
        )->process(
            new ServerRequestContext($message),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    private function subject(
        bool $isEncrypted,
        bool $isUnixSocket,
        bool $required,
    ): ReplicationConfidentialityMiddleware {
        $confidentiality = new ReplicationConfidentiality(
            new ConnectionProtection(
                $this->createConfiguredStub(
                    ConnectionControl::class,
                    ['isEncrypted' => $isEncrypted],
                ),
                $isUnixSocket,
            ),
            $required,
        );

        return new ReplicationConfidentialityMiddleware(
            $confidentiality,
            new NodeElevation(
                NodeFixture::identities($this->createStub(ReadEntryInterface::class)),
                new AttributeTypeSpelling(SchemaResource::Core->load()),
                new NodeAdmission(
                    $confidentiality,
                    false,
                ),
                new NodeBindMechanismRecorder($this->createStub(WriteHandlerInterface::class)),
            ),
            $this->authorization,
        );
    }
}
