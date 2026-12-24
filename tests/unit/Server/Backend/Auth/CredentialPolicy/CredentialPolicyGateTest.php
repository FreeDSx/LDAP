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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyDecision;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;

use function count;

final class CredentialPolicyGateTest extends TestCase
{
    private const ACCOUNT = 'cn=alice,dc=foo,dc=bar';

    private CredentialPolicyEvaluator&MockObject $evaluator;

    private NodeCredentialPolicies&MockObject $policy;

    private RecordingLogger $logger;

    private CredentialPolicyGate $subject;

    protected function setUp(): void
    {
        $this->evaluator = $this->createMock(CredentialPolicyEvaluator::class);
        $this->policy = $this->createMock(NodeCredentialPolicies::class);
        $this->policy
            ->method('read')
            ->willReturn(new CredentialPolicy());
        $this->logger = new RecordingLogger();
        $readiness = $this->createStub(DataSyncReadiness::class);
        $readiness
            ->method('scope')
            ->willReturn(new DataSyncScope(
                new Dn('dc=foo,dc=bar'),
                '(objectClass=*)',
            ));
        $this->subject = new CredentialPolicyGate(
            $this->evaluator,
            $this->policy,
            new NodeId('edge1'),
            $readiness,
            new ManagerElevation(),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            ),
        );
    }

    public function test_an_account_the_policy_allows_is_not_refused(): void
    {
        $this->evaluator
            ->method('decide')
            ->willReturn(CredentialPolicyDecision::allow());

        self::assertSame(
            [false, []],
            [
                $this->subject->refuses(new Dn(self::ACCOUNT)),
                $this->logger->events(),
            ],
        );
    }

    public function test_an_account_the_policy_refuses_is_refused_and_logged_with_its_reason(): void
    {
        $this->evaluator
            ->method('decide')
            ->willReturn(CredentialPolicyDecision::refuse(
                CredentialPolicyReason::DeniedGroup,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ));

        self::assertSame(
            [
                true,
                [self::ACCOUNT],
                [CredentialPolicyReason::DeniedGroup->value],
                [NodeEntry::ATTRIBUTE_DENY_GROUP],
            ],
            [
                $this->subject->refuses(new Dn(self::ACCOUNT)),
                $this->logger->valuesOf(
                    ServerEvent::CredentialPolicyRefused,
                    EventContext::DN,
                ),
                $this->logger->valuesOf(
                    ServerEvent::CredentialPolicyRefused,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::CredentialPolicyRefused,
                    EventContext::ATTRIBUTE,
                ),
            ],
        );
    }

    public function test_a_configuration_entry_is_refused_without_logging_it(): void
    {
        $this->evaluator
            ->method('decide')
            ->willReturn(CredentialPolicyDecision::refuse(CredentialPolicyReason::ReservedContext));

        self::assertSame(
            [true, []],
            [
                $this->subject->refuses(new Dn('cn=limits,cn=shared')),
                $this->logger->events(),
            ],
        );
    }

    public function test_the_policy_is_read_once_per_request_whatever_the_accounts_decided(): void
    {
        $policy = $this->createMock(NodeCredentialPolicies::class);
        $policy
            ->expects(self::exactly(2))
            ->method('read')
            ->willReturn(new CredentialPolicy());
        $readiness = $this->createStub(DataSyncReadiness::class);
        $readiness
            ->method('scope')
            ->willReturn(new DataSyncScope(
                new Dn('dc=foo,dc=bar'),
                '(objectClass=*)',
            ));
        $this->evaluator
            ->expects(self::exactly(2))
            ->method('resolve');
        $this->evaluator
            ->method('decide')
            ->willReturn(CredentialPolicyDecision::allow());
        $subject = new CredentialPolicyGate(
            $this->evaluator,
            $policy,
            new NodeId('edge1'),
            $readiness,
            new ManagerElevation(),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            new EventLogger(null),
        );

        $subject->refuses(new Dn(self::ACCOUNT));
        $subject->refuses(new Dn('cn=bob,dc=foo,dc=bar'));
        $subject->clear();
        $subject->refuses(new Dn(self::ACCOUNT));
    }

    public function test_a_policy_whose_groups_cannot_be_looked_up_refuses_and_logs_it_as_undecided(): void
    {
        $this->evaluator
            ->method('resolve')
            ->willThrowException(new OperationException('The read failed.'));
        $this->evaluator
            ->expects(self::never())
            ->method('decide');

        self::assertSame(
            [
                true,
                [CredentialPolicyReason::Undecided->value],
            ],
            [
                $this->subject->refuses(new Dn(self::ACCOUNT)),
                $this->logger->valuesOf(
                    ServerEvent::CredentialPolicyRefused,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_the_manager_is_never_refused(): void
    {
        $this->evaluator
            ->expects(self::never())
            ->method('decide');

        self::assertFalse($this->subject->refuses(ConfigDn::Manager->dn()));
    }

    public function test_an_account_is_decided_once_per_request_whatever_its_spelling(): void
    {
        $this->evaluator
            ->expects(self::once())
            ->method('decide')
            ->willReturn(CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed));

        $first = $this->subject->refuses(new Dn(self::ACCOUNT));
        $second = $this->subject->refuses(new Dn('commonName=Alice,dc=foo,dc=bar'));

        self::assertSame(
            [true, true, 1],
            [
                $first,
                $second,
                count($this->logger->events()),
            ],
        );
    }

    public function test_a_cleared_gate_decides_the_account_again(): void
    {
        $this->evaluator
            ->expects(self::exactly(2))
            ->method('decide')
            ->willReturnOnConsecutiveCalls(
                CredentialPolicyDecision::allow(),
                CredentialPolicyDecision::refuse(CredentialPolicyReason::DeniedSubtree),
            );

        $before = $this->subject->refuses(new Dn(self::ACCOUNT));
        $this->subject->clear();

        self::assertSame(
            [false, true],
            [
                $before,
                $this->subject->refuses(new Dn(self::ACCOUNT)),
            ],
        );
    }

    public function test_a_policy_that_cannot_be_read_refuses_with_its_reason(): void
    {
        $policy = $this->createMock(NodeCredentialPolicies::class);
        $policy
            ->method('read')
            ->willThrowException(new CredentialPolicyUnavailableException(CredentialPolicyReason::OwnNodeMissing));
        $readiness = $this->createStub(DataSyncReadiness::class);
        $subject = new CredentialPolicyGate(
            $this->evaluator,
            $policy,
            new NodeId('edge1'),
            $readiness,
            new ManagerElevation(),
            new AttributeTypeSpelling(SchemaResource::Core->load()),
            new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            ),
        );
        $this->evaluator
            ->expects(self::never())
            ->method('decide');

        self::assertSame(
            [true, [CredentialPolicyReason::OwnNodeMissing->value]],
            [
                $subject->refuses(new Dn(self::ACCOUNT)),
                $this->logger->valuesOf(
                    ServerEvent::CredentialPolicyRefused,
                    EventContext::REASON,
                ),
            ],
        );
    }
}
