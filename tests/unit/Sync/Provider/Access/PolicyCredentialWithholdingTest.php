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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyDecision;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\ResolvedCredentialPolicy;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Sync\Provider\Access\PolicyCredentialWithholding;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class PolicyCredentialWithholdingTest extends TestCase
{
    private const ACCOUNT = 'cn=alice,dc=example,dc=com';

    private CredentialPolicyEvaluator&MockObject $evaluator;

    private NodeCredentialPolicies&MockObject $policies;

    private CredentialPolicy $policy;

    private int $generation = 0;

    protected function setUp(): void
    {
        $this->policy = new CredentialPolicy();
        $this->evaluator = $this->createMock(CredentialPolicyEvaluator::class);
        $this->policies = $this->createMock(NodeCredentialPolicies::class);

        $this->policies
            ->method('read')
            ->willReturnCallback(fn(): CredentialPolicy => $this->policy);
        $this->evaluator
            ->method('resolve')
            ->willReturnCallback(static fn(CredentialPolicy $policy) => new ResolvedCredentialPolicy(
                $policy,
                [],
                [],
                [],
                [],
            ));
        $this->evaluator
            ->method('administratorsGeneration')
            ->willReturnCallback(fn(): int => $this->generation);
    }

    public function test_an_entry_without_credentials_is_sent_without_a_decision(): void
    {
        $entry = Entry::create(
            self::ACCOUNT,
            ['cn' => 'alice'],
        );
        $this->evaluator
            ->expects(self::never())
            ->method('decideHeld');

        self::assertSame(
            $entry,
            $this->subject()->withheldFrom($entry),
        );
    }

    public function test_the_credentials_of_an_admitted_account_are_sent(): void
    {
        $entry = $this->account();
        $this->decides(CredentialPolicyDecision::allow());

        self::assertSame(
            $entry,
            $this->subject()->withheldFrom($entry),
        );
    }

    public function test_the_credentials_of_a_refused_account_are_withheld_by_any_options(): void
    {
        $this->decides(CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator));

        $sent = $this->subject()->withheldFrom($this->account());

        self::assertSame(
            ['cn', 'pwdFailureTime'],
            array_map(
                static fn($attribute): string => $attribute->getName(),
                $sent->getAttributes(),
            ),
        );
    }

    public function test_an_account_that_cannot_be_decided_ends_the_sync(): void
    {
        $this->decides(CredentialPolicyDecision::refuse(CredentialPolicyReason::Undecided));

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        $this->subject()->withheldFrom($this->account());
    }

    public function test_a_policy_that_cannot_be_read_is_not_served(): void
    {
        $policies = $this->createMock(NodeCredentialPolicies::class);
        $policies
            ->method('read')
            ->willThrowException(new CredentialPolicyUnavailableException(CredentialPolicyReason::OwnNodeMissing));

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        new PolicyCredentialWithholding(
            $this->evaluator,
            $policies,
            SchemaResource::Core->load(),
            new NodeId('edge1'),
            new Dn('dc=example,dc=com'),
        );
    }

    public function test_a_reload_of_the_access_rules_is_noticed(): void
    {
        $subject = $this->subject();
        $before = $subject->isAccessReloaded();
        ++$this->generation;

        self::assertSame(
            [false, true],
            [$before, $subject->isAccessReloaded()],
        );
    }

    public function test_a_changed_policy_is_noticed(): void
    {
        $subject = $this->subject();
        $marker = $subject->marker();
        $this->policy = new CredentialPolicy(denySubtrees: [new Dn('ou=admins,dc=example,dc=com')]);

        self::assertTrue($subject->isPolicyChanged());
        self::assertSame(
            $marker,
            $subject->marker(),
        );
    }

    public function test_an_unchanged_policy_has_what_it_names_looked_up_again(): void
    {
        $subject = $this->subject();
        $this->evaluator
            ->expects(self::once())
            ->method('resolve');

        self::assertFalse($subject->isPolicyChanged());
    }

    private function subject(): PolicyCredentialWithholding
    {
        return new PolicyCredentialWithholding(
            $this->evaluator,
            $this->policies,
            SchemaResource::Core->load(),
            new NodeId('edge1'),
            new Dn('dc=example,dc=com'),
        );
    }

    private function decides(CredentialPolicyDecision $decision): void
    {
        $this->evaluator
            ->method('decideHeld')
            ->willReturn($decision);
    }

    private function account(): Entry
    {
        return Entry::fromArray(
            self::ACCOUNT,
            [
                'cn' => ['alice'],
                'userPassword;binary' => ['{SSHA}abc'],
                'pwdHistory' => ['20260101000000Z#1.3.6.1.4.1.1466.115.121.1.40#9#{SSHA}def'],
                'pwdFailureTime' => ['20260101000000Z'],
            ],
        );
    }
}
