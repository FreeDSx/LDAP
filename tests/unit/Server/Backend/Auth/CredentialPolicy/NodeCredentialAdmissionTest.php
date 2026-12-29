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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyDecision;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialAdmission;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\ResolvedAdministrators;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\ResolvedCredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeCredentialAdmissionTest extends TestCase
{
    private const ACCOUNT = 'cn=admin,dc=example,dc=com';

    private CredentialPolicyEvaluator&MockObject $evaluator;

    private NodeCredentialPolicies&MockObject $policies;

    private NodeCredentialAdmission $subject;

    protected function setUp(): void
    {
        $this->evaluator = $this->createMock(CredentialPolicyEvaluator::class);
        $this->policies = $this->createMock(NodeCredentialPolicies::class);
        $this->subject = new NodeCredentialAdmission(
            $this->evaluator,
            $this->policies,
        );

        $this->evaluator
            ->method('resolve')
            ->willReturnCallback(static fn(CredentialPolicy $policy) => new ResolvedCredentialPolicy(
                $policy,
                [],
                [],
                [],
                [],
                new ResolvedAdministrators(),
            ));
    }

    #[DataProvider('unrestrictedProvider')]
    public function test_an_identity_whose_credentials_are_unrestricted_is_admitted_without_reading_a_policy(
        TokenInterface $token,
    ): void {
        $this->policies
            ->expects(self::never())
            ->method('read');

        self::assertTrue($this->admits($token));
    }

    /**
     * @return array<string, array{TokenInterface}>
     */
    public static function unrestrictedProvider(): array
    {
        return [
            'a read-write node' => [NodeFixture::token(NodeFixture::entry(role: NodeRole::ReadWrite))],
            'an identity that is not a node' => [BindToken::fromDn('cn=user,dc=example,dc=com')],
        ];
    }

    public function test_a_read_only_node_is_admitted_as_its_policy_decides(): void
    {
        $this->policies
            ->method('read')
            ->willReturn(new CredentialPolicy());
        $this->evaluator
            ->method('decideHeld')
            ->willReturn(CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator));

        self::assertFalse($this->admits(NodeFixture::token(NodeFixture::entry())));
    }

    public function test_a_policy_that_cannot_be_read_is_unavailable(): void
    {
        $this->policies
            ->method('read')
            ->willThrowException(new CredentialPolicyUnavailableException(CredentialPolicyReason::PolicyUnreadable));

        $this->expectExceptionObject(new OperationException(
            'The credential policy of the node could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        $this->admits(NodeFixture::token(NodeFixture::entry()));
    }

    public function test_a_node_whose_entry_is_gone_is_denied_access(): void
    {
        $this->policies
            ->method('read')
            ->willThrowException(new CredentialPolicyUnavailableException(CredentialPolicyReason::OwnNodeMissing));

        $this->expectExceptionObject(new OperationException(
            'Access denied.',
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        ));

        $this->admits(NodeFixture::token(NodeFixture::entry()));
    }

    public function test_an_account_that_cannot_be_decided_is_unavailable_with_what_failed_as_the_cause(): void
    {
        $failure = new StorageIoException('The connection to the database was lost.');
        $this->policies
            ->method('read')
            ->willReturn(new CredentialPolicy());
        $this->evaluator
            ->method('decideHeld')
            ->willReturn(CredentialPolicyDecision::undecided(
                CredentialPolicyReason::AdministratorsUndecided,
                $failure,
            ));

        $this->expectExceptionObject(new OperationException(
            'The credential policy of the node could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        try {
            $this->admits(NodeFixture::token(NodeFixture::entry()));
        } catch (OperationException $e) {
            self::assertSame(
                $failure,
                $e->getPrevious(),
            );

            throw $e;
        }
    }

    private function admits(TokenInterface $token): bool
    {
        return $this->subject->admits(
            $token,
            new Dn(self::ACCOUNT),
        );
    }
}
