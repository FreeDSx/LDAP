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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Subject\ReplicaNodeSubjectMatcher;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialAdmissionInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoNodeCredentialAdmission;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\ForwardAcknowledgementInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\ForwardOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\NoForwardAcknowledgement;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateRecorder;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Accepts a replica's forwarded password policy state for an entry the replica may forward for, and has it recorded.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerPasswordPolicyForwardHandler implements ServerProtocolHandlerInterface
{
    /**
     * Allowance for the clock difference between a replica and the primary.
     */
    private const CLOCK_SKEW_TOLERANCE_SECONDS = 30;

    public function __construct(
        private ReadEntryInterface $entries,
        private PasswordPolicyResolver $policyResolver,
        private AccessControlInterface $accessControl,
        private ForwardedStateRecorder $recorder,
        private NamingContextRegistry $registry,
        private ClockInterface $clock = new SystemClock(),
        private ForwardAcknowledgementInterface $acknowledgement = new NoForwardAcknowledgement(),
        private NodeCredentialAdmissionInterface $credentialPolicy = new NoNodeCredentialAdmission(),
    ) {}

    /**
     * {@inheritDoc}
     *
     * @throws OperationException
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $request = $message->getRequest();
        if (!$request instanceof ForwardPasswordPolicyStateRequest) {
            throw new OperationException(
                'The password policy forward request is malformed.',
                ResultCode::PROTOCOL_ERROR,
            );
        }

        self::assertForwardedByReplica($token);
        $this->assertTimesArePlausible($request);
        $outcome = $this->apply(
            $request,
            $token,
        );

        return ResponseStream::reply(
            $message,
            OperationOutcomeResult::succeeded(),
            new ExtendedResponse(
                new LdapResult(ResultCode::SUCCESS),
                responseValue: $this->acknowledgementOf($outcome),
            ),
        );
    }

    /**
     * Read once the merge has committed, which leaves a replica's sync past this position already sent the merged entry.
     */
    private function acknowledgementOf(ForwardOutcome $outcome): ?string
    {
        return $outcome->isDecidedByEntry()
            ? $this->acknowledgement->position()
            : null;
    }

    /**
     * Only a registered node may forward, whatever any other identity is granted.
     *
     * @throws OperationException
     */
    private static function assertForwardedByReplica(TokenInterface $token): void
    {
        $replica = new ReplicaNodeSubjectMatcher();
        if (!$replica->matches($token, null)) {
            throw new OperationException(
                AccessControlInterface::ACCESS_DENIED,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            );
        }
    }

    /**
     * A forward reports what a replica observed, so a time it could not yet have observed is refused outright.
     *
     * A future lastSuccess cannot merely be clamped, since it would still clear every retained failure.
     *
     * @throws OperationException
     */
    private function assertTimesArePlausible(ForwardPasswordPolicyStateRequest $request): void
    {
        $horizon = $this->clock
            ->now()
            ->modify(sprintf('+%d seconds', self::CLOCK_SKEW_TOLERANCE_SECONDS));

        $times = [
            ...$request->getFailureTimes(),
            ...$request->getGraceUseTimes(),
            $request->getLastSuccess(),
        ];

        foreach ($times as $observed) {
            if ($observed !== null && $observed > $horizon) {
                throw new OperationException(
                    'The password policy forward carries a time that has not happened yet.',
                    ResultCode::CONSTRAINT_VIOLATION,
                );
            }
        }
    }

    /**
     * The caller is authorized against the target, as the grant to forward says nothing about which entries it covers.
     *
     * @throws OperationException
     */
    private function apply(
        ForwardPasswordPolicyStateRequest $request,
        TokenInterface $token,
    ): ForwardOutcome {
        $target = $this->entries->findByUuid($request->getEntryUuid());

        // A server-owned entry is this server's own, which no replica's state may touch.
        if ($target === null || $this->registry->isWithinServerInternal($target->getDn())) {
            return ForwardOutcome::NotApplied;
        }

        // The caller must be able to forward for this entry before anything about it shapes the answer.
        $this->accessControl->authorizeAttribute(
            $token,
            $target->getDn(),
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            AttributeAccess::Modify,
        );
        $admitted = $this->credentialPolicy->admits(
            $token,
            $target->getDn(),
        );

        // A node never sent the account's credentials keeps any state it recorded for it to itself.
        if (!$admitted) {
            return ForwardOutcome::NotApplied;
        }

        // Resolved before the transaction opens to avoid potential write locks in atomic.
        $policy = $this->policyResolver->resolveFor($target);
        if ($policy === null) {
            return ForwardOutcome::NoPolicy;
        }

        $merged = $this->recorder->record(
            $target,
            $policy,
            $request,
            $token,
        );

        return $merged
            ? ForwardOutcome::Merged
            : ForwardOutcome::NotApplied;
    }
}
