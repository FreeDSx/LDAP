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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\EntryUpdateCapture;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Clock\SystemClock;
use FreeDSx\Ldap\Server\Operation\OperationOutcomeResult;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\SystemToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Applies a replica-forwarded password-policy state: atomically union the failure times, bound by the observed
 * success, and derive lockout on the primary under an exclusive entry lock.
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
        private WriteHandlerInterface $writes,
        private PasswordPolicyResolver $policyResolver,
        private ForwardedStateMerger $merger,
        private AccessControlInterface $accessControl,
        private AccountStateEvaluator $accountStates,
        private AccountChangeReporter $accountChanges,
        private ClockInterface $clock = new SystemClock(),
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

        $this->assertTimesArePlausible($request);
        $this->apply(
            $request,
            $token,
        );

        return ResponseStream::reply(
            $message,
            OperationOutcomeResult::succeeded(),
            new ExtendedResponse(new LdapResult(ResultCode::SUCCESS)),
        );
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
     * The write itself stays a system write, since these attributes are NO-USER-MODIFICATION. The grant to forward
     * says nothing about which entries may be forwarded for, so the caller is authorized against the target here.
     *
     * @throws OperationException
     */
    private function apply(
        ForwardPasswordPolicyStateRequest $request,
        TokenInterface $token,
    ): void {
        $uuid = $request->getEntryUuid();
        $target = $this->entries->findByUuid($uuid);

        if ($target === null) {
            return;
        }

        // The caller must be able to forward for this entry before anything about it shapes the answer.
        $this->accessControl->authorizeAttribute(
            $token,
            $target->getDn(),
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            AttributeAccess::Write,
        );

        // Resolved before the transaction opens to avoid potential write locks in atomic.
        $policy = $this->policyResolver->resolveFor($target);
        if ($policy === null) {
            return;
        }

        $found = AccountState::Active;
        $capture = $this->accountChanges->capture();

        $this->writes->handle(
            new ComputeUpdateCommand(
                $target->getDn(),
                function (Entry $entry) use ($request, $token, $policy, $uuid, &$found): array {
                    // The DN could have been re-occupied between the resolve and the lock, so the UUID is re-checked.
                    if (!$this->isSameEntry($entry, $uuid)) {
                        return [];
                    }

                    $state = UserPasswordState::fromEntry($entry);
                    $found = $this->accountStates->lockStateOf(
                        $state,
                        $policy,
                    );
                    $changes = $this->merger->merge(
                        $state,
                        $policy,
                        self::observedState($request),
                    )->changes;

                    $this->authorizeChanges(
                        $token,
                        $entry->getDn(),
                        $changes,
                    );

                    return $changes;
                },
            ),
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            )->withUpdateCapture($capture),
        );

        $this->reportStored(
            $capture,
            $found,
            $target->getDn(),
            $token,
        );
    }

    /**
     * Logs the lockout or unlock the merge stored, naming the forwarding identity as its subject.
     */
    private function reportStored(
        ?EntryUpdateCapture $capture,
        AccountState $found,
        Dn $account,
        TokenInterface $token,
    ): void {
        $change = $capture === null
            ? null
            : AccountStateChange::fromCapture(
                $capture,
                AccountChangeReason::Failures,
                AccountChangeReason::forUnlockFrom($found),
            );

        if ($change === null) {
            return;
        }

        $this->accountChanges->report(
            $change,
            $account,
            $token,
        );
    }

    private static function observedState(ForwardPasswordPolicyStateRequest $request): UserPasswordState
    {
        return new UserPasswordState(
            changedAt: $request->getPasswordVersion(),
            failureTimes: $request->getFailureTimes(),
            graceUseTimes: $request->getGraceUseTimes(),
            lastSuccess: $request->getLastSuccess(),
        );
    }

    private function isSameEntry(
        Entry $entry,
        string $uuid,
    ): bool {
        $current = $entry->getUuid();

        return $current !== null && $current === strtolower($uuid);
    }

    /**
     * @param Change[] $changes
     * @throws OperationException
     */
    private function authorizeChanges(
        TokenInterface $token,
        Dn $dn,
        array $changes,
    ): void {
        foreach ($changes as $change) {
            $this->accessControl->authorizeAttribute(
                $token,
                $dn,
                $change->getAttribute()->getName(),
                AttributeAccess::Write,
            );
        }
    }
}
