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

namespace FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Limits a client's writes of an account's lock to disabling or unlocking it, logging what a Modify stored to it.
 *
 * @internal
 */
final readonly class AccountLockWriteHandler implements WriteHandlerInterface
{
    public function __construct(
        private WriteHandlerInterface $writes,
        private Schema $schema,
        private ClockInterface $clock,
        private AccountChangeReporter $accountChanges,
    ) {}

    /**
     * @throws OperationException when a client sets the lock to a time, as only failed binds record one.
     */
    public function handle(
        WriteRequestInterface $request,
        WriteContext $context,
    ): void {
        match (true) {
            $context->isSystem() => $this->writes->handle(
                $request,
                $context,
            ),
            $request instanceof UpdateCommand => $this->modify(
                $request,
                $context,
            ),
            $request instanceof AddCommand => $this->writes->handle(
                $this->checkedAdd($request),
                $context,
            ),
            default => $this->writes->handle(
                $request,
                $context,
            ),
        };
    }

    /**
     * @throws OperationException
     */
    private function modify(
        UpdateCommand $request,
        WriteContext $context,
    ): void {
        $command = $this->checkedUpdate($request);
        $capture = $this->touchesLock($command)
            ? $this->accountChanges->capture()
            : null;

        $this->writes->handle(
            $command,
            $context->withUpdateCapture($capture),
        );

        $this->reportStored(
            $capture,
            $command,
            $context,
        );
    }

    /**
     * Logs what the Modify stored to the lock, as the client's own change or as a password change's unlock.
     */
    private function reportStored(
        ?EntryUpdateCapture $capture,
        UpdateCommand $command,
        WriteContext $context,
    ): void {
        $stored = $capture?->after();

        if ($capture === null || $stored === null) {
            return;
        }

        $reason = $this->ownLockChanges($command) === []
            ? AccountChangeReason::PasswordChange
            : AccountChangeReason::Administrative;
        $change = AccountStateChange::fromCapture(
            $capture,
            $reason,
            $reason,
        );

        if ($change === null) {
            return;
        }

        // The account is named as stored, however the request spelled its DN.
        $this->accountChanges->report(
            $change,
            $stored->getDn(),
            $context->getToken(),
        );
    }

    private function touchesLock(UpdateCommand $command): bool
    {
        return $this->ownLockChanges($command) !== []
            || array_filter(
                $command->systemChanges,
                $this->changesLock(...),
            ) !== [];
    }

    /**
     * Only an untagged change counts as the lock's own, as an attribute option names a separate attribute.
     *
     * @return list<Change>
     */
    private function ownLockChanges(UpdateCommand $command): array
    {
        return array_values(array_filter(
            $command->changes,
            fn(Change $change): bool => $this->changesLock($change) && !self::isTagged($change->getAttribute()),
        ));
    }

    /**
     * @throws OperationException
     */
    private function checkedUpdate(UpdateCommand $request): UpdateCommand
    {
        foreach ($request->changes as $change) {
            if ($this->changesLock($change) && !$this->removesValues($change)) {
                $this->assertUntagged($change->getAttribute());
                $this->assertDisablesOnly($change->getAttribute());
            }
        }
        $lockChanges = $this->ownLockChanges($request);

        if ($lockChanges === []) {
            return $request;
        }
        // The client's own change to the lock stands over one the policy derives from a password change.
        $systemChanges = array_values(array_filter(
            $request->systemChanges,
            fn(Change $change): bool => !$this->changesLock($change),
        ));

        return new UpdateCommand(
            $request->dn,
            $request->changes,
            $this->removesValues($lockChanges[count($lockChanges) - 1])
                ? [...$systemChanges, ...$this->unlockState()]
                : $systemChanges,
        );
    }

    /**
     * @throws OperationException
     */
    private function checkedAdd(AddCommand $request): AddCommand
    {
        foreach ($request->entry->getAttributes() as $attribute) {
            if ($this->namesLock($attribute->getName())) {
                $this->assertUntagged($attribute);
                $this->assertDisablesOnly($attribute);
            }
        }

        return $request;
    }

    /**
     * @throws OperationException when the lock carries an attribute option, as the account holds a single untagged lock.
     */
    private function assertUntagged(Attribute $attribute): void
    {
        if (!self::isTagged($attribute)) {
            return;
        }

        throw new OperationException(
            'The account lock takes no attribute options.',
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    /**
     * Whether an option makes this a separate attribute, compared the way an entry matches its attributes.
     */
    private static function isTagged(Attribute $attribute): bool
    {
        return !$attribute->equals(
            new Attribute($attribute->getName()),
            true,
        );
    }

    /**
     * Clears the failures and stamps when the unlock happened, voiding failures recorded before it.
     *
     * @return list<Change>
     */
    private function unlockState(): array
    {
        return [
            Change::replace(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_UNLOCKED_TIME,
                GeneralizedTime::formatWithFraction($this->clock->now()),
            ),
        ];
    }

    /**
     * @throws OperationException when a value is a time other than the permanent lock.
     */
    private function assertDisablesOnly(Attribute $attribute): void
    {
        foreach ($attribute->getValues() as $value) {
            // A value that is not a time at all is left for schema validation to refuse.
            if (UserPasswordState::isPermanentLockValue($value) || !self::isTime($value)) {
                continue;
            }

            throw new OperationException(
                sprintf(
                    'The account lock may only be set to %s, to disable the account.',
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
    }

    private static function isTime(string $value): bool
    {
        try {
            GeneralizedTime::parse($value);
        } catch (InvalidArgumentException) {
            return false;
        }

        return true;
    }

    private function removesValues(Change $change): bool
    {
        return $change->getType() === Change::TYPE_DELETE
            || ($change->getType() === Change::TYPE_REPLACE && $change->getAttribute()->count() === 0);
    }

    private function changesLock(Change $change): bool
    {
        return $this->namesLock($change->getAttribute()->getName());
    }

    private function namesLock(string $attribute): bool
    {
        $attributeType = $this->schema->getAttributeType($attribute);

        return $attributeType?->primaryName() === PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME;
    }
}
