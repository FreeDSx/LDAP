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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordGuessRefusedException;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordModifyAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Enforces password policy on a plain ldapmodify of userPassword, delegating the write to a decorated handler.
 */
final readonly class PasswordPolicyWriteHandler implements WriteHandlerInterface
{
    /**
     * Change types that set a new password value.
     */
    private const SET_TYPES = [
        Change::TYPE_ADD,
        Change::TYPE_REPLACE,
    ];

    public function __construct(
        private ReadBackendInterface $backend,
        private WriteHandlerInterface $writes,
        private PasswordPolicyChangeGuard $changeGuard,
        private PasswordStorageService $passwordStorage,
    ) {}

    /**
     * Anything neither setting nor removing a password is nothing this has an opinion about.
     *
     * @throws OperationException
     */
    public function handle(
        WriteRequestInterface $request,
        WriteContext $context,
    ): void {
        match (true) {
            $request instanceof AddCommand => $this->handleAdd($request, $context),
            $request instanceof UpdateCommand => $this->handleUpdate($request, $context),
            default => $this->writes->handle($request, $context),
        };
    }

    /**
     * Setting a password while creating an entry is a password change like any other (draft-behera-10 section 4.2),
     * so it is held to the same policy. The entry has no prior state, so only quality can reject it.
     *
     * @throws OperationException
     */
    private function handleAdd(
        AddCommand $request,
        WriteContext $context,
    ): void {
        $newPasswords = $this->entryPasswordValues($request->entry);
        if ($newPasswords === []) {
            $this->writes->handle(
                $request,
                $context,
            );

            return;
        }

        $decision = $this->changeGuard->enforceAll($this->attemptsFor(
            $request->entry,
            $newPasswords,
            null,
            $this->isSelf($context, $request->entry->getDn()),
            $context->getToken(),
            isNewEntry: true,
        ));

        // Carried on the command rather than written after, so the entry is never stored without the state governing
        // it, and rather than folded into the entry, so validation still judges only what the requester supplied.
        $this->writes->handle(
            new AddCommand(
                $request->entry,
                $decision->changes->changes,
            ),
            $context,
        );

        $this->changeGuard->reportStored(
            $decision,
            $request->entry->getDn(),
        );
    }

    /**
     * @throws OperationException
     */
    private function handleUpdate(
        UpdateCommand $request,
        WriteContext $context,
    ): void {
        $newPasswords = $this->userPasswordValues($request, self::SET_TYPES);

        if ($newPasswords === [] && !$this->removesPassword($request)) {
            $this->writes->handle(
                $request,
                $context,
            );

            return;
        }

        $entry = $this->backend->get($request->dn);

        if ($entry === null) {
            $this->writes->handle(
                $request,
                $context,
            );

            return;
        }

        if ($newPasswords === []) {
            $this->removePassword(
                $request,
                $entry,
                $context,
            );

            return;
        }

        $this->changePassword(
            $request,
            $entry,
            $newPasswords,
            $context,
        );
    }

    /**
     * Stores the removed values in history with the removal, so setting one again straight after is refused as reuse.
     *
     * @throws OperationException
     */
    private function removePassword(
        UpdateCommand $request,
        Entry $entry,
        WriteContext $context,
    ): void {
        $decision = $this->changeGuard->recordRemoval($entry);

        $this->write(
            new UpdateCommand(
                $request->dn,
                $request->changes,
                [...$request->systemChanges, ...$decision->changes->changes],
            ),
            $entry,
            $context,
        );

        $this->changeGuard->reportStored(
            $decision,
            $entry->getDn(),
        );
    }

    /**
     * @param non-empty-list<string> $newPasswords
     *
     * @throws OperationException
     */
    private function changePassword(
        UpdateCommand $request,
        Entry $entry,
        array $newPasswords,
        WriteContext $context,
    ): void {
        $isSelf = $this->isSelf(
            $context,
            $request->dn,
        );
        $decision = $this->changeGuard->enforceAll($this->attemptsFor(
            $entry,
            $newPasswords,
            $this->userPasswordValues($request, [Change::TYPE_DELETE])[0] ?? null,
            $isSelf,
            $context->getToken(),
        ));

        // One command puts the new password and the state governing it in a single transaction.
        $this->write(
            new UpdateCommand(
                $request->dn,
                $request->changes,
                $decision->changes->changes,
            ),
            $entry,
            $context,
        );

        $this->changeGuard->reportStored(
            $decision,
            $entry->getDn(),
        );

        // A successful self-change satisfies any pwdReset requirement. no re-bind needed.
        $token = $context->getToken();
        if ($isSelf && $token instanceof AuthenticatedTokenInterface) {
            $token->clearMustChangePassword();
        }
    }

    /**
     * @throws OperationException
     */
    private function write(
        UpdateCommand $command,
        Entry $entry,
        WriteContext $context,
    ): void {
        if ($this->verifiesOldPassword($command, $context)) {
            $this->writeCountingGuesses(
                $command,
                $entry,
                $context,
            );

            return;
        }

        $this->writes->handle(
            $command,
            $context,
        );
    }

    /**
     * Counts a self delete's cleartext value that verified as no stored password, recorded after the write rolled back.
     *
     * @throws OperationException
     */
    private function writeCountingGuesses(
        UpdateCommand $command,
        Entry $entry,
        WriteContext $context,
    ): void {
        // Refused ahead of the write verifying anything, which leaves a locked account no guesses to test.
        $this->changeGuard->assertOldPasswordCheckable(
            $entry,
            $context->getToken(),
        );

        try {
            $this->writes->handle(
                $command,
                $context,
            );
        } catch (PasswordGuessRefusedException $e) {
            $this->changeGuard->recordWrongOldPassword(
                $entry,
                $context->getToken(),
            );

            throw $e;
        }
    }

    /**
     * A self modify deleting userPassword values may name them in cleartext, each one a guess at the password.
     */
    private function verifiesOldPassword(
        UpdateCommand $request,
        WriteContext $context,
    ): bool {
        $deletes = $this->userPasswordValues(
            $request,
            [Change::TYPE_DELETE],
        );

        return $deletes !== []
            && $this->isSelf(
                $context,
                $request->dn,
            );
    }

    /**
     * Every value being set must satisfy policy.
     *
     * @param non-empty-list<string> $newPasswords
     * @return non-empty-list<PasswordModifyAttempt>
     */
    private function attemptsFor(
        Entry $target,
        array $newPasswords,
        ?string $oldPassword,
        bool $isSelf,
        TokenInterface $actor,
        bool $isNewEntry = false,
    ): array {
        return array_map(
            fn(string $newPassword): PasswordModifyAttempt => new PasswordModifyAttempt(
                target: $target,
                newPassword: $newPassword,
                oldPassword: $oldPassword,
                isSelf: $isSelf,
                passwordIsCleartext: !$this->passwordStorage->hasScheme($newPassword),
                isNewEntry: $isNewEntry,
                actor: $actor,
            ),
            $newPasswords,
        );
    }

    /**
     * @return list<string>
     */
    private function entryPasswordValues(Entry $entry): array
    {
        return array_values(
            $entry->get(
                AttributeTypeOid::NAME_USER_PASSWORD,
                strict: true,
            )?->getValues() ?? [],
        );
    }

    /**
     * @param list<int> $types
     * @return list<string>
     */
    private function userPasswordValues(
        UpdateCommand $command,
        array $types,
    ): array {
        $values = [];
        foreach ($command->changes as $change) {
            if (!$this->isUserPasswordChange($change)) {
                continue;
            }
            if (!in_array($change->getType(), $types, true)) {
                continue;
            }

            foreach ($change->getAttribute()->getValues() as $value) {
                $values[] = $value;
            }
        }

        return $values;
    }

    /**
     * A delete, or a replace with no values, takes away password values without setting any.
     */
    private function removesPassword(UpdateCommand $request): bool
    {
        foreach ($request->changes as $change) {
            if (!$this->isUserPasswordChange($change)) {
                continue;
            }
            if ($change->getType() === Change::TYPE_DELETE) {
                return true;
            }
            if ($change->isReplace() && $change->getAttribute()->getValues() === []) {
                return true;
            }
        }

        return false;
    }

    /**
     * Only the untagged userPassword is the password a bind verifies.
     */
    private function isUserPasswordChange(Change $change): bool
    {
        return strcasecmp(
            $change->getAttribute()->getDescription(),
            AttributeTypeOid::NAME_USER_PASSWORD,
        ) === 0;
    }

    /**
     * Judged by the entry the identity resolved to, since a bind by uid or SASL username presents no DN.
     */
    private function isSelf(
        WriteContext $context,
        Dn $targetDn,
    ): bool {
        $token = $context->getToken();

        return $token instanceof AuthenticatedTokenInterface
            && $token->getResolvedDn()->normalizedString() === $targetDn->normalizedString();
    }
}
