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

namespace FreeDSx\Ldap\Server\Backend\Write\Replay;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

use function array_values;
use function in_array;
use function strcasecmp;

/**
 * Records a replayed password change to a server-owned entry as an administrative reset, lifting any lockout.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplayedPasswordResetHandler implements WriteHandlerInterface
{
    public function __construct(
        private ReadBackendInterface $backend,
        private WriteHandlerInterface $writes,
        private SeededEntries $seeded,
        private PasswordPolicyResolver $resolver,
        private PasswordChangeRecorder $recorder,
    ) {}

    /**
     * @throws OperationException
     */
    public function handle(
        WriteRequestInterface $request,
        WriteContext $context,
    ): void {
        $this->writes->handle(
            match (true) {
                $request instanceof UpdateCommand => $this->withRecordedReset($request),
                $request instanceof AddCommand => $this->withRecordedPassword($request),
                default => $request,
            },
            $context,
        );
    }

    /**
     * A node is registered with its first password, which a later change is told apart from.
     *
     * @throws OperationException
     */
    private function withRecordedPassword(AddCommand $request): AddCommand
    {
        if (!NodeEntry::isNode($request->entry->getDn())) {
            return $request;
        }
        $policy = $this->resolver->resolveFor($request->entry);

        if ($policy === null || !$request->entry->has($policy->pwdAttribute)) {
            return $request;
        }

        return new AddCommand(
            $request->entry,
            [
                ...$request->systemChanges,
                ...$this->recorder->record(
                    [],
                    UserPasswordState::fromEntry($request->entry),
                    $policy,
                    isSelf: false,
                )->changes,
            ],
        );
    }

    /**
     * @throws OperationException
     */
    private function withRecordedReset(UpdateCommand $request): UpdateCommand
    {
        if (!$this->seeded->isSeededEntry($request->dn) && !NodeEntry::isNode($request->dn)) {
            return $request;
        }
        $entry = $this->backend->get($request->dn);

        if ($entry === null) {
            return $request;
        }
        $policy = $this->resolver->resolveFor($entry);

        if ($policy === null || !$this->setsPassword($request, $policy)) {
            return $request;
        }

        return new UpdateCommand(
            $request->dn,
            $request->changes,
            [
                ...$request->systemChanges,
                ...$this->recordedReset(
                    $entry,
                    $policy,
                ),
            ],
        );
    }

    /**
     * @return list<Change>
     */
    private function recordedReset(
        Entry $entry,
        PasswordPolicy $policy,
    ): array {
        return $this->recorder->record(
            array_values($entry->get(
                $policy->pwdAttribute,
                true,
            )?->getValues() ?? []),
            UserPasswordState::fromEntry($entry),
            $policy,
            isSelf: false,
        )->changes;
    }

    private function setsPassword(
        UpdateCommand $request,
        PasswordPolicy $policy,
    ): bool {
        foreach ($request->changes as $change) {
            $isPassword = strcasecmp(
                $change->getAttribute()->getName(),
                $policy->pwdAttribute,
            ) === 0;
            $setsValue = in_array(
                $change->getType(),
                [Change::TYPE_ADD, Change::TYPE_REPLACE],
                true,
            );

            if ($isPassword && $setsValue && $change->getAttribute()->count() > 0) {
                return true;
            }
        }

        return false;
    }
}
