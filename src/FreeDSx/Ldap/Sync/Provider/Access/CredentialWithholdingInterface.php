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

namespace FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\JournalLapsedException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeReadGuardInterface;

/**
 * Decides which account credentials one sync sends.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface CredentialWithholdingInterface
{
    /**
     * The entry without the credentials of an account the sync may not be sent.
     *
     * @param ?string $entryUuid The entry's entryUUID, which the entry as sent may leave out.
     *
     * @throws OperationException when it cannot be decided
     */
    public function withheldFrom(
        Entry $entry,
        ?string $entryUuid = null,
    ): Entry;

    /**
     * Identifies what decides the credentials sent, which makes it part of the cookie's content key.
     */
    public function marker(): string;

    /**
     * Whether the access rules were reloaded since the sync began, which may have named other administrators.
     */
    public function isAccessReloaded(): bool;

    /**
     * Whether the policy, or which of its names resolve, changed since the sync began.
     *
     * @throws OperationException when it cannot be read
     */
    public function isPolicyChanged(): bool;

    /**
     * Whether a change in the seq range touched a group or DN deciding credentials.
     *
     * @throws JournalLapsedException
     * @throws OperationSignalledException
     * @throws OperationException when the groups cannot be read
     */
    public function areGroupsChanged(
        int $afterSeq,
        int $throughSeq,
        ChangeReadGuardInterface $guard,
    ): bool;
}
