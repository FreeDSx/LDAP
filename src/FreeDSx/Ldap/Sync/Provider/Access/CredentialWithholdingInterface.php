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
     * @throws OperationException when it cannot be decided
     */
    public function withheldFrom(Entry $entry): Entry;

    /**
     * Identifies what decides the credentials sent, which makes it part of the cookie's content key.
     */
    public function marker(): string;

    /**
     * Whether the access rules were reloaded since the sync began, which may have named other administrators.
     */
    public function isAccessReloaded(): bool;

    /**
     * Whether the policy deciding the credentials changed since the sync began, looking up what it names again if not.
     *
     * @throws OperationException when it cannot be read
     */
    public function isPolicyChanged(): bool;
}
