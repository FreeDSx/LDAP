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
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeReadGuardInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;

/**
 * Sends every credential the rest of the sync lets through.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoCredentialWithholding implements CredentialWithholdingInterface
{
    public function __construct(private string $marker = '') {}

    public function withheldFrom(
        Entry $entry,
        ?string $entryUuid = null,
    ): Entry {
        return $entry;
    }

    public function marker(): string
    {
        return $this->marker;
    }

    public function isAccessReloaded(): bool
    {
        return false;
    }

    public function isPolicyReplaced(): bool
    {
        return false;
    }

    public function isResolutionChanged(): bool
    {
        return false;
    }

    public function changedMembers(
        int $afterSeq,
        int $throughSeq,
        OperationSignalInterface $signal,
    ): array {
        return [];
    }

    public function areGroupsChanged(
        int $afterSeq,
        int $throughSeq,
        ChangeReadGuardInterface $guard,
    ): bool {
        return false;
    }
}
