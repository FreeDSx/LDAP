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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use SensitiveParameter;

use function array_diff;

/**
 * The userPassword an entry stores: deleted by what it verifies, validated, then encoded for storage.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredPassword
{
    public function __construct(
        private StoredPasswordGuard $guard,
        private PasswordStorageEncoder $encoder,
        private PasswordDeleteResolver $deletes,
        private CredentialHashFloor $floor,
    ) {}

    /**
     * The userPassword values an entry holds, read before a write to mark which values it may keep as they are.
     *
     * @return list<string>
     */
    public function valuesOf(Entry $entry): array
    {
        return $this->guard->valuesOf($entry);
    }

    /**
     * @throws OperationException
     */
    public function assertNamesNoPreHashedValue(
        UpdateCommand $command,
        WriteContext $context,
    ): void {
        $this->guard->assertNamesNoPreHashedValue(
            $command,
            $context,
        );
    }

    /**
     * The modify with each userPassword value a self delete supplies in cleartext naming the stored value it verifies.
     *
     * @param list<string> $heldBefore The values the entry held before the write.
     */
    public function resolveDeletes(
        UpdateCommand $command,
        array $heldBefore,
        WriteContext $context,
    ): ResolvedPasswordDeletes {
        return $this->deletes->resolve(
            $command,
            $heldBefore,
            $context,
        );
    }

    /**
     * @param list<string> $heldBefore The values the entry held before the write.
     *
     * @throws OperationException
     */
    public function prepareForStorage(
        Entry $entry,
        array $heldBefore,
        WriteContext $context,
    ): void {
        $this->guard->assertStorable(
            $entry,
            $heldBefore,
            $context,
        );
        $this->encoder->encode(
            $entry,
            $heldBefore,
            $context,
        );
        $this->assertCredentialFloor(
            $entry,
            $heldBefore,
        );
    }

    /**
     * Holds a new password of the manager or a node to the minimum hash cost, leaving the values it already held alone.
     *
     * @param list<string> $heldBefore
     *
     * @throws OperationException
     */
    private function assertCredentialFloor(
        Entry $entry,
        array $heldBefore,
    ): void {
        $supplied = array_diff(
            $this->guard->valuesOf($entry),
            $heldBefore,
        );

        if ($supplied === [] || !self::isCredential($entry->getDn())) {
            return;
        }

        foreach ($supplied as $value) {
            if ($this->meetsFloor($entry->getDn(), $value)) {
                continue;
            }

            throw new OperationException(
                'The password of the manager or a node must be hashed at the minimum hash cost, by the scheme its'
                    . ' password policy selects when given in the clear.',
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
    }

    private function meetsFloor(
        Dn $dn,
        #[SensitiveParameter]
        string $value,
    ): bool {
        return NodeEntry::isNode($dn)
            ? $this->floor->meetsForNode($value)
            : $this->floor->meets($value);
    }

    private static function isCredential(Dn $dn): bool
    {
        return NodeEntry::isNode($dn)
            || ConfigDn::Manager->dn()->equals($dn);
    }
}
