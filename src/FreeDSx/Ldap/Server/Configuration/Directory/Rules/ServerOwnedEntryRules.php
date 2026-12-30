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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Rules;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateMappingGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\SharedPolicyGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;

/**
 * Holds what a modify leaves behind to the rules of the server-owned entry it changed, if it changed one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerOwnedEntryRules
{
    public function __construct(
        private SeededEntries $seeded,
        private SharedEntryRules $shared,
        private SharedPolicyGuard $policies,
        private NodeBindMechanismGuard $nodeMechanisms,
        private CertificateMappingGuard $certificateMappings,
    ) {}

    /**
     * The SASL mechanisms an entry allows, read before a write to tell which ones it takes away.
     *
     * @return array<string>
     */
    public function mechanismsAllowedBy(Entry $entry): array
    {
        return $this->nodeMechanisms->allowedBy($entry);
    }

    /**
     * @param list<Change> $changes
     * @param array<string> $mechanismsBefore
     *
     * @throws OperationException when the entry is left holding what it cannot
     */
    public function applyTo(
        Entry $updated,
        array $changes,
        array $mechanismsBefore,
    ): void {
        $this->seeded->assertValid($updated);
        $this->shared->assertValid($updated);
        $this->policies->assertNamesStored($updated);
        $this->certificateMappings->assertUsable($updated);
        $this->nodeMechanisms->assertKeepsUsed(
            $updated,
            $mechanismsBefore,
        );
        $this->seeded->markChangedSettings(
            $updated,
            $changes,
        );
    }
}
