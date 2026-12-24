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
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicyGuard;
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
        private DefaultPolicyGuard $defaultPolicy,
    ) {}

    /**
     * @param list<Change> $changes
     *
     * @throws OperationException when the entry is left holding what it cannot
     */
    public function applyTo(
        Entry $updated,
        array $changes,
    ): void {
        $this->seeded->assertValid($updated);
        $this->shared->assertValid($updated);
        $this->defaultPolicy->assertNamesStored($updated);
        $this->seeded->markChangedSettings(
            $updated,
            $changes,
        );
    }
}
