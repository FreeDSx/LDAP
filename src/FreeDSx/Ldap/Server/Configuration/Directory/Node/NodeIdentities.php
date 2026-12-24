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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\NodeRefusedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Reads the identity of a registered node from its stored entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeIdentities
{
    public function __construct(
        private ReadEntryInterface $entries,
        private CredentialHashFloor $floor,
        private AccountStateEvaluator $accountStates,
    ) {}

    /**
     * The node registered at the DN.
     *
     * @throws NodeRefusedException when no usable node is registered there, or one of its passwords is below the floor
     */
    public function find(Dn $dn): NodeIdentity
    {
        $entry = $this->registeredEntry($dn);
        $identity = NodeIdentity::fromEntry($entry) ?? throw new NodeRefusedException(NodeRefusedReason::Removed);

        // A node entry replicated from a provider never passed this server's own hash checks.
        if (!$this->meetsFloor($entry)) {
            throw new NodeRefusedException(NodeRefusedReason::BelowFloor);
        }
        $this->assertUsable($entry);

        return $identity;
    }

    /**
     * @throws NodeRefusedException when the entry is disabled, outside its validity window, or either cannot be read
     */
    private function assertUsable(Entry $entry): void
    {
        try {
            $state = $this->accountStates->ungovernedStateOf(UserPasswordState::ownStateFromEntry($entry));
        } catch (OperationException) {
            // An unreadable disable or window fails closed.
            throw new NodeRefusedException(NodeRefusedReason::Disabled);
        }
        $refusal = NodeRefusedReason::forState($state);

        if ($refusal !== null) {
            throw new NodeRefusedException($refusal);
        }
    }

    /**
     * @throws NodeRefusedException when no entry is stored at the DN of a node
     */
    private function registeredEntry(Dn $dn): Entry
    {
        $entry = NodeEntry::isNode($dn)
            ? $this->entries->find($dn->normalize())
            : null;

        return $entry ?? throw new NodeRefusedException(NodeRefusedReason::Removed);
    }

    private function meetsFloor(Entry $entry): bool
    {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);

        foreach ($entry->getAttributes() as $attribute) {
            if (!$attribute->equals($password)) {
                continue;
            }
            foreach ($attribute->getValues() as $value) {
                if (!$this->floor->meetsForNode($value)) {
                    return false;
                }
            }
        }

        return true;
    }
}
