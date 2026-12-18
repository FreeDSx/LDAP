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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use Throwable;

/**
 * Reads the credential policy on this node's own entry, from storage each time, as editing it reloads nothing.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class OwnCredentialPolicy
{
    public function __construct(
        private readonly ReadEntryInterface $entries,
        private readonly Schema $schema,
        private readonly AttributeTypeSpelling $spelling,
        private readonly NodeId $id,
    ) {}

    /**
     * @throws CredentialPolicyUnavailableException
     */
    public function read(): CredentialPolicy
    {
        $entry = $this->entry()
            ?? throw new CredentialPolicyUnavailableException(CredentialPolicyReason::OwnNodeMissing);

        try {
            return CredentialPolicy::fromEntry(
                $entry,
                $this->schema,
                $this->spelling,
            );
        } catch (Throwable $e) {
            throw new CredentialPolicyUnavailableException(
                CredentialPolicyReason::PolicyUnreadable,
                $e,
            );
        }
    }

    /**
     * @throws CredentialPolicyUnavailableException
     */
    private function entry(): ?Entry
    {
        try {
            return $this->entries->find(NodeEntry::dnOf($this->id)->normalize());
        } catch (Throwable $e) {
            throw new CredentialPolicyUnavailableException(
                CredentialPolicyReason::PolicyUnreadable,
                $e,
            );
        }
    }
}
