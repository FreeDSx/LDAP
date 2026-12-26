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

namespace FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Keeps an identity that does not bypass the rules out of the contexts the server owns, but lets a node sync cn=shared.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ReservedContextAccessControl implements AccessControlInterface, BackendAwareInterface
{
    public function __construct(
        private AccessControlInterface $inner,
        private NamingContextRegistry $registry,
    ) {}

    public function setBackend(ReadBackendInterface $backend): void
    {
        if ($this->inner instanceof BackendAwareInterface) {
            $this->inner->setBackend($backend);
        }
    }

    /**
     * @throws OperationException
     */
    public function authorizeOperation(
        OperationType $operation,
        TokenInterface $token,
        Dn $dn,
    ): void {
        $this->assertNotServerInternal($dn);

        $this->inner->authorizeOperation(
            $operation,
            $token,
            $dn,
        );
    }

    /**
     * @throws OperationException
     */
    public function authorizeModify(
        TokenInterface $token,
        Dn $dn,
        array $attributes,
    ): void {
        $this->assertNotServerInternal($dn);

        $this->inner->authorizeModify(
            $token,
            $dn,
            $attributes,
        );
    }

    public function authorizeRelocation(
        TokenInterface $token,
        Dn $container,
        RelocationAccess $direction,
    ): void {
        $this->inner->authorizeRelocation(
            $token,
            $container,
            $direction,
        );
    }

    public function authorizeAttribute(
        TokenInterface $token,
        Dn $dn,
        string $attribute,
        AttributeAccess $access,
    ): void {
        $this->inner->authorizeAttribute(
            $token,
            $dn,
            $attribute,
            $access,
        );
    }

    public function authorizeControl(
        TokenInterface $token,
        Dn $dn,
        string $oid,
    ): void {
        // The rules govern user data and can neither grant nor withhold the configuration a node syncs.
        if ($oid === Control::OID_SYNC_REQUEST && $this->isSharedWithNode($token, $dn)) {
            return;
        }

        $this->inner->authorizeControl(
            $token,
            $dn,
            $oid,
        );
    }

    public function authorizeExtendedOperation(
        TokenInterface $token,
        string $oid,
    ): void {
        $this->inner->authorizeExtendedOperation(
            $token,
            $oid,
        );
    }

    public function mayUseControl(
        TokenInterface $token,
        string $controlOid,
    ): bool {
        return $this->inner->mayUseControl(
            $token,
            $controlOid,
        );
    }

    public function hasConfidentialAccess(
        TokenInterface $token,
        string $attribute,
    ): bool {
        return $this->inner->hasConfidentialAccess(
            $token,
            $attribute,
        );
    }

    public function mayFilterOnAttribute(
        TokenInterface $token,
        string $attribute,
    ): bool {
        return $this->inner->mayFilterOnAttribute(
            $token,
            $attribute,
        );
    }

    public function ruleBehind(
        EntrylessRight $right,
        TokenInterface $token,
        string $name,
    ): ?string {
        return $this->inner->ruleBehind(
            $right,
            $token,
            $name,
        );
    }

    public function readScope(TokenInterface $token): ReadScopeInterface
    {
        return $this->inner->readScope($token);
    }

    public function isEntryVisible(
        TokenInterface $token,
        Entry $entry,
    ): bool {
        $dn = $entry->getDn();

        if (!$this->registry->isWithinServerInternal($dn)) {
            return $this->inner->isEntryVisible(
                $token,
                $entry,
            );
        }

        return $this->isSharedWithNode(
            $token,
            $dn,
        );
    }

    /**
     * Whether a registered node is reading the configuration every node of the topology shares.
     */
    private function isSharedWithNode(
        TokenInterface $token,
        Dn $dn,
    ): bool {
        return $token instanceof NodeToken
            && ConfigDn::Shared->contains($dn);
    }

    /**
     * @throws OperationException
     */
    private function assertNotServerInternal(Dn $dn): void
    {
        // The manager bypasses this wrapper above it, so only an identity bound by the rules reaches here.
        if (!$this->registry->isWithinServerInternal($dn)) {
            return;
        }

        throw new AccessDeniedException(
            BuiltInRule::ServerOwnedEntries->value,
            'Access to a server-owned naming context is not permitted.',
        );
    }
}
