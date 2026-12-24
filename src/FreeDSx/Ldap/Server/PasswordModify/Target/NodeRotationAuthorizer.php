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

namespace FreeDSx\Ldap\Server\PasswordModify\Target;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentity;
use FreeDSx\Ldap\Server\Token\NodeToken;

/**
 * Decides whether a node may change its own password, which it may do once each time the manager asks.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NodeRotationAuthorizer
{
    public function __construct(
        private readonly ReadEntryInterface $entries,
        private readonly ReplicationConfidentiality $confidentiality,
        private readonly PasswordStorageService $passwordStorage,
    ) {}

    /**
     * @throws OperationException
     */
    public function authorize(
        PasswordModifyRequest $request,
        NodeToken $token,
    ): NodeRotationTarget {
        $entry = $this->entries->find($token->getResolvedDn()->normalize());

        if ($request->getUsername() !== null || $entry === null || !self::isRequested($entry, $token)) {
            throw new OperationException(
                AccessControlInterface::ACCESS_DENIED,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            );
        }
        if (!$this->confidentiality->isProtected()) {
            throw new OperationException(
                'This operation requires a confidential connection.',
                ResultCode::CONFIDENTIALITY_REQUIRED,
            );
        }
        // A password the server generated would be lost with its response, locking the node out.
        $newPassword = $request->getNewPassword();
        if ($newPassword === null || $request->getOldPassword() !== null) {
            throw new OperationException(
                'A node changes its password by sending the new one alone.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }

        // Whoever holds a leaked password could otherwise use up the request and keep it working.
        $target = new NodeRotationTarget($entry);
        if ($target->holds($newPassword, $this->passwordStorage)) {
            throw new OperationException(
                'A node must change its password to one it does not already hold.',
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }

        return $target;
    }

    private static function isRequested(
        Entry $entry,
        NodeToken $token,
    ): bool {
        return $entry->has(NodeEntry::ATTRIBUTE_ROTATION_REQUESTED)
            && NodeIdentity::fromEntry($entry)?->isSameAs($token->getNode()) === true;
    }
}
