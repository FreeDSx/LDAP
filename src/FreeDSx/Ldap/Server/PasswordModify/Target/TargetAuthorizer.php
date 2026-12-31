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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;

/**
 * Finds the entry a password modify changes and decides whether the requester may change it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TargetAuthorizer
{
    public function __construct(
        private readonly TargetLookup $lookup,
        private readonly AccessControlInterface $accessControl,
        private readonly ReservedContextWriteGuard $reservedContexts,
        private readonly PasswordPolicyChangeGuard $changeGuard,
        private readonly AttributeTypeSpelling $spelling,
    ) {}

    /**
     * @throws OperationException
     * @throws AnswerableExceptionInterface when the target cannot be read or resolved to one entry.
     */
    public function authorize(
        PasswordModifyRequest $request,
        AuthenticatedTokenInterface $token,
    ): TargetEntry {
        $lookupFailure = null;
        try {
            $found = $this->lookup->find(
                $request,
                $token,
            );
        } catch (AnswerableExceptionInterface $e) {
            if (!$this->lookup->isNamed($request)) {
                throw $e;
            }
            // A failed lookup of a named target is reported only after the access checks below.
            $lookupFailure = $e;
            $found = null;
        }
        $isSelf = $found !== null && self::isSelf(
            $token,
            $found->getDn(),
        );

        // Checked first, leaving a session that must change its own password nothing to learn about other entries.
        $this->changeGuard->assertMayTarget(
            $token,
            $isSelf,
        );

        // Authorized before an absence is reported, which keeps a missing entry indistinguishable from a forbidden one.
        $this->authorizeChange(
            $token,
            $found?->getDn() ?? new Dn(''),
        );

        if ($found === null) {
            throw $lookupFailure ?? new OperationException(
                'The target entry does not exist.',
                ResultCode::NO_SUCH_OBJECT,
            );
        }

        // The change is written as the system, which no guard on the client's own writes would see.
        $this->reservedContexts->assertWritable(new ModifyRequest(
            $found->getDn(),
            Change::replace(AttributeTypeOid::NAME_USER_PASSWORD),
        ));

        return new TargetEntry(
            $found,
            $isSelf,
        );
    }

    private static function isSelf(
        AuthenticatedTokenInterface $token,
        Dn $targetDn,
    ): bool {
        return $token->getResolvedDn()->normalizedString() === $targetDn->normalizedString();
    }

    /**
     * @throws OperationException
     */
    private function authorizeChange(
        AuthenticatedTokenInterface $token,
        Dn $targetDn,
    ): void {
        // Access rules name attributes by the schema's primary names.
        $password = $this->spelling->description(AttributeTypeOid::NAME_USER_PASSWORD);

        $this->accessControl->authorizeModify(
            $token,
            $targetDn,
            [$password],
        );
        $this->accessControl->authorizeAttribute(
            $token,
            $targetDn,
            $password,
            AttributeAccess::Modify,
        );
    }
}
