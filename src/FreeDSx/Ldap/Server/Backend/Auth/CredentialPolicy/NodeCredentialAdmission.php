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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Throwable;

/**
 * Decides with the credential policy on a read-only node's entry, every other identity being admitted.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeCredentialAdmission implements NodeCredentialAdmissionInterface
{
    public function __construct(
        private CredentialPolicyEvaluator $evaluator,
        private NodeCredentialPolicies $policies,
    ) {}

    public function admits(
        TokenInterface $token,
        Dn $account,
    ): bool {
        if (!$token instanceof NodeToken || !CredentialAttributes::areRestrictedFor($token)) {
            return true;
        }

        try {
            // Nothing here says what the node syncs, which leaves every group and subtree the policy names in reach.
            $policy = $this->evaluator->resolve(
                $this->policies->read($token->getNode()->id),
                new Dn(''),
            );
        } catch (CredentialPolicyUnavailableException $e) {
            // A node removed since its last check is refused until its next request ends the session.
            if ($e->reason === CredentialPolicyReason::OwnNodeMissing) {
                throw new OperationException(
                    AccessControlInterface::ACCESS_DENIED,
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    $e,
                );
            }

            self::failUnavailable($e);
        } catch (Throwable $e) {
            self::failUnavailable($e);
        }

        $decision = $this->evaluator->decideHeld(
            $account,
            $policy,
        );

        if ($decision->isUndecided()) {
            self::failUnavailable($decision->cause);
        }

        return $decision->isAllowed();
    }

    /**
     * @throws OperationException
     */
    private static function failUnavailable(?Throwable $previous = null): never
    {
        throw new OperationException(
            'The credential policy of the node could not be decided.',
            ResultCode::UNAVAILABLE,
            $previous,
        );
    }
}
