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

namespace FreeDSx\Ldap\Server\PasswordModify;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordReplacement;
use FreeDSx\Ldap\Server\PasswordModify\Target\NodeRotationAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetAuthorizer;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\NodeToken;

/**
 * Performs the RFC 3062 password change.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PasswordModifyService
{
    public function __construct(
        private TargetAuthorizer $targets,
        private NodeRotationAuthorizer $rotations,
        private PasswordReplacement $replacement,
        private PasswordChangeWriter $writer,
    ) {}

    /**
     * @throws OperationException
     * @throws AnswerableExceptionInterface when the target cannot be read or resolved to one entry.
     */
    public function change(
        PasswordModifyRequest $request,
        AuthenticatedTokenInterface $token,
        ControlBag $controls,
    ): PasswordModifyResult {
        $target = $token instanceof NodeToken
            ? $this->rotations->authorize(
                $request,
                $token,
            )
            : $this->targets->authorize(
                $request,
                $token,
            );
        $prepared = $this->replacement->prepare(
            $request,
            $target,
            $token,
        );

        $this->writer->write(
            $target,
            $prepared,
            $token,
            $controls,
        );

        // A successful self-change satisfies any pwdReset requirement, which lifts the session restriction at once.
        if ($target->isSelf) {
            $token->clearMustChangePassword();
        }

        return new PasswordModifyResult(
            $target->entry->getDn(),
            $prepared->generated,
        );
    }
}
