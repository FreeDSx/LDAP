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

namespace FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Token\PrivilegedTokenInterface;

/**
 * Tells the writes of an administrator from those of anyone else.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WriterStanding
{
    public function __construct(
        private ?SubjectMatcherInterface $administrators = null,
    ) {}

    /**
     * The server's own writes, the manager, and the configured administrators.
     *
     * @throws OperationException
     */
    public function isAdministrator(
        WriteContext $context,
        Dn $dn,
    ): bool {
        $token = $context->getToken();

        if ($context->isSystem() || $token instanceof PrivilegedTokenInterface) {
            return true;
        }

        try {
            return $this->administrators?->matches(
                $token,
                $dn,
            ) === true;
        } catch (SubjectEvaluationException) {
            // An administrators group that cannot be read grants nothing.
            return false;
        }
    }
}
