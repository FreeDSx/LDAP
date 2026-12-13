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

namespace FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Refuses a sync of the contexts the server owns, which carry credentials, but for a node syncing cn=shared.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncAccessGuard
{
    public function __construct(
        private NamingContextRegistry $namingContexts,
        private NodeBindState $nodeBindState,
    ) {}

    /**
     * @throws OperationException
     */
    public function assertServedTo(
        SearchRequest $request,
        Dn $baseDn,
        TokenInterface $token,
    ): void {
        if (!$this->namingContexts->isWithinServerInternal($baseDn)) {
            return;
        }

        if (!$token instanceof NodeToken || !ConfigDn::Shared->contains($baseDn)) {
            throw new OperationException(
                'Content synchronization of the server configuration is not supported.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }

        // Each server keeps its own, which a filter would read even where results leave it out.
        if ($this->nodeBindState->isNamedBy($request->getFilter())) {
            throw new OperationException(
                'The filter is not supported for content synchronization of the server configuration.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }
}
