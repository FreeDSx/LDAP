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
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeScope;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Decides what a sync is served, which excludes the contexts the server owns but for a node's cn=shared.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncAccessGuard
{
    public function __construct(
        private NamingContextRegistry $namingContexts,
        private NodeWithholding $nodeWithholding,
    ) {}

    /**
     * The changes a sync of the search spans, which skip the contexts the server owns below its base as a refresh does.
     */
    public function scopeFor(SearchRequest $request): ChangeScope
    {
        $baseDn = $request->getBaseDn() ?? new Dn('');

        $scope = match ($request->getScope()) {
            SearchRequest::SCOPE_BASE_OBJECT => ChangeScope::baseObject($baseDn),
            SearchRequest::SCOPE_SINGLE_LEVEL => ChangeScope::oneLevel($baseDn),
            default => ChangeScope::wholeSubtree($baseDn),
        };

        return $scope->without(...$this->namingContexts->serverInternalBelow($baseDn));
    }

    /**
     * Refuses a sync of a base the identity is not served, or a filter on what the identity is not sent.
     *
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

        // A filter would read what results leave out.
        $namesWithheld = $this->nodeWithholding->isNamedBy(
            $request->getFilter(),
            $token,
        );

        if ($namesWithheld) {
            throw new OperationException(
                'The filter is not supported for content synchronization of the server configuration.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }
}
