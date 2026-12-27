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

namespace FreeDSx\Ldap\Server\Backend\Write\Routing;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\OperationTargetDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\SharedEntryRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

/**
 * Keeps writes off a naming context the server owns, save a modify of an entry it seeds or one the shared rules permit.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReservedContextWriteGuard
{
    public function __construct(
        private NamingContextRegistry $registry,
        private SeededEntries $seeded,
        private SharedEntryRules $sharedEntries = new SharedEntryRules(),
    ) {}

    /**
     * @param bool $isBulkLoad Whether content is being loaded, which holds no nodes, policies or rules of the server.
     *
     * @throws OperationException
     */
    public function assertWritable(
        RequestInterface $request,
        bool $isBulkLoad = false,
    ): void {
        if ($request instanceof ModifyRequest && $this->seeded->isSeededEntry($request->getDn())) {
            return;
        }
        if (!$isBulkLoad && $this->sharedEntries->permits($request)) {
            return;
        }

        foreach ($this->targetDNsOf($request) as $dn) {
            if (!$this->registry->isWithinServerInternal($dn)) {
                continue;
            }

            throw new OperationException(
                'A server-owned naming context cannot be written to.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }

    /**
     * A rename is held to both ends, since it can land an entry within a server-owned context.
     *
     * @return list<Dn>
     */
    private function targetDNsOf(RequestInterface $request): array
    {
        $target = OperationTargetDn::of($request);
        if ($target === null) {
            return [];
        }

        return $request instanceof ModifyDnRequest
            ? [$target, OperationTargetDn::resultOf($request)]
            : [$target];
    }
}
