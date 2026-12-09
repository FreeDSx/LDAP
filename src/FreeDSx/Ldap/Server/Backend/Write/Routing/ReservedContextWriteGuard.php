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
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigSections;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

/**
 * Keeps every write request off a naming context the server owns, except a modify of a section the directory owns.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReservedContextWriteGuard
{
    public function __construct(
        private NamingContextRegistry $registry,
        private ConfigSections $sections = new ConfigSections(),
    ) {}

    /**
     * @throws OperationException
     */
    public function assertWritable(RequestInterface $request): void
    {
        if ($request instanceof ModifyRequest && $this->sections->isSectionEntry($request->getDn())) {
            return;
        }

        foreach ($this->targetDnsOf($request) as $dn) {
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
    private function targetDnsOf(RequestInterface $request): array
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
