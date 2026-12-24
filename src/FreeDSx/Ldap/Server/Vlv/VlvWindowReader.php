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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSearchTrait;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Reads a VLV window from storage when it can, else by walking the list the identity can see.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class VlvWindowReader
{
    use ServerSearchTrait;

    public function __construct(
        private SearchResultGateFactory $gateFactory,
        private VlvStorageReader $storageReader,
        private VlvListWalker $listWalker,
        private ClockInterface $clock,
        private SearchLimits $limits = new SearchLimits(),
    ) {}

    /**
     * The window around the target, with every read held to one deadline.
     *
     * @throws OperationException
     */
    public function read(
        SearchRequest $request,
        ControlBag $controls,
        VlvRequest $vlv,
        TokenInterface $token,
        LdapMessageRequest $answering,
    ): VlvWindow {
        $deadline = ReadDeadline::after(
            $this->effectiveLimit(
                $request->getTimeLimit(),
                $this->limits->maxSearchTimeLimit(),
            ),
            $this->clock,
        );
        $gate = $this->gateFactory->forRequest(
            $request,
            $token,
        );

        return $this->storageReader->read(
            $request,
            $controls,
            $vlv,
            $gate,
            $deadline,
            $answering,
        ) ?? $this->listWalker->walk(
            $request,
            $controls,
            $vlv,
            $gate,
            $deadline,
            $answering,
        );
    }
}
