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

namespace FreeDSx\Ldap\Protocol\Factory;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CompareRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\ServerOptions;

/**
 * Classifies a request to the handler route that will process it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerProtocolHandlerFactory implements HandlerRouteResolverInterface
{
    public function __construct(private ServerOptions $options) {}

    public function routeIdFor(
        RequestInterface $request,
        ControlBag $controls,
    ): HandlerId {
        $generated = $this->generatedRouteIdFor($request);
        if ($generated !== null) {
            return $generated;
        }

        return match (true) {
            $request instanceof AbandonRequest => HandlerId::Abandon,
            $request instanceof ExtendedRequest && $request->getName() === ExtendedRequest::OID_CANCEL => HandlerId::Cancel,
            $request instanceof ExtendedRequest && $request->getName() === ExtendedRequest::OID_WHOAMI => HandlerId::WhoAmI,
            $request instanceof ExtendedRequest && $request->getName() === ExtendedRequest::OID_PWD_MODIFY => HandlerId::PasswordModify,
            $this->isServedForward($request) => HandlerId::PasswordPolicyForward,
            $request instanceof ExtendedRequest && $request->getName() === ExtendedRequest::OID_START_TLS => HandlerId::StartTls,
            $request instanceof ExtendedRequest => HandlerId::UnsupportedExtended,
            $this->isSyncSearch($request, $controls) => HandlerId::Sync,
            $this->isVlvSearch(
                $request,
                $controls,
            ) => HandlerId::Vlv,
            $this->isPagingSearch($request, $controls) => HandlerId::Paging,
            $request instanceof SearchRequest => HandlerId::Search,
            $request instanceof UnbindRequest => HandlerId::Unbind,
            $request instanceof CompareRequest => HandlerId::Compare,
            default => HandlerId::Dispatch,
        };
    }

    /**
     * The names are reserved unconditionally, but a disabled monitor generates nothing to route to.
     */
    private function generatedRouteIdFor(RequestInterface $request): ?HandlerId
    {
        if (!$request instanceof SearchRequest || $request->getScope() !== SearchRequest::SCOPE_BASE_OBJECT) {
            return null;
        }

        return match (GeneratedEntry::at($request->getBaseDn())) {
            GeneratedEntry::RootDse => HandlerId::RootDse,
            GeneratedEntry::Subschema => HandlerId::Subschema,
            GeneratedEntry::Monitor => $this->options->isMonitorEnabled()
                ? HandlerId::Monitor
                : null,
            null => null,
        };
    }

    /**
     * A non-critical VLV gives way to a critical paging control (RFC 4511 §4.1.11).
     */
    private function isVlvSearch(
        RequestInterface $request,
        ControlBag $controls,
    ): bool {
        $vlv = $controls->get(Control::OID_VLV);
        if (!$request instanceof SearchRequest || $vlv === null) {
            return false;
        }

        return $vlv->getCriticality()
            || !$this->isCritical($controls->get(Control::OID_PAGING));
    }

    private function isPagingSearch(
        RequestInterface $request,
        ControlBag $controls,
    ): bool {
        return $request instanceof SearchRequest
            && $controls->has(Control::OID_PAGING);
    }

    /**
     * Only a provider takes a replica's forwarded password policy state, leaving one elsewhere unsupported.
     */
    private function isServedForward(RequestInterface $request): bool
    {
        return $request instanceof ExtendedRequest
            && $request->getName() === ExtendedRequest::OID_PPOLICY_STATE_FORWARD
            && $this->options->getReplicationConfig()->isProvider();
    }

    /**
     * Only a provider serves content synchronization, leaving a sync control elsewhere to the critical-control check.
     */
    private function isSyncSearch(
        RequestInterface $request,
        ControlBag $controls,
    ): bool {
        $sync = $controls->get(Control::OID_SYNC_REQUEST);
        if (!$request instanceof SearchRequest || $sync === null) {
            return false;
        }

        return $this->options->getReplicationConfig()->isProvider()
            && !$this->syncGivesWay(
                $sync,
                $controls,
            );
    }

    /**
     * A non-critical sync control gives way to a critical VLV or paging control (RFC 4511 §4.1.11).
     */
    private function syncGivesWay(
        Control $sync,
        ControlBag $controls,
    ): bool {
        if ($sync->getCriticality()) {
            return false;
        }

        return $this->isCritical($controls->get(Control::OID_VLV))
            || $this->isCritical($controls->get(Control::OID_PAGING));
    }

    private function isCritical(?Control $control): bool
    {
        return $control?->getCriticality() === true;
    }
}
