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

namespace FreeDSx\Ldap\Server\Middleware\Access;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\CompareRequest;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Factory\HandlerId;
use FreeDSx\Ldap\Protocol\Factory\HandlerRouteResolverInterface;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\OperationTargetDn;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlValidator;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudience;

/**
 * Authorizes the operation before dispatch and audits denials.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class OperationAuthorizationMiddleware implements MiddlewareInterface
{
    /**
     * Control OIDs requiring an explicit ControlRule grant, fixed because each conveys authority no other check covers.
     */
    public const PRIVILEGED_CONTROLS = [
        Control::OID_RELAX_RULES,
        Control::OID_SYNC_REQUEST,
        Control::OID_SUBTREE_DELETE,
    ];

    /**
     * Extended operation OIDs requiring an explicit ExtendedOperationRule grant.
     */
    public const PRIVILEGED_EXTENDED_OPS = [
        ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
    ];

    public function __construct(
        private HandlerRouteResolverInterface $routeResolver,
        private AccessControlInterface $accessControl,
        private CriticalControlValidator $criticalControls,
        private EventLogger $eventLogger,
        private bool $isSyncProvider,
    ) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $this->authorizePrivilegedExtendedOperation($context);
        $isTrimmed = $this->authorizePrivilegedControls($context);

        // Chosen once the controls are settled, as a dropped control can change the route and the gate it takes.
        $routeId = $this->routeResolver->routeIdFor(
            $context->message->getRequest(),
            $context->message->controls(),
        );

        if ($isTrimmed) {
            $this->criticalControls->assertSupportedForRequest(
                $context->message->getRequest(),
                $routeId,
                $context->message->controls(),
            );
        }
        $this->authorizeControlledReads($context);

        if ($routeId->authorizesSearchBase()) {
            $this->authorizeSearch(
                $context->message,
                $context->tokenOrFail(),
            );
        } elseif ($routeId === HandlerId::Sync) {
            $this->authorizeSync(
                $context->message,
                $context->tokenOrFail(),
            );
        } elseif ($routeId === HandlerId::Monitor) {
            $this->accessControl->authorizeOperation(
                OperationType::Search,
                $context->tokenOrFail(),
                GeneratedEntry::Monitor->dn(),
            );
        } elseif ($routeId === HandlerId::Subschema) {
            $this->accessControl->authorizeOperation(
                OperationType::Search,
                $context->tokenOrFail(),
                GeneratedEntry::Subschema->dn(),
            );
        } elseif ($routeId === HandlerId::RootDse) {
            // Left ungated on purpose. RFC 4513 section 5.2.1.5 has servers allow all clients, including anonymous
            // ones, to read supportedSASLMechanisms before authenticating, and comparing that list before and after a
            // SASL exchange is how a client detects a downgrade attack. Per-attribute read rules still apply.
        } elseif ($routeId === HandlerId::Compare) {
            $this->authorizeCompare(
                $context->message,
                $context->tokenOrFail(),
            );
        } elseif ($routeId === HandlerId::Dispatch) {
            $this->authorizeDispatch(
                $context->message,
                $context->tokenOrFail(),
            );
        }

        return $next->handle($context);
    }

    /**
     * @throws OperationException
     */
    private function authorizePrivilegedExtendedOperation(ServerRequestContext $context): void
    {
        $request = $context->message->getRequest();

        if (!$request instanceof ExtendedRequest) {
            return;
        }

        if (!in_array($request->getName(), self::PRIVILEGED_EXTENDED_OPS, true)) {
            return;
        }

        $this->accessControl->authorizeExtendedOperation(
            $context->tokenOrFail(),
            $request->getName(),
        );
    }

    /**
     * Authorize every privileged control on the request before any handler runs, returning whether any was dropped.
     *
     * @throws OperationException
     */
    private function authorizePrivilegedControls(ServerRequestContext $context): bool
    {
        $request = $context->message->getRequest();

        // Neither carries a response, so a denial here could only be delivered as an unsolicited notification.
        if ($request instanceof AbandonRequest || $request instanceof UnbindRequest) {
            return false;
        }

        $dn = $this->targetDnFor($request) ?? new Dn('');
        $denied = $this->deniedControls(
            $context,
            $dn,
        );

        // RFC 4511 section 4.1.11 has a critical control the server will not apply refused, and any other ignored.
        $this->refuseAnyCritical(
            $context,
            $dn,
            $denied,
        );
        foreach ($denied as $oid => $denial) {
            $this->ignoreControl(
                $context,
                $dn,
                $oid,
                $denial,
            );
        }

        return $denied !== [];
    }

    /**
     * @return array<string, OperationException> The denials by control OID.
     * @throws OperationException
     */
    private function deniedControls(
        ServerRequestContext $context,
        Dn $dn,
    ): array {
        $controls = $context->message->controls();
        $denied = [];

        foreach (self::PRIVILEGED_CONTROLS as $oid) {
            if (!$controls->has($oid) || !$this->isServed($oid)) {
                continue;
            }
            $denial = $this->controlDenial(
                $context,
                $dn,
                $oid,
            );

            if ($denial !== null) {
                $denied[$oid] = $denial;
            }
        }

        return $denied;
    }

    /**
     * Refuse the request when any control the identity may not use is critical, before any other is recorded as ignored.
     *
     * @param array<string, OperationException> $denied
     * @throws OperationException
     */
    private function refuseAnyCritical(
        ServerRequestContext $context,
        Dn $dn,
        array $denied,
    ): void {
        foreach ($denied as $oid => $denial) {
            if ($this->isCritical($context->message->controls(), $oid)) {
                $this->refuseControl(
                    $context,
                    $dn,
                    $oid,
                    $denial,
                );
            }
        }
    }

    /**
     * Only a sync provider serves the sync control, leaving it elsewhere to the critical-control check.
     */
    private function isServed(string $oid): bool
    {
        return $oid !== Control::OID_SYNC_REQUEST
            || $this->isSyncProvider;
    }

    /**
     * @throws OperationException
     */
    private function controlDenial(
        ServerRequestContext $context,
        Dn $dn,
        string $oid,
    ): ?OperationException {
        try {
            $this->accessControl->authorizeControl(
                $context->tokenOrFail(),
                $dn,
                $oid,
            );
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::INSUFFICIENT_ACCESS_RIGHTS) {
                throw $e;
            }

            return $e;
        }

        return null;
    }

    /**
     * Whether any copy of the control on the request is marked critical.
     */
    private function isCritical(
        ControlBag $controls,
        string $oid,
    ): bool {
        foreach ($controls as $control) {
            if ($control->getTypeOid() === $oid && $control->getCriticality()) {
                return true;
            }
        }

        return false;
    }

    /**
     * Record that a critical control the identity may not use refuses the request, then refuse it.
     *
     * @throws OperationException
     */
    private function refuseControl(
        ServerRequestContext $context,
        Dn $dn,
        string $oid,
        OperationException $denial,
    ): never {
        $exception = new OperationException(
            sprintf(
                'Critical control %s cannot be used.',
                $oid,
            ),
            ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
        );
        $this->eventLogger->recordFailure(
            ServerEvent::ControlAuthorizationDenied,
            $exception,
            $this->controlDenialContext(
                $dn,
                $oid,
                'refused',
                $denial,
            ),
            subject: $context->tokenOrFail(),
            message: $context->message,
        );

        throw $exception;
    }

    /**
     * Drop every copy of a control the identity may not use and record that the request goes ahead without it.
     */
    private function ignoreControl(
        ServerRequestContext $context,
        Dn $dn,
        string $oid,
        OperationException $denial,
    ): void {
        $context->message->controls()->remove($oid);
        $this->eventLogger->record(
            ServerEvent::ControlAuthorizationDenied,
            $this->controlDenialContext(
                $dn,
                $oid,
                'ignored',
                $denial,
            ),
            subject: $context->tokenOrFail(),
            message: $context->message,
        );
    }

    /**
     * The control denied and the entry it was checked against, overriding the request's control list.
     *
     * @return array<string, mixed>
     */
    private function controlDenialContext(
        Dn $dn,
        string $oid,
        string $reason,
        OperationException $denial,
    ): array {
        return [
            EventContext::TARGET => [EventContext::DN => $dn->toString()],
            EventContext::CONTROL_OIDS => [$oid],
            EventContext::REASON => $reason,
            ...EventLogger::ruleContext($denial),
        ];
    }

    /**
     * The entry a request acts on: a search names it as its base, anything else as its target DN.
     */
    private function targetDnFor(RequestInterface $request): ?Dn
    {
        return match (true) {
            $request instanceof SearchRequest => $request->getBaseDn(),
            default => OperationTargetDn::of($request),
        };
    }

    /**
     * Fails a request whose control cannot be honored without a read the identity is not allowed to perform.
     *
     * Only controls the client marked critical are enforced here, per RFC 4511 section 4.1.11. A non-critical
     * read-entry control is left to be dropped from the response instead of failing an otherwise valid operation.
     *
     * @see \FreeDSx\Ldap\Protocol\ServerProtocolHandler\Write\ReadEntryControlHandler
     *
     * @throws OperationException
     */
    private function authorizeControlledReads(ServerRequestContext $context): void
    {
        $request = $context->message->getRequest();
        $controls = $context->message->controls();

        foreach ($this->enforcedReadTargetsFor($request, $controls) as $dn) {
            $this->accessControl->authorizeOperation(
                OperationType::Search,
                $context->tokenOrFail(),
                $dn,
            );
        }
    }

    /**
     * The DNs a request's read-bearing controls will read, limited to the controls that must fail rather than degrade.
     *
     * @return list<Dn>
     */
    private function enforcedReadTargetsFor(
        RequestInterface $request,
        ControlBag $controls,
    ): array {
        $targets = [];

        if ($controls->has(Control::OID_ASSERTION)) {
            $targets[] = $this->targetDnFor($request);
        }

        // Pre-read has nothing to snapshot on an Add, since the entry does not exist yet.
        if ($this->hasCritical($controls, Control::OID_PRE_READ) && !$request instanceof AddRequest) {
            $targets[] = OperationTargetDn::of($request);
        }

        if ($this->hasCritical($controls, Control::OID_POST_READ)) {
            $targets[] = $request instanceof ModifyDnRequest
                ? OperationTargetDn::resultOf($request)
                : OperationTargetDn::of($request);
        }

        return array_values(array_filter($targets));
    }

    /**
     * Whether the control is present and the client marked it critical.
     */
    private function hasCritical(
        ControlBag $controls,
        string $oid,
    ): bool {
        return $controls->get($oid)?->getCriticality() === true;
    }

    /**
     * A node's sync is judged per entry, and any other identity's base is authorized as its search's would be.
     *
     * @throws OperationException
     */
    private function authorizeSync(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): void {
        if (!SyncAudience::isAclRestricted($token)) {
            return;
        }

        $this->authorizeSearch(
            $message,
            $token,
        );
    }

    /**
     * @throws OperationException
     */
    private function authorizeSearch(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): void {
        $request = $message->getRequest();

        if (!$request instanceof SearchRequest) {
            return;
        }

        $baseDn = $request->getBaseDn();

        if ($baseDn === null) {
            return;
        }

        $this->accessControl->authorizeOperation(
            OperationType::Search,
            $token,
            $baseDn,
        );
    }

    /**
     * @throws OperationException
     */
    private function authorizeDispatch(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): void {
        $request = $message->getRequest();

        $this->authorizeRequest(
            $request,
            $token,
        );
        $this->authorizeWriteAttributes(
            $request,
            $token,
        );
    }

    /**
     * @throws OperationException
     */
    private function authorizeCompare(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): void {
        $request = $message->getRequest();

        $this->authorizeRequest(
            $request,
            $token,
        );

        if (!$request instanceof CompareRequest) {
            return;
        }

        // Normalize away attribute options so a rule on the base type still applies.
        $this->accessControl->authorizeAttribute(
            $token,
            $request->getDn(),
            $this->attributeFromString($request->getFilter()->getAttribute())->getName(),
            AttributeAccess::Read,
        );
    }

    /**
     * @throws OperationException
     */
    private function authorizeRequest(
        RequestInterface $request,
        TokenInterface $token,
    ): void {
        if ($request instanceof ModifyDnRequest) {
            $this->authorizeModifyDn(
                $request,
                $token,
            );

            return;
        }

        if ($request instanceof ModifyRequest) {
            $this->authorizeModify(
                $request,
                $token,
            );

            return;
        }

        $operationType = OperationType::fromRequest($request);

        if ($operationType === null || $operationType === OperationType::Search) {
            return;
        }

        $dn = OperationTargetDn::of($request);

        if ($dn === null) {
            return;
        }

        $this->accessControl->authorizeOperation(
            $operationType,
            $token,
            $dn,
        );
    }

    /**
     * A Modify is decided per attribute it changes, as a rule may grant the Modify of some attributes only.
     *
     * @throws OperationException
     */
    private function authorizeModify(
        ModifyRequest $request,
        TokenInterface $token,
    ): void {
        $attributes = [];

        foreach ($request->getChanges() as $change) {
            $attributes[] = $change->getAttribute()->getName();
        }

        $this->accessControl->authorizeModify(
            $token,
            $request->getDn(),
            $attributes,
        );
    }

    /**
     * @throws OperationException
     */
    private function authorizeModifyDn(
        ModifyDnRequest $request,
        TokenInterface $token,
    ): void {
        $this->accessControl->authorizeOperation(
            OperationType::ModifyDn,
            $token,
            $request->getDn(),
        );

        // The entry ends up here, so a rule naming the destination has to be consulted even for a rename in place.
        $this->accessControl->authorizeOperation(
            OperationType::ModifyDn,
            $token,
            OperationTargetDn::resultOf($request),
        );

        $newParentDn = $request->getNewParentDn();

        if ($newParentDn === null) {
            return;
        }

        $this->accessControl->authorizeOperation(
            OperationType::ModifyDn,
            $token,
            $newParentDn,
        );

        $this->authorizeRelocation(
            $request,
            $token,
            $newParentDn,
        );
    }

    /**
     * Gates the containers an entry leaves and arrives in (which also consults itself).
     *
     * @throws OperationException
     */
    private function authorizeRelocation(
        ModifyDnRequest $request,
        TokenInterface $token,
        Dn $newParentDn,
    ): void {
        $oldParentDn = $request->getDn()->getParent();
        if ($oldParentDn === null) {
            return;
        }
        if ($oldParentDn->normalizedString() === $newParentDn->normalizedString()) {
            return;
        }

        foreach ([$oldParentDn, $request->getDn()] as $leaving) {
            $this->accessControl->authorizeRelocation(
                $token,
                $leaving,
                RelocationAccess::Out,
            );
        }

        foreach ([$newParentDn, OperationTargetDn::resultOf($request)] as $arriving) {
            $this->accessControl->authorizeRelocation(
                $token,
                $arriving,
                RelocationAccess::In,
            );
        }
    }

    /**
     * Authorizes the attribute values a rename writes.
     *
     * A rename adds the new RDN's value to the entry, and removes the old one when deleteOldRdn is set, so it is an
     * attribute write and must be authorized as one.
     *
     * @throws OperationException
     */
    private function authorizeRdnAttributes(
        ModifyDnRequest $request,
        TokenInterface $token,
    ): void {
        $dn = OperationTargetDn::resultOf($request);
        $components = $request->getNewRdn()->getAll();

        // The root DSE has no RDN to remove, and the write router refuses it before any of this is acted on.
        if ($request->getDeleteOldRdn() && !$request->getDn()->isRootDse()) {
            $components = [
                ...$components,
                ...$request->getDn()->getRdn()->getAll(),
            ];
        }

        foreach ($components as $component) {
            $this->accessControl->authorizeAttribute(
                $token,
                $dn,
                $component->getName(),
                AttributeAccess::Write,
            );
        }
    }

    /**
     * @throws OperationException
     */
    private function authorizeAddedAttributes(
        Entry $entry,
        TokenInterface $token,
    ): void {
        $dn = $entry->getDn();
        $added = $entry->getAttributes();

        // The attributes of the RDN are stored whether or not the request lists them (RFC 4511 §4.7).
        if (!$dn->isRootDse()) {
            $added = [
                ...$added,
                ...$dn->getRdn()->getAll(),
            ];
        }

        foreach ($added as $attribute) {
            $this->accessControl->authorizeAttribute(
                $token,
                $dn,
                $attribute->getName(),
                AttributeAccess::Write,
            );
        }
    }

    /**
     * @throws OperationException
     */
    private function authorizeWriteAttributes(
        RequestInterface $request,
        TokenInterface $token,
    ): void {
        if ($request instanceof ModifyDnRequest) {
            $this->authorizeRdnAttributes(
                $request,
                $token,
            );

            return;
        }

        if ($request instanceof AddRequest) {
            $this->authorizeAddedAttributes(
                $request->getEntry(),
                $token,
            );

            return;
        }

        if ($request instanceof ModifyRequest) {
            $dn = $request->getDn();
            foreach ($request->getChanges() as $change) {
                $this->accessControl->authorizeAttribute(
                    $token,
                    $dn,
                    $change->getAttribute()->getName(),
                    AttributeAccess::Write,
                );
            }
        }
    }

    /**
     * Wraps a raw attribute description so getName() can normalize away any attribute options.
     */
    private function attributeFromString(string $attribute): Attribute
    {
        return new Attribute($attribute);
    }
}
