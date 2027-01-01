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

namespace FreeDSx\Ldap\Container\Provider;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Protocol\Factory\HandlerContext;
use FreeDSx\Ldap\Protocol\Factory\HandlerId;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerFactoryMap;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerAbandonHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Write\ReadEntryControlHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerCancelHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerCompareHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Write\ServerDispatchHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\ServerMonitorHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerPagingHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerPasswordModifyHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerPasswordPolicyForwardHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGateFactory;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AssertionEvaluator;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\GeneratedEntryResponder;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\ServerRootDseHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\SchemaCheckedSyncHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSearchHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerStartTlsHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\ServerSubschemaHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSyncHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerUnbindHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerUnsupportedExtendedHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerVlvHandler;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerWhoAmIHandler;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\MatchedDnFilter;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldSortKeyFilter;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialAdmission;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease\ConnectionReleasingSleeper;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach\LinkReachInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Link\BacklinkReader;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\StrippedEntryMatcher;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteCommandFactory;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteRequestRouter;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeTokenRevocation;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\Metrics\MetricsSnapshotProvider;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Paging\PageFiller;
use FreeDSx\Ldap\Server\Paging\PagingSessionTracker;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordGenerator;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordReplacement;
use FreeDSx\Ldap\Server\PasswordModify\PasswordChangeWriter;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyRequestReader;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyService;
use FreeDSx\Ldap\Server\PasswordModify\Target\NodeRotationAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetLookup;
use FreeDSx\Ldap\Server\PasswordPolicy\EffectivePolicyAttribute;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\ForwardAcknowledgementInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\JournalForwardAcknowledgement;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement\NoForwardAcknowledgement;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateRecorder;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\Session\SessionStandingVerifier;
use FreeDSx\Ldap\Server\Vlv\ValueTargetValidator;
use FreeDSx\Ldap\Server\Vlv\VlvListWalker;
use FreeDSx\Ldap\Server\Vlv\VlvStorageReader;
use FreeDSx\Ldap\Server\Vlv\VlvWindowReader;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosure;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosureInterface;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupWatch;
use FreeDSx\Ldap\Sync\Provider\Access\NodeWithholding;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAccessGuard;
use FreeDSx\Ldap\Sync\Provider\Access\SyncAudienceFactory;
use FreeDSx\Ldap\Sync\Provider\Cookie\SyncCheckpoints;
use FreeDSx\Ldap\Sync\Provider\Result\SyncResultProjector;
use FreeDSx\Ldap\Sync\Provider\Source\PollInterval;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBaseLocator;
use FreeDSx\Ldap\Sync\Provider\Source\SyncChanges;
use FreeDSx\Ldap\Sync\Provider\Source\SyncPersistStreamer;
use FreeDSx\Ldap\Sync\Provider\Source\SyncRefresher;
use FreeDSx\Ldap\Sync\Provider\Source\SyncSchemaGuard;

/**
 * Registers the per-route handler factories and the services they share across routes.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class HandlerContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            ProtocolHandlerFactoryMap::class => $this->makeFactoryMap(...),
            MatchedDnFilter::class => static fn(Container $c): MatchedDnFilter => new MatchedDnFilter(
                $c->get(ReadBackendInterface::class),
                $c->get(AccessControlInterface::class),
            ),
            SearchResultGateFactory::class => $this->makeSearchResultGateFactory(...),
            WithheldAttributePolicy::class => $this->makeWithheldAttributePolicy(...),
            WithheldSortKeyFilter::class => $this->makeWithheldSortKeyFilter(...),
            ValueTargetValidator::class => $this->makeValueTargetValidator(...),
            EffectivePolicyAttribute::class => static fn(Container $c): EffectivePolicyAttribute => new EffectivePolicyAttribute(
                $c->get(ReadBackendInterface::class),
                $c->get(PasswordPolicyResolver::class),
                $c->get(AccessControlInterface::class),
            ),
            NodeWithholding::class => static fn(): NodeWithholding => new NodeWithholding(),
            SyncAccessGuard::class => static fn(Container $c): SyncAccessGuard => new SyncAccessGuard(
                $c->get(NamingContextRegistry::class),
                $c->get(NodeWithholding::class),
            ),
            SyncBaseLocator::class => static fn(Container $c): SyncBaseLocator => new SyncBaseLocator(
                $c->get(ReadEntryInterface::class),
                $c->get(AliasResolver::class),
                $c->get(EntryLocator::class),
            ),
            SyncAudienceFactory::class => static fn(Container $c): SyncAudienceFactory => new SyncAudienceFactory(
                $c->get(SearchResultGateFactory::class),
                $c->get(Schema::class),
                $c->get(CredentialPolicyEvaluator::class),
                $c->get(NodeCredentialPolicies::class),
                $c->get(NamingContextRegistry::class),
                $c->get(GroupWatch::class),
            ),
            GroupClosureInterface::class => $this->makeGroupClosure(...),
            // Only reached by a sync, which needs a journal.
            GroupWatch::class => static fn(Container $c): GroupWatch => new GroupWatch(
                $c->get(GroupClosureInterface::class),
                new ChangeStream($c->get(ChangeJournalInterface::class)),
                $c->get(LinkedAttributes::class),
                $c->get(AttributeTypeSpelling::class),
            ),
            NodeCredentialAdmission::class => $this->makeNodeCredentialAdmission(...),
        ];
    }

    private function makeGroupClosure(Container $container): GroupClosureInterface
    {
        return new GroupClosure(
            $container->get(ReadBackendInterface::class),
            $container->get(ReloadableAccessControl::class),
            $container->get(LinkedAttributes::class),
            $container->get(AttributeTypeSpelling::class),
            $container->get(ReferenceIntegrityInterface::class),
            $container->get(LinkReachInterface::class),
        );
    }

    private function makeNodeCredentialAdmission(Container $container): NodeCredentialAdmission
    {
        return new NodeCredentialAdmission(
            $container->get(CredentialPolicyEvaluator::class),
            $container->get(NodeCredentialPolicies::class),
        );
    }

    private function makeWithheldAttributePolicy(Container $container): WithheldAttributePolicy
    {
        return new WithheldAttributePolicy(
            $container->get(AccessControlInterface::class),
            $container->get(Schema::class),
        );
    }

    private function makeWithheldSortKeyFilter(Container $container): WithheldSortKeyFilter
    {
        return new WithheldSortKeyFilter($container->get(WithheldAttributePolicy::class));
    }

    private function makeValueTargetValidator(Container $container): ValueTargetValidator
    {
        return new ValueTargetValidator(
            $container->get(Schema::class),
            $container->get(AttributeSyntaxResolver::class),
        );
    }

    private function makeFactoryMap(Container $container): ProtocolHandlerFactoryMap
    {
        return new ProtocolHandlerFactoryMap([
            HandlerId::Abandon->value => static fn(): ServerProtocolHandlerInterface
                => new ServerAbandonHandler(),
            HandlerId::Cancel->value => static fn(): ServerProtocolHandlerInterface
                => new ServerCancelHandler(),
            HandlerId::WhoAmI->value => static fn(): ServerProtocolHandlerInterface
                => new ServerWhoAmIHandler(),
            HandlerId::PasswordModify->value => fn(HandlerContext $context): ServerProtocolHandlerInterface
                => $this->makePasswordModifyHandler($container, $context),
            HandlerId::PasswordPolicyForward->value => fn(HandlerContext $context): ServerProtocolHandlerInterface
                => $this->makeForwardHandler(
                    $container,
                    $context,
                ),
            HandlerId::StartTls->value => static fn(HandlerContext $context): ServerProtocolHandlerInterface
                => new ServerStartTlsHandler(
                    options: $container->get(ServerOptions::class),
                    connection: $context->connection,
                    eventLogger: $context->eventLogger,
                ),
            HandlerId::UnsupportedExtended->value => static fn(): ServerProtocolHandlerInterface
                => new ServerUnsupportedExtendedHandler(),
            HandlerId::RootDse->value => fn(): ServerProtocolHandlerInterface
                => $this->makeRootDseHandler($container),
            HandlerId::Subschema->value => fn(): ServerProtocolHandlerInterface
                => new ServerSubschemaHandler(
                    resolved: $container->get(ResolvedSchema::class),
                    responder: $this->makeGeneratedEntryResponder($container),
                ),
            HandlerId::Monitor->value => fn(): ServerProtocolHandlerInterface
                => new ServerMonitorHandler(
                    options: $container->get(ServerOptions::class),
                    snapshots: $container->get(MetricsSnapshotProvider::class),
                    responder: $this->makeGeneratedEntryResponder($container),
                    capacity: $container->get(ConnectionCapacity::class),
                    ceiling: $container->get(ConnectionCeiling::class),
                ),
            HandlerId::Paging->value => fn(
                HandlerContext $context,
                ServerRequestContext $request,
            ): ServerProtocolHandlerInterface => $this->makePagingHandler(
                $container,
                $context,
                $request->searchLimits(),
            ),
            HandlerId::Sync->value => fn(
                HandlerContext $context,
                ServerRequestContext $request,
            ): ServerProtocolHandlerInterface => new SchemaCheckedSyncHandler(
                $this->makeSyncHandler(
                    $container,
                    $context,
                    $request,
                ),
                new SyncSchemaGuard(
                    $container->get(ResolvedSchema::class),
                    $container->get(CurrentSchemaGuard::class),
                ),
            ),
            HandlerId::Vlv->value => fn(
                HandlerContext $context,
                ServerRequestContext $request,
            ): ServerProtocolHandlerInterface => $this->makeVlvHandler(
                $container,
                $context,
                $request->searchLimits(),
            ),
            HandlerId::Search->value => fn(
                HandlerContext $context,
                ServerRequestContext $request,
            ): ServerProtocolHandlerInterface => $this->makeSearchHandler(
                $container,
                $request->searchLimits(),
            ),
            HandlerId::Unbind->value => static fn(): ServerProtocolHandlerInterface
                => new ServerUnbindHandler(),
            HandlerId::Compare->value => fn(): ServerProtocolHandlerInterface
                => $this->makeCompareHandler($container),
            HandlerId::Dispatch->value => fn(HandlerContext $context): ServerProtocolHandlerInterface
                => $this->makeDispatchHandler($container, $context),
        ]);
    }

    private function makePasswordModifyHandler(
        Container $container,
        HandlerContext $context,
    ): ServerPasswordModifyHandler {
        return new ServerPasswordModifyHandler(
            service: new PasswordModifyService(
                targets: new TargetAuthorizer(
                    lookup: $container->get(TargetLookup::class),
                    accessControl: $container->get(AccessControlInterface::class),
                    reservedContexts: $container->get(ReservedContextWriteGuard::class),
                    changeGuard: $context->changeGuard,
                    spelling: $container->get(AttributeTypeSpelling::class),
                ),
                rotations: new NodeRotationAuthorizer(
                    entries: $container->get(ReadEntryInterface::class),
                    confidentiality: $context->replicationConfidentiality,
                    passwordStorage: $container->get(PasswordStorageService::class),
                ),
                replacement: new PasswordReplacement(
                    selector: $container->get(PasswordStorageSelector::class),
                    generator: $container->get(PasswordGenerator::class),
                    changeGuard: $context->changeGuard,
                    confidentiality: $context->replicationConfidentiality,
                ),
                writer: new PasswordChangeWriter(
                    writeDispatcher: $container->get(WriteOperationDispatcher::class),
                    accountChanges: $context->accountChanges,
                    changeGuard: $context->changeGuard,
                ),
            ),
            requestReader: $container->get(PasswordModifyRequestReader::class),
        );
    }

    private function makeForwardHandler(
        Container $container,
        HandlerContext $context,
    ): ServerProtocolHandlerInterface {
        return new ServerPasswordPolicyForwardHandler(
            entries: $container->get(ReadEntryInterface::class),
            policyResolver: $container->get(PasswordPolicyResolver::class),
            accessControl: $container->get(AccessControlInterface::class),
            recorder: new ForwardedStateRecorder(
                writes: $container->get(WriteOperationDispatcher::class),
                merger: $container->get(ForwardedStateMerger::class),
                accessControl: $container->get(AccessControlInterface::class),
                accountStates: $container->get(AccountStateEvaluator::class),
                accountChanges: $context->accountChanges,
            ),
            registry: $container->get(NamingContextRegistry::class),
            acknowledgement: $this->forwardAcknowledgementFor($container),
            credentialPolicy: $container->get(NodeCredentialAdmission::class),
        );
    }

    /**
     * Only a provider's journal names where a forward was taken in, as a replica syncs from nothing else.
     */
    private function forwardAcknowledgementFor(Container $container): ForwardAcknowledgementInterface
    {
        $journal = $this->syncJournalFor($container);
        if ($journal === null) {
            return new NoForwardAcknowledgement();
        }

        return new JournalForwardAcknowledgement(new SyncCheckpoints(new ChangeStream($journal)));
    }

    private function makeRootDseHandler(Container $container): ServerRootDseHandler
    {
        return new ServerRootDseHandler(
            options: $container->get(ServerOptions::class),
            responder: $this->makeGeneratedEntryResponder($container),
            namingContexts: $container->get(NamingContextRegistry::class),
            saslMechanisms: $container->get(OfferedSaslMechanisms::class),
            supportsSync: $this->syncJournalFor($container) !== null,
        );
    }

    private function makeGeneratedEntryResponder(Container $container): GeneratedEntryResponder
    {
        return new GeneratedEntryResponder(
            $container->get(AccessControlInterface::class),
            $container->get(FilterEvaluatorInterface::class),
            $container->get(Schema::class),
        );
    }

    private function makeSyncHandler(
        Container $container,
        HandlerContext $context,
        ServerRequestContext $request,
    ): ServerSyncHandler {
        $settings = $container->get(ServedSettings::class);
        $isProvider = $container->get(ServerOptions::class)->getReplicationConfig()->isProvider();
        $journal = $this->syncJournalFor($container);

        // Only a provider is routed a sync, and a provider always keeps a journal.
        if (!$isProvider || $journal === null) {
            throw new RuntimeException('Content synchronization is served only by a provider.');
        }

        $stream = new ChangeStream($journal);
        $projector = new SyncResultProjector(
            accessControl: $container->get(AccessControlInterface::class),
            filterEvaluator: $container->get(FilterEvaluatorInterface::class),
            linkedLeaves: $container->get(LinkedLeafWitness::class),
            eventLogger: $context->eventLogger,
            linked: $container->get(LinkedAttributes::class),
            nodeWithholding: $container->get(NodeWithholding::class),
        );

        $changes = new SyncChanges(
            entries: $container->get(ReadEntryInterface::class),
            projector: $projector,
            stream: $stream,
            linked: $container->get(LinkedAttributes::class),
        );
        $checkpoints = new SyncCheckpoints(
            $stream,
            $context->eventLogger,
        );

        return new ServerSyncHandler(
            access: $container->get(SyncAccessGuard::class),
            audiences: $container->get(SyncAudienceFactory::class),
            refresher: new SyncRefresher(
                backend: $container->get(ReadBackendInterface::class),
                projector: $projector,
                changes: $changes,
                limits: $request->searchLimits() ?? $settings->searchLimits->toSearchLimits(),
            ),
            checkpoints: $checkpoints,
            // A persist sees every write, since a journal that is not shared belongs to a storage held to one process.
            streamer: new SyncPersistStreamer(
                changes: $changes,
                checkpoints: $checkpoints,
                poll: new PollInterval(
                    $container->get(ConnectionReleasingSleeper::class),
                    $settings->replication->getPollInterval(),
                ),
                bases: $container->get(SyncBaseLocator::class),
                standings: new SessionStandingVerifier(
                    $container->get(ReadEntryInterface::class),
                    $container->get(AccountStateEvaluator::class),
                    new NodeTokenRevocation(
                        $container->get(NodeIdentities::class),
                        $context->eventLogger,
                    ),
                    $context->eventLogger,
                    $container->get(ProxyGrant::class),
                ),
            ),
            clock: $container->get(ClockInterface::class),
            bases: $container->get(SyncBaseLocator::class),
            requestedBase: $request->requestedBase(),
        );
    }

    private function makeDispatchHandler(
        Container $container,
        HandlerContext $context,
    ): ServerDispatchHandler {
        return new ServerDispatchHandler(
            router: new WriteRequestRouter(
                $context->writeHandler,
                $container->get(WriteCommandFactory::class),
            ),
            assertions: $container->get(AssertionEvaluator::class),
            derived: $container->get(DerivedResolver::class),
            backlinks: $container->get(BacklinkReader::class),
            readEntryControlHandler: new ReadEntryControlHandler(
                $container->get(Schema::class),
                $container->get(AccessControlInterface::class),
                $container->get(LinkedAttributes::class),
            ),
        );
    }

    private function makeCompareHandler(Container $container): ServerCompareHandler
    {
        return new ServerCompareHandler(
            backend: $container->get(ReadBackendInterface::class),
            assertions: $container->get(AssertionEvaluator::class),
            withheld: $container->get(WithheldAttributePolicy::class),
            accessControl: $container->get(AccessControlInterface::class),
            linked: $container->get(LinkedAttributes::class),
            effectivePolicy: $container->get(EffectivePolicyAttribute::class),
        );
    }

    private function makeSearchHandler(
        Container $container,
        ?SearchLimits $searchLimits,
    ): ServerSearchHandler {
        return new ServerSearchHandler(
            backend: $container->get(ReadBackendInterface::class),
            gateFactory: $container->get(SearchResultGateFactory::class),
            schema: $container->get(Schema::class),
            withheldSortKeys: $container->get(WithheldSortKeyFilter::class),
            effectivePolicy: $container->get(EffectivePolicyAttribute::class),
            limits: $searchLimits ?? $container->get(ServedSettings::class)->searchLimits->toSearchLimits(),
        );
    }

    private function makePagingHandler(
        Container $container,
        HandlerContext $context,
        ?SearchLimits $searchLimits,
    ): ServerPagingHandler {
        $limits = $searchLimits ?? $container->get(ServedSettings::class)->searchLimits->toSearchLimits();

        return new ServerPagingHandler(
            matchedDnFilter: $container->get(MatchedDnFilter::class),
            sessions: new PagingSessionTracker(
                $context->pagingSessions,
                $context->heldResponses,
                $limits->maxPagingSessions() ?? 0,
                $context->eventLogger,
            ),
            schema: $container->get(Schema::class),
            pageFiller: new PageFiller(
                $container->get(ReadBackendInterface::class),
                $container->get(SearchResultGateFactory::class),
                $context->heldResponses,
                $limits,
            ),
            withheldSortKeys: $container->get(WithheldSortKeyFilter::class),
            effectivePolicy: $container->get(EffectivePolicyAttribute::class),
        );
    }

    private function makeVlvHandler(
        Container $container,
        HandlerContext $context,
        ?SearchLimits $searchLimits,
    ): ServerVlvHandler {
        $limits = $searchLimits ?? $container->get(ServedSettings::class)->searchLimits->toSearchLimits();
        $backend = $container->get(ReadBackendInterface::class);

        return new ServerVlvHandler(
            windows: new VlvWindowReader(
                $container->get(SearchResultGateFactory::class),
                new VlvStorageReader(
                    $backend,
                    $context->heldResponses,
                    $limits->forVlvStorage(),
                ),
                new VlvListWalker(
                    $backend,
                    $context->heldResponses,
                    $container->get(SortKeyComparator::class),
                    $limits->forVlvWalk(),
                ),
                $container->get(ClockInterface::class),
                $limits,
            ),
            schema: $container->get(Schema::class),
            withheldSortKeys: $container->get(WithheldSortKeyFilter::class),
            valueTargets: $container->get(ValueTargetValidator::class),
            effectivePolicy: $container->get(EffectivePolicyAttribute::class),
        );
    }

    private function makeSearchResultGateFactory(Container $container): SearchResultGateFactory
    {
        $schema = $container->get(Schema::class);

        return new SearchResultGateFactory(
            $container->get(AccessControlInterface::class),
            new StrippedEntryMatcher(
                $container->get(FilterEvaluatorInterface::class),
                $schema,
                $container->get(LinkedAttributes::class),
                $container->get(LinkedLeafWitness::class),
            ),
            $schema,
        );
    }

    /**
     * The journal to serve sync from, or null when this server is not a provider.
     *
     * A journal may exist purely for auditing, which does not by itself expose sync to clients.
     */
    private function syncJournalFor(Container $container): ?ChangeJournalInterface
    {
        $isProvider = $container->get(ServerOptions::class)
            ->getReplicationConfig()
            ->isProvider();

        if (!$isProvider || $container->get(ServerOptions::class)->getChangeJournalConfig() === null) {
            return null;
        }

        return $container->get(ChangeJournalInterface::class);
    }
}
