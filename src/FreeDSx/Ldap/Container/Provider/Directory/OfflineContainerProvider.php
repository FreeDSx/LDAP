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

namespace FreeDSx\Ldap\Container\Provider\Directory;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\OfflineWrites;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Ldif\LdifParser;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AssertionEvaluator;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\SubtreeEnumerator;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DirectoryDumper;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ReferenceGuard;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayedPasswordResetHandler;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\Replay\WriteRequestReplayer;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteCommandFactory;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteRequestRouter;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettingsReader;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\OperationAuditMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareChain;
use FreeDSx\Ldap\Server\Middleware\Request\AttributeTypeCanonicalizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\RequestValidationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\TargetDnSyntaxMiddleware;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyRequestReader;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetLookup;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\RuntimeInterface;
use FreeDSx\Ldap\ServerOptions;

/**
 * Registers what seeds, replays and dumps the directory without a client connection.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class OfflineContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            DirectoryDumper::class => $this->makeDirectoryDumper(...),
            LdapImporter::class => $this->makeLdapImporter(...),
            OfflineWrites::class => $this->makeOfflineWrites(...),
            LdifParser::class => static fn(): LdifParser => new LdifParser(),
            WriteRequestReplayer::class => $this->makeWriteRequestReplayer(...),
            ReplayedPasswordResetHandler::class => $this->makeReplayedPasswordResetHandler(...),
        ];
    }

    private function makeDirectoryDumper(Container $container): DirectoryDumper
    {
        return new DirectoryDumper(
            $container->get(SubtreeEnumerator::class),
            $container->get(ReadEntryInterface::class),
            $container->get(NamingContextRegistry::class),
            $container->get(FilterEvaluatorInterface::class),
            $container->get(LinkedLeafWitness::class),
            $container->get(AttributeTypeSpelling::class),
        );
    }

    /**
     * Bulk loading reuses the write path's add operation, so it cannot drift from the wire path.
     */
    private function makeLdapImporter(Container $container): LdapImporter
    {
        $options = $container->get(ServerOptions::class);

        return new LdapImporter(
            $container->get(ReadEntryInterface::class),
            $container->get(TransactionalWriteInterface::class),
            new WriteRequestRouter(
                $container->get(WriteOperationDispatcher::class),
                $container->get(WriteCommandFactory::class),
            ),
            $container->get(AttributeTypeSpelling::class),
            new ReferenceGuard($container->get(ReferenceIntegrityInterface::class)),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    private function makeOfflineWrites(Container $container): OfflineWrites
    {
        return new OfflineWrites(
            $container->get(ServerOptions::class),
            $container->get(ServedSettingsReader::class),
            $container->get(ContainerReloadFactory::class),
            $container->get(CarriedServices::class)->with([
                // Kept since a change can also be applied from inside the running server.
                RuntimeInterface::class => $container->get(RuntimeInterface::class),
            ]),
        );
    }

    /**
     * Replay runs the pipeline stages that need no connection, so it cannot drift from the wire path.
     */
    private function makeWriteRequestReplayer(Container $container): WriteRequestReplayer
    {
        $options = $container->get(ServerOptions::class);
        $consumer = $options->getConsumerConfig();

        return new WriteRequestReplayer(new MiddlewareChain(
            [
                new RequestValidationMiddleware(),
                $container->get(AttributeTypeCanonicalizationMiddleware::class),
                new OperationAuditMiddleware(new OperationAuditor(new EventLogger(
                    $options->getLogger(),
                    $options->getEventLogPolicy(),
                    (new ConnectionContext())->toLogContext(),
                ))),
                new TargetDnSyntaxMiddleware(),
                // A replica replays only changes to its own configuration, refusing the rest rather than referring it.
                ...($consumer === null ? [] : [new ReadOnlyMiddleware(
                    $consumer,
                    $container->get(SeededEntries::class),
                    $container->get(PasswordModifyRequestReader::class),
                    $container->get(TargetLookup::class),
                    mayRefer: false,
                )]),
                $container->get(CriticalControlMiddleware::class),
            ],
            new ReplayWriteHandler(
                new WriteRequestRouter(
                    $container->get(ReplayedPasswordResetHandler::class),
                    $container->get(WriteCommandFactory::class),
                ),
                $container->get(AssertionEvaluator::class),
            ),
        ));
    }

    /**
     * Replayed writes skip the password policy, but a recovered server-owned account still has its lockout lifted.
     */
    private function makeReplayedPasswordResetHandler(Container $container): ReplayedPasswordResetHandler
    {
        return new ReplayedPasswordResetHandler(
            $container->get(ReadBackendInterface::class),
            $container->get(WriteOperationDispatcher::class),
            $container->get(PasswordPolicyResolver::class),
            $container->get(PasswordChangeRecorder::class),
        );
    }
}
