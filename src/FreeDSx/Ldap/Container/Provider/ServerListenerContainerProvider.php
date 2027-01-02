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

use Closure;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OfferedSaslMechanisms;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\WorkerPdoFactory;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettingsReader;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Configuration\NoReloadRequester;
use FreeDSx\Ldap\Server\Configuration\ReloadCoordinator;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Configuration\Setup\PackedOptions;
use FreeDSx\Ldap\Server\Configuration\ThrottledReloadRequester;
use FreeDSx\Ldap\Server\Initialization\Advisory\HeldRequestSizeAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\MemoryLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\MemoryLimitNotAppliedAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\MemoryMinimumAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\NoMemoryLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\ObjectsNotSharedAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\OpenFileLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\ServerMemoryLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\WatchedStreamLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\Requirement\ClientCertificatesRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\MemoryHeadroomRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\WorkersRequirement;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Metrics\File\FileSnapshotProvider;
use FreeDSx\Ldap\Server\Metrics\File\FileSnapshotWriter;
use FreeDSx\Ldap\Server\Metrics\File\SnapshotFile;
use FreeDSx\Ldap\Server\Metrics\File\SnapshotPublisher;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\MetricsSnapshotProvider;
use FreeDSx\Ldap\Server\Metrics\Recorder\MetricsRecorderChain;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Rollup\NoMetricsFlush;
use FreeDSx\Ldap\Server\Metrics\Rollup\StoredMetricsDeltas;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\Metrics\Store\SharedFileMetricsStore;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\LongLivedTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PcntlBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PeriodicTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\SpawnedBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporterFactoryInterface;
use FreeDSx\Ldap\Server\System\Process\ProcessTitle;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SpareMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionAcceptor;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionSlotsInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Forked\ForkedPoolFiles;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Forked\ForkedProcessStarter;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolFilesInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolProcesses;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessPool;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessSlot;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\ControlConnection;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\ControlSignals;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\StartedPoolFiles;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\StartedProcessStarter;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\StartedWorker;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started\WorkerTask;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\TaskProcess;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\WorkerProcess;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\WorkerServerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\PooledServerRunner as PooledFiberRunner;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ProcessConnectionSlots;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ReloadRequester;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerConfigurationInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerRunner as FiberServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\MetricsPublisher;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessMetrics;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadRounds;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\SharedConnectionSlots;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\WorkerBalance;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\ForkedProcessSignals;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\NoServerSignals;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\PcntlServerSignals;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\ServerSignalsInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\WindowsServerSignals;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\MetricsRelay;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\OwnerReloadRequester;
use FreeDSx\Ldap\Server\ServerRunner\PcntlServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\FiberRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\PcntlRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Process\FiberProcessRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Process\PcntlProcessRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Process\PooledFiberProcessRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Process\ProcessRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\RuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\FiberSocketRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\PcntlSocketRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SocketRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\FiberStorageRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\PcntlStorageRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\StorageRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Socket\Io\BlockingIo;

use function array_fill;
use function max;

use const SIGURG;

/**
 * Registers the listener services shared by every server type: the socket, runner, reload, and metrics.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ServerListenerContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            SocketServerFactory::class => $this->makeSocketServerFactory(...),
            ProcessTitle::class => static fn(Container $c): ProcessTitle => new ProcessTitle(
                $c->get(PhpRuntime::class),
            ),
            ChildForker::class => static fn(Container $c): ChildForker => new ChildForker(
                $c->get(ProcessTitle::class),
            ),
            TaskLifecycle::class => $this->makeTaskLifecycle(...),
            // A background task that ran a minute before it ended counts as healthy rather than crash-looping.
            RestartPolicy::class => fn(): RestartPolicy => $this->makeRestartPolicy(earlyEndMilliseconds: 60_000),
            TaskProcesses::class => $this->makeTaskProcesses(...),
            PeriodicTasks::class => static fn(): PeriodicTasks => new PeriodicTasks(),
            LongLivedTasks::class => static fn(): LongLivedTasks => new LongLivedTasks(),
            ClockInterface::class => static fn(): ClockInterface => new SystemClock(),
            PhpRuntime::class => static fn(): PhpRuntime => new PhpRuntime(),
            PhpIni::class => static fn(Container $c): PhpIni => new PhpIni($c->get(PhpRuntime::class)),
            SystemResources::class => static fn(Container $c): SystemResources => new SystemResources(
                ini: $c->get(PhpIni::class),
            ),
            EventLoop::class => static fn(): EventLoop => EventLoop::create(),
            EventLoopTaskSpawner::class => $this->makeEventLoopTaskSpawner(...),
            ReloadRequester::class => static fn(Container $c): ReloadRequester => new ReloadRequester(
                $c->get(EventLoopTaskSpawner::class),
            ),
            ConnectionCeiling::class => $this->makeConnectionCeiling(...),
            RuntimeInterface::class => $this->makeRuntime(...),
            ProcessRuntimeInterface::class => $this->makeProcessRuntime(...),
            SocketRuntimeInterface::class => $this->makeSocketRuntime(...),
            StorageRuntimeInterface::class => $this->makeStorageRuntime(...),
            ScriptStarter::class => static fn(Container $c): ScriptStarter => new ScriptStarter(
                $c->get(SocketRuntimeInterface::class)->io(),
                $c->get(PhpRuntime::class),
                $c->get(PhpIni::class),
            ),
            WorkerPdoFactory::class => $this->makeWorkerPdoFactory(...),
            SleeperInterface::class => static fn(Container $c): SleeperInterface => $c->get(RuntimeInterface::class)
                ->sleeper(),
            ServedSettingsReader::class => static fn(Container $c): ServedSettingsReader => new ServedSettingsReader(
                $c->get(DirectorySettingsInterface::class),
            ),
            OfferedSaslMechanisms::class => static fn(Container $c): OfferedSaslMechanisms => OfferedSaslMechanisms::of(
                $c->get(AuthSettings::class),
                $c->get(ServerListenerOptionsInterface::class)->getNetworkConfig(),
            ),
            ReloadRequesterInterface::class => static fn(): ReloadRequesterInterface => new NoReloadRequester(),
            ThrottledReloadRequester::class => static fn(Container $c): ThrottledReloadRequester
                => new ThrottledReloadRequester(
                    $c->get(ReloadRequesterInterface::class),
                    $c->get(ClockInterface::class),
                ),
            RequestBudget::class => static fn(Container $c): RequestBudget => new RequestBudget(
                $c->get(SleeperInterface::class),
                $c->get(SystemResources::class),
            ),
            WorkerLimit::class => static fn(Container $c): WorkerLimit => new WorkerLimit(
                $c->get(ServerListenerOptionsInterface::class),
                $c->get(SystemResources::class),
                $c->get(PhpRuntime::class),
                $c->get(ProcessTraits::class),
                $c->get(WorkerLimits::class),
            ),
            PoolFilesInterface::class => static fn(Container $c): PoolFilesInterface
                => $c->get(PhpRuntime::class)->isWindows()
                    ? $c->get(StartedPoolFiles::class)
                    : new ForkedPoolFiles(self::processesOfPool($c)),
            StartedPoolFiles::class => static fn(Container $c): StartedPoolFiles => StartedPoolFiles::create(
                self::processesOfPool($c),
            ),
            ProcessCounters::class => static fn(Container $c): ProcessCounters => new ProcessCounters(
                $c->get(PoolFilesInterface::class)->counters(),
            ),
            ReloadRounds::class => static fn(Container $c): ReloadRounds => new ReloadRounds(
                $c->get(ProcessCounters::class),
            ),
            StartedWorker::class => $this->makeStartedWorker(...),
            ServerMemory::class => $this->makeServerMemory(...),
            ConnectionCapacity::class => static fn(Container $c): ConnectionCapacity => new ConnectionCapacity(
                $c->get(ServerMemory::class),
                $c->get(RequestBudget::class),
            ),
            ServerRunnerInterface::class => $this->makeServerRunner(...),
            ServerInitialization::class => $this->makeServerInitialization(...),
            MetricsStoreInterface::class => $this->makeMetricsStore(...),
            StoredMetricsRecorder::class => static fn(Container $c): StoredMetricsRecorder => new StoredMetricsRecorder(
                $c->get(MetricsStoreInterface::class),
            ),
            MetricsRecorderInterface::class => $this->makeMetricsRecorder(...),
            MetricsSnapshotProvider::class => $this->makeMetricsSnapshotProvider(...),
            SnapshotFile::class => $this->makeSnapshotFile(...),
            MetricsRollupCoordinator::class => $this->makeMetricsRollupCoordinator(...),
            MetricsFlushInterface::class => $this->makeMetricsFlush(...),
            MetricsRelay::class => $this->makeMetricsRelay(...),
            ChildReporterFactoryInterface::class => static fn(Container $c): ChildReporterFactoryInterface => $c->get(
                MetricsRelay::class,
            ),
        ];
    }

    private function makeTaskLifecycle(Container $container): TaskLifecycle
    {
        return new TaskLifecycle(
            $this->makeEventLogger($container->get(ServerListenerOptionsInterface::class)),
            $container->get(MetricsRecorderInterface::class),
        );
    }

    /**
     * Waits of 0.5 s doubling to 30 s, without jitter since only one process or task waits on each.
     */
    private function makeRestartPolicy(int $earlyEndMilliseconds): RestartPolicy
    {
        return new RestartPolicy(
            new ExponentialBackoff(
                base: 0.5,
                max: 30.0,
                jitter: 0.0,
            ),
            $earlyEndMilliseconds,
        );
    }

    private function makeTaskProcesses(Container $container): TaskProcesses
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        return new TaskProcesses(
            childForker: $container->get(ChildForker::class),
            lifecycle: $container->get(TaskLifecycle::class),
            gracefulStopSeconds: $options->getNetworkConfig()->getShutdownTimeout(),
            reporters: $container->get(ChildReporterFactoryInterface::class),
        );
    }

    private function makeConnectionCeiling(Container $container): ConnectionCeiling
    {
        $watchable = $container->get(SocketRuntimeInterface::class)->watchableStreams();
        $queryWorkers = $this->queryWorkersOfProcess($container)->total();
        $workers = $container->get(WorkerLimit::class)->workers();

        // Windows counts only what is waited on now, and a client waits on one of its sockets at a time.
        if ($container->get(PhpRuntime::class)->isWindows()) {
            return new ConnectionCeiling(
                $watchable,
                $queryWorkers + ConnectionCeiling::SPARE_SOCKETS,
                processes: $workers,
            );
        }

        return new ConnectionCeiling(
            $watchable,
            $queryWorkers + ConnectionCeiling::SPARE_DESCRIPTORS,
            $container->get(ProcessTraits::class)->socketsPerClient,
            $workers,
        );
    }

    private function queryWorkersOfProcess(Container $container): WorkerLimits
    {
        return $container->get(WorkerLimits::class)
            ->dividedAmong($container->get(WorkerLimit::class)->workers());
    }

    private function makeSocketServerFactory(Container $container): SocketServerFactory
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        return new SocketServerFactory(
            $options->getNetworkConfig(),
            $container->get(SocketRuntimeInterface::class),
            $this->makeEventLogger($options),
        );
    }

    private function makeRuntime(Container $container): RuntimeInterface
    {
        return match ($this->runnerMode($container)) {
            RunnerMode::Pcntl => new PcntlRuntime(),
            RunnerMode::Fiber => new FiberRuntime(
                $container->get(EventLoop::class),
                $container->get(EventLoopTaskSpawner::class),
                $container->get(PhpRuntime::class),
            ),
        };
    }

    private function makeProcessRuntime(Container $container): ProcessRuntimeInterface
    {
        if ($this->runnerMode($container) === RunnerMode::Pcntl) {
            return new PcntlProcessRuntime();
        }

        return $container->get(WorkerLimit::class)->workers() > 1
            ? new PooledFiberProcessRuntime(
                $container->get(PoolFilesInterface::class),
                $container->get(ReloadRounds::class),
            )
            : new FiberProcessRuntime($container->get(ReloadRequester::class));
    }

    /**
     * Besides the workers there is a process for background tasks and the pool itself.
     *
     * @return positive-int
     */
    private static function processesOfPool(Container $container): int
    {
        return max(
            1,
            $container->get(WorkerLimit::class)->workers(),
        ) + 2;
    }

    private function makeSocketRuntime(Container $container): SocketRuntimeInterface
    {
        return match ($this->runnerMode($container)) {
            RunnerMode::Pcntl => new PcntlSocketRuntime(),
            RunnerMode::Fiber => new FiberSocketRuntime($container->get(EventLoop::class)),
        };
    }

    private function makeStorageRuntime(Container $container): StorageRuntimeInterface
    {
        return match ($this->runnerMode($container)) {
            RunnerMode::Pcntl => new PcntlStorageRuntime(),
            RunnerMode::Fiber => new FiberStorageRuntime(
                $this->queryWorkersOfProcess($container),
                $container->get(EventLoopTaskSpawner::class),
                $container->get(ClockInterface::class),
                $container->get(WorkerPdoFactory::class),
                $container->get(PhpRuntime::class),
            ),
        };
    }

    private function makeWorkerPdoFactory(Container $container): WorkerPdoFactory
    {
        return new WorkerPdoFactory(
            $container->get(EventLoop::class),
            $container->get(EventLoopTaskSpawner::class),
            $container->get(ClockInterface::class),
            $container->get(ServerListenerOptionsInterface::class)->getRunnerConfig(),
            $container->get(ScriptStarter::class),
        );
    }

    private function makeServerRunner(Container $container): ServerRunnerInterface
    {
        return match ($this->runnerMode($container)) {
            RunnerMode::Pcntl => $this->makePcntlServerRunner($container),
            RunnerMode::Fiber => $this->makeFiberServerRunner($container),
        };
    }

    private function makeEventLoopTaskSpawner(Container $container): EventLoopTaskSpawner
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        return new EventLoopTaskSpawner(
            $container->get(EventLoop::class),
            $this->makeEventLogger($options),
            new SpareMemory(
                $container->get(SystemResources::class),
                $options->getRunnerConfig()->getFiberStackSize(),
                $container->get(ClockInterface::class),
            ),
        );
    }

    private function runnerMode(Container $container): RunnerMode
    {
        return $container->get(ServerListenerOptionsInterface::class)
            ->getRunnerConfig()
            ->getMode();
    }

    private function makePcntlServerRunner(Container $container): PcntlServerRunner
    {
        return new PcntlServerRunner(
            configuration: $this->makeRunnerConfiguration($container),
            socketServerFactory: $container->get(SocketServerFactory::class),
            childForker: $container->get(ChildForker::class),
            metrics: $container->get(MetricsRelay::class),
            resettable: $container->get(ResettableInterface::class),
            backgroundTasks: $this->makePcntlBackgroundTasks($container),
            capacity: $container->get(ConnectionCapacity::class),
            metricsRecorder: $container->get(MetricsRecorderInterface::class),
        );
    }

    private function makeFiberServerRunner(Container $container): ServerRunnerInterface
    {
        $configuration = $this->makeRunnerConfiguration($container);

        return $container->get(WorkerLimit::class)->workers() > 1
            ? $this->makePooledFiberRunner(
                $container,
                $configuration,
            )
            : $this->makeFiberProcessRunner(
                $container,
                new ServerConfiguration(
                    $configuration,
                    $container->get(ConnectionCeiling::class),
                    $container->get(MetricsRecorderInterface::class),
                ),
                new ProcessConnectionSlots(),
                $this->makeServerSignals($container->get(PhpRuntime::class)),
                $this->makeSpawnedBackgroundTasks($container),
            );
    }

    private function makeFiberProcessRunner(
        Container $container,
        ServerConfigurationInterface $configuration,
        ConnectionSlotsInterface $connectionSlots,
        ServerSignalsInterface $signals,
        ?BackgroundTasksInterface $backgroundTasks = null,
    ): FiberServerRunner {
        $tasks = $container->get(EventLoopTaskSpawner::class);
        $socketServerFactory = $container->get(SocketServerFactory::class);

        return new FiberServerRunner(
            tasks: $tasks,
            configuration: $configuration,
            socketServerFactory: $socketServerFactory,
            acceptor: new ConnectionAcceptor(
                $configuration->served(),
                $socketServerFactory->isTlsHandshakeDeferred(),
                $connectionSlots,
                $tasks,
                $container->get(RuntimeInterface::class)->stoppableSleeper(),
                $container->get(MetricsRecorderInterface::class),
            ),
            backgroundTasks: $backgroundTasks,
            signals: $signals,
            reloads: $container->get(ReloadRequester::class),
            monitorMetrics: $this->monitorMetrics($container),
        );
    }

    private function makePooledFiberRunner(
        Container $container,
        RunnerConfiguration $configuration,
    ): PooledFiberRunner {
        $options = $container->get(ServerListenerOptionsInterface::class);
        $workers = $container->get(WorkerLimit::class)->workers();
        $hasTasks = $this->makeSpawnedBackgroundTasks($container)->hasTasks();

        return new PooledFiberRunner(
            socketServerFactory: $container->get(SocketServerFactory::class),
            signals: $container->get(PhpRuntime::class)->isWindows()
                ? new WindowsServerSignals()
                : new PcntlServerSignals(),
            processes: new ProcessPool(
                $this->makeFiberPoolSlots($hasTasks ? $workers + 1 : $workers),
                $container->get(PhpRuntime::class)->isWindows()
                    // The configuration was built only as a check here since each process builds its own.
                    ? $this->makeStartedProcessStarter($container)
                    : $this->makeForkedProcessStarter(
                        $container,
                        $configuration,
                    ),
                $container->get(ProcessCounters::class),
                $this->processMetrics($container),
                $container->get(ClockInterface::class),
                $this->makeEventLogger($options),
            ),
            reloadRounds: $container->get(ReloadRounds::class),
            resettable: $container->get(ResettableInterface::class),
            // The pool itself runs no event loop.
            sleeper: new BlockingSleeper(),
            shutdownTimeout: $options->getNetworkConfig()->getShutdownTimeout(),
        );
    }

    /**
     * @return list<ProcessSlot>
     */
    private function makeFiberPoolSlots(int $processes): array
    {
        $slots = [];
        for ($id = 0; $id < $processes; $id++) {
            $slots[] = new ProcessSlot(
                $id,
                new RestartTracker($this->makeRestartPolicy(earlyEndMilliseconds: 10_000)),
            );
        }

        return $slots;
    }

    private function makeForkedProcessStarter(
        Container $container,
        RunnerConfiguration $configuration,
    ): ForkedProcessStarter {
        $forker = $container->get(ChildForker::class);

        return new ForkedProcessStarter(
            $this->makeFiberPoolProcesses(
                $container,
                $configuration,
                new ForkedProcessSignals(
                    new PcntlServerSignals(),
                    $forker,
                ),
            ),
            $forker,
        );
    }

    private function makeStartedProcessStarter(Container $container): StartedProcessStarter
    {
        $php = $container->get(PhpRuntime::class);

        return new StartedProcessStarter(
            // The pool itself runs no event loop.
            new ScriptStarter(
                new BlockingIo(),
                $php,
                $container->get(PhpIni::class),
            ),
            $container->get(StartedPoolFiles::class),
            $container->get(WorkerLimit::class)->workers(),
            $container->get(PackedOptions::class)->toText(),
            $php->autoloadFiles(),
            $container->get(ClockInterface::class),
        );
    }

    private function makeStartedWorker(Container $container): StartedWorker
    {
        $task = $container->get(WorkerTask::class);
        $files = $container->get(StartedPoolFiles::class);
        $pool = ControlConnection::open(
            $task->connection,
            $container->get(SocketRuntimeInterface::class)->io(),
        );

        return new StartedWorker(
            $task,
            $pool,
            $container->get(ServerInitialization::class),
            $container->get(SocketServerFactory::class),
            $files->acceptLock(),
            $container->get(SleeperInterface::class),
            $this->makeFiberPoolProcesses(
                $container,
                $this->makeRunnerConfiguration(
                    $container,
                    withWarnings: false,
                ),
                new ControlSignals(
                    $pool,
                    $files->poolLock(),
                    $container->get(EventLoopTaskSpawner::class),
                    $container->get(RuntimeInterface::class)->stoppableSleeper(),
                ),
            ),
        );
    }

    private function makeFiberPoolProcesses(
        Container $container,
        RunnerConfiguration $configuration,
        ServerSignalsInterface $signals,
    ): PoolProcesses {
        $counters = $container->get(ProcessCounters::class);
        $workers = $container->get(WorkerLimit::class)->workers();
        $backgroundTasks = $this->makeSpawnedBackgroundTasks($container);
        $workerConfiguration = new WorkerServerConfiguration(
            new WorkerConfiguration(
                $configuration,
                $container->get(ReloadRounds::class),
            ),
            $container->get(ConnectionCeiling::class),
            $container->get(MetricsRecorderInterface::class),
            $container->get(ClockInterface::class),
        );
        $processes = array_fill(
            0,
            $workers,
            new WorkerProcess(
                $counters,
                $workerConfiguration,
                $this->makeFiberProcessRunner(
                    $container,
                    $workerConfiguration,
                    new SharedConnectionSlots($counters),
                    $signals,
                ),
                new WorkerBalance(
                    $counters,
                    $container->get(SleeperInterface::class),
                    $container->get(ClockInterface::class),
                    $workers,
                ),
                $this->processMetrics($container),
            ),
        );
        if ($backgroundTasks->hasTasks()) {
            $processes[] = new TaskProcess(
                $counters,
                $container->get(EventLoopTaskSpawner::class),
                $backgroundTasks,
                $signals,
                $this->processMetrics($container),
            );
        }

        return new PoolProcesses(
            $processes,
            $this->makeEventLogger($container->get(ServerListenerOptionsInterface::class)),
        );
    }

    private function makeServerSignals(PhpRuntime $runtime): ServerSignalsInterface
    {
        return match (true) {
            $runtime->receivesConsoleEvents() => new WindowsServerSignals(),
            $runtime->hasExtension('pcntl') => new PcntlServerSignals(),
            default => new NoServerSignals(),
        };
    }

    private function makePcntlBackgroundTasks(Container $container): BackgroundTasksInterface
    {
        $processes = $container->get(TaskProcesses::class);
        $lifecycle = $container->get(TaskLifecycle::class);

        return new PcntlBackgroundTasks(
            $processes,
            new PeriodicTaskRunner(
                $processes,
                $container->get(PeriodicTasks::class)->tasks,
                $lifecycle,
            ),
            new LongLivedTaskRunner(
                processes: $processes,
                tasks: $container->get(LongLivedTasks::class)->tasks,
                restartPolicy: $container->get(RestartPolicy::class),
                lifecycle: $lifecycle,
                clock: $container->get(ClockInterface::class),
            ),
        );
    }

    private function makeSpawnedBackgroundTasks(Container $container): BackgroundTasksInterface
    {
        return new SpawnedBackgroundTasks(
            periodicTasks: $container->get(PeriodicTasks::class)->tasks,
            longLivedTasks: $container->get(LongLivedTasks::class)->tasks,
            restartPolicy: $container->get(RestartPolicy::class),
            spawner: $container->get(EventLoopTaskSpawner::class),
            sleeper: $container->get(RuntimeInterface::class)->stoppableSleeper(),
            lifecycle: $container->get(TaskLifecycle::class),
            clock: $container->get(ClockInterface::class),
        );
    }

    /**
     * A pool always counts a process for its background tasks, whose tasks cannot be listed before storage is prepared.
     */
    private function makeServerMemory(Container $container): ServerMemory
    {
        $runnerConfig = $container->get(ServerListenerOptionsInterface::class)->getRunnerConfig();
        $workers = $container->get(WorkerLimit::class)->workers();
        $queryWorkers = $container->get(WorkerLimits::class);

        return new ServerMemory(
            resources: $container->get(SystemResources::class),
            bytes: $queryWorkers->memoryLeft($runnerConfig->getMemoryLimit()),
            processes: $workers > 1 ? $workers + 1 : 1,
            isProcessPerConnection: !$runnerConfig->sharesProcess(),
            fiberStackSize: $runnerConfig->getMode() === RunnerMode::Fiber
                ? $runnerConfig->getFiberStackSize()
                : null,
        );
    }

    /**
     * @param bool $withWarnings Whether to warn about the configuration (a started worker leaves that to its pool).
     */
    private function makeRunnerConfiguration(
        Container $container,
        bool $withWarnings = true,
    ): RunnerConfiguration {
        // A reloader may change the options it is handed in place.
        $options = clone $container->get(ServerListenerOptionsInterface::class);
        $buildGeneration = $this->makeGenerationBuilder($container);
        $generation = $buildGeneration($options);
        $protocolFactory = $generation->get(ServerProtocolFactoryInterface::class);
        if ($withWarnings) {
            $generation->get(ServerInitialization::class)->adopt();
        }
        $generation->get(FollowedConfigurationInterface::class)->adopt();

        return new RunnerConfiguration(
            $options,
            $protocolFactory,
            self::makeReloadedProtocolFactoryProvider($buildGeneration),
            $container->get(FollowedConfigurationInterface::class),
            $container->get(ReloadCoordinator::class),
        );
    }

    /**
     * The listener's requirements come first, since a runner this process cannot run leaves nothing else to check.
     */
    private function makeServerInitialization(Container $container): ServerInitialization
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        $listenerChecks = new ConfigurationChecks(
            [
                ...$container->get(RuntimeInterface::class)->requirements($options),
                new WorkersRequirement(
                    $options->getRunnerConfig(),
                    $container->get(WorkerLimit::class),
                ),
                new ClientCertificatesRequirement($options->getNetworkConfig()),
            ],
            $this->makeListenerAdvisories($container),
            [
                new ServerMemoryLimitAdvisory(
                    $options->getNetworkConfig(),
                    $container->get(ServerMemory::class),
                    $container->get(ConnectionCapacity::class),
                ),
            ],
        );

        return new ServerInitialization(
            $listenerChecks->merge($container->get(ConfigurationChecks::class)),
            $container->get(DirectoryPreparationInterface::class),
            $this->makeEventLogger($options),
            $container->get(ServerMemory::class),
            new MemoryHeadroomRequirement(
                $options,
                $container->get(SystemResources::class),
                $container->get(ServerMemory::class),
            ),
        );
    }

    /**
     * @return list<AdvisoryInterface>
     */
    private function makeListenerAdvisories(Container $container): array
    {
        $options = $container->get(ServerListenerOptionsInterface::class);
        $network = $options->getNetworkConfig();
        $resources = $container->get(SystemResources::class);
        $capacity = $container->get(ConnectionCapacity::class);
        $ceiling = $container->get(ConnectionCeiling::class);

        return [
            new ObjectsNotSharedAdvisory($container->get(WorkerLimit::class)),
            new MemoryLimitNotAppliedAdvisory(
                $container->get(ServerMemory::class),
                $resources,
            ),
            new MemoryMinimumAdvisory($resources),
            new NoMemoryLimitAdvisory(
                $network,
                $resources,
                $capacity,
            ),
            new HeldRequestSizeAdvisory(
                $network,
                $capacity,
                $container->get(HeldRequestSize::class),
            ),
            new OpenFileLimitAdvisory(
                $options,
                $resources->openFileLimit(),
                $container->get(ProcessTraits::class)->descriptorsPerClient,
                $ceiling,
            ),
            new WatchedStreamLimitAdvisory(
                $network,
                $ceiling,
            ),
            new MemoryLimitAdvisory(
                $options,
                $resources,
                $container->get(RequestBudget::class),
                $ceiling,
            ),
        ];
    }

    private function makeEventLogger(ServerListenerOptionsInterface $options): EventLogger
    {
        return new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
        );
    }

    /**
     * Assembles a fresh container from (possibly reloaded) options and the settings the directory stores at the time.
     *
     * @return Closure(ServerListenerOptionsInterface): Container
     */
    private function makeGenerationBuilder(Container $container): Closure
    {
        $rebuild = $container->get(ContainerReloadFactory::class);
        $settings = $container->get(ServedSettingsReader::class);
        $carried = $this->carriedByReload($container);

        return static fn(ServerListenerOptionsInterface $options): Container => $rebuild->rebuild(
            $options,
            $carried->with($settings->instancesFor($options))->instances(),
        );
    }

    /**
     * Builds a protocol factory from reloaded options, refusing options the server would refuse to start with.
     *
     * @param Closure(ServerListenerOptionsInterface): Container $buildGeneration
     * @return Closure(ServerListenerOptionsInterface, bool=): ServerProtocolFactoryInterface
     */
    private static function makeReloadedProtocolFactoryProvider(Closure $buildGeneration): Closure
    {
        return static function (
            ServerListenerOptionsInterface $options,
            bool $withWarnings = true,
        ) use ($buildGeneration): ServerProtocolFactoryInterface {
            $generation = $buildGeneration($options);
            $initialization = $generation->get(ServerInitialization::class);
            $initialization->reload();
            // Warned about only once it has built, since a configuration that fails to build is never served.
            $protocolFactory = $generation->get(ServerProtocolFactoryInterface::class);

            if ($withWarnings) {
                $initialization->adopt();
            }
            $generation->get(FollowedConfigurationInterface::class)->adopt();

            return $protocolFactory;
        };
    }

    /**
     * What a reload keeps of the listener, along with what it keeps for the type of server.
     */
    private function carriedByReload(Container $container): CarriedServices
    {
        $instances = [
            // Kept since a reload never changes the runner.
            RuntimeInterface::class => $container->get(RuntimeInterface::class),
            ProcessRuntimeInterface::class => $container->get(ProcessRuntimeInterface::class),
            MetricsRecorderInterface::class => $container->get(MetricsRecorderInterface::class),
            MetricsSnapshotProvider::class => $container->get(MetricsSnapshotProvider::class),
            // Kept so metrics from before and after a reload count in one store.
            MetricsStoreInterface::class => $container->get(MetricsStoreInterface::class),
            StoredMetricsRecorder::class => $container->get(StoredMetricsRecorder::class),
            // Kept so connections from before and after a reload count against one budget.
            RequestBudget::class => $container->get(RequestBudget::class),
            // Kept so a reload sees the baseline recorded at startup.
            SystemResources::class => $container->get(SystemResources::class),
            // Kept since the running processes were given their memory at startup.
            ServerMemory::class => $container->get(ServerMemory::class),
            // Kept since a reload never changes how many processes serve the clients.
            WorkerLimit::class => $container->get(WorkerLimit::class),
            ConnectionCeiling::class => $container->get(ConnectionCeiling::class),
            // Built once here, in the owner before it forks; a generation building its own would do so in a child.
            ReloadRequesterInterface::class => $container->get(ProcessRuntimeInterface::class)
                ->reloadRequester(),
        ];

        $metricsRollup = $this->makeMetricsRollup($container);
        if ($metricsRollup !== null) {
            $instances[MetricsRollupCoordinator::class] = $metricsRollup;
        }
        // Kept since only the loop already running can serve what a reload builds.
        if ($this->runnerMode($container) === RunnerMode::Fiber) {
            $instances[EventLoop::class] = $container->get(EventLoop::class);
            $instances[EventLoopTaskSpawner::class] = $container->get(EventLoopTaskSpawner::class);
        }
        // Each client has a process of its own, and only their owner can hold back the reloads they all ask for.
        if ($this->runnerMode($container) === RunnerMode::Pcntl) {
            $instances[ThrottledReloadRequester::class] = new ThrottledReloadRequester(
                new OwnerReloadRequester(signal: SIGURG),
                $container->get(ClockInterface::class),
            );
        }

        return $container->get(CarriedServices::class)->with($instances);
    }

    /**
     * The child-to-parent metrics rollup for the forking runner; built only when cn=monitor is enabled.
     */
    private function makeMetricsRollup(Container $container): ?MetricsRollupCoordinator
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        if (!$options->isMonitorEnabled() || $options->getRunnerConfig()->sharesProcess()) {
            return null;
        }

        return $container->get(MetricsRollupCoordinator::class);
    }

    private function makeMetricsRollupCoordinator(Container $container): MetricsRollupCoordinator
    {
        return new MetricsRollupCoordinator(new StoredMetricsDeltas(
            $container->get(MetricsStoreInterface::class),
            $container->get(StoredMetricsRecorder::class),
        ));
    }

    /**
     * Only a forked task has metrics to send on to the process that publishes them.
     */
    private function makeMetricsFlush(Container $container): MetricsFlushInterface
    {
        return $this->makeMetricsRollup($container) ?? new NoMetricsFlush();
    }

    /**
     * The forking runner's metrics in the parent, which its connection and background-task children report to.
     */
    private function makeMetricsRelay(Container $container): MetricsRelay
    {
        return new MetricsRelay(
            $container->get(MetricsRecorderInterface::class),
            $this->makeSnapshotPublisher($container),
            $this->makeMetricsRollup($container),
            $this->makeEventLogger($container->get(ServerListenerOptionsInterface::class)),
        );
    }

    /**
     * The PCNTL parent publishes connection metrics to a file for forked children (serving cn=monitor); built only when
     * cn=monitor is enabled.
     */
    private function makeSnapshotPublisher(Container $container): ?SnapshotPublisher
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        if (!$options->isMonitorEnabled()) {
            return null;
        }

        return new SnapshotPublisher(
            $container->get(StoredMetricsRecorder::class),
            new FileSnapshotWriter($container->get(SnapshotFile::class)),
        );
    }

    private function makeSnapshotFile(Container $container): SnapshotFile
    {
        $path = $container->get(ServerListenerOptionsInterface::class)->getMonitorSnapshotPath();
        $sleeper = $container->get(SleeperInterface::class);

        return $path === null
            ? SnapshotFile::inTempDirectory($sleeper)
            : SnapshotFile::at(
                $path,
                sleeper: $sleeper,
            );
    }

    private function makeMetricsStore(Container $container): MetricsStoreInterface
    {
        return $container->get(ServerListenerOptionsInterface::class)->isMonitorEnabled()
            ? $container->get(ProcessRuntimeInterface::class)->metricsStore()
            : new ArrayMetricsStore();
    }

    private function monitorMetrics(Container $container): ?StoredMetricsRecorder
    {
        return $container->get(ServerListenerOptionsInterface::class)->isMonitorEnabled()
            ? $container->get(StoredMetricsRecorder::class)
            : null;
    }

    private function processMetrics(Container $container): ?ProcessMetrics
    {
        $store = $container->get(MetricsStoreInterface::class);

        return $store instanceof SharedFileMetricsStore
            ? new ProcessMetrics(
                $container->get(StoredMetricsRecorder::class),
                $store,
            )
            : null;
    }

    /**
     * The process metrics recorder: the stored recorder when cn=monitor is enabled (chained with a user recorder if
     * set), otherwise just the user recorder (a no-op by default).
     */
    private function makeMetricsRecorder(Container $container): MetricsRecorderInterface
    {
        $options = $container->get(ServerListenerOptionsInterface::class);
        $userRecorder = $options->getMetricsRecorder();

        if (!$options->isMonitorEnabled()) {
            return $userRecorder;
        }

        $recorder = $this->makeMonitorRecorder($container);

        if ($userRecorder instanceof NullMetricsRecorder) {
            return $recorder;
        }

        return new MetricsRecorderChain(
            $recorder,
            $userRecorder,
        );
    }

    private function makeMonitorRecorder(Container $container): MetricsRecorderInterface
    {
        $recorder = $container->get(StoredMetricsRecorder::class);
        $store = $container->get(MetricsStoreInterface::class);

        return $store instanceof SharedFileMetricsStore
            ? new MetricsPublisher(
                $recorder,
                $store,
                $container->get(EventLoopTaskSpawner::class),
                $container->get(SleeperInterface::class),
            )
            : $recorder;
    }

    /**
     * The snapshot source for cn=monitor: the live recorder in a shared process, or the file a forking parent publishes.
     */
    private function makeMetricsSnapshotProvider(Container $container): MetricsSnapshotProvider
    {
        $options = $container->get(ServerListenerOptionsInterface::class);

        return $options->getRunnerConfig()->sharesProcess()
            ? $container->get(StoredMetricsRecorder::class)
            : new FileSnapshotProvider($container->get(SnapshotFile::class));
    }
}
