<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTasks;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\PcntlSocketRuntime;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SocketRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SwooleSocketRuntime;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\FailingAcceptSocketServerFactory;
use Tests\Support\FreeDSx\Ldap\Server\FailingBindSocketServerFactory;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\BackgroundTask\FaultFileTask;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\FailingChildForker;
use Tests\Support\FreeDSx\Ldap\Storage\HeldWriterQueue;

/**
 * Forks, accepts, binds, background tasks and writes that fail or stall on cue, swapped into the server's container.
 */
final class FaultOptionGroup implements OptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'fail-fork',
                null,
                InputOption::VALUE_REQUIRED,
                'Fail this numbered connection fork (counted from 1) without forking, under pcntl; 0 for none',
                '0',
            )
            ->addOption(
                'fail-accept',
                null,
                InputOption::VALUE_REQUIRED,
                'Fail this many accepts in each accepting process before accepting for real; 0 for none',
                '0',
            )
            ->addOption(
                'fail-bind-when',
                null,
                InputOption::VALUE_REQUIRED,
                'Fail every listening socket bind while this file exists, as a worker that cannot start would',
                '',
            )
            ->addOption(
                'crash-task-when',
                null,
                InputOption::VALUE_REQUIRED,
                'Run only a long-lived background task that throws while this file exists',
                '',
            )
            ->addOption(
                'kill-task-process-when',
                null,
                InputOption::VALUE_REQUIRED,
                'Run only a long-lived background task that kills its own process while this file exists',
                '',
            )
            ->addOption(
                'hold-writes-while',
                null,
                InputOption::VALUE_REQUIRED,
                'Hold each storage write before it runs while this file exists',
                '',
            );
    }

    /**
     * The collaborators to share into the container, read from options that are otherwise fully applied.
     *
     * @return array<class-string, object>
     */
    public function instances(
        InputInterface $input,
        ServerOptions $options,
    ): array {
        $instances = [];
        $failFork = $this->getCountOption(
            $input,
            'fail-fork',
        );
        if ($failFork > 0) {
            $instances[ChildForker::class] = new FailingChildForker($failFork);
        }

        $failAccept = $this->getCountOption(
            $input,
            'fail-accept',
        );
        if ($failAccept > 0) {
            $instances[SocketServerFactory::class] = $this->failingAcceptFactory(
                $options,
                $failAccept,
            );
        }

        $failBindWhen = $this->getStringOption(
            $input,
            'fail-bind-when',
        );
        if ($failBindWhen !== '') {
            $instances[SocketServerFactory::class] = $this->failingBindFactory(
                $options,
                $failBindWhen,
            );
        }

        $crashTaskWhen = $this->getStringOption(
            $input,
            'crash-task-when',
        );
        if ($crashTaskWhen !== '') {
            $instances[LongLivedTasks::class] = $this->faultFileTasks($crashTaskWhen);
        }

        $killTaskProcessWhen = $this->getStringOption(
            $input,
            'kill-task-process-when',
        );
        if ($killTaskProcessWhen !== '') {
            $instances[LongLivedTasks::class] = $this->faultFileTasks(
                $killTaskProcessWhen,
                killsProcess: true,
            );
        }

        $holdWritesWhile = $this->getStringOption(
            $input,
            'hold-writes-while',
        );
        if ($holdWritesWhile !== '') {
            $instances[WriterQueueInterface::class] = new HeldWriterQueue($holdWritesWhile);
        }

        return $instances;
    }

    private function faultFileTasks(
        string $faultFile,
        bool $killsProcess = false,
    ): LongLivedTasks {
        return new LongLivedTasks([new LongLivedTask(
            FaultFileTask::NAME,
            static fn(): FaultFileTask => new FaultFileTask(
                $faultFile,
                $killsProcess,
            ),
        )]);
    }

    private function failingAcceptFactory(
        ServerOptions $options,
        int $failAccept,
    ): FailingAcceptSocketServerFactory {
        return new FailingAcceptSocketServerFactory(
            network: $options->getNetworkConfig(),
            runtime: $this->runtime($options),
            eventLogger: $this->eventLogger($options),
            reusePort: $this->reusesPort($options),
            failingAccepts: $failAccept,
        );
    }

    private function failingBindFactory(
        ServerOptions $options,
        string $faultFile,
    ): FailingBindSocketServerFactory {
        return new FailingBindSocketServerFactory(
            network: $options->getNetworkConfig(),
            runtime: $this->runtime($options),
            eventLogger: $this->eventLogger($options),
            reusePort: $this->reusesPort($options),
            faultFile: $faultFile,
        );
    }

    private function runtime(ServerOptions $options): SocketRuntimeInterface
    {
        return match ($options->getRunnerConfig()->getMode()) {
            RunnerMode::Pcntl => new PcntlSocketRuntime(),
            RunnerMode::Swoole => new SwooleSocketRuntime(),
        };
    }

    private function eventLogger(ServerOptions $options): EventLogger
    {
        return new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
        );
    }

    private function reusesPort(ServerOptions $options): bool
    {
        $runnerConfig = $options->getRunnerConfig();

        return $runnerConfig->getMode() === RunnerMode::Swoole
            && $runnerConfig->getWorkers() !== 1;
    }
}
