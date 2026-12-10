<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\FailingAcceptSocketServerFactory;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\FailingChildForker;

/**
 * Forks and accepts that fail on cue, swapped into the server's container.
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

        return $instances;
    }

    private function failingAcceptFactory(
        ServerOptions $options,
        int $failAccept,
    ): FailingAcceptSocketServerFactory {
        $runnerConfig = $options->getRunnerConfig();

        return new FailingAcceptSocketServerFactory(
            network: $options->getNetworkConfig(),
            runner: $runnerConfig->getMode(),
            eventLogger: new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
            reusePort: $runnerConfig->getMode() === RunnerMode::Swoole && $runnerConfig->resolvedWorkers() > 1,
            failingAccepts: $failAccept,
        );
    }
}
