<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;

/**
 * The runner, its workers and what the running server reports or reloads.
 */
final class RunnerOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'runner',
                null,
                InputOption::VALUE_REQUIRED,
                'Server runner (pcntl, swoole)',
                'pcntl',
            )
            ->addOption(
                'workers',
                null,
                InputOption::VALUE_REQUIRED,
                'Swoole worker processes to accept on; more than one uses the pooled runner',
                '1',
            )
            ->addOption(
                'monitor',
                null,
                InputOption::VALUE_NONE,
                'Serve the cn=monitor entry',
            )
            ->addOption(
                'log',
                null,
                InputOption::VALUE_NONE,
                'Write server log messages to stdout, so a test can wait on one instead of sleeping',
            )
            ->addOption(
                'reload-flag-file',
                null,
                InputOption::VALUE_REQUIRED,
                'On SIGHUP, re-read this file and advertise a Root DSE altServer when it contains "reloaded"',
                '',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $options->setRunnerConfig(new RunnerConfig(
            $this->runnerMode($input),
            $this->getIntOption(
                $input,
                'workers',
            ),
        ));
        $options->setMonitorEnabled($input->getOption('monitor') === true);
        $options->setLogger($input->getOption('log') === true ? new StdoutLogger() : null);

        $reloadFlagFile = $this->getStringOption(
            $input,
            'reload-flag-file',
        );
        if ($reloadFlagFile !== '') {
            $options->setConfigReloader(new FileFlagConfigReloader($reloadFlagFile));
        }
    }

    private function runnerMode(InputInterface $input): RunnerMode
    {
        $runner = $this->getStringOption(
            $input,
            'runner',
        );

        return match ($runner) {
            'pcntl' => RunnerMode::Pcntl,
            'swoole' => RunnerMode::Swoole,
            default => throw new InvalidOptionException(
                "Invalid --runner value: {$runner}. Expected one of: pcntl, swoole.",
            ),
        };
    }
}
