<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;
use Tests\Support\FreeDSx\Ldap\Server\System\Resources\AddressSpace;

/**
 * The runner, its workers, the memory it runs under and what the server writes to stdout.
 */
final class RunnerOptionGroup implements ListenerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    private const READY_SETUP = __DIR__ . '/../../../resources/setup/ready-server.php';

    private const LOGGING_SETUP = __DIR__ . '/../../../resources/setup/logging-server.php';

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'memory-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'The PHP memory_limit the server runs under, holding it to a known budget whatever php.ini sets',
                '',
            )
            ->addOption(
                'server-memory-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'The bytes the server\'s processes may use together, or no limit beyond the PHP memory_limit for each',
                '',
            )
            ->addOption(
                'address-space-left',
                null,
                InputOption::VALUE_REQUIRED,
                'The bytes the system still gives this process, on Linux only',
                '',
            )
            ->addOption(
                'fiber-stack-size',
                null,
                InputOption::VALUE_REQUIRED,
                'The bytes the Fiber runner takes for the stack of each connection',
                '',
            )
            ->addOption(
                'runner',
                null,
                InputOption::VALUE_REQUIRED,
                'Server runner (pcntl, fiber)',
                extension_loaded('pcntl') ? 'pcntl' : 'fiber',
            )
            ->addOption(
                'workers',
                null,
                InputOption::VALUE_REQUIRED,
                'Fiber worker processes to accept on (0 for one per CPU, up to 16); more than one uses the pooled runner',
                '1',
            )
            ->addOption(
                'log',
                null,
                InputOption::VALUE_NONE,
                'Write server log messages to stdout, so a test can wait on one instead of sleeping',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions|ProxyServerOptions $options,
    ): void {
        $this->limitMemory($input);
        $this->applyIntWhenGiven(
            $input,
            'address-space-left',
            AddressSpace::leaveOnly(...),
        );
        $runnerConfig = new RunnerConfig(
            $this->runnerMode($input),
            $this->getIntOption(
                $input,
                'workers',
            ),
        );
        $this->applyIntWhenGiven(
            $input,
            'server-memory-limit',
            $runnerConfig->setMemoryLimit(...),
        );
        $this->applyIntWhenGiven(
            $input,
            'fiber-stack-size',
            $runnerConfig->setFiberStackSize(...),
        );
        $options->setRunnerConfig($runnerConfig);
        $isLogging = $input->getOption('log') === true;

        $options instanceof ServerOptions
            ? $options->setSetupFile($isLogging ? self::LOGGING_SETUP : self::READY_SETUP)
            : $options->setLogger($isLogging ? new StdoutLogger() : null);
    }

    private function limitMemory(InputInterface $input): void
    {
        $memoryLimit = $this->getStringOption(
            $input,
            'memory-limit',
        );
        if ($memoryLimit === '') {
            return;
        }

        ini_set(
            'memory_limit',
            $memoryLimit,
        );
    }

    private function runnerMode(InputInterface $input): RunnerMode
    {
        $runner = $this->getStringOption(
            $input,
            'runner',
        );

        return match ($runner) {
            'pcntl' => RunnerMode::Pcntl,
            'fiber' => RunnerMode::Fiber,
            default => throw new InvalidOptionException(
                "Invalid --runner value: {$runner}. Expected one of: pcntl, fiber.",
            ),
        };
    }
}
