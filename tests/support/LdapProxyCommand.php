<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapProxyServer;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Process\Process;
use Tests\Support\FreeDSx\Ldap\Server\Command\ListenerOptionGroupInterface;
use Tests\Support\FreeDSx\Ldap\Server\Command\NetworkOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RequestLimitOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RunnerOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;

final class LdapProxyCommand extends Command
{
    use ConsoleOptionsTrait;

    private const VALID_CONFIDENTIALITY = ['none', 'bind', 'all'];

    protected function configure(): void
    {
        $this
            ->setName('ldap-proxy')
            ->setDescription('Run the test LDAP proxy and the upstream it forwards to')
            ->addOption(
                'entries',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of extra entries to seed upstream',
                '12',
            )
            ->addOption(
                'upstream-start-tls',
                null,
                InputOption::VALUE_NONE,
                'Upgrade the upstream hop with StartTLS rather than connecting to it over LDAPS',
            )
            ->addOption(
                'upstream-require-confidentiality',
                null,
                InputOption::VALUE_REQUIRED,
                'Confidentiality the upstream demands: none, bind (credential-bearing binds), or all (every operation)',
                'none',
            )
            ->addOption(
                'require-upstream-confidentiality',
                null,
                InputOption::VALUE_NONE,
                'Refuse to start unless the upstream hop is encrypted',
            )
            ->addOption(
                'no-require-authentication',
                null,
                InputOption::VALUE_NONE,
                'Forward operations for sessions that have not bound',
            )
            ->addOption(
                'entry-padding',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of description the upstream adds to each extra entry',
                '0',
            )
            ->addOption(
                'upstream-max-connections',
                null,
                InputOption::VALUE_REQUIRED,
                'Connections the upstream serves at once; the library default when omitted',
                '',
            )
            ->addOption(
                'upstream-allow-sync',
                null,
                InputOption::VALUE_NONE,
                'Let the standard user run content synchronization searches against the upstream',
            )
            ->addOption(
                'upstream-down',
                null,
                InputOption::VALUE_NONE,
                'Point the proxy at a plaintext upstream that is not running',
            );

        foreach ($this->optionGroups() as $group) {
            $group->define($this);
        }
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $options = $this->makeServerOptions(
            $input,
            $output,
        );
        try {
            $upstreamConfidentiality = $this->upstreamConfidentiality($input);
            foreach ($this->optionGroups() as $group) {
                $group->apply(
                    $input,
                    $options,
                );
            }
        } catch (InvalidOptionException $e) {
            return $this->failOnInvalidOption(
                $e,
                $input,
                $output,
            );
        }

        $upstreamStartTls = $input->getOption('upstream-start-tls') === true;
        $server = new LdapProxyServer(new ProxyOptions(
            serverOptions: $options,
            clientOptions: $this->spawnUpstream(
                $input,
                $upstreamConfidentiality,
                $upstreamStartTls,
            ),
            useStartTls: $upstreamStartTls,
            requireUpstreamConfidentiality: $input->getOption('require-upstream-confidentiality') === true,
        ));
        $server->run();

        return Command::SUCCESS;
    }

    /**
     * Starts the upstream unless the test wants it down, and returns the client options that reach it.
     */
    private function spawnUpstream(
        InputInterface $input,
        string $confidentiality,
        bool $useStartTls,
    ): ClientOptions {
        $upstreamPort = TestWorker::port(TestWorker::OFFSET_UPSTREAM);

        if ($input->getOption('upstream-down') === true) {
            return (new ClientOptions())
                ->setServers(['127.0.0.1'])
                ->setPort($upstreamPort);
        }

        $upstream = $this->startUpstream(
            $upstreamPort,
            $useStartTls,
            $confidentiality,
            $this->getStringOption(
                $input,
                'entries',
            ),
            $this->getStringOption(
                $input,
                'entry-padding',
            ),
            $this->upstreamArgs($input),
        );
        register_shutdown_function(static fn() => $upstream->stop());

        return (new ClientOptions())
            ->setServers(['127.0.0.1'])
            ->setPort($upstreamPort)
            ->setUseSsl(!$useStartTls)
            ->setSslValidateCert(false)
            ->setSslAllowSelfSigned(true);
    }

    /**
     * @return list<ListenerOptionGroupInterface>
     */
    private function optionGroups(): array
    {
        return [
            NetworkOptionGroup::withLibraryShutdownTimeout(TlsMode::StartTls),
            new RunnerOptionGroup(),
            new RequestLimitOptionGroup(),
        ];
    }

    private function upstreamConfidentiality(InputInterface $input): string
    {
        $confidentiality = $this->getStringOption(
            $input,
            'upstream-require-confidentiality',
        );
        if (in_array($confidentiality, self::VALID_CONFIDENTIALITY, true)) {
            return $confidentiality;
        }

        throw new InvalidOptionException(sprintf(
            'Invalid --upstream-require-confidentiality value: %s. Expected one of: %s.',
            $confidentiality,
            implode(
                ', ',
                self::VALID_CONFIDENTIALITY,
            ),
        ));
    }

    private function makeServerOptions(
        InputInterface $input,
        OutputInterface $output,
    ): ProxyServerOptions {
        return (new ProxyServerOptions(new NetworkConfig()))
            ->setRequireAuthentication($input->getOption('no-require-authentication') !== true)
            ->setOnServerReady(fn() => $output->writeln(ServerLauncher::READY_MARKER));
    }

    /**
     * The upstream settings a test passes through the proxy, beyond the ones every upstream gets.
     *
     * @return list<string>
     */
    private function upstreamArgs(InputInterface $input): array
    {
        $args = [];
        $maxConnections = $this->getStringOption(
            $input,
            'upstream-max-connections',
        );

        if ($maxConnections !== '') {
            $args[] = '--max-connections=' . $maxConnections;
        }
        if ($input->getOption('upstream-allow-sync') === true) {
            $args[] = '--allow-sync';
        }

        return $args;
    }

    /**
     * The proxy owns its upstream, so tests get both from one process tree.
     *
     * @param list<string> $extraArgs
     */
    private function startUpstream(
        int $port,
        bool $useStartTls,
        string $confidentiality,
        string $entries,
        string $entryPadding,
        array $extraArgs,
    ): Process {
        $upstream = new Process([
            'php',
            '-dpcov.enabled=0',
            __DIR__ . '/../bin/ldap-server.php',
            '--transport=tcp',
            '--tls=' . ($useStartTls ? TlsMode::StartTls->value : TlsMode::Ldaps->value),
            '--port=' . $port,
            '--entries=' . $entries,
            '--entry-padding=' . $entryPadding,
            '--require-confidentiality=' . $confidentiality,
            ...$extraArgs,
        ]);
        $upstream->start();

        $deadline = microtime(true) + 10.0;
        while ($upstream->isRunning()) {
            if (str_contains($upstream->getOutput(), ServerLauncher::READY_MARKER)) {
                break;
            }
            if (microtime(true) >= $deadline) {
                break;
            }
            usleep(50_000);
        }

        return $upstream;
    }
}
