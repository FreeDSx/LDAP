<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapProxyServer;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Process\Process;
use Tests\Support\FreeDSx\Ldap\Logging\StdoutLogger;

final class LdapProxyCommand extends Command
{
    use ConsoleOptionsTrait;

    private const SSL_KEY = __DIR__ . '/../resources/cert/test-cases/server.key';

    private const SSL_CERT = __DIR__ . '/../resources/cert/test-cases/server.crt';

    private const VALID_CONFIDENTIALITY = ['none', 'bind', 'all'];

    protected function configure(): void
    {
        $this
            ->setName('ldap-proxy')
            ->setDescription('Run the test LDAP proxy and the upstream it forwards to')
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'Transport clients connect to the proxy over (tcp, ssl)',
                'tcp',
            )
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
                'runner',
                null,
                InputOption::VALUE_REQUIRED,
                'Server runner the proxy accepts clients on (pcntl, swoole)',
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
                'write-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds a write may stall before the connection is closed; the library default when omitted',
                '',
            )
            ->addOption(
                'request-read-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds a request may take to finish arriving; the library default when omitted',
                '',
            )
            ->addOption(
                'max-held-request-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of requests one process holds at once (0 = no limit); the library default when omitted',
                '',
            )
            ->addOption(
                'max-request-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes one request may take (0 = no limit); the library default when omitted',
                '',
            )
            ->addOption(
                'max-request-elements',
                null,
                InputOption::VALUE_REQUIRED,
                'ASN.1 elements one request may hold (0 = no limit); the library default when omitted',
                '',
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
                'log',
                null,
                InputOption::VALUE_NONE,
                'Write proxy log messages to stdout, so a test can wait on one instead of sleeping',
            );
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $upstreamStartTls = $input->getOption('upstream-start-tls') === true;
        $upstreamConfidentiality = $this->getStringOption($input, 'upstream-require-confidentiality');

        if (!in_array($upstreamConfidentiality, self::VALID_CONFIDENTIALITY, true)) {
            $output->writeln(sprintf(
                '<error>Invalid --upstream-require-confidentiality value: %s. Expected one of: %s.</error>',
                $upstreamConfidentiality,
                implode(', ', self::VALID_CONFIDENTIALITY),
            ));

            return Command::FAILURE;
        }

        $runner = $this->getStringOption($input, 'runner');
        if (!in_array($runner, ['pcntl', 'swoole'], true)) {
            $output->writeln("<error>Invalid --runner value: {$runner}. Expected one of: pcntl, swoole.</error>");

            return Command::FAILURE;
        }

        $upstreamPort = TestWorker::port(TestWorker::OFFSET_UPSTREAM);
        $upstream = $this->startUpstream(
            $upstreamPort,
            $upstreamStartTls,
            $upstreamConfidentiality,
            $this->getStringOption($input, 'entries'),
            $this->getStringOption($input, 'entry-padding'),
            $this->upstreamArgs($input),
        );

        register_shutdown_function(static fn() => $upstream->stop());

        $server = new LdapProxyServer(new ProxyOptions(
            serverOptions: $this->makeServerOptions(
                $input,
                $output,
            ),
            clientOptions: (new ClientOptions())
                ->setServers(['127.0.0.1'])
                ->setPort($upstreamPort)
                ->setUseSsl(!$upstreamStartTls)
                ->setSslValidateCert(false)
                ->setSslAllowSelfSigned(true),
            useStartTls: $upstreamStartTls,
            requireUpstreamConfidentiality: $input->getOption('require-upstream-confidentiality') === true,
        ));
        $server->run();

        return Command::SUCCESS;
    }

    private function makeServerOptions(
        InputInterface $input,
        OutputInterface $output,
    ): ProxyServerOptions {
        $network = (new NetworkConfig())
            ->setPort(TestWorker::port())
            ->setUseSsl($this->getStringOption($input, 'transport') === 'ssl')
            ->setSslCert(self::SSL_CERT)
            ->setSslCertKey(self::SSL_KEY)
            ->setSocketAcceptTimeout(0.1);

        $writeTimeout = $this->getStringOption($input, 'write-timeout');
        if ($writeTimeout !== '') {
            $network->setWriteTimeout((int) $writeTimeout);
        }
        $requestReadTimeout = $this->getStringOption($input, 'request-read-timeout');
        if ($requestReadTimeout !== '') {
            $network->setRequestReadTimeout((int) $requestReadTimeout);
        }
        $maxHeldRequestSize = $this->getStringOption($input, 'max-held-request-size');
        if ($maxHeldRequestSize !== '') {
            $network->setMaxHeldRequestSize((int) $maxHeldRequestSize);
        }
        $maxRequestSize = $this->getStringOption($input, 'max-request-size');
        if ($maxRequestSize !== '') {
            $network->setMaxRequestSize((int) $maxRequestSize);
        }
        $maxRequestElements = $this->getStringOption($input, 'max-request-elements');
        if ($maxRequestElements !== '') {
            $network->setMaxRequestElements((int) $maxRequestElements);
        }

        return (new ProxyServerOptions($network))
            ->setRunnerConfig(new RunnerConfig(
                $this->getStringOption($input, 'runner') === 'swoole' ? RunnerMode::Swoole : RunnerMode::Pcntl,
                (int) $this->getStringOption($input, 'workers'),
            ))
            ->setRequireAuthentication($input->getOption('no-require-authentication') !== true)
            ->setLogger($input->getOption('log') === true ? new StdoutLogger() : null)
            ->setOnServerReady(fn() => $output->writeln('server starting...'));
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
            // StartTLS upgrades a cleartext listener, while LDAPS needs the socket encrypted from the start.
            '--transport=' . ($useStartTls ? 'tcp' : 'ssl'),
            '--port=' . $port,
            '--entries=' . $entries,
            '--entry-padding=' . $entryPadding,
            '--require-confidentiality=' . $confidentiality,
            ...$extraArgs,
        ]);
        $upstream->start();

        $deadline = microtime(true) + 10.0;
        while ($upstream->isRunning()) {
            if (str_contains($upstream->getOutput(), 'server starting...')) {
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
