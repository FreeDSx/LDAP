<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * The listener, its TLS material and how many connections it serves.
 */
final class NetworkOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public const SSL_KEY = __DIR__ . '/../../../resources/cert/test-cases/server.key';

    public const SSL_CERT = __DIR__ . '/../../../resources/cert/test-cases/server.crt';

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'Transport type (tcp, ssl, unix)',
                'tcp',
            )
            ->addOption(
                'port',
                null,
                InputOption::VALUE_REQUIRED,
                'Port to listen on',
                (string) TestWorker::port(),
            )
            ->addOption(
                'shutdown-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds children are given to end gracefully before they are killed (0 kills them at once)',
                '0',
            )
            ->addOption(
                'max-connections',
                null,
                InputOption::VALUE_REQUIRED,
                'Concurrent connections the whole server accepts (0 = no limit); the library default when omitted',
                '',
            )
            ->addOption(
                'ssl-handshake-timeout',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds a TLS handshake may take before the connection is dropped',
                '5',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $transport = $this->getStringOption(
            $input,
            'transport',
        );
        $useSsl = $transport === 'ssl';

        $network = $options->getNetworkConfig()
            ->setPort($this->getIntOption(
                $input,
                'port',
            ))
            ->setTransport($useSsl ? 'tcp' : $transport)
            ->setUnixSocket(TestWorker::path('ldap.socket'))
            ->setSslCert(self::SSL_CERT)
            ->setSslCertKey(self::SSL_KEY)
            ->setUseSsl($useSsl)
            ->setSocketAcceptTimeout(0.1)
            ->setSslHandshakeTimeout($this->getIntOption(
                $input,
                'ssl-handshake-timeout',
            ))
            ->setShutdownTimeout($this->getIntOption(
                $input,
                'shutdown-timeout',
            ));

        $this->applyIntWhenGiven(
            $input,
            'max-connections',
            $network->setMaxConnections(...),
        );
    }
}
