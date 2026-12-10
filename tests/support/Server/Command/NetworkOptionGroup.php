<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * The listener, how it offers TLS and how many connections it serves.
 */
final class NetworkOptionGroup implements ListenerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    private const VALID_TRANSPORTS = ['tcp', 'unix'];

    public function __construct(
        private readonly TlsMode $tls = TlsMode::StartTls,
        private readonly int $shutdownTimeout = 0,
    ) {}

    /**
     * Children get the library's grace period at shutdown instead of being killed at once.
     */
    public static function withLibraryShutdownTimeout(TlsMode $tls): self
    {
        return new self(
            $tls,
            (new NetworkConfig())->getShutdownTimeout(),
        );
    }

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'Transport type (' . self::validTransports() . ')',
                'tcp',
            )
            ->addOption(
                'tls',
                null,
                InputOption::VALUE_REQUIRED,
                sprintf(
                    'How the test certificate is offered (%s)',
                    self::enumChoices(TlsMode::cases()),
                ),
                $this->tls->value,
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
                (string) $this->shutdownTimeout,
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
        ServerOptions|ProxyServerOptions $options,
    ): void {
        $network = $options->getNetworkConfig()
            ->setPort($this->getIntOption(
                $input,
                'port',
            ))
            ->setTransport($this->transport($input))
            ->setUnixSocket(TestWorker::path('ldap.socket'))
            ->setSocketAcceptTimeout(0.1)
            ->setSslHandshakeTimeout($this->getIntOption(
                $input,
                'ssl-handshake-timeout',
            ))
            ->setShutdownTimeout($this->getIntOption(
                $input,
                'shutdown-timeout',
            ));
        $this->tlsMode($input)->applyTo($network);

        $this->applyIntWhenGiven(
            $input,
            'max-connections',
            $network->setMaxConnections(...),
        );
    }

    private function transport(InputInterface $input): string
    {
        $transport = $this->getStringOption(
            $input,
            'transport',
        );
        if (in_array($transport, self::VALID_TRANSPORTS, true)) {
            return $transport;
        }

        throw new InvalidOptionException(sprintf(
            'Invalid --transport value: %s. Expected one of: %s.',
            $transport,
            self::validTransports(),
        ));
    }

    private static function validTransports(): string
    {
        return implode(
            ', ',
            self::VALID_TRANSPORTS,
        );
    }

    private function tlsMode(InputInterface $input): TlsMode
    {
        $tls = $this->getStringOption(
            $input,
            'tls',
        );

        return TlsMode::tryFrom($tls) ?? throw new InvalidOptionException(sprintf(
            'Invalid --tls value: %s. Expected one of: %s.',
            $tls,
            self::enumChoices(TlsMode::cases()),
        ));
    }
}
