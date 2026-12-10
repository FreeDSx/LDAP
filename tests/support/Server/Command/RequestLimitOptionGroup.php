<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * How long a connection may stall and how much a request may hold, each left at the library default unless given.
 */
final class RequestLimitOptionGroup implements ListenerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $command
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
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions|ProxyServerOptions $options,
    ): void {
        $network = $options->getNetworkConfig();

        $this->applyIntWhenGiven(
            $input,
            'write-timeout',
            $network->setWriteTimeout(...),
        );
        $this->applyIntWhenGiven(
            $input,
            'request-read-timeout',
            $network->setRequestReadTimeout(...),
        );
        $this->applyIntWhenGiven(
            $input,
            'max-held-request-size',
            $network->setMaxHeldRequestSize(...),
        );
        $this->applyIntWhenGiven(
            $input,
            'max-request-size',
            $network->setMaxRequestSize(...),
        );
        $this->applyIntWhenGiven(
            $input,
            'max-request-elements',
            $network->setMaxRequestElements(...),
        );
    }
}
