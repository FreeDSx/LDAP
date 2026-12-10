<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\FileFlagConfigReloader;

/**
 * The cn=monitor entry and the configuration a SIGHUP reloads.
 */
final class AdministrationOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'monitor',
                null,
                InputOption::VALUE_NONE,
                'Serve the cn=monitor entry',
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
        $options->setMonitorEnabled($input->getOption('monitor') === true);

        $reloadFlagFile = $this->getStringOption(
            $input,
            'reload-flag-file',
        );
        if ($reloadFlagFile !== '') {
            $options->setConfigReloader(new FileFlagConfigReloader($reloadFlagFile));
        }
    }
}
