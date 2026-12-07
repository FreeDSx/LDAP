<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Protocol\Decoder\RequestMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\ScriptedSyncProvider;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\ScriptedSyncScenarioInterface;

final class LdapSyncProviderCommand extends Command
{
    use ConsoleOptionsTrait;

    protected function configure(): void
    {
        $this
            ->setName('ldap-sync-provider')
            ->setDescription('Run a sync provider that answers each sync search from a scripted scenario')
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'The transport, of which only tcp is served.',
                'tcp',
            )
            ->addOption(
                'port',
                null,
                InputOption::VALUE_REQUIRED,
                'The listen port.',
                (string) TestWorker::port(),
            )
            ->addOption(
                'scenario',
                null,
                InputOption::VALUE_REQUIRED,
                'The class of the scenario to answer with.',
                '',
            );
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $transport = $this->getStringOption(
            $input,
            'transport',
        );
        if ($transport !== 'tcp') {
            $output->writeln("Invalid --transport value: {$transport}. Only tcp is served.");

            return Command::FAILURE;
        }

        $scenario = $this->getStringOption(
            $input,
            'scenario',
        );
        if (!is_a($scenario, ScriptedSyncScenarioInterface::class, true)) {
            $output->writeln("Unknown --scenario value: {$scenario}.");

            return Command::FAILURE;
        }

        (new ScriptedSyncProvider(
            new $scenario(),
            new LdapEncoder(),
            Container::forClient(new ClientOptions())->get(RequestMessageDecoder::class),
        ))->run((int) $this->getStringOption(
            $input,
            'port',
        ));
    }
}
