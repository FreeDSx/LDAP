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
use FreeDSx\Socket\SocketServer;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Support\FreeDSx\Ldap\Protocol\Sasl\ScriptedSaslServer;
use Tests\Support\FreeDSx\Ldap\Protocol\Sasl\ScriptedServerProof;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;

final class LdapSaslProofCommand extends Command
{
    use ConsoleOptionsTrait;

    private const PASSWORD = '12345';

    protected function configure(): void
    {
        $this
            ->setName('ldap-sasl-proof')
            ->setDescription('Run a server that accepts every SASL bind and proves it knows the password as scripted')
            ->addOption(
                'transport',
                null,
                InputOption::VALUE_REQUIRED,
                'The transport, of which only tcp is served.',
                'tcp',
            )
            ->addOption(
                'proof',
                null,
                InputOption::VALUE_REQUIRED,
                'How the server proves that it knows the password.',
                ScriptedServerProof::WithTheSuccess->value,
            );
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $server = new ScriptedSaslServer(
            SocketServer::bindTcp(
                '127.0.0.1',
                TestWorker::port(),
            ),
            ScriptedServerProof::from($this->getStringOption(
                $input,
                'proof',
            )),
            self::PASSWORD,
            new LdapEncoder(),
            Container::forClient(new ClientOptions())->get(RequestMessageDecoder::class),
        );
        $output->writeln(ServerLauncher::READY_MARKER);
        $server->run();

        return Command::SUCCESS;
    }
}
