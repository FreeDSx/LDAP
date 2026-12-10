<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Support\FreeDSx\Ldap\Server\Command\AdministrationOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\DirectoryDataOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\FaultOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\NetworkOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\OptionGroupInterface;
use Tests\Support\FreeDSx\Ldap\Server\Command\RequestLimitOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RunnerOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SearchLimitOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerOptionGroupInterface;
use Tests\Support\FreeDSx\Ldap\Server\Command\StorageOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;

use function Swoole\Coroutine\run;

final class LdapServerCommand extends Command
{
    use ConsoleOptionsTrait;

    /**
     * Writes are denied by default, so tests that write bind as this identity.
     */
    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const NAMING_CONTEXTS = [
        'dc=foo,dc=bar',
        'dc=other,dc=test',
        'o=added',
    ];

    protected function configure(): void
    {
        $this
            ->setName('ldap-server')
            ->setDescription('Run the test LDAP server');

        foreach ($this->optionGroups() as $group) {
            $group->define($this);
        }
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $options = $this->makeServerOptions();
        try {
            foreach ($this->serverOptionGroups() as $group) {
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

        $server = new LdapServer(
            $options,
            Container::forServer(
                $options,
                (new FaultOptionGroup())->instances(
                    $input,
                    $options,
                ),
            ),
        );
        $this->loadData(
            $input,
            $server,
            $options->getRunnerConfig()->getMode(),
        );
        $server->run();

        return Command::SUCCESS;
    }

    private function makeServerOptions(): ServerOptions
    {
        return (new ServerOptions(new DatabaseConfig(
            new InMemoryStorageConfig(),
            self::NAMING_CONTEXTS,
        )))
            ->setAdministrators(Subject::dn(self::ADMIN_DN))
            ->setOnServerReady(fn() => fwrite(
                STDOUT,
                'server starting...' . PHP_EOL,
            ));
    }

    private function loadData(
        InputInterface $input,
        LdapServer $server,
        RunnerMode $mode,
    ): void {
        $load = fn() => (new DirectoryDataOptionGroup())->load(
            $input,
            $server,
        );
        if ($mode !== RunnerMode::Swoole) {
            $load();

            return;
        }

        run($load);
    }

    /**
     * @return list<OptionGroupInterface>
     */
    private function optionGroups(): array
    {
        return [
            ...$this->serverOptionGroups(),
            new FaultOptionGroup(),
            new DirectoryDataOptionGroup(),
        ];
    }

    /**
     * @return list<ServerOptionGroupInterface>
     */
    private function serverOptionGroups(): array
    {
        return [
            new NetworkOptionGroup(),
            new RequestLimitOptionGroup(),
            new RunnerOptionGroup(),
            new AdministrationOptionGroup(),
            new StorageOptionGroup(),
            new SearchLimitOptionGroup(),
            new AuthOptionGroup(),
            new SyncOptionGroup(),
        ];
    }
}
