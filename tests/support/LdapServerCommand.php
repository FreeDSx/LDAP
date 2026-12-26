<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Support\FreeDSx\Ldap\Server\Command\AccessOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\AdministrationOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\DirectoryDataOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\JournalOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\NetworkOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\PasswordOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RequestLimitOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RunnerOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SearchLimitOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\Command\StorageOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class LdapServerCommand extends Command
{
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

        foreach ($this->launcher()->optionGroups() as $group) {
            $group->define($this);
        }
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        return $this->launcher()->launch(
            $input,
            $output,
            $this->makeServerOptions(),
        );
    }

    private function makeServerOptions(): ServerOptions
    {
        return new ServerOptions(
            new DatabaseConfig(
                new InMemoryStorageConfig(),
                self::NAMING_CONTEXTS,
            ),
            initialSettings: TestServerOptions::withoutPolicy()
                ->setAccess(new AccessSettings([self::ADMIN_DN])),
        );
    }

    private function launcher(): ServerLauncher
    {
        return new ServerLauncher(
            [
                new NetworkOptionGroup(),
                new RequestLimitOptionGroup(),
                new RunnerOptionGroup(),
                new AdministrationOptionGroup(),
                new StorageOptionGroup(),
                SearchLimitOptionGroup::libraryDefaults(),
                new AuthOptionGroup(),
                new PasswordOptionGroup(),
                new SyncOptionGroup(),
                new JournalOptionGroup(),
                new AccessOptionGroup(),
            ],
            [new DirectoryDataOptionGroup()],
        );
    }
}
