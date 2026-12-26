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
use Tests\Support\FreeDSx\Ldap\Seed\BackendSeedGrants;
use Tests\Support\FreeDSx\Ldap\Server\Command\AccessOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\AdministrationOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\GeneratedEntriesOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\JournalOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\LdifSeedOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\NetworkOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\PasswordOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RequestLimitOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\RunnerOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SchemaOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SearchLimitOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SeedPasswordOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use Tests\Support\FreeDSx\Ldap\Server\Command\StorageOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class LdapBackendStorageCommand extends Command
{
    private const ADMINISTRATORS_DN = 'cn=admins,dc=foo,dc=bar';

    protected function configure(): void
    {
        $this
            ->setName('ldap-backend-storage')
            ->setDescription('Run the test LDAP server with a pluggable storage backend');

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
        $options = new ServerOptions(
            new DatabaseConfig(
                new InMemoryStorageConfig(),
                [BackendSeedGrants::NAMING_CONTEXT],
            ),
            initialSettings: TestServerOptions::withoutPolicy()
                ->setAccess(new AccessSettings(administratorGroups: [self::ADMINISTRATORS_DN])),
        );

        return $options->setAclRules(BackendSeedGrants::grant($options->getAclRules()));
    }

    private function launcher(): ServerLauncher
    {
        return new ServerLauncher(
            [
                NetworkOptionGroup::withLibraryShutdownTimeout(TlsMode::None),
                new RequestLimitOptionGroup(),
                new RunnerOptionGroup(),
                new AdministrationOptionGroup(),
                new StorageOptionGroup('backend_storage.sqlite'),
                SearchLimitOptionGroup::unlimited(),
                new AuthOptionGroup(),
                new SchemaOptionGroup(),
                new PasswordOptionGroup(),
                new AccessOptionGroup(),
                new JournalOptionGroup(),
            ],
            [
                new LdifSeedOptionGroup(),
                new SeedPasswordOptionGroup(),
                new GeneratedEntriesOptionGroup(),
            ],
        );
    }
}
