<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * A fixed LDIF seeded at startup, adding only the entries a kept database is missing.
 */
final class LdifSeedOptionGroup implements DirectoryLoaderInterface
{
    use ConsoleOptionsTrait;

    private const SEED_LDIF = __DIR__ . '/../../../resources/seed/backend-storage-seed.ldif';

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'seed-ldif',
                null,
                InputOption::VALUE_REQUIRED,
                'Path to the LDIF seeded at startup',
                self::SEED_LDIF,
            )
            ->addOption(
                'no-seed-validation',
                null,
                InputOption::VALUE_NONE,
                'Seed without schema validation, for fixtures the configured schema deliberately does not cover',
            );
    }

    public function validate(InputInterface $input): void
    {
        $this->assertReadableWhenGiven(
            $input,
            'seed-ldif',
        );
    }

    public function load(
        InputInterface $input,
        LdapServer $server,
    ): void {
        $server->seed(
            new FileLdifLoader($this->getStringOption(
                $input,
                'seed-ldif',
            )),
            new SeedOptions(
                ignoreValidation: $input->getOption('no-seed-validation') === true,
                skipExisting: StorageOptionGroup::keepsDatabase($input),
            ),
        );
    }
}
