<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\Seed\SeedPasswords;

/**
 * Whether seeded passwords are stored under the configured scheme, rewriting the seeded administrator's to match.
 */
final class SeedPasswordOptionGroup implements DirectoryLoaderInterface, SeedPasswordSourceInterface
{
    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const ADMIN_PASSWORD = '12345';

    public function define(Command $command): void
    {
        $command->addOption(
            'hash-seeded-passwords',
            null,
            InputOption::VALUE_NONE,
            'Store the generated people\'s passwords, and cn=admin\'s when seeded, under the configured scheme '
                . 'instead of their fixed {SSHA} and {SHA} values',
        );
    }

    public function validate(InputInterface $input): void {}

    public function seedPasswords(
        InputInterface $input,
        PasswordStorageService $storage,
    ): SeedPasswords {
        if (!$this->hashesSeededPasswords($input)) {
            return SeedPasswords::salted();
        }

        return SeedPasswords::hashedBy($storage);
    }

    /**
     * The rewrite goes through the write path, which hashes the password under the configured scheme.
     *
     * @throws RecordRefusedException when the rewrite is refused for any reason but the administrator being absent.
     */
    public function load(
        InputInterface $input,
        LdapServer $server,
    ): void {
        if (!$this->hashesSeededPasswords($input)) {
            return;
        }

        try {
            $server->applyChanges(new StringLdifLoader(sprintf(
                "dn: %s\nchangetype: modify\nreplace: userPassword\nuserPassword: %s\n-\n",
                self::ADMIN_DN,
                self::ADMIN_PASSWORD,
            )));
        } catch (RecordRefusedException $e) {
            if ($e->getCode() !== ResultCode::NO_SUCH_OBJECT) {
                throw $e;
            }
        }
    }

    private function hashesSeededPasswords(InputInterface $input): bool
    {
        return $input->getOption('hash-seeded-passwords') === true;
    }
}
