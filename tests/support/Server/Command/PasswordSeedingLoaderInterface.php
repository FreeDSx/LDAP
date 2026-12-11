<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\LdapServer;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Tests\Support\FreeDSx\Ldap\Seed\SeedPasswords;

/**
 * An option group that loads directory data with passwords, storing the values it is handed for this server.
 */
interface PasswordSeedingLoaderInterface extends OptionGroupInterface
{
    /**
     * @throws InvalidOptionException when an option holds a value the loader does not accept.
     */
    public function validate(InputInterface $input): void;

    public function load(
        InputInterface $input,
        LdapServer $server,
        SeedPasswords $passwords,
    ): void;
}
