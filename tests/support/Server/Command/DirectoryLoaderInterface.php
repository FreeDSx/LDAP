<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\LdapServer;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;

/**
 * An option group that loads directory data once the server is built.
 */
interface DirectoryLoaderInterface extends OptionGroupInterface
{
    /**
     * @throws InvalidOptionException when an option holds a value the loader does not accept.
     */
    public function validate(InputInterface $input): void;

    public function load(
        InputInterface $input,
        LdapServer $server,
    ): void;
}
