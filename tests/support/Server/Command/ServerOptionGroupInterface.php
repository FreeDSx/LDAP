<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;

/**
 * An option group whose options are applied to the test server's options.
 */
interface ServerOptionGroupInterface extends OptionGroupInterface
{
    /**
     * @throws InvalidOptionException when an option holds a value the group does not accept.
     */
    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void;
}
