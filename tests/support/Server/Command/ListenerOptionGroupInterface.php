<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;

/**
 * An option group that applies to any listener, a directory server or a proxy.
 */
interface ListenerOptionGroupInterface extends ServerOptionGroupInterface
{
    /**
     * @throws InvalidOptionException when an option holds a value the group does not accept.
     */
    public function apply(
        InputInterface $input,
        ServerOptions|ProxyServerOptions $options,
    ): void;
}
