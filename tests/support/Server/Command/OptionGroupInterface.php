<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use Symfony\Component\Console\Command\Command;

/**
 * One area of a test command's console options.
 */
interface OptionGroupInterface
{
    public function define(Command $command): void;
}
