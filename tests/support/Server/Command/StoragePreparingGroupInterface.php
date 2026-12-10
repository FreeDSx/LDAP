<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use Symfony\Component\Console\Input\InputInterface;

/**
 * An option group that readies storage once every option is known to be valid, since doing so can destroy data.
 */
interface StoragePreparingGroupInterface extends ServerOptionGroupInterface
{
    public function prepareStorage(InputInterface $input): void;
}
