<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use Symfony\Component\Console\Input\InputInterface;
use Tests\Support\FreeDSx\Ldap\Seed\SeedPasswords;

/**
 * Decides the passwords seeded entries store, given the server's own storage to hash them as it would.
 */
interface SeedPasswordSourceInterface
{
    public function seedPasswords(
        InputInterface $input,
        PasswordStorageService $storage,
    ): SeedPasswords;
}
